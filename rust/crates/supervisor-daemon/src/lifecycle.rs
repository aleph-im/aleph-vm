//! The persistent-VM lifecycle (increment 3): CreateVm/StopVm/StartVm/
//! RebootVm/ReinstallVm/DeleteVm, the port-forward mutations,
//! RecreateNetwork and the boot-time reconcile (adoption step 5).
//!
//! Ported 1:1 from the Python LocalSupervisor + VmPool + VmExecution
//! composition, QEMU persistent instances only: the ephemeral Firecracker
//! programs live in firecracker.rs and the confidential mutations in
//! confidential.rs.
//!
//! Every function here is BLOCKING (subprocesses, D-Bus round trips, sqlite,
//! poll-with-sleep waits); the gRPC handlers hop to the blocking pool, the
//! same way the Python daemon awaits these flows on its event loop. World
//! access uses the blocking lock forms; guards are never held across the
//! slow edges except where the Python creation_lock semantics require
//! serialization (one create at a time, held across the whole boot wait).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use supervisor_proto::pb;

use crate::controller_config::{
    self, QemuVmConfig, VmConfiguration, WrittenControllerConfig, WrittenControllerSettings,
    WrittenGpu, WrittenHostVolume, WrittenQemuVmConfiguration, parse_controller_config,
};
use crate::firecracker::{ProgramBootError, ProgramBootRequest};
use crate::service::DaemonState;
use crate::tap::TapAssignment;
use crate::units::{self, UnitLiveness, UnitsError, controller_unit_name};
use crate::world::{self, AttachedGpu, IpPair, ProgramEntry, VmEntry, VmTimes, WorldView, now_ns};
use crate::{checks, cloudinit, dhcp, nft, ports};

/// The closed error vocabulary slice these RPCs can produce, mapped in
/// service.rs onto the same gRPC status codes and ErrorDetail trailers the
/// Python gRPC server produced.
///
/// Every payload IS the message that reaches the client, so `Display` is
/// `{0}` verbatim on every variant: `MicroVmInit(String::new())` renders
/// empty, matching the Python MicroVMFailedInitError whose `str()` is empty.
#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    /// VmNotFoundError: message is the vm_id itself.
    #[error("{0}")]
    NotFound(String),
    /// VmAlreadyExistsError.
    #[error("{0}")]
    AlreadyExists(String),
    /// InsufficientResourcesError.
    #[error("{0}")]
    InsufficientResources(String),
    /// InvalidBackendError.
    #[error("{0}")]
    InvalidBackend(String),
    /// MicroVMInitError: the guest never signalled ready (INTERNAL,
    /// trailer code MICROVM_INIT_FAILED; the Python exception text is
    /// empty).
    #[error("{0}")]
    MicroVmInit(String),
    /// NotImplementedSupervisorError (UNIMPLEMENTED, trailer code INTERNAL).
    #[error("{0}")]
    Unimplemented(String),
    /// InternalSupervisorError, the translating_errors catch-all.
    #[error("{0}")]
    Internal(String),
}

/// Everything the lifecycle helpers below can fail with: the handful of
/// messages this module owns, plus the typed errors of the modules it
/// drives, composed transparently so the text a leaf produces reaches the
/// wire byte-for-byte (it used to travel as a `String` through
/// `.map_err(|error| error.to_string())`).
///
/// Only `RpcError` crosses into `service.rs`; a `LifecycleError` becomes
/// `RpcError::Internal(error.to_string())`, exactly what the removed
/// `impl From<String> for RpcError` did.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// A unit that samples "active" and then leaves it again right away.
    #[error("{unit} controller service went '{state}' right after starting (crash loop?)")]
    CrashLoop { unit: String, state: String },

    #[error("{unit} controller service entered 'failed' state")]
    UnitFailed { unit: String },

    #[error("{unit} controller service did not become active after {attempts} attempts")]
    NotActive { unit: String, attempts: u32 },

    /// A vm_id that vanished from the world between two lookups.
    #[error("no entry for {vm_id}")]
    NoEntry { vm_id: String },

    /// The create path's context wrapper around a failed boot wait.
    #[error("controller failed to start: {source}")]
    ControllerStart { source: Box<LifecycleError> },

    /// A panic caught inside the create boot closure.
    #[error("CreateVm panicked: {0}")]
    Panic(String),

    /// The NUMA drop-in writer is anyhow-based; `{0:#}` keeps its whole
    /// context chain on one line, like the `format!("{error:#}")` it replaces.
    #[error("{0:#}")]
    Numa(anyhow::Error),

    #[error(transparent)]
    Units(#[from] UnitsError),
    #[error(transparent)]
    World(#[from] world::WorldError),
    #[error(transparent)]
    Nft(#[from] nft::NftError),
    #[error(transparent)]
    BaseChain(#[from] nft::NoBaseChainFound),
    #[error(transparent)]
    Tap(#[from] crate::tap::TapError),
    #[error(transparent)]
    Ndppd(#[from] crate::ndppd::NdppdError),
    #[error(transparent)]
    Dhcp(#[from] dhcp::DhcpError),
    #[error(transparent)]
    Ports(#[from] ports::PortsError),
    #[error(transparent)]
    CloudInit(#[from] cloudinit::CloudInitError),
    #[error(transparent)]
    ControllerConfig(#[from] controller_config::ConfigWriteError),
}

impl From<LifecycleError> for RpcError {
    fn from(error: LifecycleError) -> Self {
        RpcError::Internal(error.to_string())
    }
}

/// Direct leaf-to-`RpcError` conversions for the callers below that return
/// `Result<_, RpcError>` straight off, without composing through
/// `LifecycleError` first: each wire text is the leaf's own `Display`,
/// unchanged from the `.map_err(|error| RpcError::Internal(error.to_string()))`
/// shim it replaces.
impl From<UnitsError> for RpcError {
    fn from(error: UnitsError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<units::StopAndDisableError> for RpcError {
    fn from(error: units::StopAndDisableError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<world::WorldError> for RpcError {
    fn from(error: world::WorldError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<crate::tap::TapError> for RpcError {
    fn from(error: crate::tap::TapError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<crate::ndppd::NdppdError> for RpcError {
    fn from(error: crate::ndppd::NdppdError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<dhcp::DhcpError> for RpcError {
    fn from(error: dhcp::DhcpError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<ports::PortsError> for RpcError {
    fn from(error: ports::PortsError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<controller_config::ConfigWriteError> for RpcError {
    fn from(error: controller_config::ConfigWriteError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<controller_config::ConfigParseError> for RpcError {
    fn from(error: controller_config::ConfigParseError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<crate::qmp::QmpError> for RpcError {
    fn from(error: crate::qmp::QmpError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<crate::firecracker::FirecrackerError> for RpcError {
    fn from(error: crate::firecracker::FirecrackerError) -> Self {
        RpcError::Internal(error.to_string())
    }
}
impl From<crate::error::DaemonError> for RpcError {
    fn from(error: crate::error::DaemonError) -> Self {
        RpcError::Internal(error.to_string())
    }
}

/// Poll/sleep pacing; production values mirror the Python constants, tests
/// shrink them to keep hermetic runs fast.
#[derive(Debug, Clone)]
pub struct Pacing {
    /// wait_for_controller_ready: sleep between ActiveState polls (2s) and
    /// before the crash-loop double check (2s).
    pub ready_poll: Duration,
    /// wait_for_controller_stopped: 1s between polls.
    pub stop_poll: Duration,
    /// TapInterface.delete's 100ms "Device/Resource busy" grace.
    pub tap_delete_delay: Duration,
}

impl Default for Pacing {
    fn default() -> Self {
        Self {
            ready_poll: Duration::from_secs(2),
            stop_poll: Duration::from_secs(1),
            tap_delete_delay: Duration::from_millis(100),
        }
    }
}

impl Pacing {
    /// Zero waits for hermetic tests.
    pub fn instant() -> Self {
        Self {
            ready_poll: Duration::ZERO,
            stop_poll: Duration::ZERO,
            tap_delete_delay: Duration::ZERO,
        }
    }
}

// ── Shared helpers ──────────────────────────────────────────────────────

/// The host-network mutation lock (`DaemonState::net_lock`): serializes
/// host-port allocation-through-persistence, tap/nftables setup and
/// teardown, and RecreateNetwork's flush-and-rebuild. Innermost lock
/// (creation_lock, then vm_lock, then this); never held across the systemd
/// waits, and never held while calling a function that acquires it.
fn net_lock(state: &DaemonState) -> std::sync::MutexGuard<'_, ()> {
    state
        .net_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The per-VM mutation lock. Python relies on per-execution locks and
/// event-loop interleaving; blocking threads need the real thing.
fn vm_lock(state: &DaemonState, vm_id: &str) -> Arc<std::sync::Mutex<()>> {
    let mut locks = state
        .vm_locks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks
        .entry(vm_id.to_string())
        .or_insert_with(|| Arc::new(std::sync::Mutex::new(())))
        .clone()
}

pub(crate) fn entry_snapshot(state: &DaemonState, vm_id: &str) -> Option<VmEntry> {
    state.world.blocking_read().entries.get(vm_id).cloned()
}

fn with_entry_mut<R>(
    state: &DaemonState,
    vm_id: &str,
    mutate: impl FnOnce(&mut VmEntry) -> R,
) -> Option<R> {
    state
        .world
        .blocking_write()
        .entries
        .get_mut(vm_id)
        .map(mutate)
}

// ── NUMA placement (Phase 3 increment C1) ───────────────────────────────
//
// The supervisor auto-places persistent QEMU VMs on NUMA nodes (pack-first)
// and pins their vCPUs through the systemd `AllowedCPUs=` property, written
// as a per-instance drop-in. There is NO Python oracle; the reference is the
// aleph-cvm donor. Every function is inert (returns None / does nothing)
// UNLESS the host has more than one NUMA node (`is_placement_active`). A
// single-node host - every CONFIG_NUMA kernel exposes node0 even on one
// socket - is treated exactly like a non-NUMA host: pinning to the only node
// is all host CPUs, a no-op, so no drop-in, no daemon-reload, no reservation,
// and `VmInfo.numa_node` stays None. The topology is still REPORTED in
// `HostInfo.numa_nodes` for a single node (that is pure reporting).

/// Choose a NUMA node for a new VM and reserve its vCPUs in the ledger.
///
/// A spec that names a `numa_node` is honoured on that node or refused, never
/// quietly placed elsewhere; one that names none is packed onto the first node
/// (node 0, then 1, ...) with room.
/// Returns `Ok(None)` when placement is inert (fewer than two nodes). The
/// ledger mutation is serialized by the caller's creation lock.
fn place_vm_numa(
    state: &DaemonState,
    vcpus: u32,
    memory_mib: u64,
    requested: Option<u32>,
) -> Result<Option<crate::numa::NumaPlacement>, RpcError> {
    if !state.numa.is_placement_active() {
        return Ok(None);
    }
    // Hugepage backing is opt-in (ALEPH_VM_NUMA_HUGEPAGES); when off, the
    // allocator tracks only vCPUs and never selects a page size, so C2 delivers
    // just the regular-page NUMA memory binding. The hugepage pools are u32
    // pages; a memory value beyond u32 MB saturates (no host has that RAM).
    let uses_hugepages = state.host.settings.numa_hugepages;
    let memory_mb = memory_mib.min(u32::MAX as u64) as u32;
    let mut ledger = state
        .numa_ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match ledger.allocate(vcpus, memory_mb, requested, uses_hugepages) {
        Ok(placement) => Ok(Some(placement)),
        Err(crate::numa::PlacementError::UnknownNode(message)) => {
            // A bad client argument (InvalidArgument on the wire).
            Err(RpcError::InvalidBackend(message))
        }
        Err(crate::numa::PlacementError::Insufficient(message)) => {
            Err(RpcError::InsufficientResources(message))
        }
    }
}

/// Write the `AllowedCPUs=` drop-in for a placed VM. The controller is an
/// instance of the shared `aleph-vm-controller@.service` template, so a
/// per-VM pin can only live in a per-instance drop-in, not in the unit file.
/// Called inside the create boot closure, before the controller starts, so
/// the pin applies from the first instruction. The daemon-reload only
/// matters when the instance unit is still loaded from a previous life of
/// the same vm_hash (stop then recreate); on a first boot it is a no-op.
fn apply_numa_dropin(
    state: &DaemonState,
    vm_id: &str,
    placement: &crate::numa::NumaPlacement,
) -> Result<(), LifecycleError> {
    crate::numa::write_cpuset_dropin(
        &state.host.settings.systemd_unit_dir,
        vm_id,
        &placement.cpuset,
    )
    .map_err(LifecycleError::Numa)?;
    // A freshly written drop-in only applies after a reload if the unit was
    // already loaded; harmless on first load.
    state.units.reload()?;
    tracing::info!(
        vm_id,
        node = placement.node,
        cpuset = placement.cpuset,
        "pinned controller vCPUs via AllowedCPUs"
    );
    Ok(())
}

/// The hugepage backing a written config recorded: its memory in MB (saturated
/// into the u32 page-pool domain, like `place_vm_numa`) and the page size the
/// allocator selected (`None` for regular pages). Used to return the exact
/// pages a VM reserved on release and to re-register them at adoption.
fn config_hugepage_backing(config: &QemuVmConfig) -> (u32, Option<crate::numa::HugePageSize>) {
    let memory_mb = config.mem_size_mb.count().min(u32::MAX as u64) as u32;
    let hugepage_size = config
        .hugepage_size
        .as_deref()
        .and_then(crate::numa::HugePageSize::from_qemu);
    (memory_mb, hugepage_size)
}

/// Release a VM's reserved vCPUs AND hugepages from the ledger (idempotent-safe:
/// saturating subtracts). Passing the VM's `memory_mb` + `hugepage_size` returns
/// its reserved pages to the node's pool, so an enabled hugepage pool does not
/// leak on delete/failed-create. No-op when placement is inert.
fn release_numa_placement(
    state: &DaemonState,
    node: u32,
    vcpus: u32,
    memory_mb: u32,
    hugepage_size: Option<crate::numa::HugePageSize>,
) {
    if !state.numa.is_placement_active() {
        return;
    }
    state
        .numa_ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .release(node, vcpus, memory_mb, hugepage_size);
}

/// Remove a VM's NUMA drop-in on teardown and reload systemd. Best effort:
/// a failure is logged, never fatal to a delete. Deliberately NOT gated on
/// `is_placement_active` or `entry.numa_node`: a drop-in written under an
/// earlier topology must not outlive its VM (systemd would apply it to a
/// future same-hash controller), and a VM reconciled as unpinned (its cpuset
/// no longer matches any node) still has a file to clean up. The unpinned
/// common case stays cheap because the daemon-reload only runs when a file
/// was actually removed.
fn remove_numa_dropin(state: &DaemonState, vm_id: &str) {
    let removed =
        match crate::numa::remove_cpuset_dropin(&state.host.settings.systemd_unit_dir, vm_id) {
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!(
                    vm_id,
                    error = format!("{error:#}"),
                    "failed to remove the NUMA drop-in"
                );
                return;
            }
        };
    if !removed {
        return;
    }
    if let Err(error) = state.units.reload() {
        tracing::warn!(
            vm_id,
            %error,
            "daemon-reload after NUMA drop-in removal failed"
        );
    }
}

/// Rebuild a VM's ledger reservation from its on-disk `AllowedCPUs` drop-in
/// and return the effective node. Used at boot reconcile and when
/// re-adopting a live controller: a VM whose drop-in maps to a known node is
/// re-registered so pack-first stays correct across a daemon restart; one
/// with no drop-in (or an unrecognized cpuset) is treated as UNPINNED and
/// counts against no node (design section 8 risk: pre-NUMA adopted VMs must
/// not be silently attributed to node 0).
fn reconstruct_numa_placement(
    state: &DaemonState,
    vm_id: &str,
    vcpus: u32,
    memory_mb: u32,
    hugepage_size: Option<crate::numa::HugePageSize>,
) -> Option<u32> {
    if !state.numa.is_placement_active() {
        return None;
    }
    // Read the on-disk drop-in BEFORE taking the ledger mutex: the fs read
    // must not run while the std::Mutex is held (FIX 8).
    let cpuset = crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, vm_id)?;
    let mut ledger = state
        .numa_ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let node = ledger.node_for_cpuset(&cpuset)?;
    // Re-register vCPUs AND the VM's hugepage usage (from its written config)
    // so the page pool is correct across a daemon restart, not reset to 0.
    ledger.register(node, vcpus, memory_mb, hugepage_size);
    tracing::info!(
        vm_id,
        node,
        cpuset,
        "re-registered NUMA placement from the AllowedCPUs drop-in"
    );
    Some(node)
}

/// Rebuild the NUMA placement ledger at boot from the effective placement of
/// every adopted-running VM (design section 8). Runs unconditionally at
/// startup, independent of `reconcile_boot` (which is gated on networking):
/// the ledger must be consistent even on a host with `ALLOW_VM_NETWORKING`
/// off. Adopted VMs with no `AllowedCPUs` drop-in are left unpinned.
///
/// INVARIANT (no double-count with `readopt_live_controller`): this runs
/// EXACTLY ONCE at boot, before the socket exists, over the boot-time world;
/// `reconstruct_numa_placement` `register`s each adopted entry once.
/// `readopt_live_controller` also reconstructs+registers, but ONLY for a
/// controller that is live yet NOT tracked - a set disjoint from what this
/// pass sees. An entry counted here stays tracked until DeleteVm (which
/// releases), and nothing turns a counted, tracked entry back into an
/// untracked-but-live one, so readopt can never re-register a VM this pass
/// already counted. The two paths are therefore mutually exclusive per VM
/// and neither needs to be idempotent.
pub fn reconcile_numa_ledger(state: &DaemonState) {
    if !state.numa.is_placement_active() {
        return;
    }
    let adopted: Vec<(String, u32, u32, Option<crate::numa::HugePageSize>)> = state
        .world
        .blocking_read()
        .ordered_entries()
        .into_iter()
        .filter(|entry| entry.adopted_running && !entry.is_program)
        .map(|entry| {
            let (memory_mb, hugepage_size) = config_hugepage_backing(&entry.config);
            (
                entry.vm_hash.clone(),
                entry.config.vcpu_count,
                memory_mb,
                hugepage_size,
            )
        })
        .collect();
    for (vm_id, vcpus, memory_mb, hugepage_size) in adopted {
        let node = reconstruct_numa_placement(state, &vm_id, vcpus, memory_mb, hugepage_size);
        with_entry_mut(state, &vm_id, |entry| entry.numa_node = node);
    }
}

/// AlephQemuInstance.enable_networking: the spec asked for internet access
/// (bool(interface_name) for adopted VMs) AND host networking is allowed.
fn networking_enabled(state: &DaemonState, entry: &VmEntry) -> bool {
    state.host.settings.allow_vm_networking
        && entry
            .config
            .interface_name
            .as_deref()
            .is_some_and(|name| !name.is_empty())
}

fn network_interface(state: &DaemonState) -> String {
    state.host.network_interface.clone().unwrap_or_default()
}

/// Where per-tap DHCP lease files live: `{EXECUTION_ROOT}/dhcp` (increment
/// D2). One lease file per SNP VM so concurrent per-tap servers never clobber
/// a shared database.
fn dhcp_lease_dir(state: &DaemonState) -> std::path::PathBuf {
    state.host.settings.execution_root.join("dhcp")
}

/// Python `_is_running`: systemd for persistent VMs, times for ephemeral
/// programs (`starting_at and not stopping_at`).
pub(crate) fn entry_running(state: &DaemonState, entry: &VmEntry) -> bool {
    crate::service::liveness_of(entry, entry_liveness(state, entry)).0
}

/// The live state of one entry's controller unit, one batched lookup. A bus
/// failure degrades to `Unknown` rather than `Dead`: only an answering bus
/// can support the claim that the guest died (ledger entry 13).
fn entry_liveness(state: &DaemonState, entry: &VmEntry) -> UnitLiveness {
    if entry.is_program {
        return UnitLiveness::Unknown;
    }
    crate::units::query_unit(state.units.as_ref(), &entry.unit_name())
}

/// Python `_status_snapshot`: the wire status of an entry right now, with a
/// live unit query for the running flag. Every mutation snapshots it before
/// acting so the emitted event carries the pre-mutation status.
fn status_snapshot(state: &DaemonState, entry: &VmEntry) -> pb::VmStatus {
    let (running, unit) = crate::service::liveness_of(entry, entry_liveness(state, entry));
    crate::service::vm_status(
        &entry.times,
        running,
        crate::service::guest_liveness(entry, unit),
    )
}

fn chain_prefix(state: &DaemonState) -> &str {
    &state.host.settings.nftables_chain_prefix
}

/// The guest IPv6 network an entry without a stored pair can use: its
/// persisted /124, or for a legacy config the address still live on its tap.
/// The daemon never derives one, so with neither this is an error.
fn known_ipv6_cidr(state: &DaemonState, entry: &VmEntry) -> Result<String, world::WorldError> {
    entry
        .config
        .guest_ipv6_cidr
        .clone()
        .filter(|cidr| !cidr.is_empty())
        .or_else(|| {
            world::ipv6_from_tap(&*state.taps, entry.vm_index).map(|pair| pair.network_cidr)
        })
        .inspect(|cidr| {
            if !world::ipv6_in_pool(&state.host.settings.ipv6_address_pool, cidr) {
                tracing::warn!(
                    vm_hash = entry.vm_hash,
                    network = cidr,
                    pool = state.host.settings.ipv6_address_pool,
                    "starting on a guest IPv6 outside the host pool; the agent rebuilds the VM"
                );
            }
        })
        .ok_or_else(|| world::WorldError::NoKnownIpv6 {
            vm_id: entry.vm_hash.clone(),
        })
}

/// The tap assignment of an entry; derives (and stores) it when absent
/// (adopted-stopped entries have none until StartVm).
fn tap_assignment(state: &DaemonState, vm_id: &str) -> Result<TapAssignment, LifecycleError> {
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| LifecycleError::NoEntry {
        vm_id: vm_id.to_string(),
    })?;
    if let (Some(ipv4), Some(ipv6)) = (&entry.ipv4, &entry.ipv6) {
        return Ok(TapAssignment::new(
            entry.vm_index,
            ipv4.clone(),
            ipv6.clone(),
        ));
    }
    // No stored pair: an entry adopted stopped (or during a bus outage).
    // The daemon never derives a guest IPv6: the persisted /124 is the
    // address the agent allocated, and a legacy config without one can only
    // use the address still live on its tap (a readopted or still-running
    // VM). With neither, fail: the agent rebuilds such a VM with a fresh
    // create that carries an address.
    let cidr = known_ipv6_cidr(state, &entry)?;
    let (ipv4, ipv6) = world::derive_tap_assignment(&state.host.settings, entry.vm_index, &cidr)?;
    let mut world = state.world.blocking_write();
    if let Some(entry) = world.entries.get_mut(vm_id) {
        entry.ipv4 = Some(ipv4.clone());
        entry.ipv6 = Some(ipv6.clone());
        // A tap-read legacy address is kept, so the reconstructed spec and
        // the next start agree with it.
        entry.config.guest_ipv6_cidr = Some(ipv6.network_cidr.clone());
    }
    Ok(TapAssignment::new(entry.vm_index, ipv4, ipv6))
}

// ── nftables application (fetch + pure commands + run) ──────────────────

fn nft_setup_vm(
    state: &DaemonState,
    vm_index: i64,
    device_name: &str,
) -> Result<(), LifecycleError> {
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let commands = nft::setup_vm_commands(
        &ruleset,
        vm_index,
        device_name,
        &network_interface(state),
        chain_prefix(state),
        state.host.settings.ipv6_forwarding_enabled,
    )?;
    nft::run_commands_logged(&*state.nft, &commands);
    Ok(())
}

/// Python `teardown_nftables_for_vm`: remove_chain fetches the ruleset per
/// chain (the first removal changes what the second sees).
fn nft_teardown_vm(state: &DaemonState, vm_index: i64) {
    let prefix = chain_prefix(state);
    for chain in [
        format!("{prefix}-vm-nat-{vm_index}"),
        format!("{prefix}-vm-filter-{vm_index}"),
    ] {
        let ruleset = nft::fetch_ruleset(&*state.nft);
        let commands = nft::remove_chain_commands(&ruleset, &chain);
        nft::run_commands_logged(&*state.nft, &commands);
    }
}

fn nft_add_redirect(
    state: &DaemonState,
    vm_index: i64,
    guest_ipv4: &str,
    host_port: u32,
    vm_port: u32,
    protocol: &str,
) -> Result<(), LifecycleError> {
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let commands = nft::add_port_redirect_commands(
        &ruleset,
        vm_index,
        guest_ipv4,
        host_port,
        vm_port,
        protocol,
        &network_interface(state),
        chain_prefix(state),
    )?;
    nft::run_commands_logged(&*state.nft, &commands);
    Ok(())
}

fn nft_remove_redirect(
    state: &DaemonState,
    device_name: &str,
    guest_ipv4: &str,
    host_port: u32,
    vm_port: u32,
    protocol: &str,
) -> Result<(), LifecycleError> {
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let commands = nft::remove_port_redirect_commands(
        &ruleset,
        device_name,
        guest_ipv4,
        host_port,
        vm_port,
        protocol,
        &network_interface(state),
        chain_prefix(state),
    )?;
    nft::run_commands_logged(&*state.nft, &commands);
    Ok(())
}

/// Python `initialize_nftables`: the ip phase, then (when IPv6 forwarding
/// is on) a re-fetch and the ip6 phase.
pub fn initialize_nftables(state: &DaemonState) -> Result<(), LifecycleError> {
    let prefix = chain_prefix(state);
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let commands = nft::initialize_ipv4_commands(&ruleset, prefix)?;
    nft::run_commands_logged(&*state.nft, &commands);
    if !state.host.settings.ipv6_forwarding_enabled {
        return Ok(());
    }
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let commands = nft::initialize_ipv6_commands(&ruleset, prefix);
    nft::run_commands_logged(&*state.nft, &commands);
    Ok(())
}

// ── systemd waits (models.py) ───────────────────────────────────────────

/// Python `wait_for_controller_ready`: poll ActiveState up to 30 times,
/// with the anti-crash-loop double check on "active".
fn wait_for_controller_ready(state: &DaemonState, unit: &str) -> Result<(), LifecycleError> {
    const MAX_ATTEMPT: u32 = 30;
    for attempt in 1..=MAX_ATTEMPT {
        let active_state = state.units.get_active_state(unit);
        match active_state.as_str() {
            "active" => {
                // A unit whose process dies right after start samples as
                // "active" between crashes; confirm it stayed active.
                std::thread::sleep(state.pacing.ready_poll);
                let recheck = state.units.get_active_state(unit);
                if recheck == "active" {
                    return Ok(());
                }
                return Err(LifecycleError::CrashLoop {
                    unit: unit.to_string(),
                    state: recheck,
                });
            }
            "failed" => {
                return Err(LifecycleError::UnitFailed {
                    unit: unit.to_string(),
                });
            }
            // "inactive"/"deactivating"/"unknown"/... are retried; the
            // attempt cap below bounds them.
            _ => {}
        }
        tracing::debug!(
            unit,
            state = active_state,
            attempt,
            "controller not ready yet"
        );
        if attempt < MAX_ATTEMPT {
            std::thread::sleep(state.pacing.ready_poll);
        }
    }
    Err(LifecycleError::NotActive {
        unit: unit.to_string(),
        attempts: MAX_ATTEMPT,
    })
}

/// Python `wait_for_controller_stopped`: up to 75 seconds for the guest's
/// graceful ACPI shutdown; tearing the tap down under a live qemu corrupts
/// the rootfs.
fn wait_for_controller_stopped(state: &DaemonState, unit: &str) {
    const MAX_ATTEMPT: u32 = 75;
    for attempt in 1..=MAX_ATTEMPT {
        let active_state = state.units.get_active_state(unit);
        if matches!(active_state.as_str(), "inactive" | "failed" | "not-loaded") {
            return;
        }
        tracing::debug!(
            unit,
            state = active_state,
            attempt,
            "controller still stopping"
        );
        std::thread::sleep(state.pacing.stop_poll);
    }
    tracing::warn!(unit, "controller did not stop in time, tearing down anyway");
}

// ── VmExecution.stop / restart_persistent_vm ────────────────────────────

/// The entry's guest IPv4 for nftables rules: the stored assignment, or
/// the deterministic derivation from its vm_index.
fn guest_ipv4(state: &DaemonState, entry: &VmEntry) -> String {
    if let Some(ipv4) = &entry.ipv4 {
        return ipv4.address.clone();
    }
    world::ipv4_for_index(&state.host.settings, entry.vm_index)
        .map(|ipv4| ipv4.address)
        .unwrap_or_default()
}

/// Drop everything the CC-mode cache holds about a VM's cards. Once QEMU is
/// gone the cards are idle hardware an operator can re-mode, so no mode read
/// earlier still stands.
fn forget_cc_modes(state: &DaemonState, gpus: &[crate::controller_config::QemuGpu]) {
    for gpu in gpus {
        forget_cc_mode(state, &gpu.pci_host);
    }
}

/// Drop one card's cached mode: what it answered before is no longer known.
fn forget_cc_mode(state: &DaemonState, pci_host: &str) {
    state
        .gpu_cc_modes
        .lock()
        .expect("gpu_cc_modes poisoned")
        .remove(pci_host);
}

/// Python `VmExecution.stop()`: idempotent; stop the unit, wait for the
/// graceful shutdown, drop the port redirects, tear down nftables and the
/// tap.
fn stop_vm_execution(state: &DaemonState, vm_id: &str) -> Result<(), RpcError> {
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.times.stopped_at_ns != 0 {
        tracing::debug!(vm_id, "already stopped");
        return Ok(());
    }
    let unit = entry.unit_name();
    // Stamped before the stop is issued: the graceful shutdown below waits up
    // to 75 seconds with no per-VM lock held, and a poll landing in there
    // would read a settling unit with no stop recorded as a guest that died.
    let stopping_before = entry.times.stopping_at_ns;
    with_entry_mut(state, vm_id, |entry| entry.times.stopping_at_ns = now_ns());
    if let Err(error) = units::stop_and_disable(&*state.units, &unit) {
        // Only the failing step tells the two cases apart. A refused stop
        // queued no job, so the stamp goes back and the VM does not sit in
        // STOPPING for ever; a disable that failed after the stop went
        // through leaves a job that will settle the unit, and restoring the
        // stamp there would turn that into an announced death.
        if !error.stop_went_through() {
            with_entry_mut(state, vm_id, |entry| {
                entry.times.stopping_at_ns = stopping_before
            });
        }
        return Err(error.into());
    }
    wait_for_controller_stopped(state, &unit);

    // removed_all_ports_redirection. Protocol order is Python's
    // SUPPORTED_PROTOCOL_FOR_REDIRECT = ["udp", "tcp"].
    let device = format!("vmtap{}", entry.vm_index);
    let guest_ip = guest_ipv4(state, &entry);
    {
        let _net = net_lock(state);
        for forward in &entry.port_forwards {
            for (active, protocol) in [(forward.udp, "udp"), (forward.tcp, "tcp")] {
                if active {
                    nft_remove_redirect(
                        state,
                        &device,
                        &guest_ip,
                        forward.host_port,
                        forward.vm_port,
                        protocol,
                    )?;
                }
            }
        }
        with_entry_mut(state, vm_id, |entry| entry.port_forwards.clear());

        // vm.teardown(): nftables chains, then the tap (with the ndp range).
        if networking_enabled(state, &entry) {
            // Measured VMs (SNP, TDX) ran a per-tap DHCP server; tear it down
            // with the tap (idempotent). Covers StopVm and delete_tracked_vm,
            // which both route through here. Plain and SEV VMs never started
            // one, so this is a no-op for them.
            if entry.config.is_measured()
                && let Err(dhcp_error) = state
                    .dhcp
                    .stop(vm_id, &dhcp::lease_file_path(&dhcp_lease_dir(state), vm_id))
            {
                tracing::warn!(vm_id, %dhcp_error, "cannot stop the DHCP server, continuing");
            }
            nft_teardown_vm(state, entry.vm_index);
            std::thread::sleep(state.pacing.tap_delete_delay);
            if let Some(ndp) = &state.ndp {
                ndp.delete_range(&device, true)?;
            }
            // Only the device name matters for the deletion; the addresses go
            // with the link (a missing device is a warning inside the backend).
            let tap = TapAssignment::new(
                entry.vm_index,
                entry.ipv4.clone().unwrap_or(world::IpPair {
                    address: String::new(),
                    network_cidr: "0.0.0.0/0".into(),
                    gateway: String::new(),
                }),
                entry.ipv6.clone().unwrap_or(world::IpPair {
                    address: String::new(),
                    network_cidr: "::/0".into(),
                    gateway: String::new(),
                }),
            );
            if let Err(error) = state.taps.delete_tap(&tap) {
                // Python's TapInterface.delete swallows every deletion
                // failure with a warning (interfaces.py); a stop must not
                // fail on a stuck tap device.
                tracing::warn!(vm_id, %error, "cannot delete the tap interface, continuing");
            }
        }
    }

    // The tap ASSIGNMENT stays on the entry: the Python execution keeps its
    // TapInterface object after stop, and _to_vm_info keeps reporting the
    // addresses of a stopped VM (bug-for-bug; the proto says they should
    // empty once the tap is gone).
    with_entry_mut(state, vm_id, |entry| entry.times.stopped_at_ns = now_ns());
    // The entry still claims the cards, so the sweep will not read them and
    // seeds only running VMs: without this the create gate's mode would keep
    // being advertised for a card no guest holds any more.
    forget_cc_modes(state, &entry.config.gpus);
    tracing::info!(vm_id, "VM stopped");
    Ok(())
}

/// Python `VmExecution.stop()` for an ephemeral program: idempotent;
/// stopping_at, record_usage (non-persistent VMs drop their persisted port
/// mappings on stop), the port-redirect removal, the MicroVM teardown
/// (halt attempt, kill, artifact removal) plus the nftables chains and the
/// tap, then stopped_at. No systemd involvement.
fn stop_program_execution(state: &DaemonState, vm_id: &str) -> Result<(), RpcError> {
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.times.stopped_at_ns != 0 {
        tracing::debug!(vm_id, "already stopped");
        return Ok(());
    }
    with_entry_mut(state, vm_id, |entry| entry.times.stopping_at_ns = now_ns());

    // record_usage: non-persistent VMs will not restart, so their persisted
    // port mappings go on stop, whatever keep_port_mappings said (Python
    // deletes them here AND in delete_vm; both daemons agree).
    ports::delete_port_mappings(
        &state.host.settings.supervisor_database,
        vm_id,
        &ports::sqlalchemy_utc_now(),
    )?;

    // removed_all_ports_redirection (udp then tcp, the Python
    // SUPPORTED_PROTOCOL_FOR_REDIRECT order).
    if !entry.port_forwards.is_empty() {
        let device = format!("vmtap{}", entry.vm_index);
        let guest_ip = guest_ipv4(state, &entry);
        let _net = net_lock(state);
        for forward in &entry.port_forwards {
            for (active, protocol) in [(forward.udp, "udp"), (forward.tcp, "tcp")] {
                if active {
                    nft_remove_redirect(
                        state,
                        &device,
                        &guest_ip,
                        forward.host_port,
                        forward.vm_port,
                        protocol,
                    )?;
                }
            }
        }
        with_entry_mut(state, vm_id, |entry| entry.port_forwards.clear());
    }

    // vm.teardown(): the MicroVM half first, then the network half
    // (AlephFirecrackerExecutable.teardown order). The chain removal is
    // unconditional there (teardown_nftables_for_vm on a VM without chains
    // emits nothing); the tap only exists when the spec asked for internet.
    if let Some(program) = &entry.program {
        program.handle.teardown();
    }
    {
        let _net = net_lock(state);
        nft_teardown_vm(state, entry.vm_index);
        if let (Some(ipv4), Some(ipv6)) = (&entry.ipv4, &entry.ipv6) {
            let tap = TapAssignment::new(entry.vm_index, ipv4.clone(), ipv6.clone());
            std::thread::sleep(state.pacing.tap_delete_delay);
            if let Some(ndp) = &state.ndp {
                ndp.delete_range(&tap.device_name, true)?;
            }
            if let Err(error) = state.taps.delete_tap(&tap) {
                tracing::warn!(vm_id, %error, "cannot delete the tap interface, continuing");
            }
        }
    }

    with_entry_mut(state, vm_id, |entry| entry.times.stopped_at_ns = now_ns());
    // As on the persistent stop: no guest holds the cards, so nothing the
    // cache says about them stands. A no-op while program specs carry no GPUs.
    forget_cc_modes(state, &entry.config.gpus);
    tracing::info!(vm_id, "ephemeral program stopped");
    Ok(())
}

/// Python `VmExecution.recreate_port_redirect_rules`: create-if-absent
/// against one fetched ruleset, reassigning unavailable host ports.
fn recreate_port_redirect_rules(state: &DaemonState, vm_id: &str) -> Result<(), LifecycleError> {
    let Some(entry) = entry_snapshot(state, vm_id) else {
        return Ok(());
    };
    if entry.port_forwards.is_empty() {
        return Ok(());
    }
    // Allocation-through-persistence and the rule batch run under the
    // host-network lock: a reassigned host port must be persisted before
    // any other thread allocates.
    let _net = net_lock(state);
    let guest_ip = guest_ipv4(state, &entry);
    let ruleset = nft::fetch_ruleset(&*state.nft);
    let prefix = chain_prefix(state);
    let prerouting_table = nft::get_table_for_hook(&ruleset, "prerouting", "ip")?;
    let forward_table = nft::get_table_for_hook(&ruleset, "forward", "ip")?;

    let mut forwards = entry.port_forwards.clone();
    let mut port_changed = false;
    let mut entities = Vec::new();
    for forward in &mut forwards {
        // SUPPORTED_PROTOCOL_FOR_REDIRECT order: udp, then tcp.
        let protocols_to_create: Vec<&str> = [(forward.udp, "udp"), (forward.tcp, "tcp")]
            .into_iter()
            .filter(|(active, _)| *active)
            .map(|(_, protocol)| protocol)
            .filter(|protocol| {
                let exists = nft::check_port_redirect_exists(
                    &ruleset,
                    forward.host_port,
                    &guest_ip,
                    forward.vm_port,
                    protocol,
                    prefix,
                );
                if exists {
                    tracing::debug!(
                        protocol,
                        host_port = forward.host_port,
                        vm_port = forward.vm_port,
                        "port redirect rule already exists, skipping"
                    );
                }
                !exists
            })
            .collect();
        if protocols_to_create.is_empty() {
            continue;
        }
        if !ports::is_host_port_available(forward.host_port) {
            let new_port = state.port_cursor.fast_get_available_host_port(
                &state.host.settings.supervisor_database,
                &*state.nft,
            )?;
            tracing::warn!(
                old = forward.host_port,
                new = new_port,
                vm_port = forward.vm_port,
                vm_id,
                "host port unavailable, reassigned"
            );
            forward.host_port = new_port;
            port_changed = true;
        }
        for protocol in protocols_to_create {
            entities.extend(nft::port_redirect_entities(
                entry.vm_index,
                &guest_ip,
                forward.host_port,
                forward.vm_port,
                protocol,
                &prerouting_table,
                &forward_table,
                &network_interface(state),
                prefix,
            ));
        }
    }
    if !entities.is_empty() {
        let commands = nft::add_entities_if_not_present(&ruleset, &entities);
        nft::run_commands_logged(&*state.nft, &commands);
    }
    if port_changed {
        ports::save_port_mappings(
            &state.host.settings.supervisor_database,
            vm_id,
            &forwards,
            &ports::sqlalchemy_utc_now(),
        )?;
    }
    with_entry_mut(state, vm_id, |entry| entry.port_forwards = forwards);
    Ok(())
}

/// Python `VmPool.restart_persistent_vm`: clear the stop stamps, ensure the
/// tap and nftables state, restart the unit and wait, reload the persisted
/// port mappings.
fn start_vm_execution(state: &DaemonState, vm_id: &str) -> Result<(), RpcError> {
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    // A confidential VM's cards are read again before the guest comes back:
    // an idle card can be re-moded, and the stop dropped the gate's answers.
    // Runs before every irreversible step, so a refusal leaves the VM STOPPED.
    // No world lock: the card is claimed by this VM and the caller holds its lock.
    if entry.config.snp().is_some() {
        for gpu in &entry.config.gpus {
            require_gpu_cc_mode(state, &gpu.pci_host, state.gpu_cc_probe)?;
        }
    }
    // A VM with no known guest IPv6 (a legacy config) cannot get a tap; refuse
    // before touching anything, so it stays STOPPED and the agent can rebuild
    // it through a fresh create that carries an address.
    if networking_enabled(state, &entry) && entry.ipv6.is_none() {
        known_ipv6_cidr(state, &entry).map_err(|error| RpcError::Internal(error.to_string()))?;
    }
    // The stop stamps are cleared here while the unit stays down through the
    // tap, the rules, RestartUnit and the readiness wait: that is the
    // dead-unit arm's exact shape, so mark the window and stamp a fresh
    // `starting_at` to report BOOTING until the caller clears it.
    with_entry_mut(state, vm_id, |entry| {
        entry.times.stopping_at_ns = 0;
        entry.times.stopped_at_ns = 0;
        // The death this start answers is over; a guest of this VM is about
        // to hold its cards and its session again.
        entry.adopted_failed = false;
        entry.restarting = true;
        entry.times.starting_at_ns = now_ns();
    });
    let started = start_vm_execution_marked(state, vm_id, &entry);
    // Cleared on failure too: a VM left marked would stay exempt from the
    // dead-unit arm for ever.
    with_entry_mut(state, vm_id, |entry| entry.restarting = false);
    started
}

/// The body of [`start_vm_execution`], run with the restarting marker set.
/// Every exit goes back through the caller, which clears the marker.
fn start_vm_execution_marked(
    state: &DaemonState,
    vm_id: &str,
    entry: &VmEntry,
) -> Result<(), RpcError> {
    if networking_enabled(state, entry) {
        let tap = tap_assignment(state, vm_id)?;
        let _net = net_lock(state);
        if !state.taps.interface_exists(&tap.device_name) {
            state.taps.create_tap(&tap)?;
            if let Some(ndp) = &state.ndp {
                ndp.add_range(&tap.device_name, &tap.ipv6.network_cidr, true)?;
            }
        }
        // Even when the interface survived, the nftables rules may have
        // been flushed; always re-apply (create-if-absent).
        nft_setup_vm(state, entry.vm_index, &tap.device_name)?;
        // Stop tore the per-tap DHCP server down with the tap; recreate it,
        // or the rebooting measured guest (whose cmdline has no `ip=`) never
        // leases its IP. `DhcpBackend::start` replaces a leftover unit.
        if entry.config.is_measured() {
            let config = dhcp::DhcpConfig::for_tap(
                vm_id,
                &tap,
                state.host.dns_nameservers.as_deref().unwrap_or(&[]),
                &dhcp_lease_dir(state),
            )?;
            state.dhcp.start(&config)?;
        }
    }

    let unit = entry.unit_name();
    state.units.restart(&unit)?;
    wait_for_controller_ready(state, &unit)?;
    with_entry_mut(state, vm_id, |entry| entry.times.started_at_ns = now_ns());

    // stop() cleared the in-memory mappings; the store keeps them for
    // persistent VMs.
    let forwards = ports::load_port_forwards(&state.host.settings.supervisor_database, vm_id)?;
    let has_forwards = !forwards.is_empty();
    with_entry_mut(state, vm_id, |entry| entry.port_forwards = forwards);
    if has_forwards {
        recreate_port_redirect_rules(state, vm_id)?;
    }
    Ok(())
}

// ── RPC surfaces ────────────────────────────────────────────────────────

pub fn stop_vm(state: &DaemonState, vm_id: &str) -> Result<VmEntry, RpcError> {
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.is_program {
        return Err(RpcError::Unimplemented(
            "Stopping an ephemeral VM is not supported; the cycle is DeleteVm + CreateVm"
                .to_string(),
        ));
    }
    let old_status = status_snapshot(state, &entry);
    stop_vm_execution(state, vm_id)?;
    // Python stop_vm: the event fires on every successful stop, including
    // the idempotent already-stopped one (old = STOPPED there).
    state.events.emit(vm_id, old_status, pb::VmStatus::Stopped);
    entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))
}

pub fn start_vm(state: &DaemonState, vm_id: &str) -> Result<(VmEntry, bool), RpcError> {
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.is_program {
        return Err(RpcError::Unimplemented(
            "Starting an ephemeral VM is not supported; the cycle is DeleteVm + CreateVm"
                .to_string(),
        ));
    }
    if entry_liveness(state, &entry).is_active() {
        // Python start_vm: the already-running short circuit emits nothing.
        // It leaves a stale `restarting` marker in place, which costs
        // nothing: the unit just tested active, so the status is RUNNING
        // either way, and the next stop, start or reboot clears it.
        return Ok((entry, true));
    }
    let old_status = status_snapshot(state, &entry);
    start_vm_execution(state, vm_id)?;
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    let unit = entry_liveness(state, &entry);
    let running = unit.is_active();
    state.events.emit(
        vm_id,
        old_status,
        crate::service::vm_status(
            &entry.times,
            running,
            crate::service::guest_liveness(&entry, unit),
        ),
    );
    Ok((entry, running))
}

pub fn reboot_vm(state: &DaemonState, vm_id: &str) -> Result<(VmEntry, bool), RpcError> {
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.is_program {
        // Python reboot_vm, non-persistent branch: a real reboot; the
        // supervisor holds the spec, so it stops the VM and recreates it
        // from that spec (fresh vm_index, fresh tap) instead of returning
        // a stopped husk.
        let spec = entry
            .spec
            .clone()
            .ok_or_else(|| RpcError::Internal("ephemeral VM without a spec".to_string()))?;
        let old_status = status_snapshot(state, &entry);
        stop_program_execution(state, vm_id)?;
        state.world.blocking_write().entries.remove(vm_id);
        state.events.emit(vm_id, old_status, pb::VmStatus::Stopped);
        // Release the per-VM lock before the create re-acquires it
        // (creation_lock first, then vm_lock).
        drop(_guard);
        let (entry, running) = create_vm_inner(state, spec)?;
        state.events.emit(
            vm_id,
            pb::VmStatus::Stopped,
            // A program runs under no controller unit to observe.
            crate::service::vm_status(&entry.times, running, UnitLiveness::Unknown),
        );
        return Ok((entry, running));
    }
    let old_status = status_snapshot(state, &entry);
    let unit = entry.unit_name();
    // Recreate the per-tap DHCP server with an EMPTY lease database, exactly
    // like the stop/start pair does. The rebooted measured guest re-solicits
    // with a fresh random IAID (busybox udhcpc6), so a DHCPv6 lease surviving
    // from the previous boot pins the single-address range to a binding the
    // new boot can never match: dnsmasq answers NoAddrsAvail until the lease
    // expires and the guest loops in init before the attestation agent, with
    // unlock unreachable for up to the whole lease time. The stop (which
    // removes the lease file) is best-effort like the StopVm one; the start
    // is fatal like the StartVm one, since a reboot without a leasable
    // address is a brick. No renew can race the gap: the guest's DHCP
    // clients exit after configuring the interface.
    if entry.config.is_measured() && networking_enabled(state, &entry) {
        let lease_file = dhcp::lease_file_path(&dhcp_lease_dir(state), vm_id);
        if let Err(dhcp_error) = state.dhcp.stop(vm_id, &lease_file) {
            tracing::warn!(vm_id, %dhcp_error, "cannot stop the DHCP server, continuing");
        }
        let tap = tap_assignment(state, vm_id)?;
        let config = dhcp::DhcpConfig::for_tap(
            vm_id,
            &tap,
            state.host.dns_nameservers.as_deref().unwrap_or(&[]),
            &dhcp_lease_dir(state),
        )?;
        state.dhcp.start(&config)?;
    }
    // RestartUnit only queues a job: wait until the unit is confirmed active
    // so the reported status is truthful. The unit drops out of `active` for
    // the length of that job with no stop recorded, so mark the window and
    // stamp a fresh `starting_at` to report BOOTING rather than a dead guest.
    with_entry_mut(state, vm_id, |entry| {
        entry.restarting = true;
        entry.times.starting_at_ns = now_ns();
    });
    let restarted = state
        .units
        .restart(&unit)
        .map_err(RpcError::from)
        .and_then(|()| wait_for_controller_ready(state, &unit).map_err(RpcError::from));
    with_entry_mut(state, vm_id, |entry| entry.restarting = false);
    restarted?;
    with_entry_mut(state, vm_id, |entry| {
        entry.times.started_at_ns = now_ns();
        // A guest is back under the VM, so an adopted death no longer stands.
        entry.adopted_failed = false;
    });
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    let liveness = entry_liveness(state, &entry);
    let running = liveness.is_active();
    // A reboot is a down-then-up pair; watchers that drop per-VM state on
    // "down" must see the down (the Python reboot_vm comment).
    state.events.emit(vm_id, old_status, pb::VmStatus::Stopped);
    state.events.emit(
        vm_id,
        pb::VmStatus::Stopped,
        crate::service::vm_status(
            &entry.times,
            running,
            crate::service::guest_liveness(&entry, liveness),
        ),
    );
    Ok((entry, running))
}

pub fn delete_vm(
    state: &DaemonState,
    vm_id: &str,
    keep_port_mappings: bool,
) -> Result<(), RpcError> {
    {
        let lock = vm_lock(state, vm_id);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entry_snapshot(state, vm_id).is_some() {
            return delete_tracked_vm(state, vm_id, keep_port_mappings);
        }
    }

    // Python `discard_failed_reattach`: a VM the daemon never adopted
    // (hidden at boot) may still have a live controller and an on-disk
    // definition; honor the delete by stopping and removing both, instead
    // of letting NOT_FOUND leave an unmanageable instance that the retry
    // loop resurrects. Serialize with the retry pass under creation_lock
    // (the Python method takes it for the same reason); lock order
    // creation_lock then vm_lock, so the vm_lock above was released first.
    let _create_guard = state
        .creation_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if entry_snapshot(state, vm_id).is_some() {
        // A concurrent retry pass adopted the VM while we waited for the
        // creation lock; the delete goes through the tracked path.
        return delete_tracked_vm(state, vm_id, keep_port_mappings);
    }

    let root = &state.host.settings.execution_root;
    let config_path = controller_config::controller_config_path(root, vm_id);
    if !config_path.exists() {
        return Err(RpcError::NotFound(vm_id.into()));
    }
    tracing::info!(
        vm_id,
        "deleting an untracked VM (failed adoption): stopping its controller"
    );
    let unit = controller_unit_name(vm_id);
    if let Err(error) = units::stop_and_disable(&*state.units, &unit) {
        tracing::warn!(unit, %error, "failed to stop/disable the stale controller");
    }
    // Release the hidden VM's vm_index claim (and its retry-queue entry,
    // the Python `_failed_reattach.pop`) before the config goes. NOTE the
    // NUMA ledger is deliberately NOT touched here: a hidden VM (adoption
    // failed, never entered `world.entries`) was NEVER registered by
    // `reconcile_numa_ledger` (which only registers adopted-running tracked
    // entries), so releasing its vCPUs would subtract a reservation that was
    // never added and steal capacity from co-located VMs (increment C1). Its
    // drop-in is still removed below for cleanliness.
    let mut discarded_is_measured = false;
    {
        let mut world = state.world.blocking_write();
        world.failed_reattach.remove(vm_id);
        if let Ok(contents) = std::fs::read_to_string(&config_path)
            && let Ok(config) = parse_controller_config(&contents)
        {
            world.reserved_vm_indices.remove(&config.vm_index);
            if let VmConfiguration::Qemu(qemu) = &config.vm {
                discarded_is_measured = qemu.is_measured();
            }
        }
    }
    // A still-live measured VM whose adoption failed ran a per-tap DHCP
    // server, and this discard path is a teardown like any other: without the
    // stop, aleph-vm-dhcp-<hash>.service and its lease file are orphaned.
    // Gated on the parsed config being measured so plain/SEV VMs are untouched.
    if discarded_is_measured
        && let Err(dhcp_error) = state
            .dhcp
            .stop(vm_id, &dhcp::lease_file_path(&dhcp_lease_dir(state), vm_id))
    {
        tracing::warn!(
            vm_id,
            %dhcp_error,
            "cannot stop the DHCP server for a discarded measured VM, continuing"
        );
    }
    remove_numa_dropin(state, vm_id);
    controller_config::remove_controller_configuration(root, vm_id)?;
    Ok(())
}

/// The tracked half of DeleteVm; the caller holds the VM's lock.
fn delete_tracked_vm(
    state: &DaemonState,
    vm_id: &str,
    keep_port_mappings: bool,
) -> Result<(), RpcError> {
    let root = &state.host.settings.execution_root;
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;

    let old_status = status_snapshot(state, &entry);
    if entry.is_program {
        stop_program_execution(state, vm_id)?;
    } else {
        stop_vm_execution(state, vm_id)?;
    }
    state.events.emit(vm_id, old_status, pb::VmStatus::Stopped);

    state.world.blocking_write().entries.remove(vm_id);
    // The hash may be created again, and the next life must not be diffed
    // against this one.
    state.events.forget(vm_id);
    // The cards are free again, so the next refresh reads the hardware
    // instead of serving an answer about a card in a different state.
    forget_cc_modes(state, &entry.config.gpus);
    // Release the NUMA reservation alongside the other teardown (increment
    // C1). No-op for an unpinned or program VM (numa_node is None).
    if let Some(node) = entry.numa_node {
        let (memory_mb, hugepage_size) = config_hugepage_backing(&entry.config);
        release_numa_placement(
            state,
            node,
            entry.config.vcpu_count,
            memory_mb,
            hugepage_size,
        );
    }
    // The drop-in removal is NOT gated on numa_node: a VM reconciled as
    // unpinned after a topology change still has a stale drop-in on disk,
    // and leaving it behind would pin a future same-hash controller.
    remove_numa_dropin(state, vm_id);
    // Delete releases the definition: the controller config and the
    // cloud-init seed go too (stop keeps them for reattach).
    controller_config::remove_controller_configuration(root, vm_id)?;
    // Storage is not touched here. The agent allocates every volume and hands
    // the daemon resolved paths on the spec, so the daemon cannot tell a per-VM
    // volume from a shared cache entry (a program's rootfs path *is* the shared
    // runtime cache file). DeleteVm leaves the VM stopped with no handles held
    // on its disks; the agent decides what happens to the bytes.
    //
    // A delete is final unless the caller says otherwise; delete+recreate
    // cycles pass keep_port_mappings.
    if !keep_port_mappings {
        ports::delete_port_mappings(
            &state.host.settings.supervisor_database,
            vm_id,
            &ports::sqlalchemy_utc_now(),
        )?;
    }
    // A guest frozen for a backup that is deleted mid-copy: nothing to thaw
    // (the VM is gone), but its record must not outlive it.
    state.frozen_guests.forget(vm_id);
    Ok(())
}

// ── Port forwards ───────────────────────────────────────────────────────

/// Python `VmExecution.update_port_redirects`: diff the requested map
/// against the live one, add/remove nftables rules, persist on change.
fn update_port_redirects(
    state: &DaemonState,
    vm_id: &str,
    requested: Vec<(u32, bool, bool)>,
) -> Result<(), RpcError> {
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    if entry.is_program && entry.ipv4.is_none() {
        // Python: update_port_redirects dereferences vm.tap_interface,
        // which is None for a program created without internet_access; the
        // AttributeError aborts INTERNAL (the message text differs, which
        // nothing pins).
        return Err(RpcError::Internal(format!(
            "VM {vm_id} has no tap interface; cannot change port redirects"
        )));
    }
    // One global lock from allocation through persistence: without it, two
    // concurrent AddPortForwards for different VMs can both allocate the
    // same host_port (the bind probe is transient), and the loser has a
    // live DNAT rule pointing at the wrong guest by the time its DB save
    // fails on the partial unique index. Python's event loop makes the
    // interleaving impossible; this lock is the blocking-thread equivalent.
    let _net = net_lock(state);
    let device = format!("vmtap{}", entry.vm_index);
    let guest_ip = guest_ipv4(state, &entry);
    let mut forwards = entry.port_forwards.clone();
    let mut changed = false;

    // Removed vm_ports.
    let requested_ports: std::collections::HashSet<u32> =
        requested.iter().map(|(port, _, _)| *port).collect();
    let mut kept = Vec::new();
    for forward in forwards.drain(..) {
        if requested_ports.contains(&forward.vm_port) {
            kept.push(forward);
            continue;
        }
        // SUPPORTED_PROTOCOL_FOR_REDIRECT order: udp, then tcp.
        for (active, protocol) in [(forward.udp, "udp"), (forward.tcp, "tcp")] {
            if active {
                nft_remove_redirect(
                    state,
                    &device,
                    &guest_ip,
                    forward.host_port,
                    forward.vm_port,
                    protocol,
                )?;
            }
        }
        changed = true;
    }
    forwards = kept;

    for (vm_port, tcp, udp) in requested {
        match forwards
            .iter_mut()
            .find(|forward| forward.vm_port == vm_port)
        {
            None => {
                // A new vm_port: allocate a host port, then add the rules
                // for the active protocols.
                let host_port = state.port_cursor.fast_get_available_host_port(
                    &state.host.settings.supervisor_database,
                    &*state.nft,
                )?;
                // SUPPORTED_PROTOCOL_FOR_REDIRECT order: udp, then tcp.
                for (active, protocol) in [(udp, "udp"), (tcp, "tcp")] {
                    if active {
                        nft_add_redirect(
                            state,
                            entry.vm_index,
                            &guest_ip,
                            host_port,
                            vm_port,
                            protocol,
                        )?;
                    }
                }
                forwards.push(ports::PortForward {
                    vm_port,
                    host_port,
                    tcp,
                    udp,
                });
                changed = true;
            }
            Some(forward) => {
                let host_port = forward.host_port;
                // SUPPORTED_PROTOCOL_FOR_REDIRECT order: udp, then tcp.
                for (current, target, protocol) in
                    [(forward.udp, udp, "udp"), (forward.tcp, tcp, "tcp")]
                {
                    if current == target {
                        continue;
                    }
                    if target {
                        nft_add_redirect(
                            state,
                            entry.vm_index,
                            &guest_ip,
                            host_port,
                            vm_port,
                            protocol,
                        )?;
                    } else {
                        nft_remove_redirect(
                            state, &device, &guest_ip, host_port, vm_port, protocol,
                        )?;
                    }
                    changed = true;
                }
                forward.tcp = tcp;
                forward.udp = udp;
            }
        }
    }

    if changed {
        ports::save_port_mappings(
            &state.host.settings.supervisor_database,
            vm_id,
            &forwards,
            &ports::sqlalchemy_utc_now(),
        )?;
    }
    with_entry_mut(state, vm_id, |entry| entry.port_forwards = forwards);
    Ok(())
}

fn protocol_name(protocol: pb::Protocol) -> Result<&'static str, RpcError> {
    match protocol {
        pb::Protocol::Tcp => Ok("tcp"),
        pb::Protocol::Udp => Ok("udp"),
        // Python: PROTOCOL_FROM_PB[...] raises KeyError -> INTERNAL.
        pb::Protocol::Unspecified => Err(RpcError::Internal(
            "unspecified port-forward protocol".to_string(),
        )),
    }
}

/// Python `LocalSupervisor.add_port_forward`. The request's host_port is
/// ignored (bug-for-bug: the Python engine always auto-allocates).
pub fn add_port_forward(
    state: &DaemonState,
    request: &pb::AddPortForwardRequest,
) -> Result<pb::PortForwardInfo, RpcError> {
    let protocol = protocol_name(request.protocol())?;
    let vm_id = &request.vm_id;
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;

    let mut requested: Vec<(u32, bool, bool)> = entry
        .port_forwards
        .iter()
        .map(|forward| (forward.vm_port, forward.tcp, forward.udp))
        .collect();
    match requested
        .iter_mut()
        .find(|(port, _, _)| *port == request.vm_port)
    {
        Some(existing) => match protocol {
            "tcp" => existing.1 = true,
            _ => existing.2 = true,
        },
        None => requested.push((request.vm_port, protocol == "tcp", protocol == "udp")),
    }
    update_port_redirects(state, vm_id, requested)?;

    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;
    let mapping = entry
        .port_forwards
        .iter()
        .find(|forward| forward.vm_port == request.vm_port)
        .ok_or_else(|| RpcError::Internal("the added mapping vanished".to_string()))?;
    Ok(pb::PortForwardInfo {
        vm_id: vm_id.clone(),
        host_port: mapping.host_port,
        vm_port: request.vm_port,
        protocol: request.protocol,
    })
}

/// Python `LocalSupervisor.remove_port_forward`: clear the protocol on the
/// mapping holding host_port; a port whose last protocol goes is dropped.
pub fn remove_port_forward(
    state: &DaemonState,
    vm_id: &str,
    host_port: u32,
    protocol: pb::Protocol,
) -> Result<(), RpcError> {
    let protocol = protocol_name(protocol)?;
    let lock = vm_lock(state, vm_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?;

    let requested: Vec<(u32, bool, bool)> = entry
        .port_forwards
        .iter()
        .map(|forward| {
            let mut flags = (forward.vm_port, forward.tcp, forward.udp);
            if forward.host_port == host_port {
                match protocol {
                    "tcp" => flags.1 = false,
                    _ => flags.2 = false,
                }
            }
            flags
        })
        // All-false entries are dropped from the request entirely, so
        // update_port_redirects removes the mapping (ghost-entry guard).
        .filter(|(_, tcp, udp)| *tcp || *udp)
        .collect();
    update_port_redirects(state, vm_id, requested)
}

// ── CreateVm ────────────────────────────────────────────────────────────

/// The guest IPv6 pair a networked create must carry: the agent allocates
/// every guest address (static and dynamic policies alike) and the daemon
/// never derives one, so an empty `requested_ipv6` is a malformed spec.
fn requested_ipv6_pair(request: &pb::VmSpec) -> Result<IpPair, RpcError> {
    let network = request.network.as_ref();
    let cidr = network.map_or("", |network| network.requested_ipv6.as_str());
    if cidr.is_empty() {
        return Err(RpcError::InvalidBackend(
            "A networked VmSpec requires network.requested_ipv6: the agent allocates \
             guest IPv6 addresses, the supervisor never derives one"
                .to_string(),
        ));
    }
    let pair = world::ipv6_from_cidr(cidr).map_err(|error| {
        RpcError::InvalidBackend(format!("Invalid network.requested_ipv6 {cidr:?}: {error}"))
    })?;
    let prefix_len = network.map_or(0, |network| network.ipv6_prefix_len);
    let cidr_prefix = pair
        .network_cidr
        .rsplit_once('/')
        .and_then(|(_, len)| len.parse::<u32>().ok());
    if prefix_len != 0 && Some(prefix_len) != cidr_prefix {
        return Err(RpcError::InvalidBackend(format!(
            "network.ipv6_prefix_len {prefix_len} disagrees with network.requested_ipv6 {cidr:?}"
        )));
    }
    Ok(pair)
}

/// Refuse a requested guest network that overlaps one another VM holds
/// (live, or persisted for a stopped VM). The agent is supposed to never
/// ask for one; this is the backstop against two guests sharing a subnet.
fn ensure_ipv6_free(world: &WorldView, ipv6: &IpPair, vm_id: &str) -> Result<(), RpcError> {
    match world.ipv6_holder(ipv6, vm_id) {
        Some((holder, held)) => Err(RpcError::InvalidBackend(
            world::WorldError::Ipv6Overlap {
                requested: ipv6.network_cidr.clone(),
                held,
                holder,
            }
            .to_string(),
        )),
        None => Ok(()),
    }
}

/// Python `_require_same_spec`: an identical spec returns the live VM
/// (safe retry), a different one conflicts.
///
/// The requested IPv6 is compared as a network, not as text: the agent
/// sends the Python notation and an adopted VM's reconstruction echoes the
/// Rust one, which may differ in formatting for the same address.
fn same_spec_or_conflict(entry: &VmEntry, request: &pb::VmSpec) -> Result<VmEntry, RpcError> {
    let current = canonical_ipv6_spec(crate::service::vm_spec_message(entry));
    if current == canonical_ipv6_spec(request.clone()) {
        Ok(entry.clone())
    } else {
        Err(RpcError::AlreadyExists(format!(
            "VM {} already exists with a different spec",
            request.vm_id
        )))
    }
}

/// `spec` with its requested IPv6 in the daemon's own notation (left as is
/// when it does not parse, so a malformed value still compares unequal).
fn canonical_ipv6_spec(mut spec: pb::VmSpec) -> pb::VmSpec {
    if let Some(network) = spec.network.as_mut()
        && let Ok(pair) = world::ipv6_from_cidr(&network.requested_ipv6)
    {
        network.requested_ipv6 = pair.network_cidr;
    }
    spec
}

/// The host inventory entry for a pci address, if the host has such a card.
/// A lookup over the startup lspci listing, not a probe.
fn inventory_gpu<'a>(
    state: &'a DaemonState,
    pci_host: &str,
) -> Option<&'a crate::lspci::GpuDevice> {
    state
        .host
        .gpus
        .iter()
        .find(|device| device.pci_host == pci_host)
}

/// Python `_validate_spec_gpus`: every requested pci_host exists in the
/// inventory and is attached nowhere (nor claimed twice).
fn validate_spec_gpus(
    state: &DaemonState,
    requested: &[pb::GpuConfig],
) -> Result<Vec<AttachedGpu>, RpcError> {
    let world = state.world.blocking_read();
    let mut validated = Vec::new();
    let mut claimed: std::collections::HashSet<&str> = Default::default();
    for request in requested {
        let pci_host = request.pci_host.as_str();
        let Some(device) = inventory_gpu(state, pci_host) else {
            return Err(RpcError::InsufficientResources(format!(
                "No GPU at pci_host '{pci_host}' in the host inventory"
            )));
        };
        // A hidden VM's live controller may still hold its cards.
        let attached = world
            .entries
            .values()
            .any(|entry| entry.config.gpus.iter().any(|gpu| gpu.pci_host == pci_host))
            || world
                .failed_reattach
                .values()
                .any(|queued| queued.gpus.iter().any(|gpu| gpu == pci_host));
        if attached {
            return Err(RpcError::InsufficientResources(format!(
                "GPU at pci_host '{pci_host}' is already attached to a VM"
            )));
        }
        if !claimed.insert(pci_host) {
            return Err(RpcError::InsufficientResources(format!(
                "GPU at pci_host '{pci_host}' is claimed twice in this spec"
            )));
        }
        validated.push(AttachedGpu {
            pci_host: device.pci_host.clone(),
            device_id: device.device_id.clone(),
            supports_x_vga: device.supports_x_vga(),
        });
    }
    Ok(validated)
}

/// Python `_check_memory_backstop`: committed plus requested must fit in
/// physical memory minus the host reserve. Runs under creation_lock.
fn check_memory_backstop(state: &DaemonState, required_memory_mib: u64) -> Result<(), RpcError> {
    let committed: u64 = state
        .world
        .blocking_read()
        .entries
        .values()
        .map(|entry| entry.config.mem_size_mb.count())
        .sum();
    let physical = crate::host::memory_total_mib()?;
    let cap = physical.saturating_sub(state.host.settings.host_memory_reserved_mib);
    // saturating_add: a hostile memory_mib request must fail the backstop,
    // not overflow the sum (Python ints are unbounded).
    if committed.saturating_add(required_memory_mib) > cap {
        return Err(RpcError::InsufficientResources(format!(
            "Insufficient memory to create VM: required {required_memory_mib} MiB, \
             committed {committed} MiB, cap {cap} MiB (physical {physical} MiB, \
             host_reserved {} MiB)",
            state.host.settings.host_memory_reserved_mib
        )));
    }
    Ok(())
}

/// The rootfs disk of the spec, Python `CreateVmSpec.require_rootfs`:
/// exactly one ROOTFS disk. A missing or duplicated rootfs raises
/// InvalidBackendError there (types.py), which the wire maps to
/// INVALID_ARGUMENT with the INVALID_BACKEND ErrorDetail trailer; message
/// texts are byte-identical.
fn require_rootfs(spec: &pb::VmSpec) -> Result<&pb::DiskConfig, RpcError> {
    let rootfs_disks: Vec<&pb::DiskConfig> = spec
        .disks
        .iter()
        .filter(|disk| disk.role == pb::disk_config::DiskRole::Rootfs as i32)
        .collect();
    if rootfs_disks.len() > 1 {
        return Err(RpcError::InvalidBackend(format!(
            "CreateVmSpec has {} ROOTFS disks, expected at most one",
            rootfs_disks.len()
        )));
    }
    rootfs_disks
        .first()
        .copied()
        .ok_or_else(|| RpcError::InvalidBackend("CreateVmSpec has no ROOTFS disk".to_string()))
}

/// Build the controller Configuration for a spec create, the Python
/// `build_qemu_configuration` inputs (cloud-init path is deterministic, so
/// the JSON is complete before the drive image exists).
fn build_written_config(
    state: &DaemonState,
    spec: &pb::VmSpec,
    vm_index: i64,
    interface_name: Option<String>,
) -> Result<WrittenControllerConfig, RpcError> {
    let settings = &state.host.settings;
    let root = &settings.execution_root;
    let vm_hash = &spec.vm_id;
    let qemu_bin_path = checks::which("qemu-system-x86_64")
        .ok_or_else(|| RpcError::Internal("qemu-system-x86_64 not found on PATH".to_string()))?;
    let image_path = require_rootfs(spec)?.path.clone();
    // `tee.kernel_cmdline` is an SEV-SNP-only field: only the SNP launch path
    // takes a cmdline (SEV/SEV-ES boot the disk through OVMF, TDX derives its
    // own and refuses one in its slice). Silently dropping it would boot a VM
    // the agent believes it configured, so a cmdline on any other backend
    // fails closed BEFORE any slice is resolved.
    if let Some(tee) = &spec.tee
        && !tee.kernel_cmdline.is_empty()
        && tee.backend != pb::TeeBackend::SevSnp as i32
        && tee.backend != pb::TeeBackend::Tdx as i32
    {
        return Err(RpcError::InvalidBackend(format!(
            "kernel_cmdline is only valid for SEV-SNP (VM {vm_hash} requests TEE backend {})",
            tee.backend
        )));
    }
    // The measured-boot slices (TDX, then SEV-SNP) are resolved first: each
    // is a distinct launch path (no session/godh), so the SEV confidential
    // slice is suppressed when one is present and the three never overlap.
    // A spec selects exactly one backend, so at most one slice resolves.
    let tdx_slice = tdx_config_slice(spec)?;
    let snp_slice = snp_config_slice(state, spec)?;
    let confidential_slice = if snp_slice.is_some() || tdx_slice.is_some() {
        None
    } else {
        confidential_config_slice(state, spec)?
    };
    // dm-verity hash tree device (/dev/vdb) is inserted as the FIRST host
    // volume for a VERITY SNP or TDX VM, before any agent-supplied extra
    // disks, mirroring the aleph-cvm donor (vm/manager.rs inserts the hash
    // tree at index 1). The opaque-cmdline arm has no hash tree (hashtree_path
    // None), so nothing is inserted and its extra disks keep their spec order.
    let mut host_volumes: Vec<WrittenHostVolume> = Vec::new();
    let hashtree_path = snp_slice
        .as_ref()
        .and_then(|snp| snp.hashtree_path.clone())
        .or_else(|| tdx_slice.as_ref().map(|tdx| tdx.hashtree_path.clone()));
    if let Some(hashtree_path) = hashtree_path {
        host_volumes.push(WrittenHostVolume {
            mount: String::new(),
            path_on_host: hashtree_path,
            read_only: true,
        });
    }
    host_volumes.extend(
        spec.disks
            .iter()
            .filter(|disk| disk.role == pb::disk_config::DiskRole::Extra as i32)
            .map(|disk| WrittenHostVolume {
                // The guest mount point never crosses the boundary; QemuVM
                // never consumed the field, written empty since the spec path.
                mount: String::new(),
                path_on_host: disk.path.clone(),
                read_only: disk.readonly,
            }),
    );
    // The TDX descriptor drive is the LAST volume on the bus: the guest init
    // scans /dev/vd* for its magic, and a fixed position keeps user volumes
    // at the same device letters as on SNP.
    if let Some(tdx) = &tdx_slice {
        host_volumes.push(WrittenHostVolume {
            mount: String::new(),
            path_on_host: tdx.descriptor_path.clone(),
            read_only: true,
        });
    }
    // The confidential build (build_qemu_confidential_configuration) creates
    // QemuGPU(pci_host=...) with the default supports_x_vga=True, unlike the
    // plain path which passes the spec's flag. SNP is confidential-like here
    // (TDX carries no GPU, the slice refuses one).
    let confidential_like = confidential_slice.is_some() || snp_slice.is_some();
    let gpus = spec
        .gpus
        .iter()
        .map(|gpu| WrittenGpu {
            pci_host: gpu.pci_host.clone(),
            supports_x_vga: confidential_like || gpu.supports_x_vga,
        })
        .collect();
    // SNP shares ovmf_path/sev_policy with the SEV slot but adds the measured
    // kernel/initrd/cmdline and the sev_snp marker; TDX shares the firmware
    // slot (TDVF) and the trio, with its own marker and no policy or CPU
    // model; SEV/SEV-ES fills the session/godh slots instead. A plain VM
    // leaves them all None.
    let (
        ovmf_path,
        sev_session_file,
        sev_dh_cert_file,
        sev_policy,
        sev_snp,
        kernel_path,
        initrd_path,
        kernel_cmdline,
        cpu_model,
    ) = match (&tdx_slice, &snp_slice, confidential_slice) {
        (Some(tdx), _, _) => (
            Some(tdx.tdvf_path.clone()),
            None,
            None,
            None,
            None,
            Some(tdx.kernel_path.clone()),
            Some(tdx.initrd_path.clone()),
            Some(tdx.kernel_cmdline.clone()),
            None,
        ),
        (None, Some(snp), _) => (
            Some(snp.ovmf_path.clone()),
            None,
            None,
            Some(snp.sev_policy),
            Some(true),
            Some(snp.kernel_path.clone()),
            Some(snp.initrd_path.clone()),
            Some(snp.kernel_cmdline.clone()),
            snp.cpu_model.clone(),
        ),
        (None, None, Some(slice)) => (
            Some(slice.ovmf_path),
            Some(slice.sev_session_file),
            Some(slice.sev_dh_cert_file),
            Some(slice.sev_policy),
            None,
            None,
            None,
            None,
            None,
        ),
        (None, None, None) => (None, None, None, None, None, None, None, None, None),
    };
    // A measured SNP or TDX VM boots from the Nix image via kernel+initrd (its
    // in-guest init handles networking / provisioning), so it carries NO
    // cloud-init drive (which the SEV/plain paths always attach).
    let cloud_init_drive_path = if snp_slice.is_some() || tdx_slice.is_some() {
        None
    } else {
        Some(
            root.join(format!("cloud-init-{vm_hash}.img"))
                .to_string_lossy()
                .into_owned(),
        )
    };
    Ok(WrittenControllerConfig {
        vm_id: vm_index,
        vm_hash: vm_hash.clone(),
        settings: WrittenControllerSettings {
            jailer_base_dir: Some(settings.jailer_base_dir.to_string_lossy().into_owned()),
            network_interface: state.host.network_interface.clone(),
            ipv4_address_pool: settings.ipv4_address_pool.clone(),
            ipv4_network_prefix_length: settings.ipv4_network_prefix_length,
            ipv6_address_pool: settings.ipv6_address_pool.clone(),
            ipv6_allocation_policy: match settings.ipv6_allocation_policy {
                crate::config::Ipv6AllocationPolicy::Static => {
                    controller_config::AllocationPolicyValue::Static
                }
                crate::config::Ipv6AllocationPolicy::Dynamic => {
                    controller_config::AllocationPolicyValue::Dynamic
                }
            },
            ipv6_subnet_prefix: settings.ipv6_subnet_prefix,
            ipv6_forwarding_enabled: settings.ipv6_forwarding_enabled,
            use_ndp_proxy: settings.use_ndp_proxy,
        },
        vm_configuration: WrittenQemuVmConfiguration {
            qemu_bin_path: qemu_bin_path.to_string_lossy().into_owned(),
            cloud_init_drive_path,
            image_path,
            monitor_socket_path: root
                .join(format!("{vm_hash}-monitor.socket"))
                .to_string_lossy()
                .into_owned(),
            qmp_socket_path: root
                .join(format!("{vm_hash}-qmp.socket"))
                .to_string_lossy()
                .into_owned(),
            qga_socket_path: Some(
                root.join(format!("{vm_hash}-qga.socket"))
                    .to_string_lossy()
                    .into_owned(),
            ),
            vcpu_count: spec.vcpus,
            mem_size_mb: spec.memory_mib,
            interface_name,
            host_volumes,
            gpus,
            ovmf_path,
            sev_session_file,
            sev_dh_cert_file,
            sev_policy,
            sev_snp,
            kernel_path,
            initrd_path,
            kernel_cmdline,
            cpu_model,
            // NUMA memory binding + hugepages (increment C2) are filled in by
            // the create path AFTER placement is chosen (place_vm_numa runs
            // after this builder), so they start None here and are injected
            // before the config is written to disk. A plain/SEV/no-NUMA config
            // leaves them None (byte-identical to pre-C2).
            numa_node: None,
            hugepage_size: None,
            // Sized directly by snp_config_slice (no placement dependency);
            // None whenever the spec carries no GPUs.
            pci_mmio64_mb: snp_slice.as_ref().and_then(|snp| snp.pci_mmio64_mb),
            // The assigned guest IPv6 is injected by the create path after the
            // tap is derived (the address is not known here); None keeps a
            // no-tap config's bytes identical to the pydantic writer.
            guest_ipv6_cidr: None,
            // The opaque-cmdline SNP arm carries the rootfs image's own
            // format/read-only flags (it boots a writable image, not a
            // read-only verity one); every other config leaves them absent.
            image_format: snp_slice.as_ref().and_then(|snp| snp.rootfs_format.clone()),
            image_readonly: snp_slice.as_ref().and_then(|snp| snp.rootfs_readonly),
            // The TDX marker, MRCONFIGID and QGS socket; None (and so
            // omitted) on every other config.
            tdx: tdx_slice.as_ref().map(|_| true),
            mrconfigid: tdx_slice.as_ref().map(|tdx| tdx.mrconfigid.clone()),
            qgs_socket: tdx_slice.as_ref().map(|tdx| tdx.qgs_socket.clone()),
        },
        hypervisor: "qemu",
    })
}

/// The confidential SEV slice `build_qemu_confidential_configuration` fills,
/// or `None` for a plain VM. Requires a resolved firmware_path (InvalidBackend
/// otherwise: a confidential VM must never boot under a weaker config). The
/// session/godh paths must match InitializeConfidential's writes under
/// CONFIDENTIAL_SESSION_DIRECTORY/<vm_hash>.
struct ConfidentialSlice {
    ovmf_path: String,
    sev_session_file: String,
    sev_dh_cert_file: String,
    sev_policy: u32,
}

fn confidential_config_slice(
    state: &DaemonState,
    spec: &pb::VmSpec,
) -> Result<Option<ConfidentialSlice>, RpcError> {
    let Some(tee) = &spec.tee else {
        return Ok(None);
    };
    // SEV-SNP is handled by snp_config_slice, not here (it has no session/godh).
    if tee.backend == pb::TeeBackend::SevSnp as i32 {
        return Ok(None);
    }
    if tee.firmware_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "Confidential spec has no resolved firmware_path; refusing to build configuration"
                .to_string(),
        ));
    }
    let session_dir = state
        .host
        .settings
        .confidential_session_directory
        .join(&spec.vm_id);
    Ok(Some(ConfidentialSlice {
        ovmf_path: tee.firmware_path.clone(),
        sev_session_file: session_dir
            .join("vm_session.b64")
            .to_string_lossy()
            .into_owned(),
        sev_dh_cert_file: session_dir
            .join("vm_godh.b64")
            .to_string_lossy()
            .into_owned(),
        // SEV policy crosses the boundary as a string; int(policy, 0) accepts
        // hex ("0x1"), octal, binary and decimal forms.
        sev_policy: parse_sev_policy(&tee.policy)?,
    }))
}

/// The default SEV-SNP guest policy (0x30000: SNP enabled, SMT allowed, debug
/// disabled), matching the aleph-tee generator's DEFAULT_POLICY. Used when the
/// spec's `tee.policy` is empty.
const DEFAULT_SNP_POLICY: u32 = 0x30000;

/// Upper bound on the dm-verity roothash sidecar read. A real roothash is a
/// ~64-hex-char digest; 4 KiB is generous headroom while capping a pathological
/// sidecar so it cannot load unbounded into RAM.
const MAX_ROOTHASH_SIDECAR_BYTES: u64 = 4096;

/// Mirrors aleph_message's MAX_VERIFIED_VOLUMES: the schema cap on
/// content.volumes, and the number of device-letter pairs the guest init
/// can address.
const MAX_VERIFIED_VOLUMES: usize = 8;

/// Mirrors aleph_message's MAX_CONFIDENTIAL_GPU_MODELS: the schema cap on the
/// model narrowing a GPU requirement may carry.
const MAX_GPU_MODELS: usize = 16;

/// Whether the text is the canonical measured GPU requirement: exactly
/// `gpu_arch=<hopper|blackwell> gpu_count=<1..8>`, optionally followed by
/// `gpu_models=<vvvv:dddd,...>` (lowercase, strictly ascending, so also
/// unique). Single spaces, nothing else: the string is spliced verbatim into
/// the measured cmdline, and the client renders exactly this form.
fn is_canonical_gpu_requirement(text: &str) -> bool {
    let mut tokens = text.split(' ');
    let arch_ok = tokens
        .next()
        .and_then(|token| token.strip_prefix("gpu_arch="))
        .is_some_and(|arch| matches!(arch, "hopper" | "blackwell"));
    // The kernel parses the value with base auto-detection, so a single
    // digit 1..8 is the only spelling that cannot mean something else.
    let count_ok = tokens
        .next()
        .and_then(|token| token.strip_prefix("gpu_count="))
        .is_some_and(|count| matches!(count.as_bytes(), [b'1'..=b'8']));
    if !arch_ok || !count_ok {
        return false;
    }
    let models_ok = match tokens.next() {
        None => true,
        Some(token) => token
            .strip_prefix("gpu_models=")
            .is_some_and(is_canonical_gpu_models),
    };
    models_ok && tokens.next().is_none()
}

/// Whether the `gpu_models=` value is a comma-joined list of at most
/// `MAX_GPU_MODELS` lowercase `vvvv:dddd` PCI ids in strictly ascending byte
/// order.
fn is_canonical_gpu_models(models: &str) -> bool {
    let is_device_id = |id: &str| {
        let bytes = id.as_bytes();
        bytes.len() == 9
            && bytes[4] == b':'
            && bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| index == 4 || matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut previous: Option<&str> = None;
    let mut seen = 0usize;
    for id in models.split(',') {
        if !is_device_id(id) || previous.is_some_and(|before| before >= id) {
            return false;
        }
        previous = Some(id);
        seen += 1;
    }
    seen <= MAX_GPU_MODELS
}

/// Whether the value of a `swiotlb=` token may enter the measured cmdline: 1
/// to 9 decimal digits, no leading zero. The kernel parses the value with base
/// auto-detection, so a leading zero would make it octal and the guest's
/// bounce buffer would not be the size that was measured.
fn is_allowed_swiotlb(value: &str) -> bool {
    (1..=9).contains(&value.len())
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit())
}

/// Read a sidecar that is allowed to be entirely absent, capped at
/// `MAX_ROOTHASH_SIDECAR_BYTES`. `Ok(None)` when the file does not exist;
/// `Ok(Some(contents))` with the raw (untrimmed) bytes otherwise; an
/// `InvalidBackend` for any other read failure or an over-cap file, never a
/// silent truncation.
fn read_optional_sidecar(path: &str) -> Result<Option<String>, RpcError> {
    use std::io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(RpcError::InvalidBackend(format!(
                "cannot read the sidecar {path}: {error}"
            )));
        }
    };
    let mut contents = String::new();
    file.take(MAX_ROOTHASH_SIDECAR_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|error| {
            RpcError::InvalidBackend(format!("cannot read the sidecar {path}: {error}"))
        })?;
    if contents.len() as u64 > MAX_ROOTHASH_SIDECAR_BYTES {
        return Err(RpcError::InvalidBackend(format!(
            "the sidecar {path} exceeds {MAX_ROOTHASH_SIDECAR_BYTES} bytes"
        )));
    }
    Ok(Some(contents))
}

/// The SEV-SNP measured-boot slice `build_written_config` fills, or `None` when
/// the spec is not SNP. A measured SNP launch must present the EXACT OVMF +
/// kernel + initrd + cmdline the B2a Nix image's `sev-snp-measure` covered, or
/// attestation will not match, so all inputs are required and a missing one is
/// InvalidBackend (fail closed, never boot a mismeasured SNP VM).
///
/// Two arms, selected by whether the AGENT supplied the cmdline
/// (`tee.kernel_cmdline`) and mutually exclusive by construction:
/// - empty: the V-PROGRAM verity arm. The cmdline is DERIVED from the
///   `{rootfs}.roothash` sidecar and the `{rootfs}.verity` hash tree is
///   attached; the rootfs is a read-only raw image.
/// - set: the opaque arm. The agent rendered a measured cmdline (passed
///   through verbatim; the daemon reads it only to assert the GPU invariant)
///   and there is no verity sidecar, so the rootfs is carried with its own
///   format/read-only flags instead.
#[derive(Debug)]
struct SnpSlice {
    ovmf_path: String,
    kernel_path: String,
    initrd_path: String,
    kernel_cmdline: String,
    sev_policy: u32,
    /// Measured launch CPU model from the spec; `None` when the agent sent
    /// none, which the launcher reads as `EPYC-v4`.
    cpu_model: Option<String>,
    /// The dm-verity hash tree image (verity arm only); `None` on the opaque
    /// arm, which has no hash tree to attach.
    hashtree_path: Option<String>,
    /// The rootfs `format` / `readonly` from the spec's ROOTFS DiskConfig
    /// (opaque arm only). `None` on the verity arm, whose rootfs is always a
    /// read-only raw image behind the verity mapper.
    rootfs_format: Option<String>,
    rootfs_readonly: Option<bool>,
    /// The 64-bit PCI MMIO window (MiB) OVMF should reserve for the spec's
    /// GPUs, sized from their sysfs BARs. `None` when the spec carries no
    /// GPUs.
    pci_mmio64_mb: Option<u64>,
}

/// The spec's rootfs `DiskConfig.format` as the controller's `image_format`
/// string. Only the two formats a QEMU root disk can actually take are
/// accepted: an UNSPECIFIED (or squashfs, or unknown) format would leave the
/// controller guessing how to attach the root disk of a confidential VM, so it
/// fails closed here instead.
fn snp_image_format(format: i32) -> Result<String, RpcError> {
    match pb::disk_config::Format::try_from(format) {
        Ok(pb::disk_config::Format::Raw) => Ok("raw".to_string()),
        Ok(pb::disk_config::Format::Qcow2) => Ok("qcow2".to_string()),
        _ => Err(RpcError::InvalidBackend(format!(
            "SEV-SNP rootfs format {format} is not supported; expected RAW or QCOW2"
        ))),
    }
}

/// The confidential-GPU admission rule for one card, applied wherever a
/// guest is about to be handed it.
///
/// A GPU may enter a confidential guest only in NVIDIA CC mode, read from the
/// card now and never from the inventory cache: an operator can switch a card
/// off between two host probes. Any other answer, a card that cannot be read
/// included, fails closed, and the cache learns the answer either way. Both
/// the create gate and the start path come through here so the two admissions
/// cannot drift apart; what differs is the lock each caller holds.
fn require_gpu_cc_mode(
    state: &DaemonState,
    pci_host: &str,
    probe: impl Fn(&str, &str) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError>,
) -> Result<(), RpcError> {
    // The inventory-membership check runs FIRST: only a scanned address gets
    // past here, which is what makes `pci_host` safe to interpolate into the
    // vfio-pci argv and the sysfs path `gpu_bar.rs` reads. Keep this order.
    let Some(device) = inventory_gpu(state, pci_host) else {
        return Err(RpcError::InvalidBackend(format!(
            "GPU at pci_host '{pci_host}' is not in the host inventory"
        )));
    };
    let mode = probe_and_cache(state, device, probe)?;
    if mode != Some(crate::gpu_cc::CcMode::On) {
        return Err(cc_mode_mismatch(pci_host, crate::gpu_cc::CcMode::On, mode));
    }
    Ok(())
}

/// The GPU invariant on the opaque arm, where the agent rendered the cmdline
/// and the daemon hands it to QEMU verbatim: the exact string must carry the
/// measured requirement the guest will enforce, and that requirement must
/// describe the cards the spec attaches. Parsed the way the guest parses it
/// (whitespace tokens, one occurrence per key), so the two readings of the
/// same string cannot disagree. Symmetric: a measured requirement without
/// cards is refused just like cards without a measured requirement.
fn check_opaque_cmdline_gpu_tokens(
    state: &DaemonState,
    cmdline: &str,
    gpus: &[pb::GpuConfig],
) -> Result<(), RpcError> {
    // Neither side mentions a GPU, so there is no invariant to assert and a
    // GPU-less instance keeps its cmdline unexamined.
    let mentions_a_gpu = cmdline.split_ascii_whitespace().any(|token| {
        matches!(
            token.split_once('='),
            Some(("gpu_arch" | "gpu_count" | "gpu_models", _))
        )
    });
    if !mentions_a_gpu && gpus.is_empty() {
        return Ok(());
    }
    // A quote is what the guest check refuses outright, so it never reaches a
    // measured launch with a card attached.
    if cmdline.contains('"') {
        return Err(RpcError::InvalidBackend(
            "the SEV-SNP kernel cmdline carries a '\"', which the guest GPU check refuses; \
             refusing to attach a GPU"
                .to_string(),
        ));
    }
    let mut arch: Option<&str> = None;
    let mut count: Option<&str> = None;
    let mut models: Option<&str> = None;
    let mut swiotlb: Option<&str> = None;
    for token in cmdline.split_ascii_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let slot = match key {
            "gpu_arch" => &mut arch,
            "gpu_count" => &mut count,
            "gpu_models" => &mut models,
            "swiotlb" => &mut swiotlb,
            _ => continue,
        };
        if slot.is_some() {
            return Err(RpcError::InvalidBackend(format!(
                "the SEV-SNP kernel cmdline token {key} appears more than once; refusing to \
                 attach a GPU"
            )));
        }
        *slot = Some(value);
    }
    if gpus.is_empty() {
        return Err(RpcError::InvalidBackend(
            "the measured SEV-SNP kernel cmdline demands GPUs but the spec attaches none"
                .to_string(),
        ));
    }
    let (Some(arch), Some(count)) = (arch, count) else {
        return Err(RpcError::InvalidBackend(
            "a GPU on an SEV-SNP VM that brings its own kernel cmdline requires the measured \
             gpu_arch and gpu_count tokens on that cmdline"
                .to_string(),
        ));
    };
    let rendered = match models {
        Some(models) => format!("gpu_arch={arch} gpu_count={count} gpu_models={models}"),
        None => format!("gpu_arch={arch} gpu_count={count}"),
    };
    if !is_canonical_gpu_requirement(&rendered) {
        return Err(RpcError::InvalidBackend(format!(
            "the SEV-SNP kernel cmdline carries {rendered:?}; only gpu_arch=<hopper|blackwell> \
             gpu_count=<1..8> [gpu_models=<sorted vvvv:dddd list>] is allowed"
        )));
    }
    // The canonical form pins the count to a single digit 1 to 8.
    if count.parse::<usize>().ok() != Some(gpus.len()) {
        return Err(RpcError::InvalidBackend(format!(
            "the SEV-SNP kernel cmdline measures gpu_count={count}, the spec attaches {}",
            gpus.len()
        )));
    }
    match swiotlb {
        Some(value) if is_allowed_swiotlb(value) => {}
        Some(value) => {
            return Err(RpcError::InvalidBackend(format!(
                "the SEV-SNP kernel cmdline carries swiotlb={value}, which is not a decimal size \
                 without a leading zero; refusing to attach a GPU"
            )));
        }
        None => {
            return Err(RpcError::InvalidBackend(
                "a GPU on an SEV-SNP VM that brings its own kernel cmdline requires a measured \
                 swiotlb= bounce-buffer size on that cmdline"
                    .to_string(),
            ));
        }
    }
    for gpu in gpus {
        let pci_host = gpu.pci_host.as_str();
        // Same order as the CC-mode rule: inventory membership first, so only
        // a scanned address is interpolated anywhere.
        let Some(device) = inventory_gpu(state, pci_host) else {
            return Err(RpcError::InvalidBackend(format!(
                "GPU at pci_host '{pci_host}' is not in the host inventory"
            )));
        };
        let device_id = device.device_id.as_str();
        if crate::gpu_cc::arch_from_device_id(device_id).is_none_or(|a| a.to_string() != arch) {
            return Err(RpcError::InvalidBackend(format!(
                "GPU at pci_host '{pci_host}' (device id {device_id}) is not the {arch} card the \
                 measured SEV-SNP kernel cmdline requires"
            )));
        }
        // A models list narrows the requirement to named cards, and the guest
        // enforces it on the same string, so the attached card must be listed.
        if let Some(models) = models
            && !models
                .split(',')
                .any(|model| model.eq_ignore_ascii_case(device_id))
        {
            return Err(RpcError::InvalidBackend(format!(
                "GPU at pci_host '{pci_host}' (device id {device_id}) is not one of the \
                 gpu_models={models} the measured SEV-SNP kernel cmdline requires"
            )));
        }
    }
    Ok(())
}

/// The CC mode a spec's cards must be in: an SEV-SNP guest needs `On`;
/// a plain, SEV or SEV-ES guest can only drive `Off`.
fn wanted_cc_mode(spec: &pb::VmSpec) -> crate::gpu_cc::CcMode {
    let snp = spec
        .tee
        .as_ref()
        .is_some_and(|tee| tee.backend == pb::TeeBackend::SevSnp as i32);
    if snp {
        crate::gpu_cc::CcMode::On
    } else {
        crate::gpu_cc::CcMode::Off
    }
}

/// Read one card through `probe` and remember the answer.
fn probe_and_cache(
    state: &DaemonState,
    device: &crate::lspci::GpuDevice,
    probe: impl Fn(&str, &str) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError>,
) -> Result<Option<crate::gpu_cc::CcMode>, RpcError> {
    let mode = probe(&device.pci_host, &device.device_id).map_err(|error| {
        RpcError::InvalidBackend(format!(
            "cannot read the confidential-computing mode of GPU at pci_host '{}': {error}",
            device.pci_host
        ))
    })?;
    state
        .gpu_cc_modes
        .lock()
        .expect("gpu_cc_modes poisoned")
        .insert(
            device.pci_host.clone(),
            crate::gpu_cc::ProbedCcMode::now(mode),
        );
    Ok(mode)
}

fn cc_mode_mismatch(
    pci_host: &str,
    wanted: crate::gpu_cc::CcMode,
    probed: Option<crate::gpu_cc::CcMode>,
) -> RpcError {
    let probed = probed
        .map(|mode| mode.to_string())
        .unwrap_or_else(|| "unknown".into());
    RpcError::InvalidBackend(match wanted {
        crate::gpu_cc::CcMode::On => format!(
            "GPU at pci_host '{pci_host}' is not in NVIDIA confidential-computing mode (probed: {probed})"
        ),
        _ => format!(
            "GPU at pci_host '{pci_host}' is in NVIDIA confidential-computing mode ({probed}), which a \
             non-confidential guest cannot drive"
        ),
    })
}

/// Mirrors aleph_message's MAX_CONFIDENTIAL_GPUS: the schema ceiling on
/// confidential GPUs, and the maximum the supervisor accepts.
const MAX_SNP_GPUS: usize = 8;

/// A spec refusal, so it runs with the other spec checks, before any card
/// is reset or any controller is stopped.
fn ensure_snp_gpu_cap(gpus: &[AttachedGpu], wanted: crate::gpu_cc::CcMode) -> Result<(), RpcError> {
    if wanted == crate::gpu_cc::CcMode::On && gpus.len() > MAX_SNP_GPUS {
        return Err(RpcError::InvalidBackend(format!(
            "an SEV-SNP VM takes at most {MAX_SNP_GPUS} GPUs, the spec carries {}",
            gpus.len()
        )));
    }
    Ok(())
}

/// Bring every NVIDIA card of a create into `wanted` before the world is
/// touched, or refuse. An unknown or unreadable mode passes the plain arm only.
fn ensure_gpu_modes(
    state: &DaemonState,
    vm_id: &str,
    gpus: &[AttachedGpu],
    wanted: crate::gpu_cc::CcMode,
) -> Result<(), RpcError> {
    let settings = &state.host.settings;
    for gpu in gpus {
        let Some(device) = inventory_gpu(state, &gpu.pci_host) else {
            continue;
        };
        if device.vendor != "NVIDIA" {
            continue;
        }
        let probed = match probe_and_cache(state, device, state.gpu_cc_probe) {
            Ok(mode) => mode,
            // Fail open: a wrongly moded card in a plain guest only fails to boot.
            Err(error) if wanted == crate::gpu_cc::CcMode::Off => {
                tracing::warn!(
                    vm_id,
                    pci_host = %device.pci_host,
                    %error,
                    "cannot read the GPU's confidential-computing mode; passing it to a plain VM"
                );
                continue;
            }
            Err(error) => return Err(error),
        };
        let needs_switch = match (probed, wanted) {
            (Some(mode), _) if mode == wanted => false,
            (None, crate::gpu_cc::CcMode::Off) => false,
            // No read-back could tell a switch that took from one that did not.
            (None, _) => return Err(cc_mode_mismatch(&device.pci_host, wanted, probed)),
            _ => true,
        };
        if !needs_switch {
            continue;
        }
        tracing::warn!(
            vm_id,
            pci_host = %device.pci_host,
            from = ?probed,
            to = %wanted,
            "switching the GPU's confidential-computing mode for a create"
        );
        // The host-info sweep must not read a card mid-reset.
        let _refresh = state
            .gpu_cc_refresh
            .lock()
            .expect("gpu_cc_refresh poisoned");
        // Host info serves the cache during the switch; the pre-switch reading must not show.
        forget_cc_mode(state, &device.pci_host);
        let started = std::time::Instant::now();
        let switched = (state.gpu_cc_switch)(
            &settings.gpu_cc_admin_tool,
            &device.pci_host,
            wanted,
            std::time::Duration::from_secs(settings.gpu_cc_switch_timeout_secs),
        );
        if let Err(error) = switched {
            tracing::error!(
                vm_id,
                pci_host = %device.pci_host,
                target = %wanted,
                %error,
                "GPU mode switch failed"
            );
            return Err(RpcError::InvalidBackend(error.to_string()));
        }
        *state
            .gpu_cc_switches
            .lock()
            .expect("gpu_cc_switches poisoned")
            .entry(device.pci_host.clone())
            .or_insert(0) += 1;
        tracing::warn!(
            vm_id,
            pci_host = %device.pci_host,
            to = %wanted,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "GPU mode switched"
        );
        let again = probe_and_cache(state, device, state.gpu_cc_probe)?;
        if again != Some(wanted) {
            return Err(cc_mode_mismatch(&device.pci_host, wanted, again));
        }
    }
    Ok(())
}

/// The trimmed `{rootfs}.roothash` sidecar, required and bounded at
/// `MAX_ROOTHASH_SIDECAR_BYTES`. The value is spliced verbatim into
/// `roothash=` on the measured cmdline, so anything but a bare hex string
/// fails closed (InvalidBackend), never a mismeasured boot.
fn read_verity_roothash(roothash_path: &str) -> Result<String, RpcError> {
    use std::io::Read as _;
    let mut reader = std::fs::File::open(roothash_path)
        .map_err(|error| {
            RpcError::InvalidBackend(format!(
                "cannot read the dm-verity roothash sidecar {roothash_path}: {error}"
            ))
        })?
        .take(MAX_ROOTHASH_SIDECAR_BYTES + 1);
    let mut contents = String::new();
    reader.read_to_string(&mut contents).map_err(|error| {
        RpcError::InvalidBackend(format!(
            "cannot read the dm-verity roothash sidecar {roothash_path}: {error}"
        ))
    })?;
    if contents.len() as u64 > MAX_ROOTHASH_SIDECAR_BYTES {
        return Err(RpcError::InvalidBackend(format!(
            "the dm-verity roothash sidecar {roothash_path} exceeds \
             {MAX_ROOTHASH_SIDECAR_BYTES} bytes"
        )));
    }
    let roothash = contents.trim().to_string();
    if roothash.is_empty() || !roothash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidBackend(format!(
            "the dm-verity roothash in {roothash_path} is not a hex string"
        )));
    }
    Ok(roothash)
}

/// The per-deployment tokens of a measured V-PROGRAM launch, rendered from
/// the optional sidecars next to the rootfs in the runtime manifest's
/// template order: `workload_roothash=<hex>[ swiotlb=N][ verified_volumes=…]
/// [ gpu_arch=… gpu_count=…[ gpu_models=…]]`. Empty when nothing is staged.
/// Every value is spliced verbatim into a measured input (the SNP cmdline,
/// the TDX descriptor), so each sidecar passes a closed grammar or fails
/// closed. The aleph-rs client renders the same string byte for byte.
fn measured_cmdline_suffix(rootfs_path: &str) -> Result<String, RpcError> {
    let mut tokens: Vec<String> = Vec::new();
    // Optional measured workload: content.workload.roothash arrives as a
    // sidecar (the proto has no workload field).
    let workload_roothash_path = format!("{rootfs_path}.workload_roothash");
    if let Some(contents) = read_optional_sidecar(&workload_roothash_path)? {
        let workload_roothash = contents.trim();
        if workload_roothash.is_empty() || !workload_roothash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RpcError::InvalidBackend(format!(
                "the workload roothash in {workload_roothash_path} is not a hex string"
            )));
        }
        tokens.push(format!("workload_roothash={workload_roothash}"));
    }
    // Fixed manifest text between the workload and the volumes (today: the
    // SWIOTLB size a confidential-GPU guest needs); a closed allowlist.
    let extra_path = format!("{rootfs_path}.cmdline_extra");
    if let Some(contents) = read_optional_sidecar(&extra_path)? {
        let extra = contents.trim();
        let allowed = extra
            .strip_prefix("swiotlb=")
            .is_some_and(is_allowed_swiotlb);
        if !allowed {
            return Err(RpcError::InvalidBackend(format!(
                "cmdline_extra sidecar {extra_path} carries {extra:?}; only swiotlb=<decimal digits> is allowed"
            )));
        }
        tokens.push(extra.to_string());
    }
    // Verified data volumes: the comma-joined dm-verity roothashes of
    // content.volumes, message list order = device order.
    let verified_volumes_path = format!("{rootfs_path}.verified_volumes");
    if let Some(contents) = read_optional_sidecar(&verified_volumes_path)? {
        let joined = contents.trim();
        let roothashes: Vec<&str> = joined.split(',').collect();
        let entry_ok = |entry: &&str| {
            entry.len() == 64
                && entry
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if roothashes.len() > MAX_VERIFIED_VOLUMES || !roothashes.iter().all(entry_ok) {
            return Err(RpcError::InvalidBackend(format!(
                "the verified-volumes sidecar {verified_volumes_path} is not a comma-joined \
                 list of at most {MAX_VERIFIED_VOLUMES} sha256 hex roothashes"
            )));
        }
        tokens.push(format!("verified_volumes={joined}"));
    }
    // The measured GPU requirement closes the suffix.
    let gpu_requirement_path = format!("{rootfs_path}.gpu_requirement");
    if let Some(contents) = read_optional_sidecar(&gpu_requirement_path)? {
        let requirement = contents.trim();
        if !is_canonical_gpu_requirement(requirement) {
            return Err(RpcError::InvalidBackend(format!(
                "the GPU requirement sidecar {gpu_requirement_path} carries {requirement:?}; \
                 only gpu_arch=<hopper|blackwell> gpu_count=<1..8> \
                 [gpu_models=<sorted vvvv:dddd list>] is allowed"
            )));
        }
        tokens.push(requirement.to_string());
    }
    Ok(tokens.join(" "))
}

fn snp_config_slice(state: &DaemonState, spec: &pb::VmSpec) -> Result<Option<SnpSlice>, RpcError> {
    snp_config_slice_with(
        state,
        spec,
        state.gpu_cc_probe,
        crate::gpu_bar::gpu_bar_bytes,
    )
}

/// `snp_config_slice` with the two hardware reads injected: the CC mode
/// probe and the card's BAR total, so tests need no sysfs.
fn snp_config_slice_with(
    state: &DaemonState,
    spec: &pb::VmSpec,
    probe: impl Fn(&str, &str) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError>,
    gpu_bar_bytes: impl Fn(&[&str]) -> Result<u64, crate::error::DaemonError>,
) -> Result<Option<SnpSlice>, RpcError> {
    let Some(tee) = &spec.tee else {
        return Ok(None);
    };
    if tee.backend != pb::TeeBackend::SevSnp as i32 {
        return Ok(None);
    }
    if tee.firmware_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "SEV-SNP spec has no resolved firmware_path (measured OVMF); refusing to build \
             configuration"
                .to_string(),
        ));
    }
    if spec.kernel_path.is_empty() || spec.initrd_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "SEV-SNP measured boot requires kernel_path and initrd_path".to_string(),
        ));
    }
    // The opaque arm passes the agent's cmdline through untouched, so the
    // daemon asserts the GPU invariant on the exact string it hands QEMU: the
    // measured tokens and the attached cards must agree, in both directions.
    if !tee.kernel_cmdline.is_empty() {
        check_opaque_cmdline_gpu_tokens(state, &tee.kernel_cmdline, &spec.gpus)?;
    }
    // The message schema caps the count at eight. Keep that as a backstop
    // for every SNP spec, including the opaque arm where the spec may come
    // from a caller that did not go through the agent's schema. The derived
    // arm is separately bounded by the canonical gpu_count range and the
    // guest's observed-count check.
    if spec.gpus.len() > MAX_SNP_GPUS {
        return Err(RpcError::InvalidBackend(format!(
            "an SEV-SNP VM takes at most {MAX_SNP_GPUS} GPUs, the spec carries {}",
            spec.gpus.len()
        )));
    }
    // The card is read here, not served from the cache: an operator can
    // re-mode a free card between two probes. The world write lock serialises
    // creation, so no guest can own the card before this VM does; each
    // suspended card costs up to the 200 ms resume budget under that lock.
    for gpu in &spec.gpus {
        require_gpu_cc_mode(state, &gpu.pci_host, &probe)?;
    }
    let pci_mmio64_mb = if spec.gpus.is_empty() {
        None
    } else {
        let hosts: Vec<&str> = spec.gpus.iter().map(|g| g.pci_host.as_str()).collect();
        let bar_bytes = gpu_bar_bytes(&hosts).map_err(|e| {
            RpcError::InvalidBackend(format!("cannot size the GPU MMIO window: {e}"))
        })?;
        // A window that does not fit beside the guest's RAM gets no firmware
        // placement at all, leaving a device that enumerates and does nothing.
        let window_mb = crate::gpu_bar::mmio64_window_for(bar_bytes, spec.memory_mib)
            .map_err(|e| RpcError::InvalidBackend(e.to_string()))?;
        Some(window_mb)
    };
    let rootfs = require_rootfs(spec)?;
    let rootfs_path = rootfs.path.clone();
    let roothash_path = format!("{rootfs_path}.roothash");
    let sev_policy = if tee.policy.is_empty() {
        DEFAULT_SNP_POLICY
    } else {
        parse_sev_policy(&tee.policy)?
    };
    // Empty means "unset" on a proto3 scalar; the launcher defaults it.
    let cpu_model = (!tee.cpu_model.is_empty()).then(|| tee.cpu_model.clone());
    // The opaque arm: the agent rendered the measured cmdline itself. The
    // supervisor passes the string through verbatim and only asserts the GPU
    // invariant on it, deriving nothing else from it. The image then has NO
    // dm-verity sidecars, so a staged roothash means the two cmdline sources
    // are BOTH present: the daemon cannot tell which one the image was measured
    // with, and picking either could boot a mismeasured VM. Fail closed.
    if !tee.kernel_cmdline.is_empty() {
        let sidecar_present =
            std::path::Path::new(&roothash_path)
                .try_exists()
                .map_err(|error| {
                    RpcError::InvalidBackend(format!(
                        "cannot check for the dm-verity roothash sidecar {roothash_path}: {error}"
                    ))
                })?;
        if sidecar_present {
            return Err(RpcError::InvalidBackend(format!(
                "both cmdline sources present for SEV-SNP VM {vm_id}: the spec carries \
                 tee.kernel_cmdline AND a dm-verity roothash sidecar {roothash_path}",
                vm_id = spec.vm_id
            )));
        }
        return Ok(Some(SnpSlice {
            ovmf_path: tee.firmware_path.clone(),
            kernel_path: spec.kernel_path.clone(),
            initrd_path: spec.initrd_path.clone(),
            kernel_cmdline: tee.kernel_cmdline.clone(),
            sev_policy,
            cpu_model,
            hashtree_path: None,
            rootfs_format: Some(snp_image_format(rootfs.format)?),
            rootfs_readonly: Some(rootfs.readonly),
            pci_mmio64_mb,
        }));
    }
    // The verity arm. The dm-verity roothash and hash tree are sidecars of the
    // rootfs image, the convention the B2a Nix image emits
    // (`rootfs.ext4.roothash` / `rootfs.ext4.verity`) and the aleph-cvm donor's
    // `ensure_verity` uses. With no agent cmdline, the measured cmdline is
    // DERIVED here from the roothash, exactly as the donor's
    // `build_kernel_cmdline` does. There is no Python oracle for SNP, so the
    // donor and the measured image are the reference here.
    let roothash = read_verity_roothash(&roothash_path)?;
    let kernel_cmdline =
        format!("console=ttyS0 root=/dev/mapper/verity-root ro roothash={roothash}");
    // The per-deployment tokens close the cmdline; none staged, cmdline
    // byte-identical to a workload-less SNP VM.
    let suffix = measured_cmdline_suffix(&rootfs_path)?;
    let kernel_cmdline = if suffix.is_empty() {
        kernel_cmdline
    } else {
        format!("{kernel_cmdline} {suffix}")
    };
    Ok(Some(SnpSlice {
        ovmf_path: tee.firmware_path.clone(),
        kernel_path: spec.kernel_path.clone(),
        initrd_path: spec.initrd_path.clone(),
        kernel_cmdline,
        sev_policy,
        cpu_model,
        hashtree_path: Some(format!("{rootfs_path}.verity")),
        // The verity rootfs is a read-only raw image behind the verity mapper;
        // the controller has always attached it that way, so the keys stay
        // absent and the written bytes stay identical.
        rootfs_format: None,
        rootfs_readonly: None,
        pci_mmio64_mb,
    }))
}

/// Smallest guest RAM a TDX launch accepts, the controller's
/// `TDX_MIN_MEMORY_MB`; checked here so nothing is written for a VM the
/// controller would refuse to start.
const TDX_MIN_MEMORY_MB: u64 = 2048;

/// The descriptor drive image: a fixed 64 KiB raw block device, so the
/// guest init can read it as a whole without probing its size.
const TDX_DESCRIPTOR_SIZE: usize = 64 * 1024;

/// First line of the descriptor drive; the guest scans /dev/vd* for it.
const TDX_DESCRIPTOR_MAGIC: &[u8] = b"ALEPH-TDX-DESCRIPTOR-v1\n";

/// The Intel TDX launch slice `build_written_config` fills, or `None` when
/// the spec is not TDX. Verity-only: the cmdline is derived from the roothash
/// sidecar and is the same for every deployment of a runtime, so RTMR2 is a
/// per-runtime constant. The per-deployment tokens travel on the descriptor
/// drive instead and are bound to the launch through MRCONFIGID.
#[derive(Debug)]
struct TdxSlice {
    tdvf_path: String,
    kernel_path: String,
    initrd_path: String,
    kernel_cmdline: String,
    /// `base64(sha384(suffix))`, standard alphabet with padding.
    mrconfigid: String,
    qgs_socket: PathBuf,
    /// The dm-verity hash tree image, the first host volume.
    hashtree_path: String,
    /// The written descriptor image, the last host volume.
    descriptor_path: String,
}

/// The raw descriptor image: magic line, the suffix, a newline, zero padding
/// to `TDX_DESCRIPTOR_SIZE`. `None` when the suffix does not fit.
fn tdx_descriptor_image(suffix: &str) -> Option<Vec<u8>> {
    let mut image = Vec::with_capacity(TDX_DESCRIPTOR_SIZE);
    image.extend_from_slice(TDX_DESCRIPTOR_MAGIC);
    image.extend_from_slice(suffix.as_bytes());
    image.push(b'\n');
    if image.len() > TDX_DESCRIPTOR_SIZE {
        return None;
    }
    image.resize(TDX_DESCRIPTOR_SIZE, 0);
    Some(image)
}

/// MRCONFIGID for a suffix: sha384 of its bytes, base64 with padding, the
/// text the `tdx-guest` QEMU object takes.
fn tdx_mrconfigid(suffix: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(suffix.as_bytes()))
}

/// Write the descriptor image atomically (temp file beside it, fsync,
/// 0644, rename) so a half-written drive can never be attached.
fn write_tdx_descriptor(path: &str, image: &[u8]) -> Result<(), RpcError> {
    use std::io::Write as _;
    let path = std::path::Path::new(path);
    let failed = |stage: &str, error: std::io::Error| {
        RpcError::Internal(format!(
            "cannot {stage} the TDX descriptor {}: {error}",
            path.display()
        ))
    };
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let mut temp = tempfile::Builder::new()
        .prefix(".tdx_descriptor.")
        .suffix(".tmp")
        .tempfile_in(directory.unwrap_or_else(|| std::path::Path::new(".")))
        .map_err(|error| failed("create", error))?;
    temp.write_all(image)
        .and_then(|_| temp.flush())
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|error| failed("write", error))?;
    std::fs::set_permissions(temp.path(), {
        use std::os::unix::fs::PermissionsExt;
        std::fs::Permissions::from_mode(0o644)
    })
    .map_err(|error| failed("chmod", error))?;
    temp.persist(path)
        .map_err(|error| failed("rename", error.error))?;
    Ok(())
}

/// Resolve the TDX slice: every launch input is validated first, and the
/// descriptor drive is written only once nothing can refuse the spec any
/// more. Fails closed (InvalidBackend) on any missing or malformed input.
fn tdx_config_slice(spec: &pb::VmSpec) -> Result<Option<TdxSlice>, RpcError> {
    let Some(tee) = &spec.tee else {
        return Ok(None);
    };
    if tee.backend != pb::TeeBackend::Tdx as i32 {
        return Ok(None);
    }
    let vm_id = &spec.vm_id;
    if tee.firmware_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "TDX spec has no resolved firmware_path (TDVF); refusing to build configuration"
                .to_string(),
        ));
    }
    if spec.kernel_path.is_empty() || spec.initrd_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "TDX measured boot requires kernel_path and initrd_path".to_string(),
        ));
    }
    // Verity-only: the agent has no cmdline to render, the daemon derives it.
    if !tee.kernel_cmdline.is_empty() {
        return Err(RpcError::InvalidBackend(format!(
            "TDX VM {vm_id} carries tee.kernel_cmdline; the TDX cmdline is derived from the \
             dm-verity roothash sidecar and cannot be supplied by the agent"
        )));
    }
    // Same rule for the SNP-only knobs: TDX runs `-cpu host` and takes no
    // policy, so a value the agent set would be silently ignored.
    if !tee.cpu_model.is_empty() {
        return Err(RpcError::InvalidBackend(format!(
            "TDX VM {vm_id} carries tee.cpu_model ({}); TDX guests run -cpu host",
            tee.cpu_model
        )));
    }
    if !tee.policy.is_empty() {
        return Err(RpcError::InvalidBackend(format!(
            "TDX VM {vm_id} carries tee.policy ({}); a TDX launch takes no SEV policy",
            tee.policy
        )));
    }
    if !spec.gpus.is_empty() {
        return Err(RpcError::InvalidBackend(format!(
            "GPU passthrough is not supported on TDX guests (VM {vm_id} requests {})",
            spec.gpus.len()
        )));
    }
    if spec.memory_mib < TDX_MIN_MEMORY_MB {
        return Err(RpcError::InvalidBackend(format!(
            "TDX guests need at least {TDX_MIN_MEMORY_MB} MiB, VM {vm_id} requests {}",
            spec.memory_mib
        )));
    }
    let rootfs_path = require_rootfs(spec)?.path.clone();
    let roothash = read_verity_roothash(&format!("{rootfs_path}.roothash"))?;
    let kernel_cmdline = format!(
        "console=ttyS0 root=/dev/mapper/verity-root ro roothash={roothash} aleph_tdx_descriptor=1"
    );
    let suffix = measured_cmdline_suffix(&rootfs_path)?;
    let descriptor_path = format!("{rootfs_path}.tdx_descriptor");
    let image = tdx_descriptor_image(&suffix).ok_or_else(|| {
        RpcError::InvalidBackend(format!(
            "the measured tokens of VM {vm_id} do not fit the {TDX_DESCRIPTOR_SIZE}-byte TDX \
             descriptor"
        ))
    })?;
    // Last refusal above; the only side effect follows.
    write_tdx_descriptor(&descriptor_path, &image)?;
    Ok(Some(TdxSlice {
        tdvf_path: tee.firmware_path.clone(),
        kernel_path: spec.kernel_path.clone(),
        initrd_path: spec.initrd_path.clone(),
        kernel_cmdline,
        mrconfigid: tdx_mrconfigid(&suffix),
        qgs_socket: checks::tdx_qgs_socket_path(),
        hashtree_path: format!("{rootfs_path}.verity"),
        descriptor_path,
    }))
}

/// Python `int(tee.policy, 0)`: base-0 integer parsing. Matches CPython's
/// grammar exactly (see [`parse_int_base0`]), so a policy string Python
/// rejects (`"010"`, `"07"`, `"1__0"`, `"_10"`, ...) is rejected here too and
/// one it accepts (`"0x1_0"`, `"0X1F"`, `"0b101"`, `"00"`) parses the same.
/// A malformed policy raises ValueError there (mapped to INTERNAL here).
///
/// Python's int is signed and arbitrary precision; a SEV policy is a small
/// unsigned bitfield (`sev_policy: u32`). A syntactically valid but negative
/// (`"-5"`) or `> u32::MAX` value, which Python would accept, cannot be
/// represented and is rejected INTERNAL rather than silently truncated;
/// such a policy is not reachable from a real agent.
fn parse_sev_policy(policy: &str) -> Result<u32, RpcError> {
    parse_int_base0(policy)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| RpcError::Internal(format!("invalid SEV policy {policy:?}")))
}

/// CPython `int(text, 0)` on `text`, as an `i128` (enough to distinguish a
/// representable SEV policy from an out-of-range one; a value overflowing
/// `i128`, like a bignum Python accepts, returns `None` and is rejected the
/// same as a syntactically invalid string). Grammar: surrounding whitespace,
/// an optional `+`/`-` sign, then either a `0x`/`0o`/`0b` (case-insensitive)
/// prefix with base-appropriate digits, or a plain decimal with no leading
/// zero except the value zero. Single underscores are permitted only between
/// digits (and immediately after a base prefix), never leading, trailing, or
/// doubled (PEP 515).
fn parse_int_base0(text: &str) -> Option<i128> {
    let trimmed = text.trim();
    let (negative, unsigned) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    fn strip_ci<'a>(body: &'a str, lower: &str, upper: &str) -> Option<&'a str> {
        body.strip_prefix(lower)
            .or_else(|| body.strip_prefix(upper))
    }
    let (radix, digits, prefixed) = if let Some(rest) = strip_ci(unsigned, "0x", "0X") {
        (16u32, rest, true)
    } else if let Some(rest) = strip_ci(unsigned, "0o", "0O") {
        (8, rest, true)
    } else if let Some(rest) = strip_ci(unsigned, "0b", "0B") {
        (2, rest, true)
    } else {
        (10, unsigned, false)
    };
    let value = parse_int_digits(digits, radix, prefixed)?;
    // Base-0 decimal forbids a leading zero unless the value is zero.
    if !prefixed {
        let pure: String = digits
            .chars()
            .filter(|character| *character != '_')
            .collect();
        if pure.len() > 1 && pure.starts_with('0') && pure.bytes().any(|byte| byte != b'0') {
            return None;
        }
    }
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

/// Accumulate `digits` in `radix`, enforcing PEP 515 underscore placement.
/// `allow_leading_underscore` permits one underscore right after a base
/// prefix (`0x_1f`). Returns `None` for an empty run, a misplaced underscore,
/// an out-of-radix digit, or an `i128` overflow.
fn parse_int_digits(digits: &str, radix: u32, allow_leading_underscore: bool) -> Option<i128> {
    if digits.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    let mut previous_was_underscore = false;
    let mut previous_was_digit = false;
    let mut any_digit = false;
    for (index, character) in digits.char_indices() {
        if character == '_' {
            let after_prefix = index == 0 && allow_leading_underscore;
            if previous_was_underscore || (!previous_was_digit && !after_prefix) {
                return None;
            }
            previous_was_underscore = true;
            previous_was_digit = false;
            continue;
        }
        let digit = character.to_digit(radix)?;
        value = value.checked_mul(i128::from(radix))?;
        value = value.checked_add(i128::from(digit))?;
        any_digit = true;
        previous_was_digit = true;
        previous_was_underscore = false;
    }
    if previous_was_underscore || !any_digit {
        return None;
    }
    Some(value)
}

/// The on-disk controller config of `vm_id`.
fn load_controller_config(
    state: &DaemonState,
    vm_id: &str,
) -> Result<controller_config::ControllerConfig, RpcError> {
    let root = &state.host.settings.execution_root;
    let path = controller_config::controller_config_path(root, vm_id);
    let contents = std::fs::read_to_string(&path)
        .map_err(|error| RpcError::Internal(format!("cannot read {}: {error}", path.display())))?;
    Ok(parse_controller_config(&contents)?)
}

/// The VM, other than `vm_id`, holding `vm_index`: a tracked entry, or a
/// hidden VM queued for reattach whose live controller still owns the index.
/// A live controller whose on-disk vm_index another VM holds can never be
/// re-adopted: the tap, routes and nft chains of that index are the
/// holder's, and restoring on it would rewire the holder's networking.
fn index_holder(state: &DaemonState, vm_id: &str, vm_index: i64) -> Option<String> {
    let world = state.world.blocking_read();
    world
        .entries
        .values()
        .find(|entry| entry.vm_hash != vm_id && entry.vm_index == vm_index)
        .map(|entry| entry.vm_hash.clone())
        .or_else(|| {
            world
                .failed_reattach
                .iter()
                .find(|(queued_id, queued)| {
                    queued_id.as_str() != vm_id && queued.vm_index == vm_index
                })
                .map(|(queued_id, _)| queued_id.clone())
        })
}

/// Stop a live controller that cannot be re-adopted because its on-disk
/// vm_index is held by `holder`: the only way to run it again is a clean
/// create on a fresh vm_index, which the caller performs next. The index's
/// tap and nft chains are the holder's and are left alone. Like the
/// failed-boot path, the rebuild proceeds if the stop times out: the start
/// queues behind the stop job on the same unit, and the new VM wires its
/// own tap.
fn stop_unadoptable_duplicate(
    state: &DaemonState,
    vm_id: &str,
    vm_index: i64,
    holder: &str,
) -> Result<(), RpcError> {
    let unit = controller_unit_name(vm_id);
    tracing::warn!(
        vm_id,
        vm_index,
        holder,
        "controller runs on a vm_index another VM holds and cannot be \
         re-adopted; stopping it to rebuild it on a fresh vm_index"
    );
    units::stop_and_disable(&*state.units, &unit)?;
    wait_for_controller_stopped(state, &unit);
    // A queued duplicate reserved the index; the holder's entry keeps it out
    // of the allocator, so the reservation goes with the queue entry.
    let mut world = state.world.blocking_write();
    if let Some(queued) = world.failed_reattach.remove(vm_id) {
        world.reserved_vm_indices.remove(&queued.vm_index);
    }
    Ok(())
}

/// Re-adopt a live-but-untracked controller (Python
/// `_readopt_live_controller` + `_restore_running_execution_from_config`):
/// rebuild the entry from the on-disk config instead of creating a
/// duplicate over the running qemu.
fn readopt_live_controller(state: &DaemonState, vm_id: &str) -> Result<VmEntry, RpcError> {
    let config = load_controller_config(state, vm_id)?;
    if let Some(claimed_by) = index_holder(state, vm_id, config.vm_index) {
        return Err(RpcError::Internal(format!(
            "Cannot re-adopt VM {vm_id}: its on-disk vm_index {} is now claimed by \
             VM {claimed_by}; refusing to rewire that VM's networking or to \
             create a duplicate, a create for VM {vm_id} rebuilds it on a fresh vm_index",
            config.vm_index
        )));
    }
    readopt_loaded_controller(state, vm_id, config)
}

/// [`readopt_live_controller`] past the vm_index check, on a config the
/// caller already loaded and checked.
fn readopt_loaded_controller(
    state: &DaemonState,
    vm_id: &str,
    config: controller_config::ControllerConfig,
) -> Result<VmEntry, RpcError> {
    let qemu = match config.vm {
        VmConfiguration::Qemu(qemu) => *qemu,
        VmConfiguration::Firecracker => {
            return Err(RpcError::InvalidBackend(
                "Reattach supports QEMU configurations only, got VMConfiguration".to_string(),
            ));
        }
    };

    tracing::warn!(
        vm_id,
        "create requested but its controller is already running and untracked; \
         re-adopting it instead of creating a duplicate"
    );

    let gpus = world::rebuild_attached_gpus(&qemu.gpus, &state.host.gpus);
    let port_forwards = ports::load_port_forwards(&state.host.settings.supervisor_database, vm_id)?;
    // Rebuild the NUMA ledger entry for this live-but-untracked controller
    // from its effective AllowedCPUs drop-in (increment C1); unpinned when
    // no drop-in maps to a node. This registers the VM exactly once: it fires
    // only for a controller NOT currently tracked, disjoint from what the
    // boot-time `reconcile_numa_ledger` pass registers (see that function's
    // invariant), so the two paths never double-count the same VM.
    let (numa_memory_mb, numa_hugepage_size) = config_hugepage_backing(&qemu);
    let numa_node = reconstruct_numa_placement(
        state,
        vm_id,
        qemu.vcpu_count,
        numa_memory_mb,
        numa_hugepage_size,
    );

    let now = now_ns();
    let entry = VmEntry {
        vm_hash: vm_id.to_string(),
        vm_index: config.vm_index,
        config: qemu,
        settings_slice: config.settings,
        times: VmTimes {
            defined_at_ns: now,
            preparing_at_ns: now,
            prepared_at_ns: now,
            ..VmTimes::default()
        },
        adopted_running: true,
        adopted_failed: false,
        restarting: false,
        ipv4: None,
        ipv6: None,
        port_forwards,
        gpus,
        spec: None,
        ordinal: 0, // assigned by insert_entry
        is_program: false,
        program: None,
        numa_node,
    };
    {
        let mut world = state.world.blocking_write();
        world.reserved_vm_indices.remove(&entry.vm_index);
        world.insert_entry(entry);
    }

    // _restore_network + started_at + recreate_port_redirect_rules; a
    // failure leaves the VM untracked again (remove the entry), like the
    // Python readopt propagating out of create.
    let restore = (|| -> Result<(), LifecycleError> {
        if state.host.settings.allow_vm_networking {
            restore_adopted_network(state, vm_id)?;
        }
        with_entry_mut(state, vm_id, |entry| entry.times.started_at_ns = now_ns());
        recreate_port_redirect_rules(state, vm_id)?;
        Ok(())
    })();
    if let Err(error) = restore {
        // The VM is untracked again. Undo the NUMA ledger reservation
        // reconstruct_numa_placement made above, or a retry's reconstruct (and
        // a restart's reconcile_numa_ledger) would double-count this still-
        // running VM. Release OUTSIDE the world lock, matching
        // delete_tracked_vm's world-then-ledger ordering. Do NOT remove the
        // drop-in: unlike a delete, the controller is still running pinned to
        // it (we only failed to re-adopt it into tracking), so removing it
        // would de-pin a live VM and desync on-disk state from the process.
        let released = {
            let mut world = state.world.blocking_write();
            let removed = world.entries.remove(vm_id);
            if let Some(entry) = &removed {
                world.reserved_vm_indices.insert(entry.vm_index);
            }
            removed.and_then(|entry| {
                entry.numa_node.map(|node| {
                    let (memory_mb, hugepage_size) = config_hugepage_backing(&entry.config);
                    (node, entry.config.vcpu_count, memory_mb, hugepage_size)
                })
            })
        };
        if let Some((node, vcpus, memory_mb, hugepage_size)) = released {
            release_numa_placement(state, node, vcpus, memory_mb, hugepage_size);
        }
        return Err(error.into());
    }
    // The VM may also be queued for background retry (or given up on): drop
    // the queue entry now that it is tracked again, like the Python
    // `_failed_reattach.pop(vm_id)` after a successful readopt.
    state.world.blocking_write().failed_reattach.remove(vm_id);
    entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))
}

/// `str(PurePosixPath(text))` with the wire convention "." -> ""
/// (proto_convert.py path_from_wire/path_to_wire): purely lexical, like
/// pathlib. Collapses duplicate slashes (preserving POSIX's special
/// exactly-two leading slashes), drops "." components and trailing
/// slashes, keeps "..".
fn normalize_wire_path(text: &str) -> String {
    let root = if text.starts_with("//") && !text.starts_with("///") {
        "//"
    } else if text.starts_with('/') {
        "/"
    } else {
        ""
    };
    let parts: Vec<&str> = text
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    // PurePosixPath("") and PurePosixPath(".") both render "."; the wire
    // convention (path_to_wire) sends "." back as the empty string.
    format!("{root}{}", parts.join("/"))
}

/// Python passes every wire path through pathlib.Path at spec ingestion
/// (create_vm_spec_from_pb), so lexically equivalent spellings compare
/// equal for create-retry idempotency and normalize in the written
/// controller config; apply the same normalization here.
fn normalize_spec_paths(spec: &mut pb::VmSpec) {
    spec.kernel_path = normalize_wire_path(&spec.kernel_path);
    spec.initrd_path = normalize_wire_path(&spec.initrd_path);
    for disk in &mut spec.disks {
        disk.path = normalize_wire_path(&disk.path);
    }
}

/// A readable message out of a caught panic payload.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = panic.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = panic.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// CreateVm at the LocalSupervisor layer: the pool-level create plus the
/// event the Python create_vm emits after `_to_vm_info` (DEFINED to the
/// created VM's status, on every successful create INCLUDING the
/// idempotent-retry and readopt returns).
pub fn create_vm(state: &DaemonState, request: pb::VmSpec) -> Result<(VmEntry, bool), RpcError> {
    let (entry, running) = create_vm_inner(state, request)?;
    state.events.emit(
        &entry.vm_hash,
        pb::VmStatus::Defined,
        // The create settled the unit itself, so there is nothing to observe.
        crate::service::vm_status(&entry.times, running, UnitLiveness::Unknown),
    );
    Ok((entry, running))
}

fn create_vm_inner(
    state: &DaemonState,
    mut request: pb::VmSpec,
) -> Result<(VmEntry, bool), RpcError> {
    normalize_spec_paths(&mut request);
    match request.backend() {
        pb::Backend::Qemu => {}
        pb::Backend::Firecracker => {
            if request.persistent {
                // Ephemeral programs are launched in-process; persistent
                // ones boot under systemd controller units and follow with
                // the controller port.
                return Err(RpcError::Unimplemented(
                    "CreateVm for persistent Firecracker programs is not implemented yet \
                     by the Rust supervisor daemon"
                        .to_string(),
                ));
            }
            return create_program_vm(state, request);
        }
        pb::Backend::Unspecified => {
            // Python: BACKEND_FROM_PB[0] raises KeyError -> INTERNAL.
            return Err(RpcError::Internal(
                "unknown backend BACKEND_UNSPECIFIED".to_string(),
            ));
        }
    }
    // Confidential VMs (increment 6) ride the QEMU create path but are NOT
    // started: the controller unit stays down until InitializeConfidential
    // uploads the owner's session certificates. build_qemu_confidential_
    // configuration produces the extra SEV fields; execution.start leaves it
    // in awaiting_confidential_init.
    //
    // The measured backends (SEV-SNP, TDX) are the exception: they have NO
    // session/godh handshake (secrets are injected at runtime over the
    // attested channel), so there is nothing to await and they start
    // immediately like a plain VM. They also boot the measured Nix image
    // directly (kernel+initrd), so they take no cloud-init drive.
    let measured = request.tee.as_ref().is_some_and(|tee| {
        tee.backend == pb::TeeBackend::SevSnp as i32 || tee.backend == pb::TeeBackend::Tdx as i32
    });
    let confidential = request.tee.is_some();
    // SEV/SEV-ES only: the create-then-await path. Measured VMs do not await.
    let await_session = confidential && !measured;
    if !request.persistent {
        // Python boots this path and fails inside AlephQemuInstance.start()
        // (NotImplementedError -> INTERNAL); refuse up front with the same
        // wire shape.
        return Err(RpcError::Internal(
            "non-persistent QEMU VMs are not supported (AlephQemuInstance starts under systemd only)"
                .to_string(),
        ));
    }
    let vm_id = request.vm_id.clone();

    // Python holds creation_lock across the whole create, including the
    // boot wait; other RPCs proceed.
    let _create_guard = state
        .creation_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lock = vm_lock(state, &vm_id);
    let _vm_guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Idempotency on a live, tracked VM (times-based for a program entry
    // holding this vm_id: its FIRECRACKER spec then conflicts).
    if let Some(entry) = entry_snapshot(state, &vm_id)
        && entry_running(state, &entry)
        && !entry.is_stopping()
    {
        let entry = same_spec_or_conflict(&entry, &request)?;
        return Ok((entry, true));
    }

    // The VM may be running WITHOUT a live tracked state (failed adoption,
    // or tracked-stopped whose unit came back): decide from the on-disk
    // config plus the unit's definitive state, like _readopt_live_controller.
    let config_path =
        controller_config::controller_config_path(&state.host.settings.execution_root, &vm_id);
    // A live controller whose on-disk vm_index another tracked VM holds: a
    // duplicate of the 1.x line's reused indices, skipped at adoption. It can
    // only run again through the clean create below, on a fresh vm_index.
    let mut unadoptable: Option<(i64, String)> = None;
    if config_path.exists() {
        let unit = controller_unit_name(&vm_id);
        match state.units.get_active_state(&unit).as_str() {
            // Positively not running: a fresh create is a clean
            // restart-from-disk.
            "inactive" | "failed" | "not-loaded" => {}
            "active" => {
                let config = load_controller_config(state, &vm_id)?;
                match index_holder(state, &vm_id, config.vm_index) {
                    None => {
                        let entry = readopt_loaded_controller(state, &vm_id, config)?;
                        let entry = same_spec_or_conflict(&entry, &request)?;
                        return Ok((entry, true));
                    }
                    // No spec conflict here, unlike the readopt arm: the VM
                    // restarts anyway, on the requested spec like a fresh create.
                    Some(holder) => unadoptable = Some((config.vm_index, holder)),
                }
            }
            other => {
                return Err(RpcError::Internal(format!(
                    "Cannot determine the state of controller {unit} (ActiveState: {other}); \
                     refusing to create VM {vm_id} over a possibly live controller, retry later"
                )));
            }
        }
    }

    // Mechanism backstops, atomic with the registration below.
    check_memory_backstop(state, request.memory_mib)?;
    let validated_gpus = validate_spec_gpus(state, &request.gpus)?;
    // Rootfs-disk validation, after the backstops like the Python order
    // (prepare() raises it from require_rootfs) and before any side effect.
    require_rootfs(&request)?;

    // A QEMU VM always gets a tap when networking is on (Python parity), so
    // the spec must carry the guest IPv6 the agent allocated.
    let requested_ipv6 = if state.host.settings.allow_vm_networking {
        Some(requested_ipv6_pair(&request)?)
    } else {
        None
    };
    let wanted_cc = wanted_cc_mode(&request);
    ensure_snp_gpu_cap(&validated_gpus, wanted_cc)?;
    // The spec refusals above and the agent's address come first, so a create
    // they refuse leaves the duplicate's controller as it was. Only the GPU
    // mode switch, the under-lock address re-check (a concurrent RPC can
    // take the address during the stop) and the NUMA placement below can
    // still refuse, and they unwind to a stopped unit the next create
    // restarts cleanly.
    if let Some((vm_index, holder)) = unadoptable {
        if let Some(ipv6) = &requested_ipv6 {
            ensure_ipv6_free(&state.world.blocking_read(), ipv6, &vm_id)?;
        }
        stop_unadoptable_duplicate(state, &vm_id, vm_index, &holder)?;
    }
    // After the stop: the switch resets the card, and the only qemu that can
    // still hold a requested card is the duplicate's (the spec check above
    // refused every tracked or queued holder). Later refusals can still
    // follow a switch.
    ensure_gpu_modes(state, &vm_id, &validated_gpus, wanted_cc)?;

    // Register the entry (Python registers the execution before prepare so
    // duplicate creates and Health see it), allocating the vm_index and the
    // tap assignment under one world lock.
    let (vm_index, assignment, mut written, stale_numa) = {
        let mut world = state.world.blocking_write();
        // Before touching the world: a refused create leaves a stale entry
        // in place.
        if let Some(ipv6) = &requested_ipv6 {
            ensure_ipv6_free(&world, ipv6, &vm_id)?;
        }
        // A stale stopped entry is replaced, like the Python
        // `self.executions[vm_id] = execution` overwrite; a dict overwrite
        // keeps the key's insertion position, so the ordinal survives.
        let stale = world.entries.remove(&vm_id);
        let stale_ordinal = stale.as_ref().map(|stale| stale.ordinal);
        // A stopped-then-recreated VM keeps its ledger reservation across the
        // stop (stop never releases, by design); the dropped VmEntry carries
        // a LIVE reservation on `numa_node`. Capture it so we can release it
        // BEFORE the new `place_vm_numa` re-allocates - otherwise the node's
        // vCPUs double-count (increment C1, FIX 2).
        let stale_numa = stale.as_ref().and_then(|stale| {
            stale.numa_node.map(|node| {
                let (memory_mb, hugepage_size) = config_hugepage_backing(&stale.config);
                (node, stale.config.vcpu_count, memory_mb, hugepage_size)
            })
        });
        let vm_index = world.unique_vm_index(state.host.settings.start_id_index)?;
        let assignment = match requested_ipv6 {
            Some(ipv6) => Some((world::ipv4_for_index(&state.host.settings, vm_index)?, ipv6)),
            None => None,
        };

        let interface_name = assignment.as_ref().map(|_| format!("vmtap{vm_index}"));
        let mut written = build_written_config(state, &request, vm_index, interface_name)?;
        // Always persist the guest /124 the agent allocated: adoption reads
        // it back verbatim, since the daemon never derives one (a dynamic
        // address in particular cannot be recomputed after a restart).
        written.vm_configuration.guest_ipv6_cidr = assignment
            .as_ref()
            .map(|(_, ipv6)| ipv6.network_cidr.clone());
        let parsed = parse_controller_config(&written.to_json())?;
        let VmConfiguration::Qemu(qemu) = parsed.vm else {
            return Err(RpcError::Internal(
                "the written config did not round-trip as QEMU".to_string(),
            ));
        };
        let now = now_ns();
        let mut entry = VmEntry {
            vm_hash: vm_id.clone(),
            vm_index,
            config: *qemu,
            settings_slice: parsed.settings,
            times: VmTimes {
                defined_at_ns: now,
                preparing_at_ns: now,
                prepared_at_ns: now,
                ..VmTimes::default()
            },
            adopted_running: false,
            adopted_failed: false,
            restarting: false,
            ipv4: assignment.as_ref().map(|(ipv4, _)| ipv4.clone()),
            ipv6: assignment.as_ref().map(|(_, ipv6)| ipv6.clone()),
            port_forwards: Vec::new(),
            gpus: validated_gpus,
            spec: Some(request.clone()),
            ordinal: 0, // assigned below
            is_program: false,
            program: None,
            // Set below once the NUMA placement is chosen (increment C1).
            numa_node: None,
        };
        // Create starts the per-tap DHCP server on the request predicate
        // `measured` and every teardown path keys the cleanup on
        // `config.is_measured()`. The two must agree, or a started server leaks.
        debug_assert_eq!(
            entry.config.is_measured(),
            measured,
            "create's measured predicate must match the written config's is_measured()"
        );
        match stale_ordinal {
            Some(ordinal) => {
                entry.ordinal = ordinal;
                world.entries.insert(vm_id.clone(), entry);
            }
            None => world.insert_entry(entry),
        }
        (vm_index, assignment, written, stale_numa)
    };

    let tap = assignment.map(|(ipv4, ipv6)| TapAssignment::new(vm_index, ipv4, ipv6));

    // Release the replaced stale entry's reservation before re-placing, so a
    // stop->recreate does not leak/double-count its vCPUs (increment C1, FIX
    // 2). The drop-in is left in place: `place_vm_numa` + `apply_numa_dropin`
    // below overwrite it (the file is keyed by vm_hash), and a placement
    // failure unwinds without a boot, so no stale pin is left applied.
    if let Some((node, vcpus, memory_mb, hugepage_size)) = stale_numa {
        release_numa_placement(state, node, vcpus, memory_mb, hugepage_size);
    }

    // NUMA placement (increment C1): honor a requested numa_node or pack
    // onto the first node with room, reserving its vCPUs in the ledger
    // before the boot. A placement failure unwinds the just-registered
    // entry, like the boot-failure cleanup below. The chosen cpuset is
    // written as an AllowedCPUs drop-in inside the boot closure.
    let numa_placement =
        match place_vm_numa(state, request.vcpus, request.memory_mib, request.numa_node) {
            Ok(placement) => placement,
            Err(error) => {
                state.world.blocking_write().entries.remove(&vm_id);
                return Err(error);
            }
        };
    if let Some(placement) = &numa_placement {
        let hugepage_size = placement
            .hugepage_size
            .map(|size| size.as_qemu().to_string());
        with_entry_mut(state, &vm_id, |entry| {
            entry.numa_node = Some(placement.node);
            // Keep the in-memory config in lockstep with the written config so
            // a later delete/failed-create releases the SAME pages the allocator
            // reserved (delete derives the release from `entry.config`). Without
            // this the config's hugepage_size stays None and the pool leaks.
            entry.config.numa_node = Some(placement.node);
            entry.config.hugepage_size = hugepage_size.clone();
        });
        // Carry the chosen node (and hugepage size, if any) into the controller
        // config BEFORE it is written to disk below, so the controller binds the
        // VM's memory to that node. build_written_config left these None; a
        // no-placement create never enters this branch, so its bytes stay pre-C2.
        written.vm_configuration.numa_node = Some(placement.node);
        written.vm_configuration.hugepage_size = hugepage_size;
    }

    // qemu_build.py appends settings.DEVELOPER_SSH_KEYS when
    // USE_DEVELOPER_SSH_KEYS is truthy.
    let ssh_authorized_keys = cloudinit::merged_ssh_keys(
        &request.ssh_authorized_keys,
        state.host.settings.use_developer_ssh_keys,
        &state.host.settings.developer_ssh_keys,
    );

    // catch_unwind: a panic inside the boot must take the same cleanup path
    // as an error (tap, nftables and the entry would otherwise leak) and
    // re-report as an internal error. AssertUnwindSafe: the state the
    // closure touches is either re-read under locks afterwards or removed
    // by the cleanup below.
    let boot = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<(), LifecycleError> {
            if let Some(tap) = &tap {
                let _net = net_lock(state);
                // A leftover interface from a previous life of this vm_index is
                // recreated from scratch, like the create path's
                // interface_exists -> delete -> create_tap sequence.
                if state.taps.interface_exists(&tap.device_name) {
                    std::thread::sleep(state.pacing.tap_delete_delay);
                    if let Some(ndp) = &state.ndp {
                        ndp.delete_range(&tap.device_name, true)?;
                    }
                    state.taps.delete_tap(tap)?;
                }
                state.taps.create_tap(tap)?;
                if let Some(ndp) = &state.ndp {
                    ndp.add_range(&tap.device_name, &tap.ipv6.network_cidr, true)?;
                }
                nft_setup_vm(state, vm_index, &tap.device_name)?;
                // Measured VMs get their IPv4 by DHCP, not cloud-init: the
                // measured cmdline omits `ip=` so the launch measurement stays
                // host-independent. Plain and SEV VMs keep the static config.
                if measured {
                    let config = dhcp::DhcpConfig::for_tap(
                        &vm_id,
                        tap,
                        state.host.dns_nameservers.as_deref().unwrap_or(&[]),
                        &dhcp_lease_dir(state),
                    )?;
                    state.dhcp.start(&config)?;
                }
            }

            // The cloud-init seed, then the controller config (same order as
            // build_qemu_configuration + save_controller_configuration). A
            // measured VM boots the Nix image directly and carries no cloud-init
            // drive, so the seed is skipped (build_written_config leaves
            // cloud_init_drive_path unset for it; the two must agree).
            if !measured {
                cloudinit::CloudInitDrive {
                    execution_root: &state.host.settings.execution_root,
                    vm_hash: &vm_id,
                    vm_index,
                    tap: tap.as_ref(),
                    ssh_authorized_keys: &ssh_authorized_keys,
                    hostname: &request.hostname,
                    has_gpu: !request.gpus.is_empty(),
                    dns_nameservers: state.host.dns_nameservers.as_deref(),
                    confidential,
                }
                .create_image()?;
            }
            controller_config::save_controller_config(
                &state.host.settings.execution_root,
                &written,
            )?;

            // Write the AllowedCPUs drop-in before the controller starts so the
            // pin applies on first boot (increment C1). For SEV/SEV-ES VMs the
            // controller starts later (InitializeConfidential); the drop-in
            // persists on disk and applies then.
            if let Some(placement) = &numa_placement {
                apply_numa_dropin(state, &vm_id, placement)?;
            }

            with_entry_mut(state, &vm_id, |entry| entry.times.starting_at_ns = now_ns());
            let unit = controller_unit_name(&vm_id);
            if await_session {
                // execution.start for a SEV/SEV-ES VM: setup/configure/
                // start_guest_api happen, but `persistent and not is_confidential`
                // is false, so the controller is NOT enabled/started. started_at
                // is stamped here; the VM reports awaiting_confidential_init until
                // InitializeConfidential runs. SNP does NOT take this branch (it
                // has no session to wait for) and starts below like a plain VM.
                with_entry_mut(state, &vm_id, |entry| entry.times.started_at_ns = now_ns());
            } else {
                units::enable_and_start(&*state.units, &unit)?;
                if let Err(error) = wait_for_controller_ready(state, &unit) {
                    // non_blocking_wait_for_boot: a failed boot stops and cleans up
                    // (stop_and_disable + graceful wait), then the create fails.
                    tracing::warn!(unit, %error, "controller not running, stopping");
                    if let Err(stop_error) = units::stop_and_disable(&*state.units, &unit) {
                        tracing::warn!(unit, %stop_error, "failed to stop the failed controller");
                    }
                    wait_for_controller_stopped(state, &unit);
                    return Err(LifecycleError::ControllerStart {
                        source: Box::new(error),
                    });
                }
                with_entry_mut(state, &vm_id, |entry| entry.times.started_at_ns = now_ns());
            }

            // Reuse persisted host ports across restarts; the agent reconciles
            // the rest through AddPortForward.
            let forwards =
                ports::load_port_forwards(&state.host.settings.supervisor_database, &vm_id)?;
            let has_forwards = !forwards.is_empty();
            with_entry_mut(state, &vm_id, |entry| entry.port_forwards = forwards);
            if has_forwards {
                recreate_port_redirect_rules(state, &vm_id)?;
            }
            Ok(())
        },
    ))
    .unwrap_or_else(|panic| Err(LifecycleError::Panic(panic_message(&*panic))));

    if let Err(error) = boot {
        // The Python create's except branch: teardown networking, forget
        // the execution, propagate. The controller config and cloud-init
        // seed are left behind, exactly like Python.
        if let Some(tap) = &tap {
            let _net = net_lock(state);
            // Tear the per-tap DHCP server down alongside the tap (measured
            // VMs only, idempotent): a failed boot must not leave a dnsmasq
            // bound to a tap that is about to be deleted.
            if measured
                && let Err(dhcp_error) = state.dhcp.stop(
                    &vm_id,
                    &dhcp::lease_file_path(&dhcp_lease_dir(state), &vm_id),
                )
            {
                tracing::warn!(%dhcp_error, "failed to stop the DHCP server during cleanup");
            }
            nft_teardown_vm(state, vm_index);
            std::thread::sleep(state.pacing.tap_delete_delay);
            if let Some(ndp) = &state.ndp
                && let Err(ndp_error) = ndp.delete_range(&tap.device_name, true)
            {
                tracing::warn!(%ndp_error, "failed to drop the ndp range during cleanup");
            }
            if let Err(delete_error) = state.taps.delete_tap(tap) {
                tracing::warn!(%delete_error, "failed to delete the tap during cleanup");
            }
        }
        // Release the reserved vCPUs and drop the AllowedCPUs drop-in (if the
        // boot got far enough to write it); the ledger must not leak a
        // reservation for a VM that never came up (increment C1).
        if let Some(placement) = &numa_placement {
            // Return the exact pages this VM reserved (placement.hugepage_size)
            // so a failed create does not leak the node's hugepage pool.
            let memory_mb = request.memory_mib.min(u32::MAX as u64) as u32;
            release_numa_placement(
                state,
                placement.node,
                request.vcpus,
                memory_mb,
                placement.hugepage_size,
            );
            remove_numa_dropin(state, &vm_id);
        }
        state.world.blocking_write().entries.remove(&vm_id);
        return Err(error.into());
    }

    let entry = entry_snapshot(state, &vm_id).ok_or_else(|| RpcError::NotFound(vm_id.clone()))?;
    let running = entry_liveness(state, &entry).is_active();
    Ok((entry, running))
}

// ── Ephemeral Firecracker programs (increment 4) ────────────────────────

/// Python `VmPool._create_firecracker_from_spec` + `VmExecution.start` for
/// a non-persistent program: register, tap when the spec asks for internet
/// (addressed as the agent requested), boot through the launcher (config JSON,
/// spawn, vsock ready handshake) and record the channel facts. No
/// controller config is written and no persisted port mappings are
/// preloaded (both Python behaviors).
fn create_program_vm(
    state: &DaemonState,
    request: pb::VmSpec,
) -> Result<(VmEntry, bool), RpcError> {
    let Some(guest_channel) = request.guest_channel else {
        // Checked before the creation lock, like the Python method.
        return Err(RpcError::InvalidBackend(
            "Firecracker spec VMs require a guest_channel".to_string(),
        ));
    };
    let vm_id = request.vm_id.clone();

    let _create_guard = state
        .creation_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lock = vm_lock(state, &vm_id);
    let _vm_guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Idempotency on a live, tracked VM. Unlike the QEMU path there is no
    // readopt probe: ephemeral programs never leave an on-disk config, and
    // the Python method has none either.
    if let Some(entry) = entry_snapshot(state, &vm_id)
        && entry_running(state, &entry)
        && !entry.is_stopping()
    {
        let entry = same_spec_or_conflict(&entry, &request)?;
        return Ok((entry, true));
    }

    // The physical-memory backstop, then the prepare() validations in the
    // Python order (SpecProgramResources.from_spec: kernel, then rootfs).
    check_memory_backstop(state, request.memory_mib)?;
    if request.kernel_path.is_empty() {
        return Err(RpcError::InvalidBackend(
            "A Firecracker spec requires a kernel_path".to_string(),
        ));
    }
    let rootfs_path = require_rootfs(&request)?.path.clone();
    let extra_disks: Vec<(String, bool)> = request
        .disks
        .iter()
        .filter(|disk| disk.role == pb::disk_config::DiskRole::Extra as i32)
        .map(|disk| (disk.path.clone(), disk.readonly))
        .collect();
    let internet_access = request
        .network
        .as_ref()
        .is_some_and(|network| network.internet_access);
    // A networked program gets a tap, so the spec must carry the guest IPv6
    // the agent allocated, like the QEMU create path.
    let requested_ipv6 = if state.host.settings.allow_vm_networking && internet_access {
        Some(requested_ipv6_pair(&request)?)
    } else {
        None
    };

    // Register the entry (Python registers the execution before prepare),
    // allocating the vm_index and the microvm tap assignment under one
    // world lock.
    let (vm_index, assignment) = {
        let mut world = state.world.blocking_write();
        if let Some(ipv6) = &requested_ipv6 {
            ensure_ipv6_free(&world, ipv6, &vm_id)?;
        }
        let stale_ordinal = world.entries.remove(&vm_id).map(|stale| stale.ordinal);
        let vm_index = world.unique_vm_index(state.host.settings.start_id_index)?;
        let assignment = match requested_ipv6 {
            Some(ipv6) => Some((world::ipv4_for_index(&state.host.settings, vm_index)?, ipv6)),
            None => None,
        };
        let now = now_ns();
        let mut entry = VmEntry {
            vm_hash: vm_id.clone(),
            vm_index,
            config: QemuVmConfig::for_program(
                request.memory_mib,
                assignment.as_ref().map(|_| format!("vmtap{vm_index}")),
            ),
            settings_slice: Default::default(),
            times: VmTimes {
                defined_at_ns: now,
                preparing_at_ns: now,
                prepared_at_ns: now,
                ..VmTimes::default()
            },
            adopted_running: false,
            adopted_failed: false,
            restarting: false,
            ipv4: assignment.as_ref().map(|(ipv4, _)| ipv4.clone()),
            ipv6: assignment.as_ref().map(|(_, ipv6)| ipv6.clone()),
            port_forwards: Vec::new(),
            gpus: Vec::new(),
            spec: Some(request.clone()),
            ordinal: 0, // assigned below
            is_program: true,
            program: None,
            // Ephemeral programs are never NUMA-pinned.
            numa_node: None,
        };
        match stale_ordinal {
            Some(ordinal) => {
                entry.ordinal = ordinal;
                world.entries.insert(vm_id.clone(), entry);
            }
            None => world.insert_entry(entry),
        }
        (vm_index, assignment)
    };
    let tap = assignment.map(|(ipv4, ipv6)| TapAssignment::new(vm_index, ipv4, ipv6));

    // catch_unwind for the same reason as the QEMU create: a panic must
    // take the cleanup path, not leak the entry/tap.
    let boot = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<crate::firecracker::BootedProgram, RpcError> {
            if let Some(tap) = &tap {
                let _net = net_lock(state);
                if state.taps.interface_exists(&tap.device_name) {
                    std::thread::sleep(state.pacing.tap_delete_delay);
                    if let Some(ndp) = &state.ndp {
                        ndp.delete_range(&tap.device_name, true)?;
                    }
                    state.taps.delete_tap(tap)?;
                }
                state.taps.create_tap(tap)?;
                if let Some(ndp) = &state.ndp {
                    ndp.add_range(&tap.device_name, &tap.ipv6.network_cidr, true)?;
                }
                nft_setup_vm(state, vm_index, &tap.device_name)?;
            }

            // config.py MachineConfig: vcpu_count and mem_size_mib are
            // pydantic PositiveInt, so a non-positive value raises the
            // ValidationError in setup(), after the tap exists and before
            // any spawn. Same point, same INTERNAL outcome, no spawn.
            if request.vcpus == 0 || request.memory_mib == 0 {
                return Err(RpcError::Internal(format!(
                    "invalid machine config: vcpu_count and mem_size_mib must be positive \
                     (got {} vcpus, {} MiB)",
                    request.vcpus, request.memory_mib
                )));
            }

            with_entry_mut(state, &vm_id, |entry| entry.times.starting_at_ns = now_ns());
            // The ready-wait bound is workload policy carried by the spec;
            // settings.INIT_TIMEOUT only covers channels that state none
            // (SpecFirecrackerProgram.__init__). Clamped: a huge configured
            // float must behave like Python's wait_for, not panic.
            let init_timeout = if guest_channel.ready_timeout_secs != 0 {
                Duration::from_secs(u64::from(guest_channel.ready_timeout_secs))
            } else {
                crate::firecracker::duration_from_secs_clamped(
                    state.host.settings.init_timeout.max(0.0),
                )
            };
            let boot_request = ProgramBootRequest {
                vm_index,
                vm_hash: vm_id.clone(),
                kernel_path: request.kernel_path.clone(),
                rootfs_path: rootfs_path.clone(),
                extra_disks: extra_disks.clone(),
                vcpus: request.vcpus,
                memory_mib: request.memory_mib,
                tap_device: tap.as_ref().map(|tap| tap.device_name.clone()),
                ready_port: guest_channel.ready_port,
                init_timeout,
            };
            state
                .programs
                .boot(&boot_request)
                .map_err(|error| match error {
                    ProgramBootError::InitTimeout => {
                        // MicroVMFailedInitError: empty message on the wire.
                        RpcError::MicroVmInit(String::new())
                    }
                    ProgramBootError::Failed(message) => RpcError::Internal(message),
                })
        },
    ))
    .unwrap_or_else(|panic| {
        Err(RpcError::from(LifecycleError::Panic(panic_message(
            &*panic,
        ))))
    });

    match boot {
        Ok(booted) => {
            with_entry_mut(state, &vm_id, |entry| {
                entry.times.started_at_ns = now_ns();
                entry.program = Some(ProgramEntry {
                    vsock_path: booted.vsock_path.clone(),
                    ready_payload: booted.ready_payload.clone(),
                    handle: booted.handle.clone(),
                });
            });
            let entry =
                entry_snapshot(state, &vm_id).ok_or_else(|| RpcError::NotFound(vm_id.clone()))?;
            Ok((entry, true))
        }
        Err(error) => {
            // The Python failure path (VmExecution.start's except plus the
            // pool's): the launcher already tore the fvm down; the chain
            // teardown is unconditional and the tap goes when it exists.
            {
                let _net = net_lock(state);
                nft_teardown_vm(state, vm_index);
                if let Some(tap) = &tap {
                    std::thread::sleep(state.pacing.tap_delete_delay);
                    if let Some(ndp) = &state.ndp
                        && let Err(ndp_error) = ndp.delete_range(&tap.device_name, true)
                    {
                        tracing::warn!(%ndp_error, "failed to drop the ndp range during cleanup");
                    }
                    if let Err(delete_error) = state.taps.delete_tap(tap) {
                        tracing::warn!(%delete_error, "failed to delete the tap during cleanup");
                    }
                }
            }
            state.world.blocking_write().entries.remove(&vm_id);
            Err(error)
        }
    }
}

/// Python `LocalSupervisor.run_program_code` + `_run_code_over_channel`:
/// one request over the program's guest channel, the raw reply back.
pub fn run_program_code(
    state: &DaemonState,
    vm_id: &str,
    scope_msgpack: &[u8],
    timeout_secs: f64,
) -> Result<Vec<u8>, RpcError> {
    // grpc_server.py:158 msgpack.unpackb-validates the scope BEFORE touching
    // the VM (invalid msgpack aborts INTERNAL even for unknown vm_ids); on
    // success the original bytes are still forwarded untouched (the
    // opaque pass-through is shape-checked, never re-encoded).
    crate::firecracker::validate_msgpack(scope_msgpack)?;
    // The vm_lock stands in for the Python `becomes_ready` wait: CreateVm
    // holds it through the whole boot, so acquiring it means the boot
    // finished (or failed and removed the entry). Released before the
    // exchange: a long-running program request must not block mutations,
    // and Python holds no lock here either.
    let entry = {
        let lock = vm_lock(state, vm_id);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entry_snapshot(state, vm_id).ok_or_else(|| RpcError::NotFound(vm_id.into()))?
    };
    if !entry.is_program {
        return Err(RpcError::InvalidBackend(format!(
            "VM {vm_id} is not a program; code can only be run on programs"
        )));
    }
    let channel = entry
        .program
        .as_ref()
        .map(|program| program.vsock_path.clone())
        .unwrap_or_default();
    if channel.is_empty() {
        return Err(RpcError::Internal(format!(
            "VM {vm_id} exposes no guest channel; cannot run program code"
        )));
    }
    crate::firecracker::run_code_over_channel(&channel, scope_msgpack, timeout_secs).map_err(
        |error| match error {
            // VmInitNotConnectedError("MicroVM may have crashed") -> INTERNAL.
            crate::firecracker::ChannelError::NotConnected => {
                RpcError::Internal("MicroVM may have crashed".to_string())
            }
            // asyncio.TimeoutError: str() is empty -> INTERNAL "".
            crate::firecracker::ChannelError::Timeout => RpcError::Internal(String::new()),
            crate::firecracker::ChannelError::Io(message) => RpcError::Internal(message),
        },
    )
}

// ── RecreateNetwork ─────────────────────────────────────────────────────

/// Python `LocalSupervisor.recreate_network`: flush every aleph chain,
/// re-initialize the base ruleset, recreate the per-VM chains of running
/// VMs and reapply their persisted redirects. Returns the summary dict.
pub fn recreate_network(state: &DaemonState) -> Result<serde_json::Value, RpcError> {
    tracing::info!("Starting network recreation process");

    // Step 1: running VMs with a tap (Python: execution.is_running and
    // execution.vm.tap_interface), in pool insertion order.
    let entries: Vec<VmEntry> = state
        .world
        .blocking_read()
        .ordered_entries()
        .into_iter()
        .cloned()
        .collect();
    let unit_names: Vec<String> = entries.iter().map(|entry| entry.unit_name()).collect();
    let states = state
        .units
        .unit_states(&unit_names)
        .unwrap_or_else(|error| {
            tracing::error!(%error, "Failed to get services active states");
            unit_names
                .iter()
                .map(|unit| (unit.clone(), UnitLiveness::Unknown))
                .collect()
        });
    // Rederive missing IP assignments before filtering: entries adopted during
    // a bus outage carry no derived IPs, and without this an operator could
    // not heal their chains through RecreateNetwork.
    let mut entries = entries;
    for entry in &mut entries {
        if entry.ipv4.is_some()
            || !networking_enabled(state, entry)
            || !states
                .get(&entry.unit_name())
                .copied()
                .unwrap_or(UnitLiveness::Unknown)
                .is_active()
        {
            continue;
        }
        match tap_assignment(state, &entry.vm_hash) {
            Ok(tap) => {
                entry.ipv4 = Some(tap.ipv4);
                entry.ipv6 = Some(tap.ipv6);
            }
            Err(error) => {
                tracing::warn!(
                    vm_hash = entry.vm_hash,
                    %error,
                    "cannot rederive the IP assignment; skipping the VM"
                );
            }
        }
    }
    let running: Vec<&VmEntry> = entries
        .iter()
        .filter(|entry| {
            let observed = states
                .get(&entry.unit_name())
                .copied()
                .unwrap_or(UnitLiveness::Unknown);
            let (running, _) = crate::service::liveness_of(entry, observed);
            running && entry.ipv4.is_some() && networking_enabled(state, entry)
        })
        .collect();
    tracing::info!(
        count = running.len(),
        "found running VMs to recreate network rules for"
    );

    // Steps 2-4 hold the host-network lock: the flush-and-rebuild must
    // never interleave with a concurrent create/start's chain setup, which
    // could leave a freshly booted VM with no chains at all (Python's
    // event loop cannot interleave these sections). Released before step 5:
    // recreate_port_redirect_rules takes the same lock itself.
    let (removed_chains, recreated_vms, failed_vms) = {
        let _net = net_lock(state);

        // Step 2: remove every aleph chain (per-VM and supervisor),
        // refetching per chain like the Python remove_chain loop.
        let prefix = chain_prefix(state).to_string();
        let all_chains = nft::get_all_aleph_chains(&nft::fetch_ruleset(&*state.nft), &prefix);
        let mut removed_chains = Vec::new();
        for chain in &all_chains {
            let ruleset = nft::fetch_ruleset(&*state.nft);
            let commands = nft::remove_chain_commands(&ruleset, chain);
            // Python remove_all_aleph_chains: a failed removal lands in
            // failed_chains (a WARN) and is EXCLUDED from removed_chains;
            // only failed_chains stays out of the summary in both daemons.
            let result = if commands.is_empty() {
                Ok(())
            } else {
                state.nft.run_commands(&commands)
            };
            match result {
                Ok(()) => removed_chains.push(chain.clone()),
                Err(error) => {
                    tracing::warn!(chain, %error, "failed to remove chain");
                }
            }
        }

        // Step 3: re-initialize the base ruleset.
        initialize_nftables(state).map_err(|error| {
            RpcError::Internal(format!("Failed to initialize network: {error}"))
        })?;

        // Step 4: per-VM chains and rules.
        let mut recreated_vms: Vec<String> = Vec::new();
        let mut failed_vms: Vec<serde_json::Value> = Vec::new();
        for entry in &running {
            let device = format!("vmtap{}", entry.vm_index);
            match nft_setup_vm(state, entry.vm_index, &device) {
                Ok(()) => recreated_vms.push(entry.vm_hash.clone()),
                Err(error) => {
                    tracing::error!(
                        vm_hash = entry.vm_hash,
                        %error,
                        "failed to recreate VM network"
                    );
                    failed_vms.push(serde_json::json!({
                        "vm_hash": entry.vm_hash,
                        "error": error.to_string(),
                    }));
                }
            }
        }
        (removed_chains, recreated_vms, failed_vms)
    };

    // Step 5: reapply persisted port redirects, instances only: the Python
    // loop gates on `execution.is_instance`, so a running program's
    // redirects are NOT reapplied after the flush (the shared wart; a
    // program's chains come back in step 4, its DNAT rules do not).
    // Failures only log, like Python.
    for entry in &running {
        if entry.is_program {
            continue;
        }
        if !recreated_vms.contains(&entry.vm_hash) {
            continue;
        }
        let result = (|| -> Result<(), LifecycleError> {
            let forwards = ports::load_port_forwards(
                &state.host.settings.supervisor_database,
                &entry.vm_hash,
            )?;
            let has_forwards = !forwards.is_empty();
            with_entry_mut(state, &entry.vm_hash, |entry| {
                entry.port_forwards = forwards
            });
            if has_forwards {
                recreate_port_redirect_rules(state, &entry.vm_hash)?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            tracing::error!(
                vm_hash = entry.vm_hash,
                %error,
                "error recreating port redirects"
            );
        }
    }

    tracing::info!(
        removed = removed_chains.len(),
        recreated = recreated_vms.len(),
        failed = failed_vms.len(),
        "network recreation complete"
    );
    Ok(serde_json::json!({
        "success": failed_vms.is_empty(),
        "removed_chains_count": removed_chains.len(),
        "removed_chains": removed_chains,
        "recreated_count": recreated_vms.len(),
        "failed_count": failed_vms.len(),
        "recreated_vms": recreated_vms,
        "failed_vms": failed_vms,
    }))
}

// ── Adoption step 5: the boot-time reconcile ────────────────────────────

/// Put an adopted VM's host networking back: its tap (QEMU creates it with no
/// host address after a host reboot), ndppd range, nft rules and, for a
/// measured guest, its per-tap DHCP unit (transient, gone after a reboot).
fn restore_adopted_network(state: &DaemonState, vm_id: &str) -> Result<(), LifecycleError> {
    let tap = tap_assignment(state, vm_id)?;
    let is_measured = entry_snapshot(state, vm_id).is_some_and(|entry| entry.config.is_measured());
    {
        let _net = net_lock(state);
        if !state.taps.interface_exists(&tap.device_name) {
            state.taps.create_tap(&tap)?;
            if let Some(ndp) = &state.ndp {
                ndp.add_range(&tap.device_name, &tap.ipv6.network_cidr, true)?;
            }
        } else {
            // A tap without a host IPv6 was created by QEMU after a host
            // reboot: ndppd started before it existed and needs a restart.
            let bare_tap = state.taps.global_ipv6_address(&tap.device_name).is_none();
            if let Err(error) = state.taps.ensure_addresses(&tap) {
                tracing::warn!(vm_id, %error, "cannot ensure the tap addresses; continuing");
            }
            if let Some(ndp) = &state.ndp {
                // Otherwise prime the map only: the on-disk ndppd.conf
                // already covers running VMs.
                ndp.add_range(&tap.device_name, &tap.ipv6.network_cidr, bare_tap)?;
            }
        }
        nft_setup_vm(state, tap.vm_index, &tap.device_name)?;
    }
    if is_measured {
        // An active unit survived a plain daemon restart: leave it alone.
        if state.units.get_active_state(&dhcp::dhcp_unit_name(vm_id)) == "active" {
            tracing::debug!(vm_id, "DHCP server already active; leaving it alone");
            return Ok(());
        }
        // Drop the lease file first: the rebooted guest solicits with a new
        // IAID that a surviving lease would refuse, as in reboot_vm.
        let lease_file = dhcp::lease_file_path(&dhcp_lease_dir(state), vm_id);
        if let Err(dhcp_error) = state.dhcp.stop(vm_id, &lease_file) {
            tracing::warn!(vm_id, %dhcp_error, "cannot stop the DHCP server, continuing");
        }
        let config = dhcp::DhcpConfig::for_tap(
            vm_id,
            &tap,
            state.host.dns_nameservers.as_deref().unwrap_or(&[]),
            &dhcp_lease_dir(state),
        )?;
        state.dhcp.start(&config)?;
    }
    Ok(())
}

/// Ensure the kernel/service state of every VM adopted running:
/// taps (created if absent, addresses ensured on an existing one), the
/// measured guests' DHCP units, primed ndppd ranges, per-VM nftables chains
/// and persisted port redirects. Never flush-and-rebuild (live connections
/// survive), exactly the `_restore_network` half of the Python reattach. A
/// per-VM failure hides the VM like a failed Python reattach.
pub fn reconcile_boot(state: &DaemonState) {
    if !state.host.settings.allow_vm_networking {
        return;
    }
    let running: Vec<String> = state
        .world
        .blocking_read()
        .ordered_entries()
        .into_iter()
        .filter(|entry| entry.adopted_running)
        .map(|entry| entry.vm_hash.clone())
        .collect();
    for vm_id in running {
        let result = (|| -> Result<(), LifecycleError> {
            restore_adopted_network(state, &vm_id)?;
            recreate_port_redirect_rules(state, &vm_id)?;
            Ok(())
        })();
        if let Err(error) = result {
            tracing::warn!(
                vm_id,
                %error,
                "boot reconcile failed; hiding the VM like a failed Python reattach"
            );
            let mut world = state.world.blocking_write();
            if let Some(entry) = world.entries.remove(&vm_id) {
                world.reserved_vm_indices.insert(entry.vm_index);
                // Queue it for background retry (run_reattach_retry_loop):
                // a transient cause may clear and let us adopt it without
                // downtime, like the Python `_failed_reattach` queue. Its
                // controller still runs on its subnet, so keep holding it.
                let held = entry.ipv6.clone().or_else(|| {
                    entry
                        .config
                        .guest_ipv6_cidr
                        .as_deref()
                        .and_then(|cidr| world::ipv6_from_cidr(cidr).ok())
                });
                world.failed_reattach.insert(
                    vm_id,
                    world::FailedReattach::new(entry.vm_index)
                        .holding(held)
                        .with_gpus(&entry.config.gpus),
                );
            }
        }
    }
}

// ── The reattach retry loop (pool.py run_reattach_retry_loop) ───────────

/// Python `REATTACH_RETRY_INTERVAL_SECONDS`.
pub const REATTACH_RETRY_INTERVAL_SECONDS: u64 = 30;
/// Python `REATTACH_RETRY_MAX_ATTEMPTS`.
pub const REATTACH_RETRY_MAX_ATTEMPTS: u32 = 5;

/// Whether any queued failed reattach still wants a retry pass. The Python
/// loop condition: `any(not state.exhausted for state in _failed_reattach)`.
pub fn has_pending_reattach(state: &DaemonState) -> bool {
    state
        .world
        .blocking_read()
        .failed_reattach
        .values()
        .any(|queued| !queued.exhausted)
}

/// Drop a VM's reattach queue entry with the vm_index claim it reserved.
fn drop_queue_entry(world: &mut WorldView, vm_id: &str) {
    if let Some(queued) = world.failed_reattach.remove(vm_id) {
        world.reserved_vm_indices.remove(&queued.vm_index);
    }
}

/// One pass of the Python `_retry_failed_reattachments_once`: re-attempt
/// adoption for every queued VM not yet exhausted. A VM that succeeds is
/// dropped from the queue; one that fails has its attempt count bumped and
/// is marked exhausted at the cap (its controller keeps running, the daemon
/// just cannot manage it; a CreateVm may still adopt or rebuild it).
pub fn retry_failed_reattachments_once(state: &DaemonState) {
    let queued: Vec<String> = state
        .world
        .blocking_read()
        .failed_reattach
        .keys()
        .cloned()
        .collect();
    for vm_id in queued {
        {
            let mut world = state.world.blocking_write();
            if world.entries.contains_key(&vm_id) {
                // Adopted in the meantime (e.g. by an on-demand create).
                // Checked before the exhausted skip so even a given-up
                // entry is dropped once another path tracks the VM. A clean
                // re-create took a fresh index, so the old claim goes too.
                drop_queue_entry(&mut world, &vm_id);
                continue;
            }
            match world.failed_reattach.get(&vm_id) {
                None => continue,
                Some(queued) if queued.exhausted => continue,
                Some(_) => {}
            }
        }
        // Serialize with CreateVm (and the delete of hidden VMs) so the
        // adoption paths never rebuild the same VM concurrently.
        let _create_guard = state
            .creation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let mut world = state.world.blocking_write();
            if world.entries.contains_key(&vm_id) {
                // Adopted while we waited for the lock.
                drop_queue_entry(&mut world, &vm_id);
                continue;
            }
            if !world.failed_reattach.contains_key(&vm_id) {
                // Deleted while we waited for the lock.
                continue;
            }
        }
        // Liveness gate: the controller was alive at startup, but it may
        // have died since. Restoring a dead one would register a phantom
        // "running" entry (the restore never talks to the guest).
        let unit = controller_unit_name(&vm_id);
        let active_state = state.units.get_active_state(&unit);
        match active_state.as_str() {
            "inactive" | "failed" | "not-loaded" => {
                // Positively dead: clean up the stale unit and stop
                // retrying (the Python `_handle_dead_controller` stop; the
                // on-disk config stays, entry 11's no-destruction rule kept
                // by both daemons on this path).
                tracing::warn!(
                    vm_id,
                    active_state,
                    "controller of queued VM died since startup; cleaning it up \
                     and dropping it from reattach retries"
                );
                if let Err(error) = units::stop_and_disable(&*state.units, &unit) {
                    tracing::warn!(unit, %error, "failed to stop/disable the stale controller");
                }
                let mut world = state.world.blocking_write();
                if let Some(queued) = world.failed_reattach.remove(&vm_id) {
                    world.reserved_vm_indices.remove(&queued.vm_index);
                }
            }
            "active" => match readopt_live_controller(state, &vm_id) {
                Ok(_) => {
                    // readopt dropped the queue entry itself.
                    tracing::info!(vm_id, "re-adopted previously-failed VM on retry");
                }
                Err(error) => {
                    tracing::warn!(vm_id, ?error, "reattach retry failed");
                    note_reattach_retry_failure(state, &vm_id);
                }
            },
            // "unknown" (a D-Bus error) or a transitional state
            // (activating/deactivating): not proof of death, so treat it
            // exactly like a failed restore attempt and retry later.
            _ => note_reattach_retry_failure(state, &vm_id),
        }
    }
}

/// Python `_note_reattach_retry_failure`: spend one attempt; mark the VM
/// exhausted at the cap.
fn note_reattach_retry_failure(state: &DaemonState, vm_id: &str) {
    let mut world = state.world.blocking_write();
    let Some(queued) = world.failed_reattach.get_mut(vm_id) else {
        return;
    };
    queued.attempts += 1;
    if queued.attempts >= REATTACH_RETRY_MAX_ATTEMPTS {
        queued.exhausted = true;
        tracing::error!(
            vm_id,
            attempts = queued.attempts,
            "giving up reattaching the VM; its controller is still running but \
             the supervisor cannot manage it; the VM is NOT auto-stopped; a \
             CreateVm for it may still adopt or rebuild it, otherwise operator \
             intervention is required"
        );
    } else {
        tracing::warn!(
            vm_id,
            attempts = queued.attempts,
            max = REATTACH_RETRY_MAX_ATTEMPTS,
            "reattach retry failed; will retry"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::Value;

    use super::*;
    use crate::config::Settings;
    use crate::logs::StaticLogSource;
    use crate::service::{HostState, vm_spec_message};
    use crate::tap::{FakeTapBackend, TapBackend, TapError};
    use crate::test_fixtures;
    use crate::units::{FakeSystemd, UnitStateSource};

    /// A 64-character vm_id.
    fn hash(fill: char) -> String {
        fill.to_string().repeat(64)
    }

    /// A per-VM guest /124 standing in for the agent's allocation: distinct
    /// for distinct vm_ids, stable for one, in the daemon's own notation.
    fn test_ipv6(vm_id: &str) -> String {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        vm_id.hash(&mut hasher);
        let host_bits = (u128::from(hasher.finish()) << 4) & u128::from(u64::MAX);
        let network = std::net::Ipv6Addr::from((0xfc00_0001_0002_0003u128 << 64) | host_bits);
        format!("{network}/124")
    }

    /// The bare-host nftables fixture: base chains exist, no aleph state,
    /// so get_table_for_hook resolves and every add goes through.
    fn bare_host_ruleset() -> Vec<Value> {
        let fixture: Value = serde_json::from_str(
            &std::fs::read_to_string(test_fixtures::fixtures_dir().join("nftables.json")).unwrap(),
        )
        .unwrap();
        fixture["rulesets"]["bare-host"].as_array().unwrap().clone()
    }

    struct Harness {
        state: Arc<DaemonState>,
        systemd: Arc<FakeSystemd>,
        taps: Arc<FakeTapBackend>,
        dhcp: Arc<crate::dhcp::FakeDhcpBackend>,
        nft: Arc<nft::StaticRuleset>,
        programs: Arc<crate::firecracker::FakeProgramLauncher>,
        _tmp: tempfile::TempDir,
    }

    fn harness() -> Harness {
        harness_with_ruleset(bare_host_ruleset())
    }

    /// The typical-node ruleset of the fixture (aleph chains + one VM).
    fn typical_ruleset() -> Vec<Value> {
        let fixture: Value = serde_json::from_str(
            &std::fs::read_to_string(test_fixtures::fixtures_dir().join("nftables.json")).unwrap(),
        )
        .unwrap();
        fixture["rulesets"]["typical"].as_array().unwrap().clone()
    }

    fn harness_with_ruleset(ruleset: Vec<Value>) -> Harness {
        harness_with_ruleset_and_policy(ruleset, crate::config::Ipv6AllocationPolicy::Static)
    }

    fn harness_with_ruleset_and_policy(
        ruleset: Vec<Value>,
        ipv6_allocation_policy: crate::config::Ipv6AllocationPolicy,
    ) -> Harness {
        harness_full(
            ruleset,
            ipv6_allocation_policy,
            Vec::new(),
            crate::gpu_cc::no_probe,
            crate::gpu_cc::no_switch,
        )
    }

    fn harness_full(
        ruleset: Vec<Value>,
        ipv6_allocation_policy: crate::config::Ipv6AllocationPolicy,
        gpus: Vec<crate::lspci::GpuDevice>,
        gpu_cc_probe: crate::gpu_cc::CcProbe,
        gpu_cc_switch: crate::gpu_cc::CcSwitch,
    ) -> Harness {
        let tmp = tempfile::tempdir().unwrap();
        let mut settings = Settings::from_vars(
            [(
                "ALEPH_VM_EXECUTION_ROOT".to_string(),
                tmp.path().to_string_lossy().into_owned(),
            )]
            .into_iter(),
        )
        .unwrap();
        settings.allow_vm_networking = true;
        settings.ipv6_allocation_policy = ipv6_allocation_policy;
        crate::server::prepare_directories(&settings).unwrap();
        ports::ensure_schema(&settings.supervisor_database).unwrap();

        let host = HostState {
            settings,
            host_ipv4: "192.0.2.10".to_string(),
            network_interface: Some("eth0".to_string()),
            gpus,
            dns_nameservers: Some(vec!["1.1.1.1".to_string()]),
        };
        let systemd = Arc::new(FakeSystemd::new());
        let taps = Arc::new(FakeTapBackend::new());
        let dhcp = Arc::new(crate::dhcp::FakeDhcpBackend::new());
        let nft_executor = Arc::new(nft::StaticRuleset::new(ruleset));
        let programs = Arc::new(crate::firecracker::FakeProgramLauncher::new());
        let mut state = crate::service::DaemonState::hermetic(
            host,
            world::WorldView::default(),
            systemd.clone(),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = nft_executor.clone();
        state.taps = taps.clone();
        state.dhcp = dhcp.clone();
        state.programs = programs.clone();
        state.gpu_cc_probe = gpu_cc_probe;
        state.gpu_cc_switch = gpu_cc_switch;
        Harness {
            state: Arc::new(state),
            systemd,
            taps,
            dhcp,
            nft: nft_executor,
            programs,
            _tmp: tmp,
        }
    }

    fn harness_with_gpus(gpus: Vec<crate::lspci::GpuDevice>) -> Harness {
        harness_full(
            bare_host_ruleset(),
            crate::config::Ipv6AllocationPolicy::Static,
            gpus,
            crate::gpu_cc::no_probe,
            crate::gpu_cc::no_switch,
        )
    }

    /// A GPU harness whose daemon state carries `probe` where the real daemon
    /// carries the sysfs reader, for the paths that read a card through the
    /// state (the start gate).
    fn harness_with_gpu_probe(
        gpus: Vec<crate::lspci::GpuDevice>,
        probe: crate::gpu_cc::CcProbe,
    ) -> Harness {
        harness_full(
            bare_host_ruleset(),
            crate::config::Ipv6AllocationPolicy::Static,
            gpus,
            probe,
            crate::gpu_cc::no_switch,
        )
    }

    /// A GPU harness with both hardware seams injected.
    fn harness_with_gpu_switch(
        gpus: Vec<crate::lspci::GpuDevice>,
        probe: crate::gpu_cc::CcProbe,
        switch: crate::gpu_cc::CcSwitch,
    ) -> Harness {
        harness_full(
            bare_host_ruleset(),
            crate::config::Ipv6AllocationPolicy::Static,
            gpus,
            probe,
            switch,
        )
    }

    thread_local! {
        /// What [`switchable_probe`] answers next: the state's `CcProbe` is a
        /// plain fn pointer behind an `Arc` and cannot be swapped mid-test.
        /// Thread-local so parallel tests do not answer each other's probes.
        static PROBED_CC_MODE: std::cell::Cell<Option<crate::gpu_cc::CcMode>> =
            const { std::cell::Cell::new(None) };
    }

    /// A prober whose answer the test switches through [`PROBED_CC_MODE`],
    /// standing in for an operator re-moding an idle card.
    fn switchable_probe(
        _pci_host: &str,
        _device_id: &str,
    ) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError> {
        Ok(PROBED_CC_MODE.with(|mode| mode.get()))
    }

    fn nvidia_card(pci_host: &str) -> crate::lspci::GpuDevice {
        crate::lspci::GpuDevice {
            vendor: "NVIDIA".into(),
            device_name: "GB202 [RTX PRO 6000 Blackwell]".into(),
            device_class: "0302".into(),
            pci_host: pci_host.into(),
            device_id: "10de:2b85".into(),
            cc_mode: None,
            arch: None,
        }
    }

    /// An H100 in the inventory: the Hopper counterpart of [`nvidia_card`],
    /// whose device id `arch_from_device_id` reads as `hopper`.
    fn hopper_card(pci_host: &str) -> crate::lspci::GpuDevice {
        crate::lspci::GpuDevice {
            device_name: "GH100 [H100 PCIe]".into(),
            device_id: "10de:2331".into(),
            ..nvidia_card(pci_host)
        }
    }

    thread_local! {
        /// How many times a test switch seam was called on this thread.
        static SWITCHES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// A switch that takes: the next probe answers the target.
    fn flipping_switch(
        _tool: &std::path::Path,
        _pci_host: &str,
        target: crate::gpu_cc::CcMode,
        _timeout: std::time::Duration,
    ) -> Result<(), crate::error::DaemonError> {
        PROBED_CC_MODE.with(|mode| mode.set(Some(target)));
        SWITCHES.with(|count| count.set(count.get() + 1));
        Ok(())
    }

    /// A switch whose tool exits 0 but whose card does not move.
    fn stuck_switch(
        _tool: &std::path::Path,
        _pci_host: &str,
        _target: crate::gpu_cc::CcMode,
        _timeout: std::time::Duration,
    ) -> Result<(), crate::error::DaemonError> {
        SWITCHES.with(|count| count.set(count.get() + 1));
        Ok(())
    }

    /// A switch whose tool fails.
    fn failing_switch(
        _tool: &std::path::Path,
        pci_host: &str,
        target: crate::gpu_cc::CcMode,
        _timeout: std::time::Duration,
    ) -> Result<(), crate::error::DaemonError> {
        Err(crate::error::DaemonError::GpuModeSwitch {
            pci_host: pci_host.to_string(),
            target: target.to_string(),
            detail: "FSP RPC refused".to_string(),
        })
    }

    fn amd_card(pci_host: &str) -> crate::lspci::GpuDevice {
        crate::lspci::GpuDevice {
            vendor: "AMD".into(),
            device_name: "Navi 31".into(),
            device_class: "0300".into(),
            pci_host: pci_host.into(),
            device_id: "1002:744c".into(),
            cc_mode: None,
            arch: None,
        }
    }

    fn plain_gpu_request(vm_id: &str, root: &Path, pci_hosts: &[&str]) -> pb::VmSpec {
        let mut request = spec(vm_id, root);
        request.gpus = pci_hosts
            .iter()
            .map(|pci_host| pb::GpuConfig {
                pci_host: (*pci_host).to_string(),
                supports_x_vga: true,
            })
            .collect();
        request
    }

    fn spec(vm_id: &str, root: &Path) -> pb::VmSpec {
        pb::VmSpec {
            vm_id: vm_id.to_string(),
            backend: pb::Backend::Qemu as i32,
            kernel_path: String::new(),
            initrd_path: String::new(),
            disks: vec![pb::DiskConfig {
                path: root.join("rootfs.qcow2").to_string_lossy().into_owned(),
                readonly: false,
                format: pb::disk_config::Format::Qcow2 as i32,
                role: pb::disk_config::DiskRole::Rootfs as i32,
            }],
            vcpus: 1,
            memory_mib: 256,
            tee: None,
            network: Some(pb::NetworkConfig {
                internet_access: true,
                requested_ipv6: test_ipv6(vm_id),
                ipv6_prefix_len: 124,
            }),
            gpus: Vec::new(),
            numa_node: None,
            persistent: true,
            ssh_authorized_keys: vec!["ssh-ed25519 AAAA test@host".to_string()],
            hostname: "itest".to_string(),
            guest_channel: None,
        }
    }

    #[test]
    fn create_boots_a_persistent_qemu_vm_end_to_end() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let request = spec(&vm_id, &root);

        let (entry, running) = create_vm(state, request.clone()).unwrap();
        assert!(running);
        assert_eq!(
            entry.vm_index, 4,
            "the first vm_index is START_ID_INDEX (conf.py default 4)"
        );
        assert_ne!(entry.times.started_at_ns, 0);
        assert_ne!(entry.times.starting_at_ns, 0);
        assert_eq!(entry.times.stopped_at_ns, 0);
        assert_eq!(
            entry.ipv4.as_ref().unwrap().address,
            "172.16.4.2",
            "vm_index 4 in the default pool"
        );

        // The controller unit was enabled and started.
        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.actions(),
            vec![format!("enable {unit}"), format!("start {unit}")]
        );

        // The tap exists and the artifacts are on disk.
        assert!(harness.taps.interface_exists("vmtap4"));
        assert!(root.join(format!("{vm_id}-controller.json")).exists());
        assert!(root.join(format!("cloud-init-{vm_id}.img")).exists());

        // The written config reparses as the entry's config.
        let written =
            std::fs::read_to_string(root.join(format!("{vm_id}-controller.json"))).unwrap();
        let parsed = parse_controller_config(&written).unwrap();
        assert_eq!(parsed.vm_index, 4);
        let VmConfiguration::Qemu(qemu) = parsed.vm else {
            panic!("the written config must be QEMU");
        };
        assert_eq!(qemu.interface_name.as_deref(), Some("vmtap4"));
        assert_eq!(qemu.mem_size_mb, memsizes::MiB::from(256));

        // GetVmSpec serves the ORIGINAL spec (live-daemon behavior).
        assert_eq!(vm_spec_message(&entry), request);

        // Idempotency: same spec returns the live VM, no second boot.
        let (again, running) = create_vm(state, request.clone()).unwrap();
        assert!(running);
        assert_eq!(again.vm_index, entry.vm_index);
        assert_eq!(harness.systemd.actions().len(), 2, "no second start");

        // A different spec conflicts.
        let mut different = request.clone();
        different.memory_mib = 512;
        match create_vm(state, different) {
            Err(RpcError::AlreadyExists(message)) => {
                assert_eq!(
                    message,
                    format!("VM {vm_id} already exists with a different spec")
                );
            }
            other => panic!("expected AlreadyExists, got {other:?}"),
        }

        // The nftables batches include the per-VM chains.
        let batches = harness
            .nft
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let text = serde_json::to_string(&batches).unwrap();
        assert!(text.contains("aleph-vm-nat-4"));
        assert!(text.contains("aleph-vm-filter-4"));
    }

    fn confidential_spec(vm_id: &str, root: &Path, firmware: &str) -> pb::VmSpec {
        let mut request = spec(vm_id, root);
        request.tee = Some(pb::TeeConfig {
            backend: pb::TeeBackend::Sev as i32,
            policy: "0x5".to_string(),
            session_dir: String::new(),
            firmware_path: firmware.to_string(),
            kernel_cmdline: String::new(),
            cpu_model: String::new(),
        });
        request
    }

    #[test]
    fn create_confidential_defines_without_starting_the_unit() {
        // Increment 6: a confidential VM rides the QEMU create path but the
        // controller unit is never enabled/started; it reports
        // awaiting_confidential_init until InitializeConfidential runs.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let firmware = root.join("OVMF_CSV.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = confidential_spec(&vm_id, &root, &firmware.to_string_lossy());

        let (entry, running) = create_vm(state, request).unwrap();
        assert!(!running, "the unit was never started");
        assert!(
            harness.systemd.actions().is_empty(),
            "no enable/start for a confidential VM, got {:?}",
            harness.systemd.actions()
        );
        // Pins the startup predicate at `snp`, not `confidential`: only the
        // measured image DHCPs.
        assert!(
            harness.dhcp.started().is_empty(),
            "a SEV-ES VM uses cloud-init static config, no DHCP server"
        );
        // starting_at AND started_at are stamped (execution.start's else
        // branch); the reported status is awaiting_confidential_init.
        assert_ne!(entry.times.starting_at_ns, 0);
        assert_ne!(entry.times.started_at_ns, 0);
        let liveness = entry_liveness(state, &entry);
        let info = crate::service::vm_info_message(state, &entry, false, liveness, now_ns());
        assert!(info.awaiting_confidential_init);
        // Its controller is deliberately down until the session certificates
        // arrive, so the dead-unit arm must not claim it died.
        assert_eq!(liveness, UnitLiveness::Dead, "no unit was ever started");
        assert_eq!(info.status, pb::VmStatus::Booting as i32);
        assert_eq!(info.confidential_mode, pb::ConfidentialMode::SevEs as i32);

        // The written controller config carries the four SEV fields.
        let written =
            std::fs::read_to_string(root.join(format!("{vm_id}-controller.json"))).unwrap();
        let parsed = parse_controller_config(&written).unwrap();
        let VmConfiguration::Qemu(qemu) = parsed.vm else {
            panic!("the written config must be QEMU");
        };
        let confidential = qemu.confidential().expect("the config is confidential");
        assert_eq!(confidential.sev_policy, 5);
        assert_eq!(confidential.ovmf_path, firmware.to_string_lossy());
        assert!(
            confidential
                .sev_session_file
                .ends_with(&format!("{vm_id}/vm_session.b64"))
        );
        assert!(
            confidential
                .sev_dh_cert_file
                .ends_with(&format!("{vm_id}/vm_godh.b64"))
        );
    }

    /// An SEV-SNP measured-boot spec: a raw rootfs plus kernel/initrd and a
    /// SEV_SNP tee config. The rootfs dm-verity sidecars are written next to
    /// the image so `snp_config_slice` can derive the cmdline and hash tree.
    fn snp_spec(vm_id: &str, root: &Path, firmware: &str) -> pb::VmSpec {
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(&rootfs, b"rootfs").unwrap();
        std::fs::write(format!("{}.roothash", rootfs.display()), b"deadbeef00\n").unwrap();
        std::fs::write(format!("{}.verity", rootfs.display()), b"hashtree").unwrap();
        let mut request = spec(vm_id, root);
        request.kernel_path = root.join("bzImage").to_string_lossy().into_owned();
        request.initrd_path = root.join("initrd").to_string_lossy().into_owned();
        request.disks = vec![pb::DiskConfig {
            path: rootfs.to_string_lossy().into_owned(),
            readonly: true,
            format: pb::disk_config::Format::Raw as i32,
            role: pb::disk_config::DiskRole::Rootfs as i32,
        }];
        request.tee = Some(pb::TeeConfig {
            backend: pb::TeeBackend::SevSnp as i32,
            // Empty policy: the daemon defaults it to 0x30000.
            policy: String::new(),
            session_dir: String::new(),
            firmware_path: firmware.to_string(),
            kernel_cmdline: String::new(),
            cpu_model: String::new(),
        });
        request
    }

    /// An SEV-SNP spec whose measured cmdline comes from the AGENT
    /// (`tee.kernel_cmdline`), not from a dm-verity roothash sidecar: the
    /// confidential-instance arm. The rootfs is a WRITABLE qcow2 and carries no
    /// sidecars at all (what the LUKS instance image looks like on disk).
    fn snp_opaque_spec(vm_id: &str, root: &Path, firmware: &str) -> pb::VmSpec {
        let rootfs = root.join(format!("{vm_id}-rootfs.qcow2"));
        std::fs::write(&rootfs, b"rootfs").unwrap();
        let mut request = spec(vm_id, root);
        request.kernel_path = root.join("bzImage").to_string_lossy().into_owned();
        request.initrd_path = root.join("initrd").to_string_lossy().into_owned();
        request.disks = vec![pb::DiskConfig {
            path: rootfs.to_string_lossy().into_owned(),
            readonly: false,
            format: pb::disk_config::Format::Qcow2 as i32,
            role: pb::disk_config::DiskRole::Rootfs as i32,
        }];
        request.tee = Some(pb::TeeConfig {
            backend: pb::TeeBackend::SevSnp as i32,
            policy: String::new(),
            session_dir: String::new(),
            firmware_path: firmware.to_string(),
            kernel_cmdline: OPAQUE_CMDLINE.to_string(),
            cpu_model: String::new(),
        });
        request
    }

    /// A cmdline only the agent can render (LUKS mode + an owner parameter):
    /// the daemon passes it through verbatim and reads it only to assert the
    /// GPU invariant.
    const OPAQUE_CMDLINE: &str = "console=ttyS0 luks=1 owner=0xabc";

    #[test]
    fn snp_opaque_cmdline_slice() {
        // The agent rendered the measured cmdline itself. The daemon is a dumb
        // launcher: it uses the string verbatim, derives NOTHING from the
        // rootfs sidecars, inserts no dm-verity hash tree, and carries the
        // rootfs format/readonly flags through so the controller can attach a
        // WRITABLE qcow2 root disk.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('1');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_opaque_spec(&vm_id, &root, &firmware.to_string_lossy());

        let slice = snp_config_slice(state, &request)
            .expect("the opaque arm builds a slice")
            .expect("an SEV-SNP spec yields a slice");
        assert_eq!(
            slice.kernel_cmdline, OPAQUE_CMDLINE,
            "the agent's cmdline is used verbatim"
        );
        assert!(
            slice.hashtree_path.is_none(),
            "the opaque arm has no dm-verity hash tree"
        );
        assert_eq!(slice.rootfs_format.as_deref(), Some("qcow2"));
        assert_eq!(slice.rootfs_readonly, Some(false));

        let written = build_written_config(state, &request, 7, Some("vmtap7".to_string()))
            .expect("the opaque arm builds a config");
        let vm = &written.vm_configuration;
        assert_eq!(vm.kernel_cmdline.as_deref(), Some(OPAQUE_CMDLINE));
        assert_eq!(vm.image_format.as_deref(), Some("qcow2"));
        assert_eq!(vm.image_readonly, Some(false));
        assert!(
            vm.host_volumes.is_empty(),
            "no hash tree volume is inserted, got {:?}",
            vm.host_volumes
        );
        assert_eq!(vm.sev_snp, Some(true));
        assert_eq!(vm.sev_policy, Some(DEFAULT_SNP_POLICY));
        assert!(
            vm.cloud_init_drive_path.is_none(),
            "SNP carries no cloud-init drive on either arm"
        );
    }

    #[test]
    fn snp_opaque_cmdline_rejects_roothash_sidecar() {
        // The two cmdline sources are mutually exclusive. A staged roothash
        // sidecar next to the rootfs means the launcher ALSO believes this is a
        // verity image; the daemon cannot know which cmdline was measured, so
        // it fails closed rather than picking one.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('2');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_opaque_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.qcow2"));
        std::fs::write(format!("{}.roothash", rootfs.display()), b"deadbeef00\n").unwrap();

        match snp_config_slice(state, &request) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("both") && message.contains("roothash"),
                "the error must name both cmdline sources, got {message:?}"
            ),
            other => panic!("a roothash sidecar plus a cmdline must fail closed, got {other:?}"),
        }
    }

    #[test]
    fn adopted_snp_instance_reconstructs_its_confidential_spec() {
        // After a restart, an adopted SNP instance has no stored spec, so
        // vm_spec_message rebuilds a minimal one from the controller config.
        // That reconstruction already rebuilds the SEV TeeConfig; it must do
        // the same for the SNP arm, so GetVmSpec reports the VM as confidential
        // (SEV-SNP backend + the agent's measured cmdline) and echoes back the
        // static /124 the agent supplied, rather than a bare non-confidential
        // shell that drops the address. The launch CPU model is also an
        // attestation input the agent supplies: a non-default value here
        // catches a reconstruction that silently drops it back to "".
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut request = snp_opaque_spec(&vm_id, &root, &firmware.to_string_lossy());
        let cpu_model = "EPYC-Genoa-v2";
        request.tee.as_mut().unwrap().cpu_model = cpu_model.to_string();
        // The canonical (zero-compressed) form the daemon persists and echoes.
        let requested = "fc00:1:2:3:3:dead:beef:aa0/124";
        request.network.as_mut().unwrap().requested_ipv6 = requested.to_string();
        request.network.as_mut().unwrap().ipv6_prefix_len = 124;
        create_vm(state, request).unwrap();

        // Adopt from disk exactly as a restarted daemon does: no stored spec.
        let units = crate::units::StaticUnitStates::with_active_vms(&[vm_id.as_str()]);
        let world = world::build_world_view(&state.host.settings, &units, &[], &*state.taps);
        let adopted = &world.entries[vm_id.as_str()];
        assert!(adopted.spec.is_none(), "adoption keeps no stored spec");

        let reconstructed = crate::service::vm_spec_message(adopted);
        let tee = reconstructed
            .tee
            .expect("an adopted SNP instance reconstructs a TeeConfig");
        assert_eq!(tee.backend, pb::TeeBackend::SevSnp as i32);
        assert_eq!(
            tee.kernel_cmdline, OPAQUE_CMDLINE,
            "the agent's measured cmdline round-trips"
        );
        assert_eq!(tee.firmware_path, firmware.to_string_lossy());
        assert_eq!(
            tee.cpu_model, cpu_model,
            "the agent's launch CPU model round-trips"
        );
        assert_eq!(
            reconstructed.network.unwrap().requested_ipv6,
            requested,
            "the persisted static /124 round-trips"
        );
    }

    #[test]
    fn snp_opaque_cmdline_rejects_an_unattachable_rootfs_format() {
        // The opaque arm hands the rootfs format to the controller as the root
        // disk's `format=`. A format QEMU cannot take as a root disk (squashfs,
        // or an UNSPECIFIED one from a sloppy agent) would leave the controller
        // guessing, so it is rejected here rather than written into the config.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        for format in [
            pb::disk_config::Format::Unspecified as i32,
            pb::disk_config::Format::Squashfs as i32,
        ] {
            let vm_id = hash('6');
            let mut request = snp_opaque_spec(&vm_id, &root, &firmware.to_string_lossy());
            request.disks[0].format = format;
            match snp_config_slice(state, &request) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => panic!("rootfs format {format} must be InvalidBackend, got {other:?}"),
            }
        }
    }

    #[test]
    fn snp_verity_path_unchanged() {
        // The verity (V-PROGRAM) arm carries none of the opaque arm's keys: no
        // image_format, no image_readonly, the derived roothash cmdline, and the
        // hash tree as the first host volume. (guest_ipv6_cidr comes from the
        // agent-owned IPv6 allocation, orthogonal to the opaque arm.)
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        create_vm(state, request).unwrap();
        let written =
            std::fs::read_to_string(root.join(format!("{vm_id}-controller.json"))).unwrap();
        let value: Value = serde_json::from_str(&written).unwrap();
        let vm = value["vm_configuration"].as_object().unwrap();
        let mut keys: Vec<&str> = vm.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "gpus",
                "guest_ipv6_cidr",
                "host_volumes",
                "image_path",
                "initrd_path",
                "interface_name",
                "kernel_cmdline",
                "kernel_path",
                "mem_size_mb",
                "monitor_socket_path",
                "ovmf_path",
                "qemu_bin_path",
                "qga_socket_path",
                "qmp_socket_path",
                "sev_policy",
                "sev_snp",
                "vcpu_count",
            ],
            "the verity arm carries no image_format / image_readonly"
        );
        assert_eq!(
            vm["kernel_cmdline"],
            Value::from("console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00"),
        );
        let volumes = vm["host_volumes"].as_array().unwrap();
        assert_eq!(volumes.len(), 1, "the hash tree is still inserted");
        assert!(
            volumes[0]["path_on_host"]
                .as_str()
                .unwrap()
                .ends_with("-rootfs.ext4.verity")
        );
    }

    #[test]
    fn kernel_cmdline_rejected_for_non_snp() {
        // `kernel_cmdline` is an SEV-SNP-only field: nothing outside the SNP
        // launch path reads it, so a SEV/SEV-ES (or plain) spec that carries
        // one would have it silently dropped. Fail closed instead.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('3');
        let firmware = root.join("OVMF_CSV.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut request = confidential_spec(&vm_id, &root, &firmware.to_string_lossy());
        request.tee.as_mut().unwrap().kernel_cmdline = OPAQUE_CMDLINE.to_string();

        match build_written_config(state, &request, 7, Some("vmtap7".to_string())) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("kernel_cmdline is only valid for SEV-SNP"),
                "unexpected message {message:?}"
            ),
            other => panic!("a non-SNP kernel_cmdline must be InvalidBackend, got {other:?}"),
        }
        let created = create_vm(state, request);
        assert!(
            matches!(created, Err(RpcError::InvalidBackend(_))),
            "the whole create must fail closed too, got {created:?}"
        );
    }

    #[test]
    fn snp_instance_missing_cmdline_fails_on_sidecar() {
        // The interlock in the other direction: an INSTANCE the agent forgot to
        // render a cmdline for falls into the verity arm, which needs the
        // roothash sidecar. No sidecar, no boot (never a mismeasured VM).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('4');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut request = snp_opaque_spec(&vm_id, &root, &firmware.to_string_lossy());
        request.tee.as_mut().unwrap().kernel_cmdline = String::new();

        match snp_config_slice(state, &request) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("roothash"),
                "the missing-roothash error must name the sidecar, got {message:?}"
            ),
            other => panic!("an SNP spec with neither cmdline source must fail, got {other:?}"),
        }
    }

    #[test]
    fn create_snp_starts_immediately_and_writes_the_snp_config() {
        // Increment B1: unlike SEV/SEV-ES, an SNP VM has no session handshake,
        // so it is STARTED at create (not left awaiting_confidential_init), it
        // carries NO cloud-init drive (measured Nix boot), and its controller
        // JSON carries the SNP measured-boot fields.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        let (entry, running) = create_vm(state, request).unwrap();
        assert!(running, "an SNP VM starts at create, no session to await");
        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.actions(),
            vec![format!("enable {unit}"), format!("start {unit}")],
            "the SNP controller unit is enabled and started at create"
        );

        // Reported as SEV-SNP and NOT awaiting init.
        let info = crate::service::vm_info_message(
            state,
            &entry,
            running,
            entry_liveness(state, &entry),
            now_ns(),
        );
        assert_eq!(info.confidential_mode, pb::ConfidentialMode::SevSnp as i32);
        assert!(!info.awaiting_confidential_init);

        // No cloud-init drive for a measured SNP boot.
        assert!(
            !root.join(format!("cloud-init-{vm_id}.img")).exists(),
            "SNP carries no cloud-init drive"
        );

        // The written controller config carries the SNP measured-boot fields
        // and resolves as SNP (not SEV) on reparse.
        let written =
            std::fs::read_to_string(root.join(format!("{vm_id}-controller.json"))).unwrap();
        let parsed = parse_controller_config(&written).unwrap();
        let VmConfiguration::Qemu(qemu) = parsed.vm else {
            panic!("the written config must be QEMU");
        };
        assert!(
            qemu.confidential().is_none(),
            "SNP must not resolve as a SEV confidential config"
        );
        let snp = qemu.snp().expect("the config resolves as SNP");
        assert_eq!(snp.ovmf_path, firmware.to_string_lossy());
        assert_eq!(snp.sev_policy, 0x30000, "empty policy defaults to 0x30000");
        assert!(snp.kernel_path.ends_with("bzImage"));
        assert!(snp.initrd_path.ends_with("initrd"));
        assert_eq!(
            snp.kernel_cmdline, "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00",
            "the measured cmdline is derived from the roothash sidecar"
        );
        // The hash tree device is the first host volume (/dev/vdb), read-only.
        assert!(
            qemu.host_volumes[0]
                .path_on_host
                .ends_with("-rootfs.ext4.verity"),
            "the dm-verity hash tree is the first host volume"
        );
        assert!(qemu.host_volumes[0].read_only);
    }

    #[test]
    fn create_snp_starts_a_per_tap_dhcp_server_for_the_allocated_ip() {
        // Increment D2: the SNP measured image DHCPs (its cmdline omits `ip=`
        // for measurement determinism), so the daemon stands up a per-tap
        // dnsmasq handing the guest EXACTLY its allocated IPv4, with the host
        // tap as the gateway and the daemon's nameservers.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        let (entry, running) = create_vm(state, request).unwrap();
        assert!(running);

        // The DHCP server was started exactly once, for this VM's tap, with
        // the allocated guest IP/gateway/netmask and the host nameservers.
        let started = harness.dhcp.started();
        assert_eq!(started.len(), 1, "one DHCP server for the SNP VM");
        let config = &started[0];
        assert_eq!(config.vm_hash, vm_id);
        assert_eq!(config.device_name, format!("vmtap{}", entry.vm_index));
        assert_eq!(config.guest_ip, entry.ipv4.as_ref().unwrap().address);
        assert_eq!(config.gateway, entry.ipv4.as_ref().unwrap().gateway);
        assert_eq!(config.netmask, "255.255.255.0");
        assert_eq!(config.nameservers, vec!["1.1.1.1".to_string()]);
        // The single-address range hands out only the allocated IP.
        assert!(
            config.dnsmasq_args().contains(&format!(
                "--dhcp-range={ip},{ip},255.255.255.0,1h",
                ip = entry.ipv4.as_ref().unwrap().address
            )),
            "the guest can only lease its allocated IP"
        );
        // The same dnsmasq also serves the allocated IPv6 (stateful DHCPv6 +
        // RA): the started config carries exactly the entry's derived v6
        // address, so guest and daemon can never disagree on the address.
        let entry_ipv6 = entry.ipv6.as_ref().expect("SNP create allocates IPv6");
        assert_eq!(config.guest_ipv6, entry_ipv6.address);
        assert!(config.dnsmasq_args().contains(&"--enable-ra".to_string()));
        assert!(config.dnsmasq_args().contains(&format!(
            "--dhcp-range={},{},124,1h",
            entry_ipv6.address, entry_ipv6.address
        )));
        assert!(harness.dhcp.is_running(&vm_id));
    }

    #[test]
    fn create_plain_qemu_starts_no_dhcp_server() {
        // A plain (non-SNP) VM keeps cloud-init static config; the daemon must
        // NOT stand up a DHCP server for it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let request = spec(&vm_id, &root);

        let (_entry, running) = create_vm(state, request).unwrap();
        assert!(running);
        assert!(
            harness.dhcp.started().is_empty(),
            "a plain VM uses cloud-init static config, no DHCP server"
        );
    }

    #[test]
    fn deleting_an_snp_vm_tears_down_the_dhcp_server() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        create_vm(state, request).unwrap();
        assert!(harness.dhcp.is_running(&vm_id));

        delete_vm(state, &vm_id, false).unwrap();
        assert!(
            !harness.dhcp.is_running(&vm_id),
            "delete tears the DHCP server down"
        );
        assert_eq!(harness.dhcp.stopped(), vec![vm_id]);
    }

    #[test]
    fn restarting_a_stopped_snp_vm_recreates_the_dhcp_server() {
        // Stop tears the per-tap dnsmasq down with the tap and nft rules;
        // start must stand it back up, or the rebooting measured guest (whose
        // cmdline carries no `ip=`) can never lease its IP and attestation is
        // unreachable.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        let (entry, running) = create_vm(state, request).unwrap();
        assert!(running);
        stop_vm(state, &vm_id).unwrap();
        assert!(
            !harness.dhcp.is_running(&vm_id),
            "stop tears the DHCP server down"
        );

        start_vm(state, &vm_id).unwrap();
        assert!(
            harness.dhcp.is_running(&vm_id),
            "start recreates the DHCP server"
        );
        // The second start reissues the same per-tap config: same allocated
        // guest IP on the same tap, so the rebooted guest leases exactly the
        // address the daemon reports in VmInfo.
        let started = harness.dhcp.started();
        assert_eq!(started.len(), 2, "one DHCP start per boot");
        assert_eq!(started[1].vm_hash, vm_id);
        assert_eq!(started[1].device_name, format!("vmtap{}", entry.vm_index));
        assert_eq!(
            started[1].guest_ip,
            entry.ipv4.as_ref().unwrap().address,
            "the restarted server still hands out the allocated IP"
        );
    }

    #[test]
    fn restarting_a_stopped_plain_vm_starts_no_dhcp_server() {
        // The restart path's DHCP recreation is gated on SNP exactly like the
        // create path: a plain VM keeps cloud-init static config across a
        // stop/start cycle and must never gain a DHCP server.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let request = spec(&vm_id, &root);

        create_vm(state, request).unwrap();
        stop_vm(state, &vm_id).unwrap();
        start_vm(state, &vm_id).unwrap();
        assert!(
            harness.dhcp.started().is_empty(),
            "a plain VM never gets a DHCP server, including on restart"
        );
    }

    #[test]
    fn rebooting_an_snp_vm_recreates_the_dhcp_server_with_a_fresh_lease_db() {
        // A reboot must give the guest a DHCP server with an EMPTY lease
        // database, like the stop/start pair does: the rebooted guest
        // re-solicits with a fresh random IAID (busybox udhcpc6), so a
        // surviving DHCPv6 lease pins the single-address range to a binding
        // the new boot can never match and the guest loops on NoAddrsAvail
        // in init, before the attestation agent (seen on mainnet, instance
        // abe65110). stop removes the lease file; both must precede the unit
        // restart so the booting guest never races a stale server.
        let harness = harness();
        let log = crate::test_fixtures::EventLog::new();
        harness.dhcp.set_event_log(log.clone());
        harness.systemd.set_event_log(log.clone());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        let (entry, _) = create_vm(state, request).unwrap();
        assert_eq!(harness.dhcp.started().len(), 1);
        let before = log.events().len();

        reboot_vm(state, &vm_id).unwrap();
        assert_eq!(
            harness.dhcp.stopped(),
            vec![vm_id.clone()],
            "the reboot wipes the lease database via the stop path"
        );
        let started = harness.dhcp.started();
        assert_eq!(started.len(), 2, "the reboot stands a fresh server up");
        assert_eq!(started[1].vm_hash, vm_id);
        assert_eq!(started[1].device_name, format!("vmtap{}", entry.vm_index));
        assert_eq!(
            started[1].guest_ip,
            entry.ipv4.as_ref().unwrap().address,
            "the fresh server still hands out the allocated IP"
        );
        assert!(harness.dhcp.is_running(&vm_id));

        let events: Vec<String> = log.events().split_off(before);
        let dhcp_stop = events
            .iter()
            .position(|event| event.starts_with("dhcp: stop "))
            .expect("the reboot must stop the old server");
        let dhcp_start = events
            .iter()
            .position(|event| event.starts_with("dhcp: start "))
            .expect("the reboot must start a fresh server");
        let unit_restart = events
            .iter()
            .position(|event| event.starts_with("systemd: restart "))
            .expect("the reboot must restart the unit");
        assert!(
            dhcp_stop < dhcp_start && dhcp_start < unit_restart,
            "reboot ordering broken: {events:?}"
        );
    }

    #[test]
    fn rebooting_a_plain_vm_touches_no_dhcp_server() {
        // The reboot path's DHCP recreation is gated on SNP like the create,
        // restart and teardown paths: a plain persistent VM keeps cloud-init
        // static config and must neither gain a server nor spuriously stop a
        // nonexistent one.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        reboot_vm(state, &vm_id).unwrap();
        assert!(
            harness.dhcp.started().is_empty(),
            "a plain VM never gets a DHCP server, including on reboot"
        );
        assert!(
            harness.dhcp.stopped().is_empty(),
            "a plain VM reboot touches no DHCP server, got {:?}",
            harness.dhcp.stopped()
        );
    }

    #[test]
    fn deleting_a_plain_vm_stops_no_dhcp_server() {
        // Pins the `snp().is_some()` teardown gate: a plain VM never started a
        // server, so its teardown must not call dhcp.stop.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        delete_vm(state, &vm_id, false).unwrap();
        assert!(
            harness.dhcp.stopped().is_empty(),
            "a plain VM teardown touches no DHCP server, got {:?}",
            harness.dhcp.stopped()
        );
    }

    #[test]
    fn deleting_a_vm_forgets_what_the_cache_knew_about_its_cards() {
        // Once the VM is gone the card is free hardware an operator can
        // re-mode, so a cached answer left behind would be advertised for the
        // rest of its freshness window.
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let mut request = spec(&vm_id, &root);
        request.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".to_string(),
            supports_x_vga: true,
        }];
        create_vm(state, request).unwrap();
        state.gpu_cc_modes.lock().unwrap().insert(
            "06:00.0".into(),
            crate::gpu_cc::ProbedCcMode::now(Some(crate::gpu_cc::CcMode::On)),
        );

        delete_vm(state, &vm_id, false).unwrap();

        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "a freed card advertises nothing until it is read again"
        );
    }

    #[test]
    fn stopping_a_vm_forgets_what_the_cache_knew_about_its_cards() {
        // A stopped VM still claims its cards, so the sweep never reads them:
        // an answer left in the cache would be advertised CC-on for a card no
        // guest holds.
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let mut request = spec(&vm_id, &root);
        request.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".to_string(),
            supports_x_vga: true,
        }];
        create_vm(state, request).unwrap();
        state.gpu_cc_modes.lock().unwrap().insert(
            "06:00.0".into(),
            crate::gpu_cc::ProbedCcMode::now(Some(crate::gpu_cc::CcMode::On)),
        );

        stop_vm(state, &vm_id).unwrap();

        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "a stopped VM's card advertises nothing, in the inventory as in VmInfo"
        );
    }

    /// A running SEV-SNP VM whose config claims `pci_host`, the shape a create
    /// with a confidential card leaves behind. The card is attached after the
    /// create, not requested in the spec: the create's MMIO window sizing
    /// reads real sysfs, which a hermetic harness cannot provide.
    fn snp_vm_holding_a_card(state: &DaemonState, vm_id: &str, pci_host: &str) {
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(vm_id, &root, &firmware.to_string_lossy());
        create_vm(state, request).unwrap();
        with_entry_mut(state, vm_id, |entry| {
            entry.config.gpus.push(crate::controller_config::QemuGpu {
                pci_host: pci_host.to_string(),
                supports_x_vga: true,
            });
        })
        .expect("the VM just created is in the world");
        // The reading the create gate would have taken on the way in.
        require_gpu_cc_mode(state, pci_host, state.gpu_cc_probe)
            .expect("the card answers CC-on while the VM is being created");
    }

    #[test]
    fn starting_a_confidential_vm_refuses_a_card_re_moded_while_it_was_down() {
        // An operator switched the idle card off while the VM was down: the
        // start has to read the hardware again and refuse, exactly as the
        // create gate would.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let vm_id = hash('c');
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        snp_vm_holding_a_card(state, &vm_id, "06:00.0");
        stop_vm(state, &vm_id).unwrap();

        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
        match start_vm(state, &vm_id) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("confidential-computing mode"), "{msg}");
                assert!(
                    msg.contains("06:00.0"),
                    "the refusal must name the card: {msg}"
                );
            }
            other => panic!("a re-moded card must refuse the start, got {other:?}"),
        }
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::Off),
            "the inventory carries what the card just answered, not the gate's older reading"
        );
        let entry = entry_snapshot(state, &vm_id).expect("the refused start keeps the entry");
        assert_eq!(
            status_snapshot(state, &entry),
            pb::VmStatus::Stopped,
            "a refused start leaves the VM as stopped as it was, never BOOTING"
        );
        assert!(
            !harness.dhcp.is_running(&vm_id),
            "the refusal comes before anything is stood back up"
        );
    }

    #[test]
    fn starting_a_confidential_vm_seeds_its_card_from_the_fresh_reading() {
        // The counterpart: a card still answering CC-on lets the start through
        // and seeds the inventory from the start's own reading, not from a
        // later refresh sweep.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let vm_id = hash('c');
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        snp_vm_holding_a_card(state, &vm_id, "06:00.0");
        stop_vm(state, &vm_id).unwrap();
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "the stop forgot what was known about the card"
        );

        start_vm(state, &vm_id).unwrap();
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::On),
            "the start's own reading seeds the inventory"
        );
        assert!(
            harness.dhcp.is_running(&vm_id),
            "a card still in CC mode lets the start proceed"
        );
    }

    #[test]
    fn bringing_a_vm_adopted_from_a_failed_unit_back_clears_the_death_mark() {
        // The mark suppresses the CC seed while the guest is gone, so a start
        // or a reboot that leaves it set would keep the card unvouched for
        // the rest of a live VM's life.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let vm_id = hash('c');
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        snp_vm_holding_a_card(state, &vm_id, "06:00.0");

        // The shape a restart adopts: the unit failed, the start stamp stands
        // with no stop, and a fresh daemon holds no reading of the card.
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "failed");
        with_entry_mut(state, &vm_id, |entry| entry.adopted_failed = true)
            .expect("the VM is in the world");
        forget_the_cc_answers(state);
        crate::service::refresh_cc_modes(state);
        let entry = entry_snapshot(state, &vm_id).expect("the VM is in the world");
        assert_eq!(status_snapshot(state, &entry), pb::VmStatus::Failed);
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "a dead confidential guest vouches for no card"
        );

        start_vm(state, &vm_id).unwrap();

        let entry = entry_snapshot(state, &vm_id).expect("the VM is in the world");
        assert!(!entry.adopted_failed, "the start answered the death");
        // Forget the start's own reading, so only the seed can answer.
        forget_the_cc_answers(state);
        crate::service::refresh_cc_modes(state);
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::On),
            "the guest is back and vouches for its card again"
        );

        // A reboot answers a death the same way a start does.
        with_entry_mut(state, &vm_id, |entry| entry.adopted_failed = true)
            .expect("the VM is in the world");
        reboot_vm(state, &vm_id).unwrap();
        let entry = entry_snapshot(state, &vm_id).expect("the VM is in the world");
        assert!(!entry.adopted_failed, "the reboot answered the death too");
    }

    /// Drop every cached CC answer so the next refresh reads the cards.
    fn forget_the_cc_answers(state: &DaemonState) {
        state.gpu_cc_modes.lock().unwrap().clear();
    }

    #[test]
    fn starting_a_plain_vm_holding_a_card_reads_nothing() {
        // The start reads no card for a plain VM, so it must not begin
        // refusing VMs that have always run on an off-mode card.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let mut request = spec(&vm_id, &root);
        request.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".to_string(),
            supports_x_vga: true,
        }];
        create_vm(state, request).unwrap();
        stop_vm(state, &vm_id).unwrap();

        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
        start_vm(state, &vm_id).expect("a plain VM's card carries no CC requirement");
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "the start of a plain VM reads no card and caches nothing"
        );
    }

    #[test]
    fn discarding_an_untracked_snp_vm_tears_down_the_dhcp_server() {
        // The discard_failed_reattach delete path must stop the DHCP server
        // too, or aleph-vm-dhcp-<hash>.service and its lease file are orphaned.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        // Create the SNP VM (writes the config, starts the DHCP server), then
        // simulate a failed adoption by dropping the tracked entry while its
        // controller config stays on disk: DeleteVm now takes the discard path.
        create_vm(state, request).unwrap();
        assert!(harness.dhcp.is_running(&vm_id));
        state.world.blocking_write().entries.remove(&vm_id);

        delete_vm(state, &vm_id, false).unwrap();
        assert!(
            !harness.dhcp.is_running(&vm_id),
            "the discard path tears the DHCP server down"
        );
        assert_eq!(harness.dhcp.stopped(), vec![vm_id]);
    }

    #[test]
    fn stopping_an_snp_vm_tears_down_the_dhcp_server() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        create_vm(state, request).unwrap();
        stop_vm(state, &vm_id).unwrap();
        assert!(
            !harness.dhcp.is_running(&vm_id),
            "stop tears the DHCP server down"
        );
        assert_eq!(harness.dhcp.stopped(), vec![vm_id]);
    }

    #[test]
    fn a_failed_snp_boot_stops_the_dhcp_server_during_cleanup() {
        // The controller enters "failed": the create's cleanup path must tear
        // the just-started DHCP server down alongside the tap.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        // A systemd whose controller reports "failed" (the same wrapper the
        // plain failed-boot test uses), plus the fake tap and DHCP backends so
        // the cleanup path is observable.
        struct FailingSystemd(Arc<FakeSystemd>);
        impl crate::units::UnitStateSource for FailingSystemd {
            fn unit_states(
                &self,
                units: &[String],
            ) -> Result<std::collections::HashMap<String, crate::units::UnitLiveness>, UnitsError>
            {
                self.0.unit_states(units)
            }
            fn controller_units(
                &self,
            ) -> Result<std::collections::HashMap<String, bool>, UnitsError> {
                self.0.controller_units()
            }
            fn get_active_state(&self, _unit: &str) -> String {
                "failed".to_string()
            }
            fn start(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.start(unit)
            }
            fn stop(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.stop(unit)
            }
            fn restart(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.restart(unit)
            }
            fn enable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.enable(unit)
            }
            fn disable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.disable(unit)
            }
            fn is_enabled(&self, unit: &str) -> bool {
                self.0.is_enabled(unit)
            }
        }
        let dhcp = Arc::new(crate::dhcp::FakeDhcpBackend::new());
        let mut state2 = crate::service::DaemonState::hermetic(
            state.host.clone(),
            world::WorldView::default(),
            Arc::new(FailingSystemd(harness.systemd.clone())),
            Arc::new(StaticLogSource::default()),
        );
        state2.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state2.taps = harness.taps.clone();
        state2.dhcp = dhcp.clone();
        let state2 = Arc::new(state2);

        let result = create_vm(
            &state2,
            snp_spec(&vm_id, &root, &firmware.to_string_lossy()),
        );
        assert!(result.is_err(), "the SNP boot must fail");
        assert!(
            dhcp.stopped().contains(&vm_id),
            "the cleanup path tears the DHCP server down"
        );
        assert!(!dhcp.is_running(&vm_id));
    }

    #[test]
    fn create_snp_refuses_without_kernel_or_roothash() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        // Missing kernel_path fails closed.
        let mut no_kernel = snp_spec(&hash('d'), &root, &firmware.to_string_lossy());
        no_kernel.kernel_path = String::new();
        assert!(matches!(
            create_vm(state, no_kernel),
            Err(RpcError::InvalidBackend(_))
        ));

        // Missing roothash sidecar fails closed (a measured VM must not boot
        // with a wrong/absent cmdline).
        let vm_id = hash('f');
        let request = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::remove_file(format!("{}.roothash", rootfs.display())).unwrap();
        assert!(matches!(
            create_vm(state, request),
            Err(RpcError::InvalidBackend(_))
        ));
    }

    #[test]
    fn snp_config_slice_rejects_a_malformed_roothash_so_it_cannot_reach_append() {
        // The roothash is spliced verbatim into `-append ...roothash={roothash}`,
        // so the hex-validation guard is the cmdline-injection barrier. Each
        // malformed sidecar must fail closed (InvalidBackend, no SnpSlice), so
        // the injected/partial string can never reach -append. Disabling the
        // guard makes one of these return Ok and this test bites.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        for (label, malformed) in [
            ("injection", "abc ro init=/bin/sh"),
            ("internally-spaced", "dead beef"),
            ("empty-but-present", ""),
        ] {
            let vm_id = hash('g');
            let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(format!("{}.roothash", rootfs.display()), malformed).unwrap();
            match snp_config_slice(state, &spec) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => {
                    panic!("malformed roothash ({label}) must be InvalidBackend, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn snp_config_slice_rejects_an_empty_initrd_path() {
        // The kernel_path side of the `kernel_path.is_empty() ||
        // initrd_path.is_empty()` guard is covered elsewhere; pin the initrd
        // side so a mismeasured (initrd-less) boot fails closed.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('h');
        let mut spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        spec.initrd_path = String::new();
        match snp_config_slice(state, &spec) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!("an empty initrd_path must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_gpu_not_in_cc_mode() {
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        // Off, devtools and no mode all fail closed, and each answer
        // replaces whatever the inventory cache held.
        for mode in [
            None,
            Some(crate::gpu_cc::CcMode::Off),
            Some(crate::gpu_cc::CcMode::Devtools),
        ] {
            state.gpu_cc_modes.lock().unwrap().insert(
                "06:00.0".into(),
                crate::gpu_cc::ProbedCcMode::now(Some(crate::gpu_cc::CcMode::On)),
            );
            let root = state.host.settings.execution_root.clone();
            let firmware = root.join("OVMF.fd");
            std::fs::write(&firmware, b"ovmf").unwrap();
            let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
            spec.gpus = vec![pb::GpuConfig {
                pci_host: "06:00.0".into(),
                supports_x_vga: true,
            }];
            match snp_config_slice_with(state, &spec, |_, _| Ok(mode), |_| Ok(1024)) {
                Err(RpcError::InvalidBackend(msg)) => {
                    assert!(msg.contains("confidential-computing mode"), "{msg}")
                }
                other => panic!("mode {mode:?} must be InvalidBackend, got {other:?}"),
            }
            assert_eq!(
                crate::service::cc_mode_of(state, "06:00.0"),
                mode,
                "the stale cached mode must not survive the probe"
            );
        }
    }

    /// An opaque-arm SNP spec carrying `cmdline` and the single card at
    /// `06:00.0`, staged under the harness's execution root.
    fn opaque_gpu_spec(harness: &Harness, cmdline: &str) -> pb::VmSpec {
        let root = harness.state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_opaque_spec(&hash('k'), &root, &firmware.to_string_lossy());
        spec.tee.as_mut().unwrap().kernel_cmdline = cmdline.to_string();
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        spec
    }

    /// The cmdline the agent renders for a one-card confidential instance:
    /// the daemon's token check must admit exactly this shape.
    const OPAQUE_GPU_CMDLINE: &str = concat!(
        "console=ttyS0 luks=1 swiotlb=262144 ",
        "owner=0x0000000000000000000000000000000000000000 ",
        "gpu_arch=hopper gpu_count=1"
    );

    #[test]
    fn snp_config_slice_takes_a_gpu_on_the_opaque_arm_with_measured_tokens() {
        // The agent rendered the measured tokens and they match the attached
        // card, so the slice is built and the cmdline still goes through
        // verbatim.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let spec = opaque_gpu_spec(&harness, OPAQUE_GPU_CMDLINE);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        let slice = snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30)))
            .expect("the measured tokens admit the card")
            .expect("an SEV-SNP spec yields a slice");
        assert_eq!(slice.kernel_cmdline, OPAQUE_GPU_CMDLINE);
        assert_eq!(slice.pci_mmio64_mb, Some(524288));
    }

    #[test]
    fn snp_config_slice_rejects_a_gpu_on_the_opaque_arm_without_tokens() {
        // The cmdline the agent renders for a GPU-less instance: no measured
        // requirement, so the card cannot be attached.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let spec = opaque_gpu_spec(&harness, OPAQUE_CMDLINE);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("gpu_count"), "{msg}")
            }
            other => panic!("an untokenised cmdline must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_gpu_count_that_does_not_match_the_cards() {
        // Two measured cards, one attached: the guest would count one device
        // and power off, so the create fails closed here instead.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = OPAQUE_GPU_CMDLINE.replace("gpu_count=1", "gpu_count=2");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("gpu_count=2"), "{msg}")
            }
            other => panic!("a mismatched count must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_an_arch_that_does_not_match_the_card() {
        // A Hopper card behind a Blackwell requirement: the measured cmdline
        // and the hardware disagree.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = OPAQUE_GPU_CMDLINE.replace("gpu_arch=hopper", "gpu_arch=blackwell");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("06:00.0"), "{msg}");
                assert!(msg.contains("10de:2331"), "{msg}");
                assert!(msg.contains("blackwell"), "{msg}");
            }
            other => panic!("a mismatched arch must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_measured_gpu_tokens_without_any_card() {
        // The other direction of the invariant: the guest would look for a
        // card, find none and power off, so the create fails closed here.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let mut spec = opaque_gpu_spec(&harness, OPAQUE_GPU_CMDLINE);
        spec.gpus.clear();
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("attaches none"), "{msg}")
            }
            other => panic!("a cardless measured cmdline must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_card_outside_the_measured_models() {
        // The measured list names another Hopper part, so the attached card is
        // not what the guest will admit.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = format!("{OPAQUE_GPU_CMDLINE} gpu_models=10de:2335");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("06:00.0"), "{msg}");
                assert!(msg.contains("10de:2331"), "{msg}");
                assert!(msg.contains("gpu_models=10de:2335"), "{msg}");
            }
            other => panic!("an unlisted model must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_takes_a_card_named_by_the_measured_models() {
        // The same list with the card's own device id admits it.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = format!("{OPAQUE_GPU_CMDLINE} gpu_models=10de:2331,10de:2335");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        let slice = snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30)))
            .expect("a listed model admits the card")
            .expect("an SEV-SNP spec yields a slice");
        assert_eq!(slice.kernel_cmdline, cmdline);
    }

    #[test]
    fn snp_config_slice_rejects_duplicate_gpu_tokens() {
        // The guest refuses a repeated key, so a cmdline the guest would
        // reject must never reach a measured launch.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = format!("{OPAQUE_GPU_CMDLINE} gpu_count=1");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("gpu_count"), "{msg}");
                assert!(msg.contains("more than once"), "{msg}");
            }
            other => panic!("a duplicate token must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_missing_swiotlb_token() {
        // Without the measured bounce buffer the guest cannot DMA to the card,
        // so the requirement tokens alone do not admit it.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = OPAQUE_GPU_CMDLINE.replace("swiotlb=262144 ", "");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("swiotlb"), "{msg}")
            }
            other => panic!("a missing swiotlb must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_quoted_cmdline() {
        // The guest's token reader refuses a quote outright, so the daemon
        // does too rather than launch a VM that will power itself off.
        let harness = harness_with_gpus(vec![hopper_card("06:00.0")]);
        let state = &harness.state;
        let cmdline = format!("{OPAQUE_GPU_CMDLINE} extra=\"quoted\"");
        let spec = opaque_gpu_spec(&harness, &cmdline);
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("guest GPU check"), "{msg}")
            }
            other => panic!("a quoted cmdline must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_a_gpu_whose_mode_cannot_be_read() {
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        let unreadable = |pci_host: &str, _: &str| {
            Err(crate::error::DaemonError::GpuRegisterRead {
                pci_host: pci_host.to_string(),
                source: std::io::Error::other("BAR0 went away"),
            })
        };
        match snp_config_slice_with(state, &spec, unreadable, |_| Ok(1024)) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("BAR0 went away"), "{msg}")
            }
            other => panic!("an unreadable card must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_probes_the_card_and_never_the_cache() {
        // The hermetic probe never finds a mode, so a cached "on" alone
        // must not admit the card: the gate reads the hardware.
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        state.gpu_cc_modes.lock().unwrap().insert(
            "06:00.0".into(),
            crate::gpu_cc::ProbedCcMode::now(Some(crate::gpu_cc::CcMode::On)),
        );
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        assert!(matches!(
            snp_config_slice(state, &spec),
            Err(RpcError::InvalidBackend(_))
        ));
        assert_eq!(crate::service::cc_mode_of(state, "06:00.0"), None);
    }

    #[test]
    fn snp_config_slice_rejects_a_gpu_absent_from_the_inventory() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "0000:01:00.0".into(),
            supports_x_vga: true,
        }];
        assert!(matches!(
            snp_config_slice(state, &spec),
            Err(RpcError::InvalidBackend(_))
        ));
    }

    #[test]
    fn snp_config_slice_accepts_a_cc_mode_gpu_and_sizes_the_window() {
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        // The probe and the BAR reader are injected so the test needs no
        // sysfs; the probe records which card it was asked about. 256 GiB of
        // BARs rounds to a 256 GiB window, doubled to 512 GiB, which fits
        // next to this spec's 256 MiB of guest RAM.
        let probed: std::sync::Mutex<Vec<(String, String)>> = Default::default();
        let cc_on = |pci_host: &str, device_id: &str| {
            probed
                .lock()
                .unwrap()
                .push((pci_host.to_string(), device_id.to_string()));
            Ok(Some(crate::gpu_cc::CcMode::On))
        };
        let slice = snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30)))
            .unwrap()
            .unwrap();
        assert_eq!(slice.pci_mmio64_mb, Some(524288));
        assert_eq!(
            probed.into_inner().unwrap(),
            vec![("06:00.0".to_string(), "10de:2b85".to_string())]
        );
        // The inventory cache learns the fresh answer.
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::On)
        );
    }

    #[test]
    fn snp_config_slice_takes_a_gpu_on_the_verity_arm() {
        // The counterpart of the opaque-arm refusal: the same card on the
        // measured arm still builds a slice.
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        let slice = snp_config_slice_with(state, &spec, cc_on, |_| Ok(256 * (1u64 << 30)))
            .expect("the verity arm still takes a confidential GPU")
            .expect("an SEV-SNP spec yields a slice");
        assert_eq!(slice.pci_mmio64_mb, Some(524288));
    }

    #[test]
    fn snp_config_slice_refuses_a_window_the_guest_cannot_address() {
        // A window past the guest's physical address width gets no firmware
        // placement, so the create is refused with the numbers that did not fit.
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![pb::GpuConfig {
            pci_host: "06:00.0".into(),
            supports_x_vga: true,
        }];
        // 1 TiB of BARs: the doubled window (2 TiB) and the un-doubled one
        // (1 TiB) both overshoot this spec's 256 MiB of guest RAM.
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(1024 * (1u64 << 30))) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("1048576"), "{msg}")
            }
            other => panic!("an unaddressable window must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_allows_two_gpus() {
        let harness = harness_with_gpus(vec![nvidia_card("06:00.0"), nvidia_card("07:00.0")]);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = vec![
            pb::GpuConfig {
                pci_host: "06:00.0".into(),
                supports_x_vga: true,
            },
            pb::GpuConfig {
                pci_host: "07:00.0".into(),
                supports_x_vga: true,
            },
        ];
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        let slice = snp_config_slice_with(state, &spec, cc_on, |hosts| {
            Ok(hosts.len() as u64 * 256 * (1u64 << 20))
        })
        .expect("two confidential GPUs must pass the SNP gate")
        .expect("an SNP spec yields a slice");
        assert_eq!(slice.pci_mmio64_mb, Some(1024));
    }

    #[test]
    fn snp_config_slice_allows_max_gpus() {
        let cards: Vec<_> = (0..MAX_SNP_GPUS)
            .map(|index| nvidia_card(&format!("06:{index:02x}.0")))
            .collect();
        let harness = harness_with_gpus(cards);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = (0..MAX_SNP_GPUS)
            .map(|index| pb::GpuConfig {
                pci_host: format!("06:{index:02x}.0"),
                supports_x_vga: true,
            })
            .collect();
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        let slice = snp_config_slice_with(state, &spec, cc_on, |hosts| {
            Ok(hosts.len() as u64 * 256 * (1u64 << 20))
        })
        .expect("the maximum number of confidential GPUs must pass the SNP gate")
        .expect("an SNP spec yields a slice");
        assert_eq!(slice.pci_mmio64_mb, Some(4096));
    }

    #[test]
    fn snp_config_slice_refuses_more_than_max_gpus() {
        let cards: Vec<_> = (0..=MAX_SNP_GPUS)
            .map(|index| nvidia_card(&format!("06:{index:02x}.0")))
            .collect();
        let harness = harness_with_gpus(cards);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let mut spec = snp_spec(&hash('j'), &root, &firmware.to_string_lossy());
        spec.gpus = (0..=MAX_SNP_GPUS)
            .map(|index| pb::GpuConfig {
                pci_host: format!("06:{index:02x}.0"),
                supports_x_vga: true,
            })
            .collect();
        let cc_on = |_: &str, _: &str| Ok(Some(crate::gpu_cc::CcMode::On));
        match snp_config_slice_with(state, &spec, cc_on, |_| Ok(1)) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(
                    msg.contains(&format!("at most {MAX_SNP_GPUS} GPU")),
                    "{msg}"
                )
            }
            other => panic!(
                "{} GPUs must be InvalidBackend, got {other:?}",
                spec.gpus.len()
            ),
        }
    }

    #[test]
    fn snp_config_slice_rejects_an_oversized_roothash_sidecar() {
        // A sidecar larger than the read cap fails closed rather than loading
        // unbounded into RAM. The content is all-hex, so only the size guard can
        // reject it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('i');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        let oversized = "a".repeat(MAX_ROOTHASH_SIDECAR_BYTES as usize + 1);
        std::fs::write(format!("{}.roothash", rootfs.display()), oversized).unwrap();
        match snp_config_slice(state, &spec) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!("an oversized roothash sidecar must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_appends_the_workload_roothash_when_the_sidecar_is_present() {
        // The V-PROGRAM workload roothash arrives out-of-band as a
        // {rootfs}.workload_roothash sidecar (the proto is frozen, no wire
        // field). When staged, it must be bound into the measured cmdline so
        // the launch attestation covers the workload volume too.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('k');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(
            format!("{}.workload_roothash", rootfs.display()),
            "cafef00d00\n",
        )
        .unwrap();

        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
             workload_roothash=cafef00d00",
            "the workload roothash is appended to the measured cmdline"
        );
    }

    #[test]
    fn snp_config_slice_leaves_the_cmdline_unchanged_without_a_workload_sidecar() {
        // Regression guard: a workload-less SNP VM (no
        // {rootfs}.workload_roothash sidecar) must derive the EXACT same
        // cmdline as before the workload mechanism existed, byte for byte, or
        // every existing measured image's attestation breaks.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('l');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());

        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00",
            "no workload sidecar must leave the cmdline byte-identical to before"
        );
    }

    #[test]
    fn snp_config_slice_appends_the_verified_volumes_when_the_sidecar_is_present() {
        // Verified data volumes arrive out-of-band as a
        // {rootfs}.verified_volumes sidecar (comma-joined roothashes in
        // message list order). They must be bound into the measured cmdline
        // AFTER the workload token, matching the runtime manifest template
        // '... workload_roothash={workload_roothash} verified_volumes={verified_volumes}'
        // byte for byte once the CLI instantiates it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('v');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(
            format!("{}.workload_roothash", rootfs.display()),
            "cafef00d00\n",
        )
        .unwrap();
        let h1 = "ab".repeat(32);
        let h2 = "cd".repeat(32);
        std::fs::write(
            format!("{}.verified_volumes", rootfs.display()),
            format!("{h1},{h2}\n"),
        )
        .unwrap();

        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            format!(
                "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
                 workload_roothash=cafef00d00 verified_volumes={h1},{h2}"
            ),
            "the verified-volume roothashes are appended after the workload token"
        );
    }

    #[test]
    fn snp_config_slice_leaves_the_cmdline_unchanged_without_a_volumes_sidecar() {
        // Byte-parity guard: with a workload but no volumes, the cmdline
        // must be EXACTLY what it was before the volumes mechanism existed
        // (the CLI drops the {verified_volumes} template token for
        // volume-less messages, so any daemon-side residue breaks
        // measurement verification for every existing V-PROGRAM).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('w');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(
            format!("{}.workload_roothash", rootfs.display()),
            "cafef00d00\n",
        )
        .unwrap();

        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
             workload_roothash=cafef00d00",
        );
    }

    #[test]
    fn snp_config_slice_rejects_a_malformed_verified_volumes_sidecar() {
        // The sidecar is spliced verbatim into -append: anything but a
        // comma-joined list of 1..=8 bare lowercase sha256 hex roothashes is
        // refused. Uppercase, short entries, empty entries, too many
        // entries, and an empty file are all InvalidBackend.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let good = "ab".repeat(32);
        let nine = vec![good.clone(); 9].join(",");
        for bad in [
            "",
            "cafef00d",                               // short
            &"AB".repeat(32),                         // uppercase
            &format!("{good},"),                      // trailing empty entry
            &format!("{good},zz{}", "ab".repeat(31)), // non-hex
            nine.as_str(),                            // more than MAX_VERIFIED_VOLUMES
        ] {
            let vm_id = hash('x');
            let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(
                format!("{}.verified_volumes", rootfs.display()),
                format!("{bad}\n"),
            )
            .unwrap();
            match snp_config_slice(state, &spec) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => panic!("sidecar {bad:?} must be InvalidBackend, got {other:?}"),
            }
        }
    }

    #[test]
    fn snp_cmdline_extra_sidecar_is_spliced_after_the_workload_roothash() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let vm_id = hash('k');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(format!("{}.workload_roothash", rootfs.display()), b"beef\n").unwrap();
        std::fs::write(
            format!("{}.cmdline_extra", rootfs.display()),
            b"swiotlb=262144\n",
        )
        .unwrap();
        // The verified-volumes sidecar only accepts bare lowercase sha256 hex
        // roothashes (64 chars each), so the fixture uses two of those rather
        // than the shorthand "aa,bb" (which the existing entry-length guard,
        // pinned by snp_config_slice_rejects_a_malformed_verified_volumes_sidecar,
        // would reject).
        let vol_a = "aa".repeat(32);
        let vol_b = "bb".repeat(32);
        std::fs::write(
            format!("{}.verified_volumes", rootfs.display()),
            format!("{vol_a},{vol_b}\n"),
        )
        .unwrap();
        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            format!(
                "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
                 workload_roothash=beef swiotlb=262144 verified_volumes={vol_a},{vol_b}"
            )
        );
    }

    #[test]
    fn snp_cmdline_extra_sidecar_rejects_anything_but_swiotlb() {
        for bad in [
            "console=ttyS1",
            "swiotlb=262144 init=/bin/sh",
            "swiotlb=",
            "swiotlb=1234567890",
            "swiotlb=0262144",
            "swiotlb=0",
            "root=/dev/vdb",
        ] {
            let harness = harness();
            let state = &harness.state;
            let root = state.host.settings.execution_root.clone();
            let firmware = root.join("OVMF.fd");
            std::fs::write(&firmware, b"ovmf").unwrap();
            let vm_id = hash('l');
            let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(
                format!("{}.cmdline_extra", rootfs.display()),
                format!("{bad}\n"),
            )
            .unwrap();
            assert!(
                matches!(
                    snp_config_slice(state, &spec),
                    Err(RpcError::InvalidBackend(_))
                ),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn snp_gpu_requirement_sidecar_closes_the_measured_cmdline() {
        // The three shared vectors: what the client renders into the GPU
        // runtime template's trailing tokens, byte for byte.
        for requirement in [
            "gpu_arch=hopper gpu_count=1",
            "gpu_arch=blackwell gpu_count=4 gpu_models=10de:2bb5",
            "gpu_arch=hopper gpu_count=2 gpu_models=10de:2331,10de:2335,10de:233b",
        ] {
            let harness = harness();
            let state = &harness.state;
            let root = state.host.settings.execution_root.clone();
            let firmware = root.join("OVMF.fd");
            std::fs::write(&firmware, b"ovmf").unwrap();
            let vm_id = hash('g');
            let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(format!("{}.workload_roothash", rootfs.display()), b"beef\n").unwrap();
            std::fs::write(
                format!("{}.cmdline_extra", rootfs.display()),
                b"swiotlb=262144\n",
            )
            .unwrap();
            let volume = "aa".repeat(32);
            std::fs::write(
                format!("{}.verified_volumes", rootfs.display()),
                format!("{volume}\n"),
            )
            .unwrap();
            std::fs::write(
                format!("{}.gpu_requirement", rootfs.display()),
                format!("{requirement}\n"),
            )
            .unwrap();
            let slice = snp_config_slice(state, &spec).unwrap().unwrap();
            assert_eq!(
                slice.kernel_cmdline,
                format!(
                    "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
                     workload_roothash=beef swiotlb=262144 verified_volumes={volume} {requirement}"
                )
            );
        }
    }

    #[test]
    fn snp_gpu_requirement_sidecar_rejects_anything_but_the_canonical_form() {
        for bad in [
            "",
            "gpu_arch=hopper",                                     // no count
            "gpu_count=1 gpu_arch=hopper",                         // wrong order
            "gpu_arch=ampere gpu_count=1",                         // unknown arch
            "gpu_arch=HOPPER gpu_count=1",                         // upper case arch
            "gpu_arch=hopper gpu_count=0",                         // count floor
            "gpu_arch=hopper gpu_count=01",                        // octal spelling
            "gpu_arch=hopper gpu_count=9",                         // count ceiling
            "gpu_arch=hopper  gpu_count=1",                        // double space
            "gpu_arch=hopper gpu_count=1 init=/bin/sh",            // trailing text
            "gpu_arch=hopper gpu_count=1 gpu_models=10de:2bb5 ro", // fourth token
            "gpu_arch=hopper gpu_count=1 gpu_models=10de:2335,10de:2331", // unsorted
            "gpu_arch=hopper gpu_count=1 gpu_models=10de:2331,10de:2331", // duplicate
            "gpu_arch=hopper gpu_count=1 gpu_models=10DE:2331",    // upper case id
            "gpu_arch=hopper gpu_count=1 gpu_models=",             // empty list
            "gpu_arch=hopper gpu_count=1 gpu_models=10de:233",     // short id
            "gpu_arch=hopper\ngpu_count=1",                        // newline inside
        ] {
            let harness = harness();
            let state = &harness.state;
            let root = state.host.settings.execution_root.clone();
            let firmware = root.join("OVMF.fd");
            std::fs::write(&firmware, b"ovmf").unwrap();
            let vm_id = hash('h');
            let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(
                format!("{}.gpu_requirement", rootfs.display()),
                format!("{bad}\n"),
            )
            .unwrap();
            assert!(
                matches!(
                    snp_config_slice(state, &spec),
                    Err(RpcError::InvalidBackend(_))
                ),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn snp_config_slice_leaves_the_cmdline_unchanged_without_a_gpu_sidecar() {
        // Byte-parity guard: a GPU-less V-PROGRAM must derive exactly the
        // cmdline it did before the requirement mechanism existed, or every
        // published runtime's measurement breaks.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let vm_id = hash('j');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(format!("{}.workload_roothash", rootfs.display()), b"beef\n").unwrap();
        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline,
            "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 \
             workload_roothash=beef",
        );
    }

    #[test]
    fn snp_config_slice_carries_the_spec_cpu_model() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let mut spec = snp_spec("cpumodel", &root, &firmware.to_string_lossy());
        spec.tee.as_mut().unwrap().cpu_model = "EPYC-Genoa-v2".to_string();
        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert_eq!(slice.cpu_model.as_deref(), Some("EPYC-Genoa-v2"));
    }

    #[test]
    fn snp_config_slice_leaves_an_empty_cpu_model_unset() {
        // Proto3 scalars have no presence: empty means "the agent sent none",
        // and the launcher then defaults it to EPYC-v4.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let spec = snp_spec("nocpumodel", &root, &firmware.to_string_lossy());
        let slice = snp_config_slice(state, &spec).unwrap().unwrap();
        assert!(slice.cpu_model.is_none());
    }

    #[test]
    fn snp_config_slice_rejects_a_non_hex_workload_roothash() {
        // Like the platform roothash, the workload roothash is spliced
        // verbatim into -append, so it must fail closed on anything but bare
        // hex rather than let an injected/partial string reach the guest.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('m');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        std::fs::write(
            format!("{}.workload_roothash", rootfs.display()),
            "not hex; init=/bin/sh",
        )
        .unwrap();

        match snp_config_slice(state, &spec) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!("a non-hex workload roothash must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn snp_config_slice_rejects_an_oversized_workload_roothash_sidecar() {
        // Like the platform roothash, a workload sidecar larger than the read
        // cap fails closed rather than loading unbounded into RAM. The content
        // is all-hex, so only the size guard can reject it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();

        let vm_id = hash('n');
        let spec = snp_spec(&vm_id, &root, &firmware.to_string_lossy());
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        let oversized = "a".repeat(MAX_ROOTHASH_SIDECAR_BYTES as usize + 1);
        std::fs::write(format!("{}.workload_roothash", rootfs.display()), oversized).unwrap();
        match snp_config_slice(state, &spec) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!(
                "an oversized workload roothash sidecar must be InvalidBackend, got {other:?}"
            ),
        }
    }

    /// An Intel TDX spec: the SNP verity layout (raw rootfs + roothash and
    /// hash tree sidecars, kernel/initrd) with a TDX tee config pointing at
    /// the TDVF, at the 2 GiB memory floor.
    fn tdx_spec(vm_id: &str, root: &Path) -> pb::VmSpec {
        let tdvf = root.join("TDVF.fd");
        std::fs::write(&tdvf, b"tdvf").unwrap();
        let mut request = snp_spec(vm_id, root, &tdvf.to_string_lossy());
        request.memory_mib = TDX_MIN_MEMORY_MB;
        request.tee.as_mut().unwrap().backend = pb::TeeBackend::Tdx as i32;
        request
    }

    const TDX_CMDLINE: &str =
        "console=ttyS0 root=/dev/mapper/verity-root ro roothash=deadbeef00 aleph_tdx_descriptor=1";

    /// The descriptor image a suffix must produce: magic, suffix, newline,
    /// zeros to 64 KiB.
    fn expected_descriptor(suffix: &str) -> Vec<u8> {
        let mut image = TDX_DESCRIPTOR_MAGIC.to_vec();
        image.extend_from_slice(suffix.as_bytes());
        image.push(b'\n');
        image.resize(TDX_DESCRIPTOR_SIZE, 0);
        image
    }

    #[test]
    fn tdx_config_slice_derives_the_fixed_cmdline_and_writes_the_descriptor() {
        // The minimal TDX VM: no per-deployment tokens. The cmdline is the
        // per-runtime constant (roothash from the sidecar plus the descriptor
        // switch), the descriptor drive carries an empty suffix, and
        // MRCONFIGID is the sha384 of that empty suffix. The descriptor is a
        // 0644 raw image of exactly 64 KiB.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('t');
        let spec = tdx_spec(&vm_id, &root);

        let slice = tdx_config_slice(&spec)
            .expect("a TDX spec builds a slice")
            .expect("a TDX spec yields a slice");
        assert_eq!(slice.kernel_cmdline, TDX_CMDLINE);
        assert_eq!(slice.tdvf_path, root.join("TDVF.fd").to_string_lossy());
        assert!(slice.kernel_path.ends_with("bzImage"));
        assert!(slice.initrd_path.ends_with("initrd"));
        assert!(slice.hashtree_path.ends_with("-rootfs.ext4.verity"));
        assert_eq!(slice.qgs_socket, checks::tdx_qgs_socket_path());
        assert_eq!(slice.mrconfigid, tdx_mrconfigid(""));
        {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&slice.mrconfigid)
                .expect("mrconfigid is standard base64 with padding");
            assert_eq!(decoded.len(), 48, "MRCONFIGID is a sha384 digest");
        }

        let descriptor = root.join(format!("{vm_id}-rootfs.ext4.tdx_descriptor"));
        assert_eq!(slice.descriptor_path, descriptor.to_string_lossy());
        let bytes = std::fs::read(&descriptor).expect("the descriptor was written");
        assert_eq!(bytes.len(), TDX_DESCRIPTOR_SIZE);
        assert_eq!(bytes, expected_descriptor(""));
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&descriptor).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o644,
                "the descriptor is world-readable like the config"
            );
        }
        assert!(
            std::fs::read_dir(&root).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")),
            "the atomic write leaves no temp file behind"
        );
    }

    #[test]
    fn tdx_config_slice_puts_the_measured_tokens_in_the_descriptor_not_the_cmdline() {
        // Every per-deployment token (workload roothash, verified volumes)
        // stays OUT of the cmdline, so RTMR2 is constant per runtime, and
        // goes onto the descriptor drive in the shape the guest's closed
        // grammar accepts; the MRCONFIGID binds exactly that string.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('u');
        let spec = tdx_spec(&vm_id, &root);
        let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
        let workload = "cafef00d".repeat(8);
        std::fs::write(
            format!("{}.workload_roothash", rootfs.display()),
            format!("{workload}\n"),
        )
        .unwrap();
        let vol_a = "aa".repeat(32);
        let vol_b = "bb".repeat(32);
        std::fs::write(
            format!("{}.verified_volumes", rootfs.display()),
            format!("{vol_a},{vol_b}\n"),
        )
        .unwrap();

        let slice = tdx_config_slice(&spec).unwrap().unwrap();
        assert_eq!(
            slice.kernel_cmdline, TDX_CMDLINE,
            "no per-deployment token enters the TDX cmdline"
        );
        let suffix = format!("workload_roothash={workload} verified_volumes={vol_a},{vol_b}");
        let bytes = std::fs::read(&slice.descriptor_path).unwrap();
        assert_eq!(bytes, expected_descriptor(&suffix));
        assert_eq!(slice.mrconfigid, tdx_mrconfigid(&suffix));
        assert_ne!(
            slice.mrconfigid,
            tdx_mrconfigid(""),
            "a deployment with tokens measures differently from one without"
        );
    }

    #[test]
    fn tdx_mrconfigid_pins_the_sha384_vector() {
        // Fixed vector (python3: base64(hashlib.sha384(suffix).digest())), so
        // the daemon, the guest check and the aleph-rs client cannot drift.
        let suffix = "workload_roothash=\
                      0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            tdx_mrconfigid(suffix),
            "32FMrB3nPTqxHjHQrQh1BY55HpzwyACPWkrcI1BCAGM/1a/CXjfqYXRfn/bgBVu+"
        );
    }

    #[test]
    fn tdx_descriptor_image_refuses_a_suffix_that_does_not_fit() {
        // Magic + suffix + newline must fit the 64 KiB drive exactly; one byte
        // over is refused rather than truncated (a truncated suffix would still
        // hash to a valid-looking MRCONFIGID the guest could never match).
        let room = TDX_DESCRIPTOR_SIZE - TDX_DESCRIPTOR_MAGIC.len() - 1;
        let fits = "a".repeat(room);
        let image = tdx_descriptor_image(&fits).expect("a suffix filling the drive fits");
        assert_eq!(image.len(), TDX_DESCRIPTOR_SIZE);
        assert_eq!(image, expected_descriptor(&fits));
        assert!(tdx_descriptor_image(&"a".repeat(room + 1)).is_none());
    }

    #[test]
    fn tdx_config_slice_rejects_a_malformed_roothash() {
        // Same barrier as SNP: the roothash is spliced verbatim into the
        // cmdline, so anything but bare hex fails closed and no descriptor is
        // written.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        for (label, malformed) in [
            ("injection", "abc ro init=/bin/sh"),
            ("internally-spaced", "dead beef"),
            ("empty-but-present", ""),
        ] {
            let vm_id = hash('v');
            let spec = tdx_spec(&vm_id, &root);
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(format!("{}.roothash", rootfs.display()), malformed).unwrap();
            match tdx_config_slice(&spec) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => {
                    panic!("malformed roothash ({label}) must be InvalidBackend, got {other:?}")
                }
            }
            assert!(
                !root
                    .join(format!("{vm_id}-rootfs.ext4.tdx_descriptor"))
                    .exists(),
                "no descriptor is written for a refused spec ({label})"
            );
        }
    }

    #[test]
    fn tdx_config_slice_rejects_an_oversized_sidecar() {
        // The read cap applies to the roothash and to every suffix sidecar.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let oversized = "a".repeat(MAX_ROOTHASH_SIDECAR_BYTES as usize + 1);
        for sidecar in ["roothash", "workload_roothash"] {
            let vm_id = hash('w');
            let spec = tdx_spec(&vm_id, &root);
            let rootfs = root.join(format!("{vm_id}-rootfs.ext4"));
            std::fs::write(format!("{}.{sidecar}", rootfs.display()), &oversized).unwrap();
            match tdx_config_slice(&spec) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => {
                    panic!("an oversized {sidecar} sidecar must be InvalidBackend, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn tdx_config_slice_refuses_an_agent_cmdline() {
        // TDX is verity-only: the daemon derives the cmdline, so an agent that
        // sends one has a different launch in mind. Refuse it at the slice and
        // at the whole create (the kernel_cmdline gate lets TDX through to
        // this refusal rather than the SNP-only message).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('x');
        let mut spec = tdx_spec(&vm_id, &root);
        spec.tee.as_mut().unwrap().kernel_cmdline = OPAQUE_CMDLINE.to_string();
        match tdx_config_slice(&spec) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("kernel_cmdline"),
                "the refusal names the field, got {message:?}"
            ),
            other => panic!("an agent cmdline on TDX must be InvalidBackend, got {other:?}"),
        }
        assert!(matches!(
            create_vm(state, spec),
            Err(RpcError::InvalidBackend(_))
        ));
        assert!(
            !root
                .join(format!("{vm_id}-rootfs.ext4.tdx_descriptor"))
                .exists()
        );
    }

    #[test]
    fn tdx_config_slice_refuses_a_cpu_model_and_a_policy() {
        // Neither reaches the TDX launch, so a spec carrying one describes a
        // VM the daemon would not build; refuse instead of dropping it.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('p');
        for (field, set) in [
            (
                "cpu_model",
                (|tee: &mut pb::TeeConfig| tee.cpu_model = "GraniteRapids-v1".to_string())
                    as fn(&mut pb::TeeConfig),
            ),
            ("policy", |tee: &mut pb::TeeConfig| {
                tee.policy = "0x1".to_string()
            }),
        ] {
            let mut spec = tdx_spec(&vm_id, &root);
            set(spec.tee.as_mut().unwrap());
            match tdx_config_slice(&spec) {
                Err(RpcError::InvalidBackend(message)) => assert!(
                    message.contains(field),
                    "the refusal names {field}, got {message:?}"
                ),
                other => panic!("{field} on TDX must be InvalidBackend, got {other:?}"),
            }
            assert!(
                !root
                    .join(format!("{vm_id}-rootfs.ext4.tdx_descriptor"))
                    .exists()
            );
        }
    }

    #[test]
    fn tdx_config_slice_refuses_a_gpu() {
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('y');
        let mut spec = tdx_spec(&vm_id, &root);
        spec.gpus.push(pb::GpuConfig {
            pci_host: "0000:01:00.0".to_string(),
            supports_x_vga: true,
        });
        match tdx_config_slice(&spec) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("GPU"),
                "the refusal names the GPU, got {message:?}"
            ),
            other => panic!("a GPU on TDX must be InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn tdx_config_slice_refuses_memory_below_the_floor() {
        // The controller would refuse the launch anyway; refusing here keeps
        // the descriptor and the config off the disk.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('z');
        let mut spec = tdx_spec(&vm_id, &root);
        spec.memory_mib = TDX_MIN_MEMORY_MB - 1;
        match tdx_config_slice(&spec) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("2048"),
                "the refusal names the floor, got {message:?}"
            ),
            other => panic!("memory below the floor must be InvalidBackend, got {other:?}"),
        }
        assert!(
            !root
                .join(format!("{vm_id}-rootfs.ext4.tdx_descriptor"))
                .exists(),
            "nothing is written for a refused spec"
        );
    }

    #[test]
    fn tdx_config_slice_refuses_missing_launch_inputs() {
        // Firmware, kernel and initrd are all measured inputs: a missing one
        // fails closed like SNP.
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('t');
        let mut no_firmware = tdx_spec(&vm_id, &root);
        no_firmware.tee.as_mut().unwrap().firmware_path = String::new();
        let mut no_kernel = tdx_spec(&vm_id, &root);
        no_kernel.kernel_path = String::new();
        let mut no_initrd = tdx_spec(&vm_id, &root);
        no_initrd.initrd_path = String::new();
        for (label, spec) in [
            ("firmware", no_firmware),
            ("kernel", no_kernel),
            ("initrd", no_initrd),
        ] {
            match tdx_config_slice(&spec) {
                Err(RpcError::InvalidBackend(_)) => {}
                other => panic!("a missing {label} must be InvalidBackend, got {other:?}"),
            }
        }
    }

    #[test]
    fn tdx_config_slice_is_none_for_other_backends() {
        let harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let snp = snp_spec(&hash('s'), &root, &firmware.to_string_lossy());
        assert!(tdx_config_slice(&snp).unwrap().is_none());
        let plain = spec(&hash('p'), &root);
        assert!(tdx_config_slice(&plain).unwrap().is_none());
    }

    #[test]
    fn build_written_config_attaches_the_tdx_descriptor_as_the_last_volume() {
        // Bus order: hash tree first, the agent's extra disks in spec order,
        // the descriptor LAST. The written config carries the TDX marker,
        // MRCONFIGID and QGS socket alongside the TDVF and the trio, and none
        // of the SNP/SEV keys (no policy, no CPU model, no session/godh, no
        // cloud-init drive).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('t');
        let mut spec = tdx_spec(&vm_id, &root);
        let extra = root.join("data.img");
        std::fs::write(&extra, b"data").unwrap();
        spec.disks.push(pb::DiskConfig {
            path: extra.to_string_lossy().into_owned(),
            readonly: false,
            format: pb::disk_config::Format::Raw as i32,
            role: pb::disk_config::DiskRole::Extra as i32,
        });

        let written = build_written_config(state, &spec, 7, Some("vmtap7".to_string()))
            .expect("a TDX spec builds a config");
        let vm = &written.vm_configuration;
        let volumes: Vec<(&str, bool)> = vm
            .host_volumes
            .iter()
            .map(|volume| (volume.path_on_host.as_str(), volume.read_only))
            .collect();
        assert_eq!(volumes.len(), 3);
        assert!(volumes[0].0.ends_with("-rootfs.ext4.verity") && volumes[0].1);
        assert_eq!(volumes[1], (extra.to_string_lossy().as_ref(), false));
        assert!(
            volumes[2].0.ends_with("-rootfs.ext4.tdx_descriptor") && volumes[2].1,
            "the descriptor is the last volume and read-only, got {volumes:?}"
        );

        assert_eq!(vm.tdx, Some(true));
        assert_eq!(vm.mrconfigid.as_deref(), Some(tdx_mrconfigid("").as_str()));
        assert_eq!(vm.qgs_socket, Some(checks::tdx_qgs_socket_path()));
        assert_eq!(
            vm.ovmf_path.as_deref(),
            Some(root.join("TDVF.fd").to_str().unwrap())
        );
        assert_eq!(vm.kernel_cmdline.as_deref(), Some(TDX_CMDLINE));
        assert!(vm.kernel_path.is_some() && vm.initrd_path.is_some());
        assert_eq!(vm.sev_snp, None);
        assert_eq!(vm.sev_policy, None);
        assert_eq!(vm.cpu_model, None);
        assert_eq!(vm.sev_session_file, None);
        assert_eq!(vm.sev_dh_cert_file, None);
        assert_eq!(vm.image_format, None);
        assert_eq!(vm.pci_mmio64_mb, None);
        assert!(vm.cloud_init_drive_path.is_none(), "measured boot, no seed");

        // The JSON reads back as TDX and as nothing else.
        let parsed = parse_controller_config(&written.to_json()).unwrap();
        let VmConfiguration::Qemu(qemu) = parsed.vm else {
            panic!("the written config must be QEMU");
        };
        let tdx = qemu.tdx().expect("the written config resolves as TDX");
        assert_eq!(tdx.kernel_cmdline, TDX_CMDLINE);
        assert_eq!(tdx.mrconfigid, tdx_mrconfigid(""));
        assert!(qemu.snp().is_none() && qemu.confidential().is_none());
        assert!(qemu.is_measured());
    }

    #[test]
    fn create_tdx_starts_immediately_and_reports_tdx() {
        // Like SNP, a TDX VM has no session handshake: started at create, no
        // cloud-init drive, IPv4 by the per-tap DHCP server, and reported as
        // CONFIDENTIAL_MODE_TDX.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('t');
        let request = tdx_spec(&vm_id, &root);

        let (entry, running) = create_vm(state, request).unwrap();
        assert!(running, "a TDX VM starts at create, no session to await");
        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.actions(),
            vec![format!("enable {unit}"), format!("start {unit}")]
        );
        let info = crate::service::vm_info_message(
            state,
            &entry,
            running,
            entry_liveness(state, &entry),
            now_ns(),
        );
        assert_eq!(info.confidential_mode, pb::ConfidentialMode::Tdx as i32);
        assert!(!info.awaiting_confidential_init);
        assert!(
            !root.join(format!("cloud-init-{vm_id}.img")).exists(),
            "TDX carries no cloud-init drive"
        );
        assert_eq!(
            harness.dhcp.started().len(),
            1,
            "one DHCP server for the TDX VM"
        );
        assert!(harness.dhcp.is_running(&vm_id));
        assert!(entry.config.is_measured());

        // Stop tears the server down on the same predicate.
        stop_vm(state, &vm_id).unwrap();
        assert!(!harness.dhcp.is_running(&vm_id));
        assert_eq!(harness.dhcp.stopped(), vec![vm_id]);
    }

    #[test]
    fn adopted_tdx_vm_reconstructs_its_tee_config() {
        // After a restart, an adopted TDX VM has no stored spec; the
        // reconstruction reports backend TDX with the TDVF, and an empty
        // cmdline (derived, never sent by the agent), so an idempotent
        // re-create compares the TeeConfig equal to what the agent sends.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('u');
        let request = tdx_spec(&vm_id, &root);
        let sent_tee = request.tee.clone().unwrap();
        create_vm(state, request).unwrap();

        let units = crate::units::StaticUnitStates::with_active_vms(&[vm_id.as_str()]);
        let world = world::build_world_view(&state.host.settings, &units, &[], &*state.taps);
        let adopted = &world.entries[vm_id.as_str()];
        assert!(adopted.spec.is_none(), "adoption keeps no stored spec");
        assert!(
            adopted.config.tdx().is_some(),
            "the adopted config resolves as TDX"
        );

        let reconstructed = vm_spec_message(adopted);
        let tee = reconstructed
            .tee
            .expect("an adopted TDX VM reconstructs a TeeConfig");
        assert_eq!(tee.backend, pb::TeeBackend::Tdx as i32);
        assert_eq!(tee.firmware_path, root.join("TDVF.fd").to_string_lossy());
        assert_eq!(tee.kernel_cmdline, "", "the derived cmdline is not echoed");
        assert_eq!(tee, sent_tee, "the TeeConfig round-trips byte for byte");
        let info =
            crate::service::vm_info_message(state, adopted, true, UnitLiveness::Active, now_ns());
        assert_eq!(info.confidential_mode, pb::ConfidentialMode::Tdx as i32);
    }

    #[test]
    fn sev_policy_parses_like_python_int_base_zero() {
        // The accept table (each value confirmed against CPython int(x, 0)).
        for (input, expected) in [
            ("0x5", 5u32),
            ("5", 5),
            ("0o17", 0o17),
            ("0b101", 5),
            ("0x1_0", 16),
            ("  0x1_0  ", 16),
            ("0x_10", 16),
            ("0X1F", 31),
            ("+7", 7),
            ("0xFF", 255),
            ("00", 0),
            ("0", 0),
            ("0_0", 0),
            ("4294967295", u32::MAX),
        ] {
            assert_eq!(
                parse_sev_policy(input).unwrap(),
                expected,
                "parse_sev_policy({input:?})"
            );
        }
        // The reject table. Python raises ValueError for the malformed forms
        // (leading-zero decimals, misplaced underscores, non-numeric); the
        // signed/bignum forms Python accepts but a u32 policy cannot hold.
        for input in [
            "010",                        // leading-zero decimal
            "07",                         // leading-zero decimal
            "0755",                       // leading-zero decimal
            "1__0",                       // doubled underscore
            "_10",                        // leading underscore
            "10_",                        // trailing underscore
            "-5",                         // Python: -5 (valid); not representable as u32
            "4294967296",                 // u32::MAX + 1; Python bignum, out of range here
            "99999999999999999999999999", // bignum
            "0x",                         // prefix, no digits
            "0b",                         // prefix, no digits
            "nope",                       // not numeric
            "",                           // empty
        ] {
            assert!(
                matches!(parse_sev_policy(input), Err(RpcError::Internal(_))),
                "parse_sev_policy({input:?}) must be rejected"
            );
        }
    }

    #[test]
    fn create_confidential_without_firmware_is_invalid_backend() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let request = confidential_spec(&hash('d'), &root, "");
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => assert_eq!(
                message,
                "Confidential spec has no resolved firmware_path; refusing to build configuration"
            ),
            other => panic!("expected InvalidBackend, got {other:?}"),
        }
    }

    #[test]
    fn create_rejections_mirror_the_python_backstops() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();

        // Memory backstop: an absurd request must exceed physical - reserve.
        let mut request = spec(&hash('b'), &root);
        request.memory_mib = u64::MAX / 2;
        match create_vm(state, request) {
            Err(RpcError::InsufficientResources(message)) => {
                assert!(message.starts_with("Insufficient memory to create VM: required"));
                assert!(message.contains("host_reserved 2048 MiB"));
            }
            other => panic!("expected InsufficientResources, got {other:?}"),
        }

        // GPU validation: an unknown pci_host (the inventory is empty).
        let mut request = spec(&hash('c'), &root);
        request.gpus = vec![pb::GpuConfig {
            pci_host: "0000:99:00.0".to_string(),
            supports_x_vga: true,
        }];
        match create_vm(state, request) {
            Err(RpcError::InsufficientResources(message)) => {
                assert_eq!(
                    message,
                    "No GPU at pci_host '0000:99:00.0' in the host inventory"
                );
            }
            other => panic!("expected InsufficientResources, got {other:?}"),
        }

        // Nothing was left behind by the rejections.
        assert!(state.world.blocking_read().is_empty());
        assert!(harness.taps.devices().is_empty());
    }

    #[test]
    fn a_boot_that_never_goes_active_cleans_up_and_fails() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('d');
        // The fake refuses to activate this unit: start() flips the state
        // to active normally, so pre-seed a unit that starts "failed".
        struct FailingSystemd(Arc<FakeSystemd>);
        impl crate::units::UnitStateSource for FailingSystemd {
            fn unit_states(
                &self,
                units: &[String],
            ) -> Result<std::collections::HashMap<String, crate::units::UnitLiveness>, UnitsError>
            {
                self.0.unit_states(units)
            }
            fn controller_units(
                &self,
            ) -> Result<std::collections::HashMap<String, bool>, UnitsError> {
                self.0.controller_units()
            }
            fn get_active_state(&self, _unit: &str) -> String {
                "failed".to_string()
            }
            fn start(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.start(unit)
            }
            fn stop(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.stop(unit)
            }
            fn restart(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.restart(unit)
            }
            fn enable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.enable(unit)
            }
            fn disable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.disable(unit)
            }
            fn is_enabled(&self, unit: &str) -> bool {
                self.0.is_enabled(unit)
            }
        }
        let mut state2 = crate::service::DaemonState::hermetic(
            state.host.clone(),
            world::WorldView::default(),
            Arc::new(FailingSystemd(harness.systemd.clone())),
            Arc::new(StaticLogSource::default()),
        );
        state2.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state2.taps = harness.taps.clone();
        let state2 = Arc::new(state2);

        match create_vm(&state2, spec(&vm_id, &root)) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("controller service entered 'failed' state"));
            }
            other => panic!("expected Internal, got {other:?}"),
        }
        // The failed create forgot the entry and removed the tap; the
        // config and cloud-init seed stay behind (Python parity).
        assert!(state2.world.blocking_read().is_empty());
        assert!(!harness.taps.interface_exists("vmtap4"));
        assert!(root.join(format!("{vm_id}-controller.json")).exists());
    }

    #[test]
    fn stop_start_reboot_and_delete_drive_the_unit_and_the_artifacts() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        let unit = controller_unit_name(&vm_id);

        // Stop: unit stopped and disabled, tap gone, entry kept as STOPPED
        // (with the tap addresses still reported, the Python wart).
        let entry = stop_vm(state, &vm_id).unwrap();
        assert_ne!(entry.times.stopped_at_ns, 0);
        assert_ne!(entry.times.stopping_at_ns, 0);
        assert!(entry.ipv4.is_some(), "Python keeps reporting the addresses");
        assert!(!harness.taps.interface_exists("vmtap4"));
        assert_eq!(harness.systemd.get_active_state(&unit), "inactive");
        assert!(!harness.systemd.is_enabled(&unit));

        // Stop again: idempotent (VmExecution.stop early-returns).
        let actions_before = harness.systemd.actions().len();
        stop_vm(state, &vm_id).unwrap();
        assert_eq!(harness.systemd.actions().len(), actions_before);

        // Start: tap recreated, unit restarted, stamps cleared.
        let (entry, running) = start_vm(state, &vm_id).unwrap();
        assert!(running);
        assert_eq!(entry.times.stopped_at_ns, 0);
        assert_ne!(entry.times.started_at_ns, 0);
        assert!(harness.taps.interface_exists("vmtap4"));

        // Start while running: no-op returning the live VM.
        let actions_before = harness.systemd.actions().len();
        let (_, running) = start_vm(state, &vm_id).unwrap();
        assert!(running);
        assert_eq!(harness.systemd.actions().len(), actions_before);

        // Reboot: a unit restart plus a fresh started_at.
        let before = entry.times.started_at_ns;
        std::thread::sleep(Duration::from_millis(2));
        let (entry, running) = reboot_vm(state, &vm_id).unwrap();
        assert!(running);
        assert!(entry.times.started_at_ns >= before);
        assert!(
            harness
                .systemd
                .actions()
                .last()
                .unwrap()
                .starts_with("restart ")
        );

        // Delete: the entry, the config, the seed and the mappings go.
        delete_vm(state, &vm_id, false).unwrap();
        assert!(state.world.blocking_read().is_empty());
        assert!(!root.join(format!("{vm_id}-controller.json")).exists());
        assert!(!root.join(format!("cloud-init-{vm_id}.img")).exists());

        // Delete of an unknown VM: NOT_FOUND with the vm_id as message.
        match delete_vm(state, &vm_id, false) {
            Err(RpcError::NotFound(id)) => assert_eq!(id, vm_id),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn port_forwards_allocate_persist_and_survive_a_stop_start_cycle() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('f');
        create_vm(state, spec(&vm_id, &root)).unwrap();

        let info = add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 22,
                protocol: pb::Protocol::Tcp as i32,
            },
        )
        .unwrap();
        assert_eq!(info.vm_port, 22);
        assert!(info.host_port >= ports::MIN_DYNAMIC_PORT);

        // Adding udp to the same vm_port keeps the host port.
        let info2 = add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 22,
                protocol: pb::Protocol::Udp as i32,
            },
        )
        .unwrap();
        assert_eq!(info2.host_port, info.host_port);

        // Persisted rows are readable through the increment 2 reader.
        let stored =
            ports::load_port_forwards(&state.host.settings.supervisor_database, &vm_id).unwrap();
        assert_eq!(
            stored,
            vec![ports::PortForward {
                vm_port: 22,
                host_port: info.host_port,
                tcp: true,
                udp: true,
            }]
        );

        // Removing one protocol keeps the row; removing the last drops it.
        remove_port_forward(state, &vm_id, info.host_port, pb::Protocol::Udp).unwrap();
        let stored =
            ports::load_port_forwards(&state.host.settings.supervisor_database, &vm_id).unwrap();
        assert!(stored[0].tcp && !stored[0].udp);
        remove_port_forward(state, &vm_id, info.host_port, pb::Protocol::Tcp).unwrap();
        assert!(
            ports::load_port_forwards(&state.host.settings.supervisor_database, &vm_id)
                .unwrap()
                .is_empty()
        );

        // A stop clears the in-memory mappings, a start reloads from the
        // store: re-add one and cycle.
        add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 8080,
                protocol: pb::Protocol::Tcp as i32,
            },
        )
        .unwrap();
        let entry = stop_vm(state, &vm_id).unwrap();
        assert!(entry.port_forwards.is_empty(), "stop drops the redirects");
        let (entry, _) = start_vm(state, &vm_id).unwrap();
        assert_eq!(entry.port_forwards.len(), 1);
        assert_eq!(entry.port_forwards[0].vm_port, 8080);

        // Unknown VM: NOT_FOUND.
        match add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: hash('9'),
                host_port: 0,
                vm_port: 22,
                protocol: pb::Protocol::Tcp as i32,
            },
        ) {
            Err(RpcError::NotFound(id)) => assert_eq!(id, hash('9')),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn delete_discards_an_untracked_on_disk_vm() {
        // The Python discard_failed_reattach port: a VM hidden at adoption
        // still has a config and possibly a live controller; DeleteVm stops
        // and removes it instead of NOT_FOUND.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH;
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        state.world.blocking_write().reserved_vm_indices.insert(3);
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "active");

        delete_vm(state, vm_id, false).unwrap();
        assert!(!root.join(format!("{vm_id}-controller.json")).exists());
        assert_eq!(
            harness
                .systemd
                .get_active_state(&controller_unit_name(vm_id)),
            "inactive"
        );
        assert!(
            !state.world.blocking_read().reserved_vm_indices.contains(&3),
            "the hidden VM's index claim is released"
        );
    }

    #[test]
    fn create_readopts_a_live_untracked_controller() {
        // Python _readopt_live_controller: a config on disk with an ACTIVE
        // unit and no tracked entry is re-adopted, never built over.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH;
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "active");

        // The retry arrives with a DIFFERENT spec: the VM is re-adopted
        // (tracked again) but the create conflicts.
        let request = spec(vm_id, &root);
        match create_vm(state, request) {
            Err(RpcError::AlreadyExists(_)) => {}
            other => panic!("expected AlreadyExists, got {other:?}"),
        }
        let world = state.world.blocking_read();
        let entry = world.entries.get(vm_id).expect("the VM was re-adopted");
        assert_eq!(entry.vm_index, 3);
        assert_ne!(entry.times.started_at_ns, 0);

        // And the matching spec (the reconstruction) is returned idempotently.
        let reconstructed = vm_spec_message(entry);
        drop(world);
        let (entry, running) = create_vm(state, reconstructed).unwrap();
        assert!(running);
        assert_eq!(entry.vm_index, 3);
    }

    /// A live controller for `vm_id` whose on-disk config claims `vm_index`:
    /// a duplicate of the 1.x line's reused indices, skipped at adoption.
    fn seed_live_duplicate(harness: &Harness, vm_id: &str, vm_index: i64) {
        let root = harness.state.host.settings.execution_root.clone();
        let fixture = std::fs::read_to_string(
            test_fixtures::fixtures_dir()
                .join(format!("{}-controller.json", test_fixtures::QEMU_HASH)),
        )
        .unwrap();
        let mut value: Value = serde_json::from_str(&fixture).unwrap();
        value["vm_id"] = vm_index.into();
        value["vm_hash"] = vm_id.into();
        std::fs::write(
            root.join(format!("{vm_id}-controller.json")),
            value.to_string(),
        )
        .unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "active");
    }

    #[test]
    fn create_rebuilds_a_live_duplicate_controller_on_a_fresh_vm_index() {
        // A live controller whose on-disk vm_index a tracked VM holds can
        // never be re-adopted. Its create stops it and rebuilds it on a
        // fresh index, leaving the holder's networking alone, instead of
        // failing on every retry for ever.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let holder = hash('b');
        let (held, _) = create_vm(state, spec(&holder, &root)).unwrap();
        assert_eq!(held.vm_index, 4);
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        let unit = controller_unit_name(&duplicate);

        let (entry, running) = create_vm(state, spec(&duplicate, &root)).unwrap();
        assert!(running);
        assert_eq!(entry.vm_index, 5, "a fresh index; the holder keeps 4");
        let actions = harness.systemd.actions();
        let stopped = actions
            .iter()
            .position(|action| *action == format!("stop {unit}"))
            .expect("the duplicate controller is stopped first");
        let started = actions
            .iter()
            .rposition(|action| *action == format!("start {unit}"))
            .expect("then started on its new config");
        assert!(stopped < started);
        let world = state.world.blocking_read();
        assert_eq!(world.entries[&holder].vm_index, 4);
        assert_eq!(world.entries[&duplicate].vm_index, 5);
        assert!(
            harness.taps.devices().contains("vmtap4"),
            "the holder's tap is untouched"
        );
        assert!(
            !harness
                .taps
                .actions()
                .iter()
                .any(|action| action == "delete vmtap4")
        );
    }

    #[test]
    fn rebuilding_a_queued_duplicate_releases_its_index_claim() {
        // The duplicate may sit in the reattach queue with its index
        // reserved (hidden at adoption, the holder adopted stopped on the
        // same index). The rebuild drops both: the holder's entry already
        // keeps the index out of the allocator.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let holder = hash('b');
        create_vm(state, spec(&holder, &root)).unwrap();
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        {
            let mut world = state.world.blocking_write();
            world.reserved_vm_indices.insert(4);
            world
                .failed_reattach
                .insert(duplicate.clone(), world::FailedReattach::new(4));
        }

        let (entry, _) = create_vm(state, spec(&duplicate, &root)).unwrap();
        assert_eq!(entry.vm_index, 5);
        let world = state.world.blocking_read();
        assert!(world.failed_reattach.is_empty(), "the queue entry is gone");
        assert!(
            !world.reserved_vm_indices.contains(&4),
            "the holder owns the index; nothing reserves it"
        );
        assert_eq!(world.entries[&holder].vm_index, 4);
    }

    #[test]
    fn a_live_duplicate_controller_is_kept_when_its_address_is_held() {
        // The overlap refusal comes before anything is stopped: the
        // duplicate keeps running as it was and the agent sees the holder.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let holder = hash('b');
        create_vm(state, spec(&holder, &root)).unwrap();
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        let unit = controller_unit_name(&duplicate);

        let mut request = spec(&duplicate, &root);
        request.network.as_mut().unwrap().requested_ipv6 = test_ipv6(&holder);
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => assert!(
                message.contains("overlaps") && message.contains(holder.as_str()),
                "got {message:?}"
            ),
            other => panic!("expected the overlap refusal, got {other:?}"),
        }
        assert!(
            !harness
                .systemd
                .actions()
                .iter()
                .any(|action| *action == format!("stop {unit}"))
        );
        assert_eq!(state.units.get_active_state(&unit), "active");
        assert!(!state.world.blocking_read().entries.contains_key(&duplicate));
    }

    #[test]
    fn a_live_duplicate_controller_is_kept_when_the_spec_is_refused() {
        // A spec refusal is deterministic across retries, so it must not
        // cost the duplicate its controller.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        create_vm(state, spec(&hash('b'), &root)).unwrap();
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        let unit = controller_unit_name(&duplicate);

        let mut request = spec(&duplicate, &root);
        request.disks.clear();
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert!(message.contains("no ROOTFS disk"), "got {message:?}")
            }
            other => panic!("expected the rootfs refusal, got {other:?}"),
        }
        assert!(
            !harness
                .systemd
                .actions()
                .iter()
                .any(|action| *action == format!("stop {unit}"))
        );
        assert_eq!(state.units.get_active_state(&unit), "active");
        assert!(!state.world.blocking_read().entries.contains_key(&duplicate));
    }

    #[test]
    fn a_hidden_holder_also_makes_a_live_duplicate_unadoptable() {
        // The holder of the contested index may itself be hidden (adopted,
        // then queued for retry): its qemu still owns the tap, so the
        // duplicate is rebuilt on a fresh index, never re-adopted onto it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let hidden = hash('b');
        {
            let mut world = state.world.blocking_write();
            world.reserved_vm_indices.insert(4);
            world
                .failed_reattach
                .insert(hidden.clone(), world::FailedReattach::new(4));
        }
        let (ipv4, ipv6) =
            world::derive_tap_assignment(&state.host.settings, 4, "fc00:1:2:3::40/124").unwrap();
        harness
            .taps
            .create_tap(&TapAssignment::new(4, ipv4, ipv6))
            .unwrap();
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        let unit = controller_unit_name(&duplicate);
        let before = harness.taps.actions().len();

        let (entry, _) = create_vm(state, spec(&duplicate, &root)).unwrap();
        assert_eq!(
            entry.vm_index, 5,
            "a fresh index; the hidden holder keeps 4"
        );
        assert!(
            harness
                .systemd
                .actions()
                .iter()
                .any(|action| *action == format!("stop {unit}")),
            "the duplicate is stopped and rebuilt, not re-adopted"
        );
        let actions = harness.taps.actions();
        assert!(
            !actions[before..]
                .iter()
                .any(|action| action.contains("vmtap4")),
            "the hidden holder's tap is untouched: {actions:?}"
        );
        let world = state.world.blocking_read();
        assert!(
            world.failed_reattach.contains_key(&hidden),
            "the holder stays queued"
        );
        assert!(world.reserved_vm_indices.contains(&4));
    }

    #[test]
    fn create_refuses_a_transitional_controller_state() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH;
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "activating");

        match create_vm(state, spec(vm_id, &root)) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("refusing to create VM"));
                assert!(message.contains("ActiveState: activating"));
            }
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    // ── Review-fix regression tests (increment 3 batch) ──────────────────

    #[test]
    fn concurrent_port_forward_adds_allocate_distinct_host_ports() {
        // B1: with per-VM locks only, two concurrent AddPortForwards for
        // DIFFERENT VMs could both allocate the same host_port (the bind
        // probe is transient); the net_lock serializes allocation through
        // persistence, so the ports must always be distinct.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_a = hash('2');
        let vm_b = hash('3');
        create_vm(state, spec(&vm_a, &root)).unwrap();
        create_vm(state, spec(&vm_b, &root)).unwrap();

        let barrier = std::sync::Barrier::new(2);
        let (port_a, port_b) = std::thread::scope(|scope| {
            let handle_a = scope.spawn(|| {
                barrier.wait();
                add_port_forward(
                    state,
                    &pb::AddPortForwardRequest {
                        vm_id: vm_a.clone(),
                        host_port: 0,
                        vm_port: 22,
                        protocol: pb::Protocol::Tcp as i32,
                    },
                )
                .unwrap()
                .host_port
            });
            let handle_b = scope.spawn(|| {
                barrier.wait();
                add_port_forward(
                    state,
                    &pb::AddPortForwardRequest {
                        vm_id: vm_b.clone(),
                        host_port: 0,
                        vm_port: 22,
                        protocol: pb::Protocol::Tcp as i32,
                    },
                )
                .unwrap()
                .host_port
            });
            (handle_a.join().unwrap(), handle_b.join().unwrap())
        });
        assert_ne!(port_a, port_b, "concurrent allocations must never collide");
    }

    #[test]
    fn a_panicking_boot_takes_the_cleanup_path() {
        // B4: a panic inside the boot closure must clean up like an error
        // (no leaked entry) and report INTERNAL, not unwind past cleanup.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        harness.taps.panic_on_create();
        match create_vm(state, spec(&hash('4'), &root)) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("panicked"), "got: {message}");
                assert!(message.contains("injected tap creation panic"));
            }
            other => panic!("expected Internal, got {other:?}"),
        }
        assert!(state.world.blocking_read().is_empty(), "the entry leaked");
        assert!(harness.taps.devices().is_empty());
    }

    #[test]
    fn create_program_vm_panic_wire_text_is_unchanged() {
        // Pins that routing create_program_vm's panic path through
        // LifecycleError::Panic + From<LifecycleError> for RpcError (instead
        // of the old inline `RpcError::Internal(format!("CreateVm panicked:
        // {}", ...))`) renders byte-identical wire text.
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom");
        let message = panic_message(&*payload);
        let error = RpcError::from(LifecycleError::Panic(message.clone()));
        match error {
            RpcError::Internal(text) => {
                assert_eq!(text, format!("CreateVm panicked: {message}"));
            }
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[test]
    fn a_hostile_memory_request_saturates_instead_of_overflowing() {
        // B5: committed + required must saturate; with one VM committed,
        // a u64::MAX request overflowed the sum before the fix.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        create_vm(state, spec(&hash('5'), &root)).unwrap();
        let mut request = spec(&hash('6'), &root);
        request.memory_mib = u64::MAX;
        match create_vm(state, request) {
            Err(RpcError::InsufficientResources(_)) => {}
            other => panic!("expected InsufficientResources, got {other:?}"),
        }
    }

    #[test]
    fn rootfs_disk_validation_matches_the_python_messages() {
        // C1: missing rootfs and duplicate rootfs are InvalidBackendError
        // (INVALID_ARGUMENT + INVALID_BACKEND trailer) with types.py's
        // exact messages, before any side effect.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();

        let mut request = spec(&hash('7'), &root);
        request.disks.clear();
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(message, "CreateVmSpec has no ROOTFS disk");
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        let mut request = spec(&hash('7'), &root);
        let duplicate = request.disks[0].clone();
        request.disks.push(duplicate);
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(
                    message,
                    "CreateVmSpec has 2 ROOTFS disks, expected at most one"
                );
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        // No side effects: nothing registered, no tap, no artifacts.
        assert!(state.world.blocking_read().is_empty());
        assert!(harness.taps.devices().is_empty());
        assert!(!root.join(format!("{}-controller.json", hash('7'))).exists());
    }

    #[test]
    fn vms_enumerate_in_creation_order_not_hash_order() {
        // C4: Python iterates executions in insertion order; create 'b'
        // then 'a' and the enumeration must stay [b, a] where a BTreeMap
        // walk would flip it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        create_vm(state, spec(&hash('b'), &root)).unwrap();
        create_vm(state, spec(&hash('a'), &root)).unwrap();
        let order: Vec<String> = state
            .world
            .blocking_read()
            .ordered_entries()
            .iter()
            .map(|entry| entry.vm_hash.clone())
            .collect();
        assert_eq!(order, vec![hash('b'), hash('a')]);
    }

    #[test]
    fn wire_paths_normalize_like_pathlib() {
        // C6: str(PurePosixPath(...)) semantics with "." -> "" on the wire.
        for (input, expected) in [
            ("/a//b/./c/", "/a/b/c"),
            ("a/./b//", "a/b"),
            ("/a/../b", "/a/../b"),
            ("//a//b", "//a/b"),
            ("///a", "/a"),
            ("/", "/"),
            ("//", "//"),
            ("", ""),
            (".", ""),
            ("./a", "a"),
            ("/tmp/rootfs.qcow2", "/tmp/rootfs.qcow2"),
        ] {
            assert_eq!(normalize_wire_path(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn messy_disk_paths_normalize_in_the_config_and_the_idempotency_check() {
        // C6: Python passes proto paths through pathlib.Path, so
        // "/a//b/./c/" spellings normalize in the written controller
        // config and compare equal on a create retry.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let clean = root.join("rootfs.qcow2").to_string_lossy().into_owned();

        let mut request = spec(&vm_id, &root);
        request.disks[0].path = format!("{}//./rootfs.qcow2", root.display());
        let (entry, _) = create_vm(state, request).unwrap();
        assert_eq!(entry.config.image_path, clean, "config path normalized");
        let written =
            std::fs::read_to_string(root.join(format!("{vm_id}-controller.json"))).unwrap();
        assert!(written.contains(&format!("\"image_path\": \"{clean}\"")));
        assert!(!written.contains("//./"));

        // A retry with a DIFFERENT messy spelling of the same path is the
        // same spec: idempotent, not AlreadyExists.
        let mut retry = spec(&vm_id, &root);
        retry.disks[0].path = format!("{}/./rootfs.qcow2/", root.display());
        let (again, running) = create_vm(state, retry).unwrap();
        assert!(running);
        assert_eq!(again.vm_index, entry.vm_index);
    }

    #[test]
    fn stop_tolerates_a_failing_tap_delete_like_python() {
        // C9: Python's TapInterface.delete swallows deletion failures with
        // a warning; StopVm (and the delete that follows) must succeed.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('8');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        harness.taps.fail_delete(|| TapError::Command {
            argv: "link del vmtap4".to_string(),
            stderr: "Device or resource busy".to_string(),
        });
        let entry = stop_vm(state, &vm_id).unwrap();
        assert_ne!(entry.times.stopped_at_ns, 0);
        // The fake still holds the device (delete failed), like a stuck tap.
        assert!(harness.taps.interface_exists("vmtap4"));
        // The follow-up delete also succeeds (stop is already done).
        delete_vm(state, &vm_id, false).unwrap();
        assert!(state.world.blocking_read().is_empty());
    }

    /// A systemd whose stop and restart pause where the real one leaves a job
    /// in flight, running a probe from inside that pause. The read paths take
    /// no per-VM lock, so a concurrent ListVms lands in exactly that window.
    struct MidJobProbe {
        inner: Arc<FakeSystemd>,
        probe: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    }

    impl MidJobProbe {
        fn new(inner: Arc<FakeSystemd>) -> Self {
            Self {
                inner,
                probe: std::sync::OnceLock::new(),
            }
        }

        fn on_mid_job(&self, probe: impl Fn() + Send + Sync + 'static) {
            let _ = self.probe.set(Box::new(probe));
        }

        fn run_probe(&self) {
            if let Some(probe) = self.probe.get() {
                probe();
            }
        }
    }

    impl crate::units::UnitStateSource for MidJobProbe {
        crate::units::delegate_unit_state_source!(
            inner: unit_states,
            controller_units,
            get_active_state,
            start,
            enable,
            disable,
            is_enabled,
        );

        fn stop(&self, unit: &str) -> Result<(), UnitsError> {
            // StopUnit only queues the job; the unit then sits in
            // `deactivating` for the whole of the guest's ACPI powerdown.
            self.inner.set_state(unit, "deactivating");
            self.run_probe();
            self.inner.stop(unit)
        }
        fn restart(&self, unit: &str) -> Result<(), UnitsError> {
            // A restart takes the unit down before bringing it back, so the
            // gap reads `inactive` with no stop stamped anywhere.
            self.inner.set_state(unit, "inactive");
            self.run_probe();
            self.inner.restart(unit)
        }
    }

    /// What a status read sees, and announces, from inside the pause.
    struct MidJobObservation {
        harness: Harness,
        state: Arc<DaemonState>,
        vm_id: String,
        seen: Arc<std::sync::Mutex<Vec<pb::VmStatus>>>,
        events: tokio::sync::mpsc::UnboundedReceiver<pb::VmEvent>,
    }

    /// A created, running VM whose systemd pauses mid-job, with the probe
    /// wired to do what ListVms does there: read the status and observe it.
    fn mid_job_observation() -> MidJobObservation {
        let harness = harness();
        let probing = Arc::new(MidJobProbe::new(harness.systemd.clone()));
        let mut state = crate::service::DaemonState::hermetic(
            harness.state.host.clone(),
            world::WorldView::default(),
            probing.clone(),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state.taps = harness.taps.clone();
        state.dhcp = harness.dhcp.clone();
        let state = Arc::new(state);

        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(&state, spec(&vm_id, &root)).unwrap();

        let events = state.events.subscribe();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let state = state.clone();
            let seen = seen.clone();
            let vm_id = vm_id.clone();
            probing.on_mid_job(move || {
                let entry = entry_snapshot(&state, &vm_id).expect("still tracked");
                let status = status_snapshot(&state, &entry);
                state.events.observe(&vm_id, status);
                seen.lock().unwrap().push(status);
            });
        }
        MidJobObservation {
            harness,
            state,
            vm_id,
            seen,
            events,
        }
    }

    impl MidJobObservation {
        fn seen(&self) -> Vec<pb::VmStatus> {
            self.seen.lock().unwrap().clone()
        }

        /// Every status the hub announced since the subscription.
        fn announced(&mut self) -> Vec<pb::VmStatus> {
            let mut statuses = Vec::new();
            while let Ok(event) = self.events.try_recv() {
                statuses.push(pb::VmStatus::try_from(event.new_status).unwrap());
            }
            statuses
        }
    }

    #[test]
    fn a_poll_during_a_stop_sees_stopping_not_a_death() {
        // The stop must be recorded before it is issued, or a poll in the
        // shutdown window reads the settling unit as a guest that died.
        let mut probe = mid_job_observation();
        stop_vm(&probe.state, &probe.vm_id).unwrap();

        assert_eq!(probe.seen(), vec![pb::VmStatus::Stopping]);
        let announced = probe.announced();
        assert!(
            !announced.contains(&pb::VmStatus::Failed),
            "a stop in progress is not a death: {announced:?}"
        );
        assert_eq!(
            announced,
            vec![pb::VmStatus::Stopped],
            "the stop's own event"
        );
    }

    #[test]
    fn a_poll_during_a_reboot_sees_booting_not_a_death() {
        // A restart drops the unit out of active and back in, stamping
        // neither a stop nor a fresh start: without the marker, a poll in
        // the gap reports FAILED and the agent rebuilds a healthy VM.
        let mut probe = mid_job_observation();
        let (entry, running) = reboot_vm(&probe.state, &probe.vm_id).unwrap();
        assert!(running);
        assert!(
            !entry.restarting,
            "the marker is cleared once the unit is up"
        );

        assert_eq!(probe.seen(), vec![pb::VmStatus::Booting]);
        let announced = probe.announced();
        assert!(
            !announced.contains(&pb::VmStatus::Failed),
            "a reboot in progress is not a death: {announced:?}"
        );
    }

    #[test]
    fn a_poll_during_a_start_sees_booting_not_a_death() {
        // The start clears the stop stamps at its first step and leaves the
        // unit down until the readiness wait: the dead-unit arm's exact
        // shape, so without the marker a poll in there announces a death.
        let mut probe = mid_job_observation();
        stop_vm(&probe.state, &probe.vm_id).unwrap();
        probe.seen.lock().unwrap().clear();
        let _ = probe.announced();

        let (entry, running) = start_vm(&probe.state, &probe.vm_id).unwrap();
        assert!(running);
        assert!(
            !entry.restarting,
            "the marker is cleared once the unit is up"
        );

        assert_eq!(
            probe.seen(),
            vec![pb::VmStatus::Booting],
            "a start in progress is a VM booting"
        );
        let announced = probe.announced();
        assert!(
            !announced.contains(&pb::VmStatus::Failed),
            "a start in progress is not a death: {announced:?}"
        );
    }

    #[test]
    fn a_start_that_fails_before_the_unit_still_reports_failed() {
        // The marker is the window, not the VM: a start that fails before
        // RestartUnit would otherwise report BOOTING for ever.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        stop_vm(state, &vm_id).unwrap();
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        start_vm(state, &vm_id).expect_err("the tap cannot be recreated");

        let entry = entry_snapshot(state, &vm_id).unwrap();
        assert!(
            !entry.restarting,
            "a failed start must not leave the VM exempt from the dead-unit arm"
        );
        assert_eq!(status_snapshot(state, &entry), pb::VmStatus::Failed);
    }

    #[test]
    fn a_unit_that_fails_after_a_reboot_still_reports_failed() {
        // Once the reboot is done the dead-unit arm has to bite again, or a
        // guest dying shortly after one would be held live for ever.
        let probe = mid_job_observation();
        reboot_vm(&probe.state, &probe.vm_id).unwrap();
        let unit = controller_unit_name(&probe.vm_id);
        probe.harness.systemd.set_state(&unit, "failed");

        let entry = entry_snapshot(&probe.state, &probe.vm_id).unwrap();
        assert!(!entry.restarting);
        assert_eq!(status_snapshot(&probe.state, &entry), pb::VmStatus::Failed);
    }

    /// One of the two steps `stop_and_disable` takes.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StopStep {
        Stop,
        Disable,
    }

    /// A systemd that refuses one of the two steps `stop_and_disable` takes
    /// and handles the other like the bus does: a refused stop leaves the
    /// unit active, an accepted one leaves it `deactivating`.
    struct RefusingSystemd {
        inner: Arc<FakeSystemd>,
        refuse: StopStep,
    }

    impl crate::units::UnitStateSource for RefusingSystemd {
        crate::units::delegate_unit_state_source!(
            inner: unit_states,
            controller_units,
            get_active_state,
            start,
            restart,
            enable,
            is_enabled,
        );

        fn stop(&self, unit: &str) -> Result<(), UnitsError> {
            if self.refuse == StopStep::Stop {
                return Err(UnitsError::Unreachable);
            }
            // Accepted, not finished: the unit sits in `deactivating` until
            // the guest is done shutting down.
            self.inner.set_state(unit, "deactivating");
            Ok(())
        }

        fn disable(&self, unit: &str) -> Result<(), UnitsError> {
            if self.refuse == StopStep::Disable {
                return Err(UnitsError::Unreachable);
            }
            self.inner.disable(unit)
        }
    }

    /// A daemon on the harness's world, talking to a systemd that refuses
    /// one step of the stop.
    fn refusing_state(harness: &Harness, refuse: StopStep) -> Arc<DaemonState> {
        let mut state = crate::service::DaemonState::hermetic(
            harness.state.host.clone(),
            world::WorldView::default(),
            Arc::new(RefusingSystemd {
                inner: harness.systemd.clone(),
                refuse,
            }),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state.taps = harness.taps.clone();
        state.dhcp = harness.dhcp.clone();
        Arc::new(state)
    }

    #[test]
    fn a_disable_that_fails_after_a_queued_stop_keeps_the_stop_recorded() {
        // The stop job is already accepted when the disable fails, so
        // restoring the pre-stop stamp would leave the queued job to settle
        // the unit under a VM with no stop recorded, and the hub would
        // announce a death for a guest the operator deliberately stopped.
        let harness = harness();
        let state = refusing_state(&harness, StopStep::Disable);
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(&state, spec(&vm_id, &root)).unwrap();

        stop_vm(&state, &vm_id).expect_err("the disable is refused");

        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.get_active_state(&unit),
            "deactivating",
            "the stop was taken, not finished"
        );
        let entry = entry_snapshot(&state, &vm_id).unwrap();
        assert_ne!(
            entry.times.stopping_at_ns, 0,
            "the stop that was issued stays recorded"
        );
        assert_eq!(status_snapshot(&state, &entry), pb::VmStatus::Stopping);

        // And once the queued job settles the unit, where a restored stamp
        // would have turned into a death.
        harness.systemd.set_state(&unit, "inactive");
        let entry = entry_snapshot(&state, &vm_id).unwrap();
        assert_eq!(status_snapshot(&state, &entry), pb::VmStatus::Stopping);
    }

    #[test]
    fn a_stop_that_fails_with_the_unit_up_puts_the_stamp_back() {
        // A refused stop leaves the unit running, and keeping the stamp
        // there would park a live VM in STOPPING for ever.
        let harness = harness();
        let state = refusing_state(&harness, StopStep::Stop);
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(&state, spec(&vm_id, &root)).unwrap();

        stop_vm(&state, &vm_id).expect_err("the stop is refused");

        let entry = entry_snapshot(&state, &vm_id).unwrap();
        assert_eq!(entry.times.stopping_at_ns, 0, "nothing was stopped");
        assert_eq!(status_snapshot(&state, &entry), pb::VmStatus::Running);
    }

    #[test]
    fn reboot_of_a_stopped_vm_keeps_the_stop_stamps_and_empty_forwards() {
        // C14: Python's reboot_vm restarts the unit and stamps started_at
        // but never clears stopped_at/stopping_at nor reloads
        // mapped_ports, so a rebooted stopped VM still reports STOPPED
        // with no forwards (a shared wart).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 22,
                protocol: pb::Protocol::Tcp as i32,
            },
        )
        .unwrap();
        stop_vm(state, &vm_id).unwrap();

        let (entry, running) = reboot_vm(state, &vm_id).unwrap();
        assert!(running, "the unit itself was restarted");
        assert_ne!(entry.times.stopped_at_ns, 0, "stopped_at survives");
        assert_ne!(entry.times.stopping_at_ns, 0, "stopping_at survives");
        assert_ne!(entry.times.started_at_ns, 0);
        assert!(
            entry.port_forwards.is_empty(),
            "mapped_ports are not reloaded on this path"
        );
        // _status_of checks stopped_at first: still STOPPED on the wire.
        let info = crate::service::vm_info_message(
            state,
            &entry,
            running,
            entry_liveness(state, &entry),
            now_ns(),
        );
        assert_eq!(info.status, pb::VmStatus::Stopped as i32);
        // The tap was NOT recreated (restart-without-network, both daemons).
        assert!(!harness.taps.interface_exists("vmtap4"));
    }

    #[test]
    fn recreate_network_rebuilds_running_vms_and_skips_stopped_ones() {
        // E1: chains of running VMs are rebuilt, stopped VMs are skipped,
        // and the summary carries the Python dict's shape.
        let harness = harness_with_ruleset(typical_ruleset());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let running_vm = hash('a');
        let stopped_vm = hash('b');
        create_vm(state, spec(&running_vm, &root)).unwrap();
        create_vm(state, spec(&stopped_vm, &root)).unwrap();
        stop_vm(state, &stopped_vm).unwrap();
        // Only the batches recreate_network itself emits matter below.
        harness
            .nft
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();

        let summary = recreate_network(state).unwrap();
        assert_eq!(summary["success"], serde_json::json!(true));
        assert_eq!(
            summary["recreated_vms"],
            serde_json::json!([running_vm.clone()])
        );
        assert_eq!(summary["recreated_count"], serde_json::json!(1));
        assert_eq!(summary["failed_count"], serde_json::json!(0));
        assert_eq!(summary["failed_vms"], serde_json::json!([]));
        // The typical fixture carries the supervisor chains and VM 3's; all
        // of them were flushed.
        let removed: Vec<&str> = summary["removed_chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert!(removed.contains(&"aleph-supervisor-nat"));
        assert!(removed.contains(&"aleph-vm-nat-3"));
        assert_eq!(
            summary["removed_chains_count"],
            serde_json::json!(removed.len())
        );

        // The rebuild emitted the running VM's chains (vm_index 4) and not
        // the stopped one's (vm_index 5).
        let batches = harness
            .nft
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let text = serde_json::to_string(&batches).unwrap();
        assert!(text.contains("aleph-vm-nat-4"));
        assert!(!text.contains("aleph-vm-nat-5"));
    }

    #[test]
    fn recreate_network_excludes_failed_removals_from_removed_chains() {
        // Python remove_all_aleph_chains: a chain whose removal errors goes
        // to failed_chains (a WARN) and must NOT be counted as removed.
        let harness = harness_with_ruleset(typical_ruleset());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        create_vm(state, spec(&hash('a'), &root)).unwrap();
        harness
            .nft
            .fail_batches_containing("aleph-vm-nat-3", || nft::NftError::ApplyFailed {
                status: std::os::unix::process::ExitStatusExt::from_raw(1 << 8),
                stderr: "aleph-vm-nat-3: rule busy".to_string(),
            });

        let summary = recreate_network(state).unwrap();
        let removed: Vec<&str> = summary["removed_chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert!(
            !removed.contains(&"aleph-vm-nat-3"),
            "a failed removal must not be reported as removed: {removed:?}"
        );
        assert!(removed.contains(&"aleph-supervisor-nat"));
        assert_eq!(
            summary["removed_chains_count"],
            serde_json::json!(removed.len())
        );
        // Like Python, failed REMOVALS do not flip the success flag (only
        // failed per-VM rebuilds do).
        assert_eq!(summary["success"], serde_json::json!(true));
    }

    #[test]
    fn recreate_network_reapplies_persisted_redirects_of_running_vms() {
        // E1: step 5 reloads the store and re-emits the DNAT entities.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('f');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        let info = add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 8080,
                protocol: pb::Protocol::Tcp as i32,
            },
        )
        .unwrap();

        let summary = recreate_network(state).unwrap();
        assert_eq!(summary["recreated_vms"], serde_json::json!([vm_id.clone()]));
        let batches = harness
            .nft
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let text = serde_json::to_string(batches.last().unwrap()).unwrap();
        assert!(
            text.contains(&info.host_port.to_string()),
            "the persisted redirect was re-emitted: {text}"
        );
        // The in-memory mapping survived the reload.
        let entry = entry_snapshot(state, &vm_id).unwrap();
        assert_eq!(entry.port_forwards.len(), 1);
        assert_eq!(entry.port_forwards[0].host_port, info.host_port);
    }

    #[test]
    fn start_creates_the_tap_and_chains_before_starting_the_unit() {
        // E2: the shared event log interleaves the fakes; a unit started
        // before its tap exists must fail this ordering assertion.
        let harness = harness();
        let log = crate::test_fixtures::EventLog::new();
        harness.systemd.set_event_log(log.clone());
        harness.taps.set_event_log(log.clone());
        harness.nft.set_event_log(log.clone());

        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('1');
        create_vm(state, spec(&vm_id, &root)).unwrap();

        // The create itself must order tap -> nft -> unit start.
        let events = log.events();
        let tap_created = log.position("tap: create vmtap4");
        let unit_started = log.position("systemd: start ");
        let first_batch = log.position("nft: batch ");
        assert!(
            tap_created < first_batch && first_batch < unit_started,
            "create ordering broken: {events:?}"
        );

        // Stop, then start: the tap and chains must again precede the
        // unit restart.
        stop_vm(state, &vm_id).unwrap();
        let before = log.events().len();
        start_vm(state, &vm_id).unwrap();
        let events: Vec<String> = log.events().split_off(before);
        let tap_created = events
            .iter()
            .position(|event| event.starts_with("tap: create vmtap4"))
            .expect("start must recreate the tap");
        let restarted = events
            .iter()
            .position(|event| event.starts_with("systemd: restart "))
            .expect("start must restart the unit");
        let nft_batch = events
            .iter()
            .position(|event| event.starts_with("nft: batch "))
            .expect("start must reapply the chains");
        assert!(
            tap_created < nft_batch && nft_batch < restarted,
            "start ordering broken: {events:?}"
        );
    }

    #[test]
    fn a_boot_reconcile_failure_hides_the_vm() {
        // E5: reconcile_boot's failure branch parks the VM like a failed
        // Python reattach: removed from the world, its vm_index reserved.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('5');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        // Reshape the entry as an adopted-running one whose tap vanished.
        with_entry_mut(state, &vm_id, |entry| {
            entry.adopted_running = true;
        });
        let tap = TapAssignment::new(
            4,
            state.world.blocking_read().entries[&vm_id]
                .ipv4
                .clone()
                .unwrap(),
            state.world.blocking_read().entries[&vm_id]
                .ipv6
                .clone()
                .unwrap(),
        );
        harness.taps.delete_tap(&tap).unwrap();
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        reconcile_boot(state);
        let world = state.world.blocking_read();
        assert!(
            !world.entries.contains_key(&vm_id),
            "the failed VM is hidden"
        );
        assert!(
            world.reserved_vm_indices.contains(&4),
            "its vm_index claim is kept out of the allocator"
        );
    }

    #[test]
    fn boot_reconcile_puts_the_addresses_on_a_tap_qemu_created() {
        // Host reboot: the controller unit started on its own and QEMU
        // created the tap without a host address. Adoption must add it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);
        let creates_before = harness.taps.actions().len();

        reconcile_boot(state);

        let actions = harness.taps.actions();
        let tap = TapAssignment::new(
            entry.vm_index,
            entry.ipv4.clone().unwrap(),
            entry.ipv6.clone().unwrap(),
        );
        assert_eq!(
            actions[creates_before..],
            [format!(
                "ensure {} {} {}",
                tap.device_name,
                tap.host_ipv4_cidr(),
                tap.host_ipv6_cidr()
            )]
        );
        assert!(
            harness.dhcp.started().is_empty(),
            "a plain VM gets no DHCP server"
        );
        assert!(state.world.blocking_read().entries.contains_key(&vm_id));
    }

    #[test]
    fn boot_reconcile_restarts_the_dhcp_server_of_an_snp_vm() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('b');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let (entry, _) =
            create_vm(state, snp_spec(&vm_id, &root, &firmware.to_string_lossy())).unwrap();
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);
        assert_eq!(harness.dhcp.started().len(), 1, "the create started one");

        reconcile_boot(state);

        // The DHCP unit is not active in the fake systemd, as after a reboot.
        assert_eq!(
            harness.dhcp.stopped(),
            [vm_id.as_str()],
            "stale lease dropped"
        );
        let started = harness.dhcp.started();
        assert_eq!(started.len(), 2, "adoption starts it again");
        assert_eq!(started[1].vm_hash, vm_id);
        assert_eq!(started[1].device_name, format!("vmtap{}", entry.vm_index));
        assert_eq!(started[1].guest_ipv6, entry.ipv6.as_ref().unwrap().address);
        assert!(harness.dhcp.is_running(&vm_id));
    }

    #[test]
    fn boot_reconcile_leaves_an_active_dhcp_unit_alone() {
        // Plain daemon restart: the transient DHCP unit survived.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('f');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        create_vm(state, snp_spec(&vm_id, &root, &firmware.to_string_lossy())).unwrap();
        harness
            .systemd
            .set_state(&dhcp::dhcp_unit_name(&vm_id), "active");
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);

        reconcile_boot(state);

        assert_eq!(
            harness.dhcp.started().len(),
            1,
            "only the create started it"
        );
        assert!(harness.dhcp.stopped().is_empty());
        assert!(state.world.blocking_read().entries.contains_key(&vm_id));
    }

    #[test]
    fn boot_reconcile_restarts_ndppd_for_a_bare_tap() {
        // Host reboot: ndppd started before QEMU created the tap.
        let mut harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('9');
        let (entry, _) = create_vm(&harness.state, spec(&vm_id, &root)).unwrap();
        let edge = Arc::new(crate::ndppd::FakeNdppd::default());
        Arc::get_mut(&mut harness.state).unwrap().ndp = Some(Arc::new(
            crate::ndppd::NdpProxy::new("eth0".into(), edge.clone()),
        ));
        let state = &harness.state;
        let device = format!("vmtap{}", entry.vm_index);
        harness.taps.add_bare_device(&device);
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _guard = runtime.enter();

        reconcile_boot(state);

        let written = edge.written();
        assert_eq!(written.len(), 1, "the config is rewritten");
        assert!(written[0].contains(&device), "{written:?}");
        runtime.block_on(tokio::time::sleep(std::time::Duration::from_millis(1500)));
        assert_eq!(edge.restart_count(), 1);
    }

    #[test]
    fn boot_reconcile_only_primes_ndppd_for_an_addressed_tap() {
        // Plain daemon restart: the tap kept its addresses, ndppd is current.
        let mut harness = harness();
        let root = harness.state.host.settings.execution_root.clone();
        let vm_id = hash('8');
        create_vm(&harness.state, spec(&vm_id, &root)).unwrap();
        let edge = Arc::new(crate::ndppd::FakeNdppd::default());
        Arc::get_mut(&mut harness.state).unwrap().ndp = Some(Arc::new(
            crate::ndppd::NdpProxy::new("eth0".into(), edge.clone()),
        ));
        let state = &harness.state;
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);

        reconcile_boot(state);

        assert!(edge.written().is_empty());
        assert!(state.world.blocking_read().entries.contains_key(&vm_id));
    }

    #[test]
    fn boot_reconcile_still_creates_a_missing_tap() {
        // Adoption ran before QEMU opened the tap: the existing path.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('c');
        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);
        let tap = TapAssignment::new(
            entry.vm_index,
            entry.ipv4.clone().unwrap(),
            entry.ipv6.clone().unwrap(),
        );
        harness.taps.delete_tap(&tap).unwrap();

        reconcile_boot(state);

        let actions = harness.taps.actions();
        assert_eq!(
            actions.last().unwrap(),
            &format!(
                "create {} {} {}",
                tap.device_name,
                tap.host_ipv4_cidr(),
                tap.host_ipv6_cidr()
            )
        );
        assert!(!actions.iter().any(|action| action.starts_with("ensure")));
    }

    #[test]
    fn boot_reconcile_keeps_the_vm_when_ensure_fails() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('d');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        with_entry_mut(state, &vm_id, |entry| entry.adopted_running = true);
        harness.taps.fail_ensure(|| TapError::Command {
            argv: "addr replace".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        reconcile_boot(state);

        // The production backend never returns Err for an address failure;
        // the reconcile tolerates one from a backend that does, logging it.
        assert!(
            state.world.blocking_read().entries.contains_key(&vm_id),
            "the VM is not hidden"
        );
        let index = state.world.blocking_read().entries[&vm_id].vm_index;
        assert!(
            harness
                .taps
                .actions()
                .contains(&format!("ensure-failed vmtap{index}")),
            "the failing ensure ran"
        );
    }

    #[test]
    fn recreate_redirects_replay_the_python_both_protocols_batch() {
        // C3: the udp-then-tcp protocol order of
        // SUPPORTED_PROTOCOL_FOR_REDIRECT, pinned byte-for-byte against
        // the batch VmExecution.recreate_port_redirect_rules emits for a
        // both-protocols mapping (fixture scenario captured from the real
        // Python code).
        let fixture: Value = serde_json::from_str(
            &std::fs::read_to_string(test_fixtures::fixtures_dir().join("nftables.json")).unwrap(),
        )
        .unwrap();
        let scenario = &fixture["scenarios"]["recreate-redirects-both-protocols"];
        let expected = scenario["batches"].as_array().unwrap().clone();

        let harness = harness_with_ruleset(typical_ruleset());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        // vm_index 3 == the fixture's VM: give this entry the fixture's
        // index by pre-claiming nothing and creating at START_ID_INDEX=4,
        // then overriding the snapshot the recreate reads.
        let vm_id = hash('9');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        with_entry_mut(state, &vm_id, |entry| {
            entry.vm_index = 3;
            entry.ipv4 = None; // rederive 172.16.3.2 from vm_index 3
            entry.ipv6 = None;
            entry.port_forwards = vec![ports::PortForward {
                vm_port: 8080,
                host_port: 24610,
                tcp: true,
                udp: true,
            }];
        });
        {
            // Only the recreate batch matters for the comparison.
            harness
                .nft
                .batches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        recreate_port_redirect_rules(state, &vm_id).unwrap();
        let batches = harness
            .nft
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let batches: Vec<Value> = batches.into_iter().map(Value::Array).collect();
        assert_eq!(
            batches, expected,
            "the recreate batch must match the Python capture exactly \
             (protocol order included)"
        );
    }

    // ── Ephemeral Firecracker programs (increment 4) ─────────────────────

    fn fc_spec(vm_id: &str, root: &Path, internet: bool) -> pb::VmSpec {
        pb::VmSpec {
            vm_id: vm_id.to_string(),
            backend: pb::Backend::Firecracker as i32,
            kernel_path: root.join("vmlinux.bin").to_string_lossy().into_owned(),
            initrd_path: String::new(),
            disks: vec![
                pb::DiskConfig {
                    path: root.join("rootfs.squashfs").to_string_lossy().into_owned(),
                    readonly: true,
                    format: pb::disk_config::Format::Squashfs as i32,
                    role: pb::disk_config::DiskRole::Rootfs as i32,
                },
                pb::DiskConfig {
                    path: root.join("data.img").to_string_lossy().into_owned(),
                    readonly: false,
                    format: pb::disk_config::Format::Raw as i32,
                    role: pb::disk_config::DiskRole::Extra as i32,
                },
            ],
            vcpus: 1,
            memory_mib: 128,
            tee: None,
            network: Some(pb::NetworkConfig {
                internet_access: internet,
                requested_ipv6: if internet {
                    test_ipv6(vm_id)
                } else {
                    String::new()
                },
                ipv6_prefix_len: if internet { 124 } else { 0 },
            }),
            gpus: Vec::new(),
            numa_node: None,
            persistent: false,
            ssh_authorized_keys: Vec::new(),
            hostname: String::new(),
            guest_channel: Some(pb::GuestChannel {
                ready_port: 52,
                ready_timeout_secs: 7,
            }),
        }
    }

    #[test]
    fn create_boots_an_ephemeral_program_end_to_end() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let request = fc_spec(&vm_id, &root, true);

        let (entry, running) = create_vm(state, request.clone()).unwrap();
        assert!(running);
        assert!(entry.is_program);
        assert_eq!(entry.vm_index, 4, "the first vm_index is START_ID_INDEX");
        assert_ne!(entry.times.starting_at_ns, 0);
        assert_ne!(entry.times.started_at_ns, 0);
        let program = entry.program.as_ref().expect("the program booted");
        assert_eq!(program.vsock_path, "/tmp/fake-vsock-4");
        assert_eq!(
            program.ready_payload,
            crate::firecracker::FAKE_READY_PAYLOAD
        );

        // The addressing: IPv4 from vm_index 4, IPv6 as the agent asked.
        assert_eq!(entry.ipv4.as_ref().unwrap().address, "172.16.4.2");
        assert_eq!(
            entry.ipv6,
            Some(world::ipv6_from_cidr(&test_ipv6(&vm_id)).unwrap())
        );
        assert!(harness.taps.interface_exists("vmtap4"));

        // The launcher got the resolved boot request.
        let boots = harness.programs.boots();
        assert_eq!(boots.len(), 1);
        assert_eq!(boots[0].vm_index, 4);
        assert_eq!(boots[0].vm_hash, vm_id);
        assert!(boots[0].kernel_path.ends_with("vmlinux.bin"));
        assert!(boots[0].rootfs_path.ends_with("rootfs.squashfs"));
        assert_eq!(boots[0].extra_disks.len(), 1);
        assert!(!boots[0].extra_disks[0].1, "the data disk is writable");
        assert_eq!(boots[0].tap_device.as_deref(), Some("vmtap4"));
        assert_eq!(boots[0].ready_port, 52);
        assert_eq!(boots[0].init_timeout, Duration::from_secs(7));

        // No controller config, no cloud-init seed: ephemeral programs
        // leave nothing on disk (they cannot be adopted across restarts).
        assert!(!root.join(format!("{vm_id}-controller.json")).exists());
        assert!(!root.join(format!("cloud-init-{vm_id}.img")).exists());

        // Idempotency: the identical spec returns the live VM, no reboot.
        let (again, running) = create_vm(state, request.clone()).unwrap();
        assert!(running);
        assert_eq!(again.times.started_at_ns, entry.times.started_at_ns);
        assert_eq!(harness.programs.boots().len(), 1, "no second boot");

        // A different spec conflicts.
        let mut different = request;
        different.memory_mib = 512;
        match create_vm(state, different) {
            Err(RpcError::AlreadyExists(message)) => {
                assert_eq!(
                    message,
                    format!("VM {vm_id} already exists with a different spec")
                );
            }
            other => panic!("expected AlreadyExists, got {other:?}"),
        }
    }

    #[test]
    fn ephemeral_program_create_honors_the_agent_supplied_guest_ipv6() {
        // The program path honors the agent-supplied /124 verbatim, like the
        // QEMU create path. Programs never persist config to disk, so there
        // is nothing to adopt.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let requested = "fc00:1:2:3:1:dead:beef:0aa0/124";
        let mut request = fc_spec(&vm_id, &root, true);
        request.network.as_mut().unwrap().requested_ipv6 = requested.to_string();
        request.network.as_mut().unwrap().ipv6_prefix_len = 124;

        let (entry, _) = create_vm(state, request).unwrap();
        assert_eq!(
            entry.ipv6,
            Some(world::ipv6_from_cidr(requested).unwrap()),
            "the daemon must honor the agent-supplied IPv6 on the program path"
        );
    }

    #[test]
    fn ephemeral_create_without_internet_gets_no_tap() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let (entry, running) = create_vm(state, fc_spec(&hash('b'), &root, false)).unwrap();
        assert!(running);
        assert_eq!(entry.ipv4, None);
        assert_eq!(entry.ipv6, None);
        assert!(harness.taps.devices().is_empty());
        let boots = harness.programs.boots();
        assert_eq!(boots[0].tap_device, None);

        // Port-forward mutations on a tap-less program fail INTERNAL (the
        // Python AttributeError on vm.tap_interface).
        match add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: hash('b'),
                host_port: 0,
                vm_port: 8080,
                protocol: pb::Protocol::Tcp as i32,
            },
        ) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("no tap interface"), "{message}");
            }
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[test]
    fn ephemeral_create_rejections_match_the_python_prepare_order() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();

        // No guest channel: InvalidBackendError, before any lock or check.
        let mut request = fc_spec(&hash('c'), &root, false);
        request.guest_channel = None;
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(message, "Firecracker spec VMs require a guest_channel");
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        // The memory backstop fires before the kernel validation.
        let mut request = fc_spec(&hash('c'), &root, false);
        request.kernel_path = String::new();
        request.memory_mib = u64::MAX / 2;
        match create_vm(state, request) {
            Err(RpcError::InsufficientResources(_)) => {}
            other => panic!("expected InsufficientResources, got {other:?}"),
        }

        // Kernel validation (SpecProgramResources.from_spec).
        let mut request = fc_spec(&hash('c'), &root, false);
        request.kernel_path = String::new();
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(message, "A Firecracker spec requires a kernel_path");
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        // Rootfs validation (require_rootfs), after the kernel check.
        let mut request = fc_spec(&hash('c'), &root, false);
        request.disks.clear();
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(message, "CreateVmSpec has no ROOTFS disk");
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        // Persistent programs: UNIMPLEMENTED (controller port territory).
        let mut request = fc_spec(&hash('c'), &root, false);
        request.persistent = true;
        match create_vm(state, request) {
            Err(RpcError::Unimplemented(_)) => {}
            other => panic!("expected Unimplemented, got {other:?}"),
        }

        // Nothing was left behind.
        assert!(state.world.blocking_read().is_empty());
        assert!(harness.programs.boots().is_empty());
    }

    #[test]
    fn a_failed_program_boot_cleans_up_and_maps_the_init_error() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        harness
            .programs
            .fail_next(crate::firecracker::ProgramBootError::InitTimeout);
        match create_vm(state, fc_spec(&hash('d'), &root, true)) {
            // MicroVMFailedInitError: an EMPTY message on the wire.
            Err(RpcError::MicroVmInit(message)) => assert_eq!(message, ""),
            other => panic!("expected MicroVmInit, got {other:?}"),
        }
        assert!(state.world.blocking_read().is_empty(), "the entry leaked");
        assert!(
            !harness.taps.interface_exists("vmtap4"),
            "the tap was cleaned up"
        );
    }

    #[test]
    fn ephemeral_stop_and_start_answer_unimplemented_and_leave_the_vm_alone() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        create_vm(state, fc_spec(&vm_id, &root, false)).unwrap();

        match stop_vm(state, &vm_id) {
            Err(RpcError::Unimplemented(message)) => {
                assert_eq!(
                    message,
                    "Stopping an ephemeral VM is not supported; the cycle is DeleteVm + CreateVm"
                );
            }
            other => panic!("expected Unimplemented, got {other:?}"),
        }
        match start_vm(state, &vm_id) {
            Err(RpcError::Unimplemented(message)) => {
                assert_eq!(
                    message,
                    "Starting an ephemeral VM is not supported; the cycle is DeleteVm + CreateVm"
                );
            }
            other => panic!("expected Unimplemented, got {other:?}"),
        }
        // The failed calls did not break the VM.
        let entry = entry_snapshot(state, &vm_id).unwrap();
        assert!(entry_running(state, &entry));
        assert!(harness.programs.teardowns().is_empty());
    }

    #[test]
    fn ephemeral_delete_tears_down_the_process_ports_tap_and_entry() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('f');
        let mut events = state.events.subscribe();
        create_vm(state, fc_spec(&vm_id, &root, true)).unwrap();
        let info = add_port_forward(
            state,
            &pb::AddPortForwardRequest {
                vm_id: vm_id.clone(),
                host_port: 0,
                vm_port: 8080,
                protocol: pb::Protocol::Tcp as i32,
            },
        )
        .unwrap();
        assert!(info.host_port >= ports::MIN_DYNAMIC_PORT);

        delete_vm(state, &vm_id, false).unwrap();
        assert!(state.world.blocking_read().is_empty());
        assert_eq!(harness.programs.teardowns(), vec![vm_id.clone()]);
        assert!(!harness.taps.interface_exists("vmtap4"));
        // Non-persistent VMs drop their persisted mappings on stop
        // (record_usage), keep_port_mappings notwithstanding.
        assert!(
            ports::load_port_forwards(&state.host.settings.supervisor_database, &vm_id)
                .unwrap()
                .is_empty()
        );

        // Double delete: NOT_FOUND with the vm_id as message.
        match delete_vm(state, &vm_id, false) {
            Err(RpcError::NotFound(id)) => assert_eq!(id, vm_id),
            other => panic!("expected NotFound, got {other:?}"),
        }

        // Events: create then the delete's down transition.
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            seen.push((event.old_status, event.new_status));
        }
        use pb::VmStatus::{Defined, Running, Stopped};
        let pair = |old: pb::VmStatus, new: pb::VmStatus| (old as i32, new as i32);
        assert_eq!(seen, vec![pair(Defined, Running), pair(Running, Stopped)]);
    }

    #[test]
    fn ephemeral_reboot_recreates_from_the_held_spec() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('0');
        create_vm(state, fc_spec(&vm_id, &root, true)).unwrap();
        let mut events = state.events.subscribe();

        let (entry, running) = reboot_vm(state, &vm_id).unwrap();
        assert!(running);
        assert!(entry.is_program);
        assert_ne!(entry.times.started_at_ns, 0);
        assert_eq!(
            harness.programs.boots().len(),
            2,
            "the reboot is a real recreation from the held spec"
        );
        assert_eq!(harness.programs.teardowns(), vec![vm_id.clone()]);

        // The down-then-up pair, without a create event (the Python reboot
        // calls the pool directly, not the emitting create_vm).
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            seen.push((event.old_status, event.new_status));
        }
        use pb::VmStatus::{Running, Stopped};
        let pair = |old: pb::VmStatus, new: pb::VmStatus| (old as i32, new as i32);
        assert_eq!(seen, vec![pair(Running, Stopped), pair(Stopped, Running)]);
    }

    #[test]
    fn ephemeral_delete_leaves_every_disk_alone() {
        // Storage is the agent's: DeleteVm releases the daemon's handles on
        // a VM's disks and leaves the bytes untouched. A program's rootfs is
        // the SHARED runtime cache file, so deleting it here would break
        // every other program running that runtime.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('4');
        std::fs::write(root.join("rootfs.squashfs"), b"squash").unwrap();
        std::fs::write(root.join("data.img"), b"data").unwrap();
        create_vm(state, fc_spec(&vm_id, &root, false)).unwrap();

        delete_vm(state, &vm_id, false).unwrap();
        assert!(state.world.blocking_read().is_empty());
        assert!(
            root.join("rootfs.squashfs").exists(),
            "DeleteVm must not delete the shared runtime image"
        );
        assert!(
            root.join("data.img").exists(),
            "DeleteVm must not delete a VM's data volumes"
        );
    }

    #[test]
    fn delete_leaves_a_persistent_vms_disks_alone() {
        // The QEMU counterpart of the contract above: the agent allocated
        // these files and is the only side that may delete them.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('5');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        let entry = entry_snapshot(state, &vm_id).unwrap();
        let rootfs = std::path::PathBuf::from(&entry.config.image_path);
        std::fs::write(&rootfs, b"rootfs").unwrap();

        delete_vm(state, &vm_id, false).unwrap();
        assert!(state.world.blocking_read().is_empty());
        assert!(rootfs.exists(), "DeleteVm must not delete the rootfs");
    }

    #[test]
    fn a_non_positive_machine_config_fails_before_any_spawn() {
        // config.py MachineConfig vcpu_count/mem_size_mib are PositiveInt:
        // pydantic raises in setup(), after the tap and before the spawn.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        for (vcpus, memory_mib) in [(0u32, 128u64), (1, 0)] {
            let mut request = fc_spec(&hash('5'), &root, true);
            request.vcpus = vcpus;
            request.memory_mib = memory_mib;
            match create_vm(state, request) {
                Err(RpcError::Internal(message)) => {
                    assert!(message.contains("must be positive"), "got {message:?}");
                }
                other => panic!("expected Internal, got {other:?}"),
            }
        }
        assert!(
            harness.programs.boots().is_empty(),
            "the validation must fire before the launcher"
        );
        assert!(state.world.blocking_read().is_empty(), "the entry leaked");
        assert!(
            !harness.taps.interface_exists("vmtap4"),
            "the tap was cleaned up like any failed boot"
        );
    }

    #[test]
    fn run_program_code_gates_match_the_python_messages() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();

        // Unknown VM: NOT_FOUND.
        match run_program_code(state, &hash('9'), b"\x80", 5.0) {
            Err(RpcError::NotFound(id)) => assert_eq!(id, hash('9')),
            other => panic!("expected NotFound, got {other:?}"),
        }

        // A QEMU VM is not a program.
        let vm_id = hash('2');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        match run_program_code(state, &vm_id, b"\x80", 5.0) {
            Err(RpcError::InvalidBackend(message)) => {
                assert_eq!(
                    message,
                    format!("VM {vm_id} is not a program; code can only be run on programs")
                );
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }

        // A program whose channel is unreachable (the fake path does not
        // exist): the VmInitNotConnectedError message.
        let program_id = hash('3');
        create_vm(state, fc_spec(&program_id, &root, false)).unwrap();
        match run_program_code(state, &program_id, b"\x80", 5.0) {
            Err(RpcError::Internal(message)) => {
                assert_eq!(message, "MicroVM may have crashed");
            }
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[test]
    fn run_program_code_validates_the_scope_before_touching_the_vm() {
        // grpc_server.py:158: msgpack.unpackb runs before the VM lookup, so
        // an invalid scope aborts INTERNAL even for an unknown vm_id (not
        // NOT_FOUND), and the VM is never touched.
        let harness = harness();
        let state = &harness.state;
        for scope in [
            &b"\x81\xa4path"[..], // truncated map
            &b"\x80\x80"[..],     // ExtraData: trailing bytes
            &b"\x81\x01\x01"[..], // strict_map_key: int key
            &b""[..],             // no object at all
        ] {
            match run_program_code(state, &hash('9'), scope, 5.0) {
                Err(RpcError::Internal(message)) => {
                    assert!(
                        message.starts_with("invalid msgpack payload"),
                        "got {message:?}"
                    );
                }
                other => panic!("expected Internal for {scope:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn run_program_code_round_trips_over_a_live_guest_channel() {
        // End-to-end at the cargo tier: a created program whose fake vsock
        // path is served by a fake runtime speaking the real wire shape
        // (Firecracker's "OK <port>\n" vsock ack, then the reply until
        // EOF). The CI Firecracker leg is the real gate; this pins the
        // daemon half of the exchange against a live socket.
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let program_id = hash('6');
        create_vm(state, fc_spec(&program_id, &root, false)).unwrap();
        let channel = state.world.blocking_read().entries[&program_id]
            .program
            .as_ref()
            .unwrap()
            .vsock_path
            .clone();
        let _ = std::fs::remove_file(&channel);
        let listener = UnixListener::bind(&channel).unwrap();
        let runtime = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![0u8; 4096];
            let read = stream.read(&mut request).unwrap();
            request.truncate(read);
            stream.write_all(b"OK 52\n").unwrap();
            stream.write_all(b"program-reply").unwrap();
            request
        });

        let scope = b"\x81\xa4path\xa1/";
        let reply = run_program_code(state, &program_id, scope, 5.0).unwrap();
        assert_eq!(reply, b"program-reply");
        let request = runtime.join().unwrap();
        let mut expected = b"CONNECT 52\n".to_vec();
        expected.extend_from_slice(b"\x81\xa5scope");
        expected.extend_from_slice(scope);
        assert_eq!(request, expected, "the scope bytes pass through raw");
        let _ = std::fs::remove_file(&channel);
    }

    // ── WatchEvents emissions ────────────────────────────────────────────

    #[test]
    fn lifecycle_mutations_emit_the_python_event_sequence() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let mut events = state.events.subscribe();

        create_vm(state, spec(&vm_id, &root)).unwrap();
        stop_vm(state, &vm_id).unwrap();
        // Idempotent stop: Python emits (STOPPED, STOPPED).
        stop_vm(state, &vm_id).unwrap();
        start_vm(state, &vm_id).unwrap();
        // Start while running: the short circuit emits nothing.
        start_vm(state, &vm_id).unwrap();
        reboot_vm(state, &vm_id).unwrap();
        delete_vm(state, &vm_id, false).unwrap();

        let mut seen = Vec::new();
        let mut timestamps = Vec::new();
        while let Ok(event) = events.try_recv() {
            assert_eq!(event.vm_id, vm_id);
            seen.push((event.old_status, event.new_status));
            timestamps.push(event.timestamp_ns);
        }
        use pb::VmStatus::{Defined, Running, Stopped};
        let pair = |old: pb::VmStatus, new: pb::VmStatus| (old as i32, new as i32);
        assert_eq!(
            seen,
            vec![
                pair(Defined, Running), // create
                pair(Running, Stopped), // stop
                pair(Stopped, Stopped), // idempotent stop
                pair(Stopped, Running), // start
                pair(Running, Stopped), // reboot, down
                pair(Stopped, Running), // reboot, up
                pair(Running, Stopped), // delete
            ]
        );
        let mut sorted = timestamps.clone();
        sorted.sort_unstable();
        assert_eq!(timestamps, sorted, "event timestamps are monotone");
    }

    #[test]
    fn an_idempotent_create_retry_also_emits() {
        // Python create_vm emits after every successful pool return,
        // including the idempotent retry of a live VM.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('f');
        let request = spec(&vm_id, &root);
        create_vm(state, request.clone()).unwrap();

        let mut events = state.events.subscribe();
        create_vm(state, request.clone()).unwrap();
        let event = events.try_recv().unwrap();
        assert_eq!(event.old_status, pb::VmStatus::Defined as i32);
        assert_eq!(event.new_status, pb::VmStatus::Running as i32);

        // A failed create (conflicting spec) emits nothing.
        let mut different = request;
        different.memory_mib = 512;
        assert!(create_vm(state, different).is_err());
        assert!(events.try_recv().is_err());
    }

    // ── Reattach retry loop ──────────────────────────────────────────

    /// A hidden VM as adoption leaves it: config on disk, vm_index claim
    /// reserved, queued for background retry.
    fn seed_hidden_vm(harness: &Harness) -> String {
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH.to_string();
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        let mut world = state.world.blocking_write();
        world.reserved_vm_indices.insert(3);
        world
            .failed_reattach
            .insert(vm_id.clone(), world::FailedReattach::new(3));
        vm_id
    }

    #[test]
    fn the_retry_pass_keeps_refusing_a_queued_duplicate() {
        // Only a create carries the identity needed to rebuild a duplicate:
        // the retry pass refuses it on every pass and leaves the holder's
        // tap alone.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let holder = hash('b');
        create_vm(state, spec(&holder, &root)).unwrap();
        let duplicate = hash('a');
        seed_live_duplicate(&harness, &duplicate, 4);
        {
            let mut world = state.world.blocking_write();
            world.reserved_vm_indices.insert(4);
            world
                .failed_reattach
                .insert(duplicate.clone(), world::FailedReattach::new(4));
        }
        let before = harness.taps.actions().len();

        retry_failed_reattachments_once(state);

        let world = state.world.blocking_read();
        assert!(
            !world.entries.contains_key(&duplicate),
            "never adopted onto the holder's index"
        );
        // The adoption attempt counts as the first one.
        assert_eq!(world.failed_reattach[&duplicate].attempts, 2);
        assert_eq!(world.entries[&holder].vm_index, 4);
        assert_eq!(
            harness.taps.actions().len(),
            before,
            "the holder's tap is untouched"
        );
        assert_eq!(
            state
                .units
                .get_active_state(&controller_unit_name(&duplicate)),
            "active",
            "the retry pass stops nothing"
        );
    }

    #[test]
    fn a_recreated_queued_vm_releases_its_old_index_claim() {
        // The agent re-created the hidden VM (its controller had died) on a
        // fresh index before a retry pass ran: dropping the queue entry
        // releases the old index too, or it stays pinned until a restart.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = seed_hidden_vm(&harness);
        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_ne!(entry.vm_index, 3, "the clean create takes a fresh index");

        retry_failed_reattachments_once(state);

        let world = state.world.blocking_read();
        assert!(world.failed_reattach.is_empty());
        assert!(
            !world.reserved_vm_indices.contains(&3),
            "the old index claim is released"
        );
    }

    #[test]
    fn the_retry_pass_addresses_an_existing_tap_on_readopt() {
        let harness = harness();
        let state = &harness.state;
        let vm_id = seed_hidden_vm(&harness);
        // vm_index 3 of the fixture; QEMU made the device, no host address.
        let (ipv4, ipv6) =
            world::derive_tap_assignment(&state.host.settings, 3, "fc00:1:2:3::30/124").unwrap();
        let tap = TapAssignment::new(3, ipv4, ipv6);
        harness.taps.create_tap(&tap).unwrap();
        let before = harness.taps.actions().len();
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");

        retry_failed_reattachments_once(state);

        assert!(
            state.world.blocking_read().entries.contains_key(&vm_id),
            "re-adopted"
        );
        let actions = harness.taps.actions();
        assert_eq!(actions.len(), before + 1, "{actions:?}");
        assert!(actions[before].starts_with("ensure vmtap3 "), "{actions:?}");
    }

    #[test]
    fn the_retry_pass_restarts_the_dhcp_server_of_a_readopted_snp_vm() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('e');
        let firmware = root.join("OVMF.fd");
        std::fs::write(&firmware, b"ovmf").unwrap();
        let (entry, _) =
            create_vm(state, snp_spec(&vm_id, &root, &firmware.to_string_lossy())).unwrap();
        // Hide it the way adoption would: entry gone, index reserved, queued.
        {
            let mut world = state.world.blocking_write();
            world.entries.remove(&vm_id);
            world.reserved_vm_indices.insert(entry.vm_index);
            world
                .failed_reattach
                .insert(vm_id.clone(), world::FailedReattach::new(entry.vm_index));
        }
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");
        assert_eq!(harness.dhcp.started().len(), 1);

        retry_failed_reattachments_once(state);

        assert!(state.world.blocking_read().entries.contains_key(&vm_id));
        assert_eq!(
            harness.dhcp.stopped(),
            [vm_id.as_str()],
            "stale lease dropped"
        );
        let started = harness.dhcp.started();
        assert_eq!(started.len(), 2);
        assert_eq!(started[1].vm_hash, vm_id);
        assert_eq!(started[1].guest_ipv6, entry.ipv6.as_ref().unwrap().address);
    }

    #[test]
    fn the_retry_pass_readopts_a_live_hidden_vm() {
        let harness = harness();
        let state = &harness.state;
        let vm_id = seed_hidden_vm(&harness);
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");
        assert!(has_pending_reattach(state));

        retry_failed_reattachments_once(state);

        let world = state.world.blocking_read();
        let entry = world.entries.get(&vm_id).expect("the VM was re-adopted");
        assert_eq!(entry.vm_index, 3);
        assert_ne!(entry.times.started_at_ns, 0);
        assert!(world.failed_reattach.is_empty(), "the queue entry is gone");
        assert!(
            !world.reserved_vm_indices.contains(&3),
            "the adopted entry owns its index again"
        );
        assert!(harness.taps.interface_exists("vmtap3"));
        drop(world);
        assert!(!has_pending_reattach(state));
    }

    #[test]
    fn the_retry_pass_cleans_up_a_dead_hidden_vm() {
        // Python: a queued controller that died since startup is stopped,
        // disabled and dropped from the retries; the on-disk config stays
        // (no destruction, entry 11's rule).
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = seed_hidden_vm(&harness);
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "inactive");

        retry_failed_reattachments_once(state);

        let world = state.world.blocking_read();
        assert!(world.entries.is_empty(), "a dead VM is never resurrected");
        assert!(world.failed_reattach.is_empty());
        assert!(
            !world.reserved_vm_indices.contains(&3),
            "the dead controller's index claim is released"
        );
        assert!(
            root.join(format!("{vm_id}-controller.json")).exists(),
            "the definition is never destroyed on this path"
        );
        assert!(!harness.systemd.is_enabled(&controller_unit_name(&vm_id)));
    }

    #[test]
    fn retries_exhaust_after_the_attempt_cap() {
        // A transitional state is not proof of death: each pass spends one
        // attempt; at the cap the VM is exhausted and left alone, its index
        // claim intact (the controller may still be running).
        let harness = harness();
        let state = &harness.state;
        let vm_id = seed_hidden_vm(&harness);
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "activating");

        for _ in 0..10 {
            retry_failed_reattachments_once(state);
        }

        let world = state.world.blocking_read();
        let queued = world.failed_reattach.get(&vm_id).expect("still queued");
        assert!(queued.exhausted);
        assert_eq!(
            queued.attempts, REATTACH_RETRY_MAX_ATTEMPTS,
            "attempts stop counting once exhausted"
        );
        assert!(
            world.reserved_vm_indices.contains(&3),
            "an exhausted VM keeps its vm_index claim out of the allocator"
        );
        drop(world);
        assert!(
            !has_pending_reattach(state),
            "the retry loop terminates once everything is exhausted"
        );
    }

    #[test]
    fn a_failed_retry_bumps_the_attempt_count() {
        // A live controller whose restore fails (here: the tap creation)
        // stays queued with a bumped attempt count.
        let harness = harness();
        let state = &harness.state;
        let vm_id = seed_hidden_vm(&harness);
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        retry_failed_reattachments_once(state);

        let world = state.world.blocking_read();
        assert!(world.entries.is_empty());
        let queued = world.failed_reattach.get(&vm_id).expect("still queued");
        assert_eq!(queued.attempts, 2);
        assert!(!queued.exhausted);
        assert!(
            world.reserved_vm_indices.contains(&3),
            "the failed restore re-reserves the index"
        );
    }

    #[test]
    fn delete_of_a_queued_hidden_vm_dequeues_it() {
        // The discard_failed_reattach port: DeleteVm on a queued hidden VM
        // stops the controller, drops the definition and the queue entry,
        // so the retry loop cannot resurrect a deleted VM.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = seed_hidden_vm(&harness);
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");

        delete_vm(state, &vm_id, false).unwrap();

        let world = state.world.blocking_read();
        assert!(world.failed_reattach.is_empty());
        assert!(!world.reserved_vm_indices.contains(&3));
        assert!(!root.join(format!("{vm_id}-controller.json")).exists());
        assert_eq!(
            harness
                .systemd
                .get_active_state(&controller_unit_name(&vm_id)),
            "inactive"
        );
        drop(world);
        // The queue is empty: a follow-up pass has nothing to resurrect.
        retry_failed_reattachments_once(state);
        assert!(state.world.blocking_read().entries.is_empty());
    }

    #[test]
    fn a_failed_boot_reconcile_queues_the_vm_for_retry() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH.to_string();
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");
        let adopted = world::build_world_view(
            &state.host.settings,
            harness.systemd.as_ref(),
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        *state.world.blocking_write() = adopted;
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        reconcile_boot(state);

        let world = state.world.blocking_read();
        assert!(world.entries.is_empty(), "the VM is hidden");
        assert!(world.reserved_vm_indices.contains(&3));
        let queued = world.failed_reattach.get(&vm_id).expect("queued for retry");
        assert_eq!(queued.attempts, 1);
    }

    // ── RecreateNetwork IP rederivation ─────────────────────────────────

    #[test]
    fn recreate_network_rederives_ips_after_a_bus_outage_adoption() {
        // Entries adopted while the bus was unreachable carry no derived
        // IPs; RecreateNetwork must rederive them (from vm_index/vm_hash)
        // and rebuild their chains instead of skipping them.
        let harness = harness_with_ruleset(typical_ruleset());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::QEMU_HASH.to_string();
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        let adopted = world::build_world_view(
            &state.host.settings,
            &crate::units::UnreachableBus,
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        *state.world.blocking_write() = adopted;
        {
            let world = state.world.blocking_read();
            assert_eq!(world.entries[&vm_id].ipv4, None, "bus-outage adoption");
        }
        // The bus answers now and the unit is active.
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");

        let summary = recreate_network(state).unwrap();
        assert_eq!(summary["recreated_count"], 1);
        assert_eq!(summary["recreated_vms"][0], vm_id);
        assert_eq!(summary["success"], true);

        let world = state.world.blocking_read();
        let entry = &world.entries[&vm_id];
        assert_eq!(
            entry.ipv4.as_ref().map(|pair| pair.address.as_str()),
            Some("172.16.3.2"),
            "the assignment was rederived from vm_index 3"
        );
        assert!(entry.ipv6.is_some());
    }

    // ── NUMA placement + CPU pinning (Phase 3 increment C1) ─────────────

    /// A 2-node topology: node 0 = cpus 0-3, node 1 = cpus 4-7.
    fn two_node_topology() -> crate::numa::NumaTopology {
        crate::numa::NumaTopology {
            nodes: vec![
                crate::numa::NumaNode {
                    id: 0,
                    cpus: (0..4).collect(),
                    total_2m_hugepages: 0,
                    total_1g_hugepages: 0,
                    total_ram_mb: 64_000,
                },
                crate::numa::NumaNode {
                    id: 1,
                    cpus: (4..8).collect(),
                    total_2m_hugepages: 0,
                    total_1g_hugepages: 0,
                    total_ram_mb: 32_000,
                },
            ],
        }
    }

    /// A host whose systemd unit directory points at a writable temp path (so
    /// the AllowedCPUs drop-in can be written) with VM networking allowed. The
    /// temp dir is returned so the caller keeps it alive.
    fn numa_host() -> (HostState, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut settings = Settings::from_vars(
            [(
                "ALEPH_VM_EXECUTION_ROOT".to_string(),
                tmp.path().to_string_lossy().into_owned(),
            )]
            .into_iter(),
        )
        .unwrap();
        settings.allow_vm_networking = true;
        settings.systemd_unit_dir = tmp.path().join("systemd");
        crate::server::prepare_directories(&settings).unwrap();
        ports::ensure_schema(&settings.supervisor_database).unwrap();

        let host = HostState {
            settings,
            host_ipv4: "192.0.2.10".to_string(),
            network_interface: Some("eth0".to_string()),
            gpus: Vec::new(),
            dns_nameservers: Some(vec!["1.1.1.1".to_string()]),
        };
        (host, tmp)
    }

    /// A single-node topology: node 0 = cpus 0-15. Every CONFIG_NUMA host
    /// exposes exactly this on a single socket; placement must stay inert.
    fn one_node_topology() -> crate::numa::NumaTopology {
        crate::numa::NumaTopology {
            nodes: vec![crate::numa::NumaNode {
                id: 0,
                cpus: (0..16).collect(),
                total_2m_hugepages: 0,
                total_1g_hugepages: 0,
                total_ram_mb: 128_000,
            }],
        }
    }

    /// A harness like [`harness`] with the given NUMA topology installed and
    /// the systemd unit directory pointed at a writable temp path (so the
    /// AllowedCPUs drop-in can be written).
    fn numa_harness_with(topology: crate::numa::NumaTopology) -> Harness {
        let (host, tmp) = numa_host();
        let systemd = Arc::new(FakeSystemd::new());
        let taps = Arc::new(FakeTapBackend::new());
        let dhcp = Arc::new(crate::dhcp::FakeDhcpBackend::new());
        let nft_executor = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        let programs = Arc::new(crate::firecracker::FakeProgramLauncher::new());
        let mut state = crate::service::DaemonState::hermetic(
            host,
            world::WorldView::default(),
            systemd.clone(),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = nft_executor.clone();
        state.taps = taps.clone();
        state.dhcp = dhcp.clone();
        state.programs = programs.clone();
        state.with_numa_topology(topology);
        Harness {
            state: Arc::new(state),
            systemd,
            taps,
            dhcp,
            nft: nft_executor,
            programs,
            _tmp: tmp,
        }
    }

    /// The default two-node NUMA harness.
    fn numa_harness() -> Harness {
        numa_harness_with(two_node_topology())
    }

    /// A two-node topology whose nodes carry real 2M/1G hugepage pools, for the
    /// C2 hugepage selection tests.
    fn two_node_topology_with_hugepages() -> crate::numa::NumaTopology {
        crate::numa::NumaTopology {
            nodes: vec![
                crate::numa::NumaNode {
                    id: 0,
                    cpus: (0..4).collect(),
                    total_2m_hugepages: 2000,
                    total_1g_hugepages: 4,
                    total_ram_mb: 64_000,
                },
                crate::numa::NumaNode {
                    id: 1,
                    cpus: (4..8).collect(),
                    total_2m_hugepages: 2000,
                    total_1g_hugepages: 0,
                    total_ram_mb: 64_000,
                },
            ],
        }
    }

    /// A two-node NUMA harness with `ALEPH_VM_NUMA_HUGEPAGES` enabled and nodes
    /// carrying hugepage pools, so the allocator selects a page size.
    fn numa_hugepages_harness() -> Harness {
        let (mut host, tmp) = numa_host();
        host.settings.numa_hugepages = true;
        let systemd = Arc::new(FakeSystemd::new());
        let taps = Arc::new(FakeTapBackend::new());
        let dhcp = Arc::new(crate::dhcp::FakeDhcpBackend::new());
        let nft_executor = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        let programs = Arc::new(crate::firecracker::FakeProgramLauncher::new());
        let mut state = crate::service::DaemonState::hermetic(
            host,
            world::WorldView::default(),
            systemd.clone(),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = nft_executor.clone();
        state.taps = taps.clone();
        state.dhcp = dhcp.clone();
        state.programs = programs.clone();
        state.with_numa_topology(two_node_topology_with_hugepages());
        Harness {
            state: Arc::new(state),
            systemd,
            taps,
            dhcp,
            nft: nft_executor,
            programs,
            _tmp: tmp,
        }
    }

    /// Read the on-disk controller config JSON a create wrote.
    fn written_config_json(state: &DaemonState, vm_id: &str) -> String {
        let path =
            controller_config::controller_config_path(&state.host.settings.execution_root, vm_id);
        std::fs::read_to_string(path).expect("controller config was written")
    }

    fn allocated(state: &DaemonState, node: u32) -> u32 {
        state
            .numa_ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocated_vcpus(node)
    }

    fn allocated_2m(state: &DaemonState, node: u32) -> u32 {
        state
            .numa_ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocated_2m_pages(node)
    }

    fn allocated_1g(state: &DaemonState, node: u32) -> u32 {
        state
            .numa_ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocated_1g_pages(node)
    }

    /// Insert an adopted-running QEMU entry (as build_world_view would) with
    /// the given vCPU count and no recorded NUMA placement.
    fn insert_adopted(state: &DaemonState, vm_id: &str, vcpus: u32, vm_index: i64) {
        let mut config = QemuVmConfig::for_program(256, Some(format!("vmtap{vm_index}")));
        config.vcpu_count = vcpus;
        let entry = VmEntry {
            vm_hash: vm_id.to_string(),
            vm_index,
            config,
            settings_slice: Default::default(),
            times: VmTimes {
                started_at_ns: 1_000,
                ..VmTimes::default()
            },
            adopted_running: true,
            adopted_failed: false,
            restarting: false,
            ipv4: None,
            ipv6: None,
            port_forwards: Vec::new(),
            gpus: Vec::new(),
            spec: None,
            ordinal: 0,
            is_program: false,
            program: None,
            numa_node: None,
        };
        state.world.blocking_write().insert_entry(entry);
    }

    #[test]
    fn create_pins_vcpus_pack_first_and_reports_effective_placement() {
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        let (entry, running) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert!(running);
        // Pack-first: the first VM lands on node 0 (cpus 0-3).
        assert_eq!(entry.numa_node, Some(0));

        // VmInfo carries the effective placement.
        let info = crate::service::vm_info_message(
            state,
            &entry,
            running,
            entry_liveness(state, &entry),
            now_ns(),
        );
        assert_eq!(info.numa_node, Some(0));

        // The AllowedCPUs drop-in was written with node 0's cpuset.
        assert_eq!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id),
            Some("0-3".to_string())
        );

        // A daemon-reload preceded the enable/start so the pin applies.
        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.actions(),
            vec![
                "daemon-reload".to_string(),
                format!("enable {unit}"),
                format!("start {unit}"),
            ]
        );

        // The ledger reserved one vCPU on node 0.
        assert_eq!(allocated(state, 0), 1);
        assert_eq!(allocated(state, 1), 0);
    }

    #[test]
    fn create_honors_a_requested_numa_node() {
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let mut request = spec(&vm_id, &root);
        request.numa_node = Some(1);

        let (entry, _) = create_vm(state, request).unwrap();
        // Honored even though node 0 (pack-first) had room.
        assert_eq!(entry.numa_node, Some(1));
        assert_eq!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id),
            Some("4-7".to_string())
        );
        assert_eq!(allocated(state, 0), 0);
        assert_eq!(allocated(state, 1), 1);
    }

    #[test]
    fn create_writes_numa_node_into_the_controller_config() {
        // C2: a placed VM's controller config binds memory to the node. With
        // hugepages OFF (the default), no hugepage_size / hugetlb is written.
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(entry.numa_node, Some(0));

        let json = written_config_json(state, &vm_id);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let vm = &value["vm_configuration"];
        assert_eq!(vm["numa_node"], serde_json::json!(0));
        assert!(
            vm.get("hugepage_size").is_none(),
            "hugepages off: no hugepage_size written: {json}"
        );
    }

    #[test]
    fn create_honors_and_persists_the_agent_supplied_guest_ipv6() {
        // The agent allocates the /124 and hands it over in the network
        // config. The daemon must serve that exact pair and persist it so a
        // restart adopts it.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let requested = "fc00:1:2:3:3:dead:beef:0aa0/124";
        let mut request = spec(&vm_id, &root);
        request.network.as_mut().unwrap().requested_ipv6 = requested.to_string();
        request.network.as_mut().unwrap().ipv6_prefix_len = 124;

        let (entry, _) = create_vm(state, request).unwrap();
        let expected = world::ipv6_from_cidr(requested).unwrap();
        assert_eq!(
            entry.ipv6,
            Some(expected.clone()),
            "the daemon must honor the agent-supplied IPv6 verbatim"
        );

        let json = written_config_json(state, &vm_id);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["vm_configuration"]["guest_ipv6_cidr"],
            serde_json::json!(expected.network_cidr),
            "the assigned guest IPv6 must be persisted for adoption: {json}"
        );
    }

    #[test]
    fn a_networked_create_without_a_requested_ipv6_is_rejected() {
        // The daemon never derives a guest IPv6: an empty requested_ipv6 is a
        // malformed spec, refused before any side effect.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let mut request = spec(&vm_id, &root);
        request.network.as_mut().unwrap().requested_ipv6 = String::new();
        request.network.as_mut().unwrap().ipv6_prefix_len = 0;
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert!(message.contains("requested_ipv6"), "got {message:?}");
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }
        assert!(state.world.blocking_read().entries.is_empty());
        assert!(harness.taps.devices().is_empty());
        assert!(!root.join(format!("{vm_id}-controller.json")).exists());

        // The program path too, when it wants a tap.
        let mut program = fc_spec(&hash('b'), &root, true);
        program.network.as_mut().unwrap().requested_ipv6 = String::new();
        assert!(matches!(
            create_vm(state, program),
            Err(RpcError::InvalidBackend(_))
        ));
        assert!(harness.programs.boots().is_empty());

        // A malformed or inconsistent address is refused as well.
        let mut malformed = spec(&vm_id, &root);
        malformed.network.as_mut().unwrap().requested_ipv6 = "fc00::1/124".to_string();
        assert!(matches!(
            create_vm(state, malformed),
            Err(RpcError::InvalidBackend(_))
        ));
        let mut mismatched = spec(&vm_id, &root);
        mismatched.network.as_mut().unwrap().ipv6_prefix_len = 120;
        assert!(matches!(
            create_vm(state, mismatched),
            Err(RpcError::InvalidBackend(_))
        ));
    }

    #[test]
    fn a_create_without_networking_needs_no_requested_ipv6() {
        let harness = harness();
        let mut state = Arc::try_unwrap(harness.state).ok().expect("sole owner");
        state.host.settings.allow_vm_networking = false;
        let state = Arc::new(state);
        let root = state.host.settings.execution_root.clone();
        let mut request = spec(&hash('a'), &root);
        request.network.as_mut().unwrap().requested_ipv6 = String::new();
        request.network.as_mut().unwrap().ipv6_prefix_len = 0;
        let (entry, _) = create_vm(&state, request).unwrap();
        assert_eq!(entry.ipv6, None);
    }

    #[test]
    fn a_create_overlapping_another_vms_ipv6_subnet_is_rejected() {
        // The agent allocates; the daemon is the backstop against two guests
        // sharing a subnet, live or persisted for a stopped VM.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let running = hash('a');
        let stopped = hash('b');
        let mut request = spec(&running, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::10/124".to_string();
        create_vm(state, request).unwrap();
        let mut request = spec(&stopped, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::20/124".to_string();
        create_vm(state, request).unwrap();
        stop_vm(state, &stopped).unwrap();

        for (taken, holder) in [
            ("fc00:1:2:3::10/124", &running),
            ("fc00:1:2:3::20/124", &stopped),
            ("fc00:1:2:3::/120", &running),
        ] {
            let mut request = spec(&hash('c'), &root);
            request.network.as_mut().unwrap().requested_ipv6 = taken.to_string();
            request.network.as_mut().unwrap().ipv6_prefix_len = 0;
            match create_vm(state, request) {
                Err(RpcError::InvalidBackend(message)) => {
                    assert!(
                        message.contains("overlaps") && message.contains(holder.as_str()),
                        "got {message:?}"
                    );
                }
                other => panic!("{taken} must be refused, got {other:?}"),
            }
        }
        assert!(!state.world.blocking_read().entries.contains_key(&hash('c')));

        // A free subnet is fine.
        let mut request = spec(&hash('c'), &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::30/124".to_string();
        create_vm(state, request).unwrap();
    }

    #[test]
    fn a_create_overlapping_a_hidden_vms_subnet_is_rejected() {
        // A VM queued for reattach is not an entry, but its controller still
        // runs on its subnet: the backstop must refuse to hand it out.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let hidden = seed_hidden_vm(&harness);
        {
            let mut world = state.world.blocking_write();
            let queued = world.failed_reattach.remove(&hidden).unwrap();
            let held = world::ipv6_from_cidr("fc00:1:2:3::60/124").unwrap();
            world
                .failed_reattach
                .insert(hidden.clone(), queued.holding(Some(held)));
        }

        let mut request = spec(&hash('c'), &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::60/124".to_string();
        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert!(
                    message.contains("overlaps") && message.contains(hidden.as_str()),
                    "got {message:?}"
                );
            }
            other => panic!("the hidden VM's subnet must be refused, got {other:?}"),
        }

        let mut request = spec(&hash('c'), &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::70/124".to_string();
        create_vm(state, request).unwrap();
    }

    #[test]
    fn a_refused_recreate_keeps_the_stale_stopped_entry() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let (holder, stale) = (hash('a'), hash('b'));
        let mut request = spec(&holder, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::10/124".to_string();
        create_vm(state, request).unwrap();
        create_vm(state, spec(&stale, &root)).unwrap();
        stop_vm(state, &stale).unwrap();

        let mut request = spec(&stale, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::10/124".to_string();
        assert!(matches!(
            create_vm(state, request),
            Err(RpcError::InvalidBackend(_))
        ));
        assert!(state.world.blocking_read().entries.contains_key(&stale));
    }

    #[test]
    fn a_restart_adopts_the_persisted_ipv6_whatever_the_policy() {
        // Production regression: under the dynamic policy the adoption
        // recomputed the address from adoption order and served one the VM,
        // its tap and its DHCP server did not use. Adoption now reads the
        // persisted value back verbatim, and the policy plays no part.
        for policy in [
            crate::config::Ipv6AllocationPolicy::Static,
            crate::config::Ipv6AllocationPolicy::Dynamic,
        ] {
            let harness = harness_with_ruleset_and_policy(bare_host_ruleset(), policy);
            let state = &harness.state;
            let root = state.host.settings.execution_root.clone();
            let (first, second) = (hash('a'), hash('b'));
            let mut request = spec(&first, &root);
            request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::10/124".to_string();
            create_vm(state, request).unwrap();
            let mut request = spec(&second, &root);
            request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::b0/124".to_string();
            let (created, _) = create_vm(state, request).unwrap();

            // Only the second VM is running at the restart, and its tap is gone.
            let units = crate::units::StaticUnitStates::with_active_vms(&[second.as_str()]);
            let world =
                world::build_world_view(&state.host.settings, &units, &[], &FakeTapBackend::new());
            assert_eq!(world.entries[second.as_str()].ipv6, created.ipv6);
            assert_eq!(
                world.entries[first.as_str()]
                    .config
                    .guest_ipv6_cidr
                    .as_deref(),
                Some("fc00:1:2:3::10/124"),
                "the stopped VM keeps its persisted subnet"
            );
        }
    }

    #[test]
    fn a_create_after_a_restart_cannot_take_an_adopted_vms_subnet() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let (stopped, running) = (hash('a'), hash('b'));
        let mut request = spec(&stopped, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::10/124".to_string();
        create_vm(state, request).unwrap();
        let mut request = spec(&running, &root);
        request.network.as_mut().unwrap().requested_ipv6 = "fc00:1:2:3::20/124".to_string();
        create_vm(state, request).unwrap();

        let units = crate::units::StaticUnitStates::with_active_vms(&[running.as_str()]);
        let adopted = world::build_world_view(
            &state.host.settings,
            &units,
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        *state.world.blocking_write() = adopted;

        for taken in ["fc00:1:2:3::10/124", "fc00:1:2:3::20/124"] {
            let mut request = spec(&hash('c'), &root);
            request.network.as_mut().unwrap().requested_ipv6 = taken.to_string();
            assert!(
                matches!(create_vm(state, request), Err(RpcError::InvalidBackend(_))),
                "{taken} is held by an adopted VM"
            );
        }
    }

    #[test]
    fn an_adopted_vm_matches_a_retry_in_python_notation() {
        // The agent sends `str(IPv6Network)`; the reconstruction of an adopted
        // VM echoes the Rust notation. The same network must compare equal,
        // a different one must conflict.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let mut request = spec(&vm_id, &root);
        request.network.as_mut().unwrap().requested_ipv6 =
            "fc00:1:2:3:3:dead:beef:0aa0/124".to_string();
        create_vm(state, request).unwrap();

        let units = crate::units::StaticUnitStates::with_active_vms(&[vm_id.as_str()]);
        let adopted = world::build_world_view(
            &state.host.settings,
            &units,
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        let entry = adopted.entries[vm_id.as_str()].clone();
        assert_eq!(
            vm_spec_message(&entry).network.unwrap().requested_ipv6,
            "fc00:1:2:3:3:dead:beef:aa0/124",
            "the reconstruction reports the persisted address"
        );
        // The agent's retry of this adopted VM, in the Python notation. The
        // other fields are the reconstruction's (it cannot recover the
        // cloud-init inputs), which is not what this test is about.
        let mut retry = vm_spec_message(&entry);
        retry.network.as_mut().unwrap().requested_ipv6 =
            "fc00:1:2:3:3:dead:beef:0aa0/124".to_string();
        same_spec_or_conflict(&entry, &retry).expect("the same network in another notation");

        let mut other = retry;
        other.network.as_mut().unwrap().requested_ipv6 =
            "fc00:1:2:3:3:dead:beef:bb0/124".to_string();
        assert!(matches!(
            same_spec_or_conflict(&entry, &other),
            Err(RpcError::AlreadyExists(_))
        ));
    }

    #[test]
    fn a_legacy_vm_adopted_from_its_tap_matches_a_retry_with_that_address() {
        // A config written before the address was persisted: adoption reads
        // the tap, and the agent's retry (which reuses the VM's address) must
        // stay an idempotent match.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        strip_persisted_ipv6(state, &vm_id);

        let units = crate::units::StaticUnitStates::with_active_vms(&[vm_id.as_str()]);
        let adopted = world::build_world_view(
            &state.host.settings,
            &units,
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        let entry = adopted.entries[vm_id.as_str()].clone();
        assert_eq!(
            entry.ipv6,
            Some(world::ipv6_from_cidr(&test_ipv6(&vm_id)).unwrap()),
            "read back from the tap the create set up"
        );
        let reconstructed = vm_spec_message(&entry);
        assert_eq!(
            reconstructed.network.as_ref().unwrap().requested_ipv6,
            test_ipv6(&vm_id),
            "the reconstruction echoes the tap's address"
        );
        let mut retry = reconstructed;
        retry.network.as_mut().unwrap().requested_ipv6 = test_ipv6(&vm_id);
        same_spec_or_conflict(&entry, &retry).expect("the retry carries the tap's address");
    }

    /// Rewrite a VM's controller config as a legacy daemon wrote it: no
    /// persisted guest IPv6.
    fn strip_persisted_ipv6(state: &DaemonState, vm_id: &str) {
        let path =
            controller_config::controller_config_path(&state.host.settings.execution_root, vm_id);
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        value["vm_configuration"]
            .as_object_mut()
            .unwrap()
            .remove("guest_ipv6_cidr")
            .expect("the create persisted it");
        std::fs::write(&path, value.to_string()).unwrap();
    }

    #[test]
    fn starting_a_legacy_stopped_vm_with_no_known_ipv6_fails_and_stays_stopped() {
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        create_vm(state, spec(&vm_id, &root)).unwrap();
        stop_vm(state, &vm_id).unwrap();
        strip_persisted_ipv6(state, &vm_id);

        // A restart adopts it stopped; its tap is gone with the stop.
        let adopted = world::build_world_view(
            &state.host.settings,
            harness.systemd.as_ref(),
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        *state.world.blocking_write() = adopted;

        match start_vm(state, &vm_id) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("no known guest IPv6"), "got {message:?}");
            }
            other => panic!("expected a clear refusal, got {other:?}"),
        }
        let entry = entry_snapshot(state, &vm_id).unwrap();
        assert_ne!(entry.times.stopped_at_ns, 0, "the VM stays STOPPED");
        assert_eq!(entry.times.starting_at_ns, 0);
        assert_eq!(
            harness
                .systemd
                .get_active_state(&controller_unit_name(&vm_id)),
            "inactive"
        );
        assert!(harness.taps.devices().is_empty());

        // The lazy rederive refuses too.
        assert!(tap_assignment(state, &vm_id).is_err());
    }

    #[test]
    fn a_lazy_rederive_serves_the_persisted_ipv6() {
        // Entries adopted during a bus outage carry no derived IPs; the
        // later rederive reads back the persisted /124.
        let harness = harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('b');
        let (created, _) = create_vm(state, spec(&vm_id, &root)).unwrap();

        let adopted = world::build_world_view(
            &state.host.settings,
            &crate::units::UnreachableBus,
            &state.host.gpus,
            &FakeTapBackend::new(),
        );
        *state.world.blocking_write() = adopted;
        assert_eq!(
            state.world.blocking_read().entries[vm_id.as_str()].ipv6,
            None,
            "bus-outage adoption"
        );

        let tap = tap_assignment(state, &vm_id).unwrap();
        assert_eq!(Some(tap.ipv6), created.ipv6);
    }

    #[test]
    fn create_on_a_single_node_host_writes_no_numa_node() {
        // Parity: a single-node (or non-NUMA) host places nothing, so the
        // written config carries no numa_node / hugepage_size and its bytes
        // stay identical to pre-C2.
        let harness = numa_harness_with(one_node_topology());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(entry.numa_node, None);

        let json = written_config_json(state, &vm_id);
        assert!(
            !json.contains("numa_node") && !json.contains("hugepage_size"),
            "no NUMA fields on a single-node host: {json}"
        );
    }

    #[test]
    fn create_with_hugepages_enabled_selects_a_page_size() {
        // C2 opt-in: with ALEPH_VM_NUMA_HUGEPAGES on and hugepages reserved on
        // the node, a placed VM's config carries a hugepage_size. The default
        // spec is 256 MB (not 1G-aligned), so 2M is selected.
        let harness = numa_hugepages_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        let json = written_config_json(state, &vm_id);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let vm = &value["vm_configuration"];
        assert_eq!(vm["numa_node"], serde_json::json!(0));
        assert_eq!(
            vm["hugepage_size"],
            serde_json::json!("2M"),
            "256 MB is not 1G-aligned, so 2M pages are chosen: {json}"
        );
    }

    #[test]
    fn create_with_hugepage_pools_but_setting_off_writes_no_hugepage_size() {
        // FIX 2 (opt-in gate): a host with operator-pre-reserved hugepage pools
        // but ALEPH_VM_NUMA_HUGEPAGES OFF must NOT emit hugepages. This pins the
        // gate `let uses_hugepages = state.host.settings.numa_hugepages;`:
        // mutating it to `true` here would select 2M (the pools are present) and
        // write a hugepage_size, which this test forbids -> the mutation dies.
        let harness = numa_harness_with(two_node_topology_with_hugepages());
        let state = &harness.state;
        assert!(
            !state.host.settings.numa_hugepages,
            "the setting is off (the default) even though pools are present"
        );
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(entry.numa_node, Some(0), "still placed (vCPU binding)");

        let json = written_config_json(state, &vm_id);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let vm = &value["vm_configuration"];
        assert_eq!(vm["numa_node"], serde_json::json!(0));
        assert!(
            vm.get("hugepage_size").is_none(),
            "setting off: no hugepage_size against the operator opt-out: {json}"
        );
        // No hugetlb can reach the argv: it is only ever emitted from
        // hugepage_size, which is absent. Guard against a stray literal too.
        assert!(
            !json.contains("hugetlb"),
            "no hugetlb literal in the written config: {json}"
        );
        // The 2M pool was never touched.
        assert_eq!(allocated_2m(state, 0), 0);
        assert_eq!(allocated_1g(state, 0), 0);
    }

    #[test]
    fn create_then_delete_returns_hugepages_no_leak() {
        // FIX 1: with hugepages enabled, a create reserves pages and a delete
        // returns them to the node's pool (pre-create value), no monotonic leak.
        let harness = numa_hugepages_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        let pre = allocated_2m(state, 0);
        create_vm(state, spec(&vm_id, &root)).unwrap();
        // 256 MB spec -> 2M pages: 256.div_ceil(2) = 128 pages reserved.
        assert_eq!(
            allocated_2m(state, 0),
            pre + 128,
            "pages reserved on create"
        );

        delete_vm(state, &vm_id, false).unwrap();
        assert_eq!(
            allocated_2m(state, 0),
            pre,
            "delete returned the reserved pages: no leak"
        );
        assert_eq!(allocated(state, 0), 0, "and the vCPU reservation is freed");
    }

    #[test]
    fn failed_create_with_hugepages_releases_the_pages() {
        // FIX 1: a create that fails AFTER the hugepage reservation must return
        // the reserved pages, not leak them.
        let (mut host, _tmp) = numa_host();
        host.settings.numa_hugepages = true;
        struct FailingSystemd(Arc<FakeSystemd>);
        impl crate::units::UnitStateSource for FailingSystemd {
            fn unit_states(
                &self,
                units: &[String],
            ) -> Result<std::collections::HashMap<String, crate::units::UnitLiveness>, UnitsError>
            {
                self.0.unit_states(units)
            }
            fn controller_units(
                &self,
            ) -> Result<std::collections::HashMap<String, bool>, UnitsError> {
                self.0.controller_units()
            }
            fn get_active_state(&self, _unit: &str) -> String {
                "failed".to_string()
            }
            fn start(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.start(unit)
            }
            fn stop(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.stop(unit)
            }
            fn restart(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.restart(unit)
            }
            fn enable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.enable(unit)
            }
            fn disable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.disable(unit)
            }
            fn is_enabled(&self, unit: &str) -> bool {
                self.0.is_enabled(unit)
            }
        }
        let systemd = Arc::new(FakeSystemd::new());
        let mut state = crate::service::DaemonState::hermetic(
            host,
            world::WorldView::default(),
            Arc::new(FailingSystemd(systemd.clone())),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state.taps = Arc::new(FakeTapBackend::new());
        state.with_numa_topology(two_node_topology_with_hugepages());
        let state = Arc::new(state);
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        match create_vm(&state, spec(&vm_id, &root)) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("controller failed to start"), "{message}");
            }
            other => panic!("expected Internal, got {other:?}"),
        }
        assert_eq!(
            allocated_2m(&state, 0),
            0,
            "the reserved pages were returned on the failed create"
        );
        assert_eq!(allocated(&state, 0), 0, "and the vCPUs did not leak");
    }

    #[test]
    fn reconcile_reregisters_a_hugepage_backed_vms_pages() {
        // FIX 1: adoption/reconcile of a hugepage-backed VM must re-register its
        // page usage from the written config, so the pool is NOT reset to 0
        // across a daemon restart (which would over-commit the pages).
        let harness = numa_hugepages_harness();
        let state = &harness.state;
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let vm_id = hash('c');

        // An adopted VM: 2048 MB, 1G-backed, 2 vCPUs, pinned to node 0.
        let mut config = QemuVmConfig::for_program(2048, Some("vmtap9".to_string()));
        config.vcpu_count = 2;
        config.numa_node = Some(0);
        config.hugepage_size = Some("1G".to_string());
        let entry = VmEntry {
            vm_hash: vm_id.clone(),
            vm_index: 9,
            config,
            settings_slice: Default::default(),
            times: VmTimes {
                started_at_ns: 1_000,
                ..VmTimes::default()
            },
            adopted_running: true,
            adopted_failed: false,
            restarting: false,
            ipv4: None,
            ipv6: None,
            port_forwards: Vec::new(),
            gpus: Vec::new(),
            spec: None,
            ordinal: 0,
            is_program: false,
            program: None,
            numa_node: None,
        };
        state.world.blocking_write().insert_entry(entry);
        crate::numa::write_cpuset_dropin(&unit_dir, &vm_id, "0-3").unwrap();

        reconcile_numa_ledger(state);

        assert_eq!(entry_snapshot(state, &vm_id).unwrap().numa_node, Some(0));
        assert_eq!(allocated(state, 0), 2, "vCPUs re-registered");
        assert_eq!(
            allocated_1g(state, 0),
            2,
            "the 1G pages were re-registered (2048 MB / 1024), pool not reset to 0"
        );
    }

    #[test]
    fn create_rejects_an_invalid_requested_numa_node() {
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');
        let mut request = spec(&vm_id, &root);
        request.numa_node = Some(9); // no such node

        match create_vm(state, request) {
            Err(RpcError::InvalidBackend(message)) => {
                assert!(
                    message.contains("9"),
                    "message names the bad node: {message}"
                );
            }
            other => panic!("expected InvalidBackend, got {other:?}"),
        }
        // No entry left behind and no reservation leaked.
        assert!(entry_snapshot(state, &vm_id).is_none());
        assert_eq!(allocated(state, 0), 0);
        assert_eq!(allocated(state, 1), 0);
        // No drop-in was written.
        assert!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id)
                .is_none()
        );
    }

    #[test]
    fn delete_releases_the_reservation_and_removes_the_dropin() {
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(allocated(state, 0), 1);

        delete_vm(state, &vm_id, false).unwrap();
        assert_eq!(allocated(state, 0), 0, "the vCPU reservation is freed");
        assert!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id)
                .is_none(),
            "the drop-in is gone"
        );
    }

    #[test]
    fn remove_numa_dropin_reloads_only_when_a_dropin_was_removed() {
        // No drop-in on disk (the unpinned common case, e.g. a program VM):
        // removal is a no-op and must not pay for a systemd daemon-reload,
        // even with placement active. The hidden-VM and tracked delete paths
        // call remove_numa_dropin unconditionally, so this keeps every
        // unpinned delete cheap.
        let active = numa_harness();
        remove_numa_dropin(&active.state, &hash('a'));
        assert!(
            !active
                .systemd
                .actions()
                .iter()
                .any(|action| action.contains("daemon-reload")),
            "no drop-in on disk must not daemon-reload, got: {:?}",
            active.systemd.actions()
        );

        // A leftover drop-in is removed and reloaded even when placement is
        // inert (single-node host): a pin written under an earlier topology
        // must not outlive its VM, and the reload drops the property from an
        // already-loaded unit.
        let single_node = crate::numa::NumaTopology {
            nodes: vec![crate::numa::NumaNode {
                id: 0,
                cpus: (0..8).collect(),
                total_2m_hugepages: 0,
                total_1g_hugepages: 0,
                total_ram_mb: 64_000,
            }],
        };
        let inert = numa_harness_with(single_node);
        let unit_dir = inert.state.host.settings.systemd_unit_dir.clone();
        crate::numa::write_cpuset_dropin(&unit_dir, &hash('a'), "0-3").unwrap();
        remove_numa_dropin(&inert.state, &hash('a'));
        assert!(
            crate::numa::read_cpuset_dropin(&unit_dir, &hash('a')).is_none(),
            "the stale drop-in is removed on an inert host"
        );
        assert!(
            inert
                .systemd
                .actions()
                .iter()
                .any(|action| action.contains("daemon-reload")),
            "removing an actual drop-in reloads, got: {:?}",
            inert.systemd.actions()
        );
    }

    #[test]
    fn delete_removes_the_dropin_of_a_vm_reconciled_as_unpinned() {
        // A drop-in whose cpuset matches no node after a topology change
        // between restarts leaves the VM reconciled as unpinned
        // (numa_node None). Delete must still remove the file: systemd
        // would apply it to a future controller with the same vm_hash.
        let harness = numa_harness();
        let state = &harness.state;
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let vm_id = hash('a');

        insert_adopted(state, &vm_id, 2, 9);
        crate::numa::write_cpuset_dropin(&unit_dir, &vm_id, "0-1").unwrap();
        reconcile_numa_ledger(state);
        assert_eq!(entry_snapshot(state, &vm_id).unwrap().numa_node, None);

        delete_vm(state, &vm_id, false).unwrap();
        assert!(
            crate::numa::read_cpuset_dropin(&unit_dir, &vm_id).is_none(),
            "the stale drop-in must not outlive the VM"
        );
        assert_eq!(allocated(state, 0), 0, "nothing was ever reserved");
    }

    #[test]
    fn reconcile_treats_unknown_placement_as_unpinned_and_reregisters_known() {
        let harness = numa_harness();
        let state = &harness.state;
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let pinned = hash('c');
        let unpinned = hash('b');

        insert_adopted(state, &pinned, 2, 9);
        insert_adopted(state, &unpinned, 3, 10);
        // The pinned VM has an effective AllowedCPUs drop-in (node 0); the
        // unpinned one (a pre-NUMA adoption) has none.
        crate::numa::write_cpuset_dropin(&unit_dir, &pinned, "0-3").unwrap();

        reconcile_numa_ledger(state);

        assert_eq!(entry_snapshot(state, &pinned).unwrap().numa_node, Some(0));
        assert_eq!(
            entry_snapshot(state, &unpinned).unwrap().numa_node,
            None,
            "an adopted VM with no drop-in is unpinned, not node 0"
        );
        // Only the pinned VM's vCPUs count against the ledger.
        assert_eq!(allocated(state, 0), 2);
        assert_eq!(allocated(state, 1), 0);
    }

    #[test]
    fn single_node_host_is_inert_for_placement_and_pinning() {
        // FIX 1: a one-node host (every CONFIG_NUMA box has node0) must behave
        // exactly like a non-NUMA host: no placement, no drop-in, no
        // daemon-reload, no reservation, and VmInfo.numa_node stays None. The
        // topology is STILL reported (HostInfo.numa_nodes) for the one node.
        let harness = numa_harness_with(one_node_topology());
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        // Reporting is retained even though placement is inert.
        assert!(!state.numa.is_placement_active());
        assert_eq!(
            state.numa.nodes.len(),
            1,
            "the single node is still reported"
        );

        let (entry, running) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert!(running);
        assert_eq!(entry.numa_node, None, "no placement on a single-node host");

        let info = crate::service::vm_info_message(
            state,
            &entry,
            running,
            entry_liveness(state, &entry),
            now_ns(),
        );
        assert_eq!(info.numa_node, None);

        // No AllowedCPUs drop-in, no reservation.
        assert!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id)
                .is_none(),
            "a single-node host writes no drop-in"
        );
        assert_eq!(allocated(state, 0), 0);

        // No daemon-reload preceded the enable/start (the drop-in path is
        // never entered): just enable + start, exactly as before C1.
        let unit = controller_unit_name(&vm_id);
        assert_eq!(
            harness.systemd.actions(),
            vec![format!("enable {unit}"), format!("start {unit}")],
        );
    }

    #[test]
    fn two_vms_pack_first_then_spill_to_node_one() {
        // FIX 7: at the lifecycle level, VM1 fills node 0 and VM2 lands on
        // node 1 with node 1's cpuset and its own drop-in.
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();

        let vm1 = hash('a');
        let mut req1 = spec(&vm1, &root);
        req1.vcpus = 4; // fills node 0 (cpus 0-3)
        let (entry1, _) = create_vm(state, req1).unwrap();
        assert_eq!(entry1.numa_node, Some(0));
        assert_eq!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm1),
            Some("0-3".to_string())
        );

        let vm2 = hash('b');
        let (entry2, _) = create_vm(state, spec(&vm2, &root)).unwrap();
        assert_eq!(
            entry2.numa_node,
            Some(1),
            "node 0 full, VM2 spills to node 1"
        );
        assert_eq!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm2),
            Some("4-7".to_string()),
            "VM2 is pinned to node 1's cpuset"
        );
        assert_eq!(allocated(state, 0), 4);
        assert_eq!(allocated(state, 1), 1);
    }

    #[test]
    fn stop_keeps_the_numa_reservation() {
        // FIX 7 characterization: stop must NOT release the reservation (and
        // start must not re-place); the node's allocated count is unchanged
        // across a stop.
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(allocated(state, 0), 1);

        stop_vm(state, &vm_id).unwrap();
        assert_eq!(
            allocated(state, 0),
            1,
            "stop keeps the reservation (delete releases, not stop)"
        );
    }

    #[test]
    fn recreate_over_a_stopped_vm_does_not_double_count() {
        // FIX 2: create -> stop (keeps the entry + reservation) -> create the
        // same hash. The stale entry's LIVE reservation must be released
        // before the new placement re-allocates, so the node does not
        // double-count.
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(allocated(state, 0), 1);

        stop_vm(state, &vm_id).unwrap();
        assert_eq!(allocated(state, 0), 1, "stop keeps the reservation");

        // Re-create the same VM: the stale reservation is released and a fresh
        // one is taken, netting the SAME count (not two).
        let (entry, _) = create_vm(state, spec(&vm_id, &root)).unwrap();
        assert_eq!(entry.numa_node, Some(0));
        assert_eq!(
            allocated(state, 0),
            1,
            "the node's vCPUs did not double across stop->recreate"
        );
        assert_eq!(allocated(state, 1), 0);
    }

    #[test]
    fn a_boot_failure_after_placement_releases_the_reservation_and_dropin() {
        // FIX 7: a create that fails AFTER place_vm_numa must release the
        // reserved vCPUs and remove the drop-in, leaving the ledger at zero.
        let (host, _tmp) = numa_host();
        // A systemd whose controller never goes active: start records the
        // action but the state reads back "failed", failing the boot.
        struct FailingSystemd(Arc<FakeSystemd>);
        impl crate::units::UnitStateSource for FailingSystemd {
            fn unit_states(
                &self,
                units: &[String],
            ) -> Result<std::collections::HashMap<String, crate::units::UnitLiveness>, UnitsError>
            {
                self.0.unit_states(units)
            }
            fn controller_units(
                &self,
            ) -> Result<std::collections::HashMap<String, bool>, UnitsError> {
                self.0.controller_units()
            }
            fn get_active_state(&self, _unit: &str) -> String {
                "failed".to_string()
            }
            fn start(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.start(unit)
            }
            fn stop(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.stop(unit)
            }
            fn restart(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.restart(unit)
            }
            fn enable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.enable(unit)
            }
            fn disable(&self, unit: &str) -> Result<(), UnitsError> {
                self.0.disable(unit)
            }
            fn is_enabled(&self, unit: &str) -> bool {
                self.0.is_enabled(unit)
            }
        }
        let systemd = Arc::new(FakeSystemd::new());
        let mut state = crate::service::DaemonState::hermetic(
            host,
            world::WorldView::default(),
            Arc::new(FailingSystemd(systemd.clone())),
            Arc::new(StaticLogSource::default()),
        );
        state.nft = Arc::new(nft::StaticRuleset::new(bare_host_ruleset()));
        state.taps = Arc::new(FakeTapBackend::new());
        state.with_numa_topology(two_node_topology());
        let state = Arc::new(state);
        let root = state.host.settings.execution_root.clone();
        let vm_id = hash('a');

        match create_vm(&state, spec(&vm_id, &root)) {
            Err(RpcError::Internal(message)) => {
                assert!(message.contains("controller failed to start"), "{message}");
            }
            other => panic!("expected Internal, got {other:?}"),
        }
        // The reservation was released and the drop-in removed: no leak.
        assert_eq!(allocated(&state, 0), 0, "the reservation did not leak");
        assert!(
            crate::numa::read_cpuset_dropin(&state.host.settings.systemd_unit_dir, &vm_id)
                .is_none(),
            "the drop-in was removed on the failed boot"
        );
        assert!(state.world.blocking_read().entries.is_empty());
    }

    #[test]
    fn deleting_a_hidden_vm_does_not_release_the_ledger() {
        // FIX 3: a hidden VM (adoption failed, never in world.entries) was
        // NEVER registered by reconcile_numa_ledger, so its delete must NOT
        // release any vCPUs (that would steal capacity from co-located VMs).
        // The drop-in file is still removed for cleanliness.
        let harness = numa_harness();
        let state = &harness.state;
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let vm_id = seed_hidden_vm(&harness);

        // A co-located, legitimately-tracked VM holds 3 vCPUs on node 0.
        {
            let mut ledger = state
                .numa_ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ledger.register(0, 3, 0, None);
        }
        // The hidden VM has an on-disk drop-in mapping to node 0.
        crate::numa::write_cpuset_dropin(&unit_dir, &vm_id, "0-3").unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "inactive");

        delete_vm(state, &vm_id, false).unwrap();

        assert_eq!(
            allocated(state, 0),
            3,
            "the hidden delete did not touch the co-located reservation"
        );
        assert!(
            crate::numa::read_cpuset_dropin(&unit_dir, &vm_id).is_none(),
            "the hidden VM's drop-in was still removed"
        );
    }

    #[test]
    fn readopt_reconstructs_the_pin_and_counts_it_once() {
        // FIX 4: re-adopting a live-but-untracked controller with a pinned
        // drop-in stamps entry.numa_node and registers its vCPUs exactly once
        // (this path is disjoint from reconcile_numa_ledger).
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let vm_id = test_fixtures::QEMU_HASH;
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        // The live controller is pinned to node 1 (cpus 4-7); the fixture is a
        // 2-vCPU VM.
        crate::numa::write_cpuset_dropin(&unit_dir, vm_id, "4-7").unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "active");

        // A create for the same hash re-adopts it (a differing spec conflicts,
        // but the re-adoption + ledger registration still happen).
        let _ = create_vm(state, spec(vm_id, &root));

        let entry = entry_snapshot(state, vm_id).expect("the VM was re-adopted");
        assert_eq!(entry.numa_node, Some(1), "the pin was reconstructed");
        assert_eq!(
            allocated(state, 1),
            2,
            "the re-adopted VM's vCPUs are counted exactly once"
        );
        assert_eq!(allocated(state, 0), 0);
    }

    #[test]
    fn readopt_restore_failure_releases_the_reservation_but_keeps_the_dropin() {
        // Regression: if readopt's network restore fails AFTER
        // reconstruct_numa_placement has registered the VM, the ledger
        // reservation must be released, or a retry's reconstruct (and a
        // restart's reconcile_numa_ledger) would double-count this still-running
        // VM. The drop-in must NOT be removed: the controller is still running
        // pinned to it; we only failed to re-adopt it into tracking.
        let harness = numa_harness();
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let unit_dir = state.host.settings.systemd_unit_dir.clone();
        let vm_id = test_fixtures::QEMU_HASH;
        std::fs::copy(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
            root.join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        // Live controller pinned to node 1 (cpus 4-7); a 2-vCPU fixture.
        crate::numa::write_cpuset_dropin(&unit_dir, vm_id, "4-7").unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(vm_id), "active");
        // Fail the network restore that runs after placement is reconstructed.
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });

        let _ = create_vm(state, spec(vm_id, &root));

        assert!(
            entry_snapshot(state, vm_id).is_none(),
            "the failed readopt leaves the VM untracked again"
        );
        assert_eq!(
            allocated(state, 1),
            0,
            "the reservation is released on the failed restore, so a retry cannot double-count it"
        );
        assert_eq!(allocated(state, 0), 0);
        assert_eq!(
            crate::numa::read_cpuset_dropin(&unit_dir, vm_id).as_deref(),
            Some("4-7"),
            "the still-running controller's drop-in must NOT be removed on a failed readopt"
        );
    }

    #[test]
    fn a_plain_vm_is_refused_a_cc_on_card_the_daemon_cannot_move() {
        // The driver in a plain guest cannot initialise a CC-on card, so a
        // failed switch refuses the create instead of launching into it.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        match create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(msg.contains("06:00.0"), "{msg}");
                assert!(msg.contains("confidential-computing mode"), "{msg}");
            }
            other => panic!("a CC-on card must refuse a plain VM, got {other:?}"),
        }
        assert!(
            entry_snapshot(state, &hash('c')).is_none(),
            "a refused create leaves no entry"
        );
    }

    #[test]
    fn a_plain_vm_is_refused_a_devtools_card_the_daemon_cannot_move() {
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Devtools)));
        assert!(matches!(
            create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])),
            Err(RpcError::InvalidBackend(_))
        ));
    }

    #[test]
    fn a_plain_vm_takes_an_off_card_and_an_unknown_card_without_switching() {
        // Off is what the plain arm wants; None is a card outside the CC
        // device-id table (a consumer card), which today's behaviour keeps.
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0")],
            switchable_probe,
            flipping_switch,
        );
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        SWITCHES.with(|count| count.set(0));
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
        create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])).unwrap();
        assert_eq!(SWITCHES.with(|count| count.get()), 0);
        delete_vm(state, &hash('c'), false).unwrap();

        PROBED_CC_MODE.with(|mode| mode.set(None));
        create_vm(state, plain_gpu_request(&hash('d'), &root, &["06:00.0"])).unwrap();
        assert_eq!(SWITCHES.with(|count| count.get()), 0);
    }

    #[test]
    fn a_plain_vm_switches_a_cc_on_card_off_before_launch() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0")],
            switchable_probe,
            flipping_switch,
        );
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        SWITCHES.with(|count| count.set(0));
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])).unwrap();
        assert_eq!(SWITCHES.with(|count| count.get()), 1);
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::Off),
            "the cache carries the read-back, not the mode before the switch"
        );
        assert_eq!(
            state.gpu_cc_switches.lock().unwrap().get("06:00.0"),
            Some(&1)
        );
    }

    #[test]
    fn a_confidential_spec_wants_on_and_a_plain_one_off() {
        let root = std::env::temp_dir();
        assert_eq!(
            wanted_cc_mode(&spec("x", &root)),
            crate::gpu_cc::CcMode::Off
        );
        let firmware = root.join("OVMF.fd");
        assert_eq!(
            wanted_cc_mode(&snp_spec("x", &root, &firmware.to_string_lossy())),
            crate::gpu_cc::CcMode::On
        );
        // SEV and SEV-ES guests cannot drive a CC-on card either.
        let mut sev = spec("x", &root);
        sev.tee = Some(pb::TeeConfig {
            backend: pb::TeeBackend::Sev as i32,
            ..Default::default()
        });
        assert_eq!(wanted_cc_mode(&sev), crate::gpu_cc::CcMode::Off);
    }

    #[test]
    fn ensure_gpu_modes_switches_an_off_card_on_for_a_confidential_vm() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0")],
            switchable_probe,
            flipping_switch,
        );
        let state = &harness.state;
        SWITCHES.with(|count| count.set(0));
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
        let cards = validate_spec_gpus(
            state,
            &[pb::GpuConfig {
                pci_host: "06:00.0".into(),
                supports_x_vga: true,
            }],
        )
        .unwrap();
        ensure_gpu_modes(state, "vm", &cards, crate::gpu_cc::CcMode::On).unwrap();
        assert_eq!(SWITCHES.with(|count| count.get()), 1);
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            Some(crate::gpu_cc::CcMode::On)
        );
    }

    #[test]
    fn ensure_gpu_modes_refuses_a_wrong_mode_without_a_switch_backend() {
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
        let cards = validate_spec_gpus(
            state,
            &[pb::GpuConfig {
                pci_host: "06:00.0".into(),
                supports_x_vga: true,
            }],
        )
        .unwrap();
        match ensure_gpu_modes(state, "vm", &cards, crate::gpu_cc::CcMode::On) {
            Err(RpcError::InvalidBackend(msg)) => assert!(msg.contains("06:00.0"), "{msg}"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn ensure_gpu_modes_refuses_when_the_tool_fails_or_the_card_does_not_move() {
        for (switch, expected) in [
            (failing_switch as crate::gpu_cc::CcSwitch, "FSP RPC refused"),
            (
                stuck_switch as crate::gpu_cc::CcSwitch,
                "confidential-computing mode",
            ),
        ] {
            let harness =
                harness_with_gpu_switch(vec![nvidia_card("06:00.0")], switchable_probe, switch);
            let state = &harness.state;
            PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::Off)));
            let cards = validate_spec_gpus(
                state,
                &[pb::GpuConfig {
                    pci_host: "06:00.0".into(),
                    supports_x_vga: true,
                }],
            )
            .unwrap();
            match ensure_gpu_modes(state, "vm", &cards, crate::gpu_cc::CcMode::On) {
                Err(RpcError::InvalidBackend(msg)) => assert!(msg.contains(expected), "{msg}"),
                other => panic!("got {other:?}"),
            }
        }
    }

    #[test]
    fn a_card_the_switch_does_not_move_refuses_the_create() {
        // The tool exits 0 but the read-back still says On: the create is
        // refused and no card is attached to anything.
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0"), nvidia_card("07:00.0")],
            switchable_probe,
            stuck_switch,
        );
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        match create_vm(
            state,
            plain_gpu_request(&hash('c'), &root, &["06:00.0", "07:00.0"]),
        ) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!("got {other:?}"),
        }
        assert!(entry_snapshot(state, &hash('c')).is_none());
        let world = state.world.blocking_read();
        assert!(
            world
                .entries
                .values()
                .all(|entry| entry.config.gpus.is_empty())
        );
    }

    #[test]
    fn snp_card_cap_accepts_up_to_max_gpus() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0"), nvidia_card("07:00.0")],
            switchable_probe,
            flipping_switch,
        );
        let state = &harness.state;
        let cards = validate_spec_gpus(
            state,
            &[
                pb::GpuConfig {
                    pci_host: "06:00.0".into(),
                    supports_x_vga: true,
                },
                pb::GpuConfig {
                    pci_host: "07:00.0".into(),
                    supports_x_vga: true,
                },
            ],
        )
        .unwrap();
        ensure_snp_gpu_cap(&cards, crate::gpu_cc::CcMode::On).unwrap();
        ensure_snp_gpu_cap(&cards, crate::gpu_cc::CcMode::Off).unwrap();
        ensure_snp_gpu_cap(&cards[..1], crate::gpu_cc::CcMode::On).unwrap();

        let max_cards = vec![cards[0].clone(); MAX_SNP_GPUS];
        ensure_snp_gpu_cap(&max_cards, crate::gpu_cc::CcMode::On).unwrap();
        ensure_snp_gpu_cap(&max_cards, crate::gpu_cc::CcMode::Off).unwrap();
    }

    #[test]
    fn snp_card_cap_refuses_more_than_max_gpus() {
        let gpu = crate::world::AttachedGpu {
            pci_host: "06:00.0".into(),
            device_id: String::new(),
            supports_x_vga: true,
        };
        // The cap is a pure length check; repeated pci_host values are irrelevant here.
        let cards = vec![gpu; MAX_SNP_GPUS + 1];
        match ensure_snp_gpu_cap(&cards, crate::gpu_cc::CcMode::On) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(
                    msg.contains(&format!("at most {MAX_SNP_GPUS} GPU")),
                    "{msg}"
                )
            }
            other => panic!(
                "{} confidential GPUs must be refused, got {other:?}",
                cards.len()
            ),
        }
        ensure_snp_gpu_cap(&cards, crate::gpu_cc::CcMode::Off).unwrap();
        ensure_snp_gpu_cap(&cards[..MAX_SNP_GPUS], crate::gpu_cc::CcMode::On).unwrap();
    }

    #[test]
    fn a_plain_vm_on_a_non_nvidia_card_is_never_probed() {
        // The switchable probe would answer On; an AMD card must not be asked.
        let harness = harness_with_gpu_probe(vec![amd_card("06:00.0")], switchable_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])).unwrap();
        assert_eq!(crate::service::cc_mode_of(state, "06:00.0"), None);
    }

    /// A probe for a card whose register cannot be read.
    fn unreadable_probe(
        pci_host: &str,
        _device_id: &str,
    ) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError> {
        Err(crate::error::DaemonError::GpuUnreadable {
            pci_host: pci_host.to_string(),
        })
    }

    /// A probe for paths that must never read a card.
    fn panicking_probe(
        pci_host: &str,
        _device_id: &str,
    ) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError> {
        panic!("this card must never be probed: {pci_host}")
    }

    thread_local! {
        /// Per-card answers for [`per_card_probe`], keyed by pci_host.
        static CARD_MODES: std::cell::RefCell<
            std::collections::HashMap<String, Option<crate::gpu_cc::CcMode>>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }

    fn per_card_probe(
        pci_host: &str,
        _device_id: &str,
    ) -> Result<Option<crate::gpu_cc::CcMode>, crate::error::DaemonError> {
        Ok(CARD_MODES.with(|modes| modes.borrow().get(pci_host).copied().flatten()))
    }

    /// A switch that moves `06:00.0` and fails on `07:00.0`.
    fn first_card_only_switch(
        _tool: &std::path::Path,
        pci_host: &str,
        target: crate::gpu_cc::CcMode,
        _timeout: std::time::Duration,
    ) -> Result<(), crate::error::DaemonError> {
        if pci_host != "06:00.0" {
            return Err(crate::error::DaemonError::GpuModeSwitch {
                pci_host: pci_host.to_string(),
                target: target.to_string(),
                detail: "FSP RPC refused".to_string(),
            });
        }
        CARD_MODES.with(|modes| {
            modes
                .borrow_mut()
                .insert(pci_host.to_string(), Some(target))
        });
        Ok(())
    }

    fn one_card(state: &DaemonState, pci_host: &str) -> Vec<AttachedGpu> {
        validate_spec_gpus(
            state,
            &[pb::GpuConfig {
                pci_host: pci_host.into(),
                supports_x_vga: true,
            }],
        )
        .unwrap()
    }

    #[test]
    fn a_plain_vm_takes_a_card_whose_mode_cannot_be_read() {
        // Lockdown can break the BAR0 read on every card; the plain arm
        // passes it with a warning and caches nothing.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], unreadable_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])).unwrap();
        assert_eq!(crate::service::cc_mode_of(state, "06:00.0"), None);
        assert!(
            !state.gpu_cc_modes.lock().unwrap().contains_key("06:00.0"),
            "an unreadable card leaves no cache entry"
        );
    }

    #[test]
    fn a_confidential_vm_is_refused_a_card_whose_mode_cannot_be_read() {
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], unreadable_probe);
        let state = &harness.state;
        let cards = one_card(state, "06:00.0");
        match ensure_gpu_modes(state, "vm", &cards, crate::gpu_cc::CcMode::On) {
            Err(RpcError::InvalidBackend(msg)) => assert!(msg.contains("06:00.0"), "{msg}"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn a_confidential_vm_is_refused_a_card_of_unknown_mode_without_switching() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0")],
            switchable_probe,
            flipping_switch,
        );
        let state = &harness.state;
        SWITCHES.with(|count| count.set(0));
        PROBED_CC_MODE.with(|mode| mode.set(None));
        let cards = one_card(state, "06:00.0");
        match ensure_gpu_modes(state, "vm", &cards, crate::gpu_cc::CcMode::On) {
            Err(RpcError::InvalidBackend(msg)) => {
                assert!(
                    msg.contains("not in NVIDIA confidential-computing mode (probed: unknown)"),
                    "{msg}"
                );
            }
            other => panic!("got {other:?}"),
        }
        assert_eq!(SWITCHES.with(|count| count.get()), 0);
    }

    #[test]
    fn a_failed_switch_drops_the_cards_cached_mode() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0")],
            switchable_probe,
            failing_switch,
        );
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        PROBED_CC_MODE.with(|mode| mode.set(Some(crate::gpu_cc::CcMode::On)));
        match create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])) {
            Err(RpcError::InvalidBackend(msg)) => assert!(msg.contains("FSP RPC refused"), "{msg}"),
            other => panic!("got {other:?}"),
        }
        assert_eq!(
            crate::service::cc_mode_of(state, "06:00.0"),
            None,
            "the pre-switch reading must not survive a failed switch"
        );
    }

    #[test]
    fn a_failed_switch_on_the_second_card_attaches_nothing() {
        let harness = harness_with_gpu_switch(
            vec![nvidia_card("06:00.0"), nvidia_card("07:00.0")],
            per_card_probe,
            first_card_only_switch,
        );
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        CARD_MODES.with(|modes| {
            let mut modes = modes.borrow_mut();
            modes.clear();
            modes.insert("06:00.0".to_string(), Some(crate::gpu_cc::CcMode::On));
            modes.insert("07:00.0".to_string(), Some(crate::gpu_cc::CcMode::On));
        });
        match create_vm(
            state,
            plain_gpu_request(&hash('c'), &root, &["06:00.0", "07:00.0"]),
        ) {
            Err(RpcError::InvalidBackend(_)) => {}
            other => panic!("got {other:?}"),
        }
        assert!(entry_snapshot(state, &hash('c')).is_none());
        assert!(state.world.blocking_read().entries.is_empty());
        let switches = state.gpu_cc_switches.lock().unwrap();
        assert_eq!(switches.get("06:00.0"), Some(&1));
        assert_eq!(switches.get("07:00.0"), None);
    }

    #[test]
    fn a_hidden_vms_card_is_refused_to_a_create_and_never_probed() {
        // A VM hidden by a failed boot reconcile keeps its controller, which
        // may still hold the card its config names.
        let harness = harness_with_gpu_probe(vec![nvidia_card("06:00.0")], panicking_probe);
        let state = &harness.state;
        let root = state.host.settings.execution_root.clone();
        let vm_id = test_fixtures::GPU_HASH.to_string();
        let fixture = std::fs::read_to_string(
            test_fixtures::fixtures_dir().join(format!("{vm_id}-controller.json")),
        )
        .unwrap();
        let mut config: Value = serde_json::from_str(&fixture).unwrap();
        config["vm_configuration"]["gpus"] =
            serde_json::json!([{"pci_host": "06:00.0", "supports_x_vga": true}]);
        std::fs::write(
            root.join(format!("{vm_id}-controller.json")),
            config.to_string(),
        )
        .unwrap();
        harness
            .systemd
            .set_state(&controller_unit_name(&vm_id), "active");
        let adopted = world::build_world_view(
            &state.host.settings,
            harness.systemd.as_ref(),
            &state.host.gpus,
            harness.taps.as_ref(),
        );
        *state.world.blocking_write() = adopted;
        harness.taps.fail_create(|| TapError::Command {
            argv: "tuntap add name vmtap4 mode tap".to_string(),
            stderr: "Operation not permitted".to_string(),
        });
        reconcile_boot(state);
        {
            let world = state.world.blocking_read();
            assert!(world.entries.is_empty(), "the VM is hidden");
            assert_eq!(world.failed_reattach[&vm_id].gpus, vec!["06:00.0"]);
        }

        match create_vm(state, plain_gpu_request(&hash('c'), &root, &["06:00.0"])) {
            Err(RpcError::InsufficientResources(msg)) => {
                assert!(msg.contains("already attached to a VM"), "{msg}");
            }
            other => panic!("got {other:?}"),
        }
        crate::service::refresh_cc_modes(state);
        assert_eq!(crate::service::cc_mode_of(state, "06:00.0"), None);
    }
}
