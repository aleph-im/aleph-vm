#!/bin/busybox sh
# /init - runs inside the VM as PID 1
#
# Minimal measured-boot init for the aleph-vm SEV-SNP backport. Adapted from the
# aleph-cvm donor: the LUKS encrypted-rootfs branch and the compose workload
# volume branch are stripped (design section 6 non-goals). What remains is the
# core measured-boot chain: bring up networking, verify + mount the
# dm-verity-protected rootfs (or plain-mount if no roothash), start the
# attestation agent, chroot into the rootfs and wait on that /sbin/init,
# powering off when it exits. See rust-port-divergences.
#
# The mounts/networking prologue and the wait_for_rootfs_blkdev/wait_for_dev/
# prepare_chroot helpers live in init-common.sh, shared with init-instance.sh.

# shellcheck disable=SC1091  # /bin/init-common.sh only exists inside the initrd
. /bin/init-common.sh

# TDX only (no-op otherwise): verify the descriptor drive and merge its tokens
# into $cmdline_tokens before anything below parses them.
read_tdx_descriptor

# Parse boot mode from the measured tokens (the cmdline, plus the TDX
# descriptor's tokens when there is one).
# shellcheck disable=SC2154  # cmdline_tokens is set by init-common.sh
roothash=$(echo "$cmdline_tokens" | /bin/busybox sed -n 's/.*\broothash=\([0-9a-fA-F]*\).*/\1/p')
# Parse the V-PROGRAM workload root hash, if present. `\b` requires a
# non-word character immediately before the match: since "_" and letters are
# both word characters, `\broothash=` above never matches inside
# "workload_roothash=" (no boundary between the "d" of "workload" and the "_"
# that follows, nor between that "_" and "r"), and this `\bworkload_roothash=`
# match is unambiguous on its own. The two tokens never cross-match.
workload_roothash=$(echo "$cmdline_tokens" | /bin/busybox sed -n 's/.*\bworkload_roothash=\([0-9a-fA-F]*\).*/\1/p')

# Verified data volumes: comma-joined roothashes, lowercase hex only (the
# schema and daemon both pin lowercase). Same \b reasoning as above: no
# other token ends in "verified_volumes". Capture up to the next space (not
# a charset restricted to [0-9a-f,]): a malformed token must reach
# mount_verified_volumes' anchored grep so it is the one gate that decides
# well-formedness, rather than silently truncating to an empty capture here.
# shellcheck disable=SC2034  # verified_volumes is consumed by mount_verified_volumes (init-common.sh), not here
verified_volumes=$(echo "$cmdline_tokens" | /bin/busybox sed -n 's/.*\bverified_volumes=\([^ ]*\).*/\1/p')

# Wait for the rootfs block device to appear.
wait_for_rootfs_blkdev
if [ -z "$blkdev" ]; then
    echo "init: FATAL: no block device found"
    exec /bin/busybox poweroff -f
fi

/bin/busybox mkdir -p /mnt/root

# Guest firewall (stateless; the kernel has no conntrack). Inbound TCP can
# open a connection only on 8443 (the attest-agent); lo is open. On the
# pinned ephemeral range it admits every TCP segment except SYN-without-ACK
# (replies to guest-opened connections) and UDP from sport 53 of each
# /etc/resolv.conf nameserver (DNS replies), plus ND/PMTU icmp/icmpv6.
# UDP sources are spoofable: the workload must not serve UDP in that range.
# Must run after prepare_chroot (final resolv.conf). Rationale and residual
# surface: docs/architecture/confidential.md. Keep byte-identical in init.sh,
# init-compose.sh, init-gpu.sh (tests/test_guest_firewall.py).
setup_firewall() {
    local port_lo port_hi key ns family dns_rules
    port_lo=32768
    port_hi=60999
    echo "${port_lo} ${port_hi}" > /proc/sys/net/ipv4/ip_local_port_range \
        || echo "init: warning: could not pin ip_local_port_range to ${port_lo}-${port_hi}"
    /bin/busybox insmod /lib/modules/nfnetlink.ko 2>&1 || echo "init: warning: insmod nfnetlink.ko failed"
    /bin/busybox insmod /lib/modules/nf_tables.ko 2>&1 || echo "init: warning: insmod nf_tables.ko failed"
    if /bin/nft -f - <<NFT
table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		tcp dport 8443 accept
		tcp dport ${port_lo}-${port_hi} tcp flags & (syn | ack) != syn accept
		icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
	}
}
NFT
    then
        echo "init: firewall active (drop inbound except tcp/8443, loopback, replies to guest-opened connections, and ND/PMTU icmp)"
    else
        echo "init: FATAL: failed to install guest firewall"
        exec /bin/busybox poweroff -f
    fi
    dns_rules=0
    if [ -f /etc/resolv.conf ]; then
        while read -r key ns _; do
            [ "$key" = nameserver ] || continue
            if echo "$ns" | /bin/busybox grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
                family=ip
            elif echo "$ns" | /bin/busybox grep -Eq '^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$'; then
                family=ip6
            else
                echo "init: warning: nameserver '${ns}' is not a plain address; no DNS replies admitted from it"
                continue
            fi
            if /bin/nft add rule inet filter input "$family" saddr "$ns" udp sport 53 udp dport "${port_lo}-${port_hi}" accept; then
                echo "init: firewall admits DNS replies from ${ns}"
                dns_rules=$((dns_rules + 1))
            else
                echo "init: warning: could not admit DNS replies from ${ns}"
            fi
        done < /etc/resolv.conf
    fi
    [ "$dns_rules" -gt 0 ] || echo "init: warning: no usable nameserver in /etc/resolv.conf; DNS over UDP will get no replies"
}

# Load dm-verity kernel modules if verity is requested (platform rootfs
# and/or workload volume: either token alone is enough to need dm-verity).
if [ -n "$roothash" ] || [ -n "$workload_roothash" ]; then
    echo "init: loading dm-verity kernel modules"
    /bin/busybox insmod /lib/modules/dm-mod.ko 2>&1 || echo "init: warning: insmod dm-mod.ko failed"
    /bin/busybox insmod /lib/modules/dm-bufio.ko 2>&1 || echo "init: warning: insmod dm-bufio.ko failed"
    /bin/busybox insmod /lib/modules/dm-verity.ko 2>&1 || echo "init: warning: insmod dm-verity.ko failed"
    # Create device-mapper control node (not auto-created without udev).
    /bin/busybox mkdir -p /dev/mapper
    /bin/busybox mknod /dev/mapper/control c 10 236
fi

if [ -n "$roothash" ]; then
    # dm-verity: wait for the platform hash tree device (/dev/vdb).
    if wait_for_dev /dev/vdb; then
        hashdev="/dev/vdb"
    else
        echo "init: FATAL: roothash set but /dev/vdb (hash tree) not found"
        exec /bin/busybox poweroff -f
    fi

    echo "init: setting up dm-verity on ${blkdev} with hash tree ${hashdev}"
    echo "init: roothash=${roothash}"
    if /bin/veritysetup open "$blkdev" verity-root "$hashdev" "$roothash" 2>&1; then
        echo "init: mounting /dev/mapper/verity-root"
        if ! /bin/busybox mount -t ext4 -o ro /dev/mapper/verity-root /mnt/root; then
            echo "init: FATAL: verity mount failed"
            exec /bin/busybox poweroff -f
        fi
    else
        echo "init: FATAL: dm-verity verification failed - rootfs may be tampered"
        exec /bin/busybox poweroff -f
    fi
else
    # No dm-verity: direct mount (backwards compatible)
    echo "init: mounting ${blkdev} (no dm-verity)"
    if ! /bin/busybox mount -o ro "$blkdev" /mnt/root; then
        echo "init: WARNING: read-only mount failed; falling back to a writable mount"
        echo "init: WARNING: the rootfs is NOT integrity-protected on this path"
        if ! /bin/busybox mount "$blkdev" /mnt/root; then
            # Nothing to run: without a rootfs the rest of this script would
            # prepare an empty chroot and start the attest-agent proxying to
            # nothing. Fail closed like every other flavor does.
            echo "init: FATAL: rootfs mount failed"
            exec /bin/busybox poweroff -f
        fi
    fi
fi

# V-PROGRAM workload volume: verity-verify and mount the workload data disk
# (/dev/vdc) against its hash tree (/dev/vdd), distinct devices from the
# platform rootfs (/dev/vda) and its hash tree (/dev/vdb) above. Only present
# when the daemon attached a workload; when workload_roothash is empty this
# whole block is skipped and behavior is unchanged (platform /sbin/init runs
# below, as today).
if [ -n "$workload_roothash" ]; then
    if ! wait_for_dev /dev/vdc; then
        echo "init: FATAL: workload_roothash set but /dev/vdc (workload data) not found"
        exec /bin/busybox poweroff -f
    fi
    if ! wait_for_dev /dev/vdd; then
        echo "init: FATAL: workload_roothash set but /dev/vdd (workload hash tree) not found"
        exec /bin/busybox poweroff -f
    fi

    echo "init: setting up dm-verity on /dev/vdc with hash tree /dev/vdd (workload)"
    echo "init: workload_roothash=${workload_roothash}"
    if /bin/veritysetup open /dev/vdc verity-workload /dev/vdd "$workload_roothash" 2>&1; then
        /bin/busybox mkdir -p /mnt/workload
        echo "init: mounting /dev/mapper/verity-workload"
        if ! /bin/busybox mount -t ext4 -o ro /dev/mapper/verity-workload /mnt/workload; then
            echo "init: FATAL: workload verity mount failed"
            exec /bin/busybox poweroff -f
        fi
    else
        echo "init: FATAL: dm-verity verification failed for the workload volume - it may be tampered"
        exec /bin/busybox poweroff -f
    fi
fi

# Prepare only the chroot that will actually run its /sbin/init: when a
# workload volume is mounted, the workload runs INSTEAD OF the platform
# /sbin/init, so the bind mounts (proc, sys, dev, secrets, DNS) belong in
# /mnt/workload and preparing /mnt/root would be wasted work (and vice versa).
if [ -n "$workload_roothash" ]; then
    prepare_chroot /mnt/workload
    mount_verified_volumes /mnt/workload
else
    prepare_chroot /mnt/root
    # No-op without volumes; fatal if volumes were declared without a
    # workload (the helper checks).
    mount_verified_volumes /mnt/root
fi

# Install the guest firewall BEFORE starting the workload, so the app can never
# be reached directly even during the window before the agent is up.
setup_firewall

# When a V-PROGRAM workload is mounted, its /sbin/init (the workload
# entrypoint, e.g. fib-service) runs INSTEAD OF the baked platform
# /sbin/init (the busybox httpd fallback used when no workload is present).
if [ -n "$workload_roothash" ]; then
    guest_root=/mnt/workload
else
    guest_root=/mnt/root
fi
if [ ! -x "$guest_root/sbin/init" ]; then
    # dm-verity already proved the volume authentic, so a missing /sbin/init
    # means a malformed image: fail closed like every other error path
    # instead of leaving the attest-agent proxying to a dead upstream.
    echo "init: FATAL: no /sbin/init found in $guest_root"
    exec /bin/busybox poweroff -f
fi

# Start the attestation agent (after rootfs mount). Plain HTTP in local
# mode, see start_attest_agent in init-common.sh.
start_attest_agent

# Fail-closed supervision (same as init-compose.sh): wait on the guest's PID
# specifically, not on all children. A bare `wait` would keep the VM, and its
# live attested TLS endpoint, up after the workload died, with the agent
# proxying to a dead upstream; instead a dead workload takes the VM down.
echo "init: starting /sbin/init from $guest_root"
/bin/busybox chroot "$guest_root" /sbin/init &
guest_pid=$!
wait "$guest_pid"
echo "init: /sbin/init exited; powering off"
exec /bin/busybox poweroff -f
