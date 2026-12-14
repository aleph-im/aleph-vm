# Confidential computing

Aleph-vm offers to launch confidential VM with AMD SEV. This is also known as TEE, Trusted Execution Environment.

This is only supported for instances using Qemu as their hypervisor.

## Life cycle
First, a user creates a VM message and sends it with notify_allocate. This notifies the orchestrator about the creation of the new VM.  
The user fetches the platform certificate, validates its chain again AMD root certificate.
The user must then upload so-called Guest Owner certificates (created with sevctl) to create an encrypted channel between the user and the Security Processor.

Once  uploaded, the VM is started in Qemu in stopped mode: Qemu will allocate the RAM for the VM, load the firmware inside it and then let the AMD Security Processor encrypt the memory. Once this is done, the SEV endpoints allow to retrieve a measure of the memory of the VM and to decide whether to inject a user secret in the VM. Upon secret injection, the VM is launched, i.e. the VM CPU is started and goes through the boot sequence of the VM.

The end result is a virtual machine that is accessible through SSH and is completely encrypted in RAM, making it inaccessible from the point of view of the hypervisor.

```mermaid
flowchart TD
    A[Start] -->|Allocate VM on CRN| B(CRN: Check payment, download image, volume)
    B --> |Download certificate from CRN| C(User: Validate Certificate again CHAIN)
    C --> |Create session certificates| D[Certificates file created]
    D --> |Send certificate to CRN to init sessions | E[CRN: Launch VM with firmware with encrypted communication channel]
    E --> |Fetch measurement from VM| F[User: Calculate it's own measurement and verify them again the CRN's]
    F --> | if ok: Send secret in encrypted channel | G[CRN: Start and unlock VM]
```
    

# CRN Side

## Hardware requirement
4th Generation AMD EPYC™ Processors with SEV support.

This includes the [9004 Series Processors and 8004 Series Processors](https://www.amd.com/en/products/processors/server/epyc/4th-generation-9004-and-8004-series.html#tabs-4380fde236-item-2130f0d757-tab).

Note that the [4004 Series Processors do not provide SEV](https://www.amd.com/en/products/processors/server/epyc/infinity-guard.html) and are therefore not supported.

> ℹ️ The 4th Generation requirement stems from security vulnerabilities discovered in SEV on Zen3 and earlier architectures.

## Requirements for the CRN
* Support must be [enabled in the computer BIOS](https://www.amd.com/content/dam/amd/en/documents/epyc-technical-docs/tuning-guides/58207-using-sev-with-amd-epyc-processors.pdf) (see Section 2.1). 
* The kernel and platform must support SEV. (e.g Ubuntu 24.04 support it by default) 
* [sevctl](https://github.com/virtee/sevctl) (deprecated) and/or
  [snphost](https://github.com/virtee/snphost) must be installed. Both are included in
  the aleph-vm Debian package, at `/opt/sevctl` and `/opt/snphost`.
* QEMU must be installed.

Check with `snphost ok` (SEV-SNP) or the deprecated `sevctl ok`
(SEV/SEV-ES) that the system supports the expected generation. The sample
below is the deprecated `sevctl ok` output; `snphost ok` prints its own
per-test PASS/SKIP/FAIL lines.

```[ PASS ]   - Secure Encrypted Virtualization (SEV)```



See AMD DOC for more info on enabling SEV for your system
https://www.amd.com/fr/developer/sev.html


## Enabling the confidential computing feature in aleph-vm

Enable SEV in the configuration of `aleph-vm`, by default in `/etc/aleph-vm/supervisor.env`:
```
ALEPH_VM_ENABLE_QEMU_SUPPORT=1
ALEPH_VM_ENABLE_CONFIDENTIAL_COMPUTING=1

```

After launching the server you can check the endpoint
http://localhost:4020/status/config and verify that ENABLE_CONFIDENTIAL_COMPUTING is true

## What 2.1 changes for a confidential CRN

### Intel TDX is not a launch path yet

The supervisor daemon reports whether the host supports TDX, and the TDX
attestation verifier is in the tree, but there is no TDX launch path on a
CRN. An instance message asking for a measured TDX mode is rejected up front
(`<mode> instances are not supported by this CRN`) before any download,
rather than failing later on a firmware resolve that would hide the real
cause. The measured mode a CRN can launch remains SEV-SNP, alongside the
SEV path described above.

### Confidential NVIDIA GPUs

A CRN with NVIDIA cards in confidential-computing mode advertises them on
`/about/capability` as `properties.tee.nvidia_cc.devices`, so a scheduler
can place a confidential GPU workload on a host that can actually run one.
A card is advertised only when all of the following hold:

* It is an NVIDIA Hopper or Blackwell card whose CC mode reads `on`. The
  mode is set with NVIDIA's `gpu-admin-tools` and read back by the daemon
  from a BAR0 register, so it needs no driver on the host. `devtools` mode
  lifts the profiling blocks and is not confidential, so it is not
  advertised; a card whose mode could not be read advertises nothing.
* The card is free (no VM owns it) and bound to `vfio-pci`.
* `ALEPH_VM_ENABLE_GPU_SUPPORT=1`, and `pciutils` is installed: the daemon
  calls `lspci` for its inventory and refuses to start without it. It is a
  dependency of the Debian package from 2.1 on.
* The host can launch SEV-SNP. `nvidia_cc` is advertised only alongside
  `sev_snp`, since a confidential GPU on a host that cannot launch a
  confidential guest is not a usable capability.

If the agent cannot reach the supervisor it withholds the `nvidia_cc` block
with a warning and leaves the rest of `/about/capability` intact.

When a card is actually attached to an SEV-SNP guest, the daemon re-reads
its CC mode at create time rather than trusting the inventory cache: an
operator can switch a card off between two polls, and a stale `on` would
hand the owner hardware the guest cannot trust. Anything but `on`, including
a card that cannot be read, fails the create. The 64-bit MMIO window the
guest needs is sized from the card's real BARs and passed through firmware
configuration, which is not a measurement input, so attaching a card does
not move the launch measurement.

### V-PROGRAM launch measurements changed

The measured guest image changed substantially in 2.1: a newer LTS guest
kernel built from a whitelist configuration, a content-only initrd, and a
rebuilt attestation agent inside it. Every one of those is a measurement
input, so the launch measurement a 2.1 runtime produces differs from the one
an earlier release produced.

Runtime bundles and their manifests must therefore be rebuilt from the 2.1
image outputs and republished, and V-PROGRAM messages repointed at the new
`runtime.ref`. A client that verifies a guest against a measurement recorded
for an older bundle will not match a guest launched from the 2.1 runtime,
and the mismatch is indistinguishable from a real attestation failure.


# User side
The user wanting to launch the VM, referred as the Guest Owner.

The aleph-sdk-python and the aleph-client provide way to launch , validate and start the VM.

## Create an encrypted VM image

The user must create a virtual machine disk image that has been encrypted using a password of their choice.
Follow the instruction here: https://github.com/aleph-im/aleph-vm/blob/dev-confidential/examples/example_confidential_image/README.md

## OVMF Launcher Firmware
The OMVF file, a UEFI firmware for virtual machines, handle launching the confidential VM.
It receives the secret (decryption key) in a secure manner and pass it to the VM bootloader (see Boot process section).

Aleph.im provide a default one, destined to work with confidential image created following the procedure described above.


In the usual case a user would just create an encrypted VM image but they might also provide a customised firmware in the `firmare` field  of `trusted_execution`.    

See [the instructions on how the Firmware is built](runtimes/ovmf/README.md)

The hash from the Firmware is needed to validate if it's the one launched the CRN.


# Implementation details
## Aleph-message
on Instance type message, we check if the `content.environment.trusted_execution` is set  

```
    "trusted_execution": {
        "policy": 1,
        "firmware": "e258d248fda94c63753607f7c4494ee0fcbe92f1a76bfdac795c9d84101eb317"
    }
```

* Firmware is an [IPFS CID](https://docs.ipfs.tech/concepts/content-addressing/) reference to the OVMF firmware file (see OVMF firmware section)
* policy is an AMD SEV Policy (for now we only expose if AMD SEV and SEV-ES are supported)


## Boot process
The following diagram describes the different pieces of the VM boot process.

![Boot process](./images/boot_process.drawio.png)

* OVMF: UEFI firmware (see section above), finds the bootloader and launches it
* GRUB, the boot loader, decrypts the VM image and jumps to it.
* GRUB configuration files: the unencrypted script looks for the user disk decryption password injected during
  the SEV boot process, then jumps to a complete Grub configuration file provided by the user inside the VM
  image.
* Kernel + initrd + root filesystem: The OS of the VM.

OVMF and Grub must be unencrypted. This means that the VM supervisor can alter these pieces at will.
It is therefore crucial that these pieces are part of the launch measurement retrieved during the SEV
sequence.

The  process documented in `runtimes/ovmf/README.md` can be used to generate a firmware image that combines OVMF and Grub
into one binary.


## Detailed sequence with endpoints 
```mermaid
sequenceDiagram
    participant Qemu
    participant CRN
    actor User
    CRN->>User: Fetch platform certificate (GET /about/certificates/)
    Note right of User: Generate via sevctl using the platfom certificate:<br> TIK, TEK, GODH, Session
    User->>CRN:Upload certificates POST /control/machine/{ref}/confidential/inialize
    Note over CRN,User:session.b64, godh.b64
    CRN->>Qemu: Run qemu process (pass session, godh, image, ovmf)
    Note left of Qemu: Emulator is in stopped state
    User->>CRN: Fetch measurement   (GET /control/machine/{ref}/confidential/measurement)
    Qemu->>CRN: Retrieve launch measurement (via qmp)
    CRN->>User:   Measurements (SEV version, policy, firmware hash, signature) 
    Note right of User: Verify measuremetn signature
    Note right of User: Encrypt secret using TEK key
    User->>CRN: Pass encoded secrets (POST /control/machine/{ref}/confidential/inject_secret)
    CRN->>Qemu: Inject secret (via qmp)
    CRN->>Qemu: Start VM (via qmp)
    Note left of Qemu: Emulator is in started state, VM Boot
    User->>Qemu: SSH or other interaction
```

# Development and debugging

See QEMU.md in general for QEMU related developement

 ## Note on systemd in dev
 If you use a local copy  of aleph-vm, for example a version you are developping on, by default  systemd will still use the system version  of  the  aleph controller. It is necessary to modify 
 `/etc/systemd/system/aleph-vm-controller@.service` to point  to your version.
 
 For example here is what I use
 ```
 [Unit]
Description=Aleph VM %i Controller Olivier
After=network.target

[Service]
Type=simple
RestartSec=5s
PrivateTmp=yes
NoNewPrivileges=true
WorkingDirectory=/home/olivier/pycharm-aleph-vm/src
Environment=PYTHONPATH=/home/olivier/pycharm-aleph-vm/src:$PYTHONPATH
ExecStart=/home/olivier/.virtualenvs/aleph-vm/bin/python3 -m aleph.vm.controllers --config=/var/lib/aleph/vm/%i-controller.json
Restart=no

[Install]
WantedBy=multi-user.target
```

After modification use the following command to have the modification taken into account
```shell
sudo systemctl daemon-reload
```

# Testing

After initializing the VM you can check it's status with:
`sudo systemctl status aleph-vm-controller@decadecadecadecadecadecadecadecadecadecadecadecadecadecadecadeca.service`

and see the logs with
` sudo journalctl -u aleph-vm-controller@decadecadecadecadecadecadecadecadecadecadecadecadecadecadecadeca.service`

**Important**
 
If you modify your base image between tests, you will need to delete the image file on disk (which is a delta of the base image)
For example using :
`sudo rm /var/lib/aleph/vm/volumes/persistent/decadecadecadecadecadecadecadecadecadecadecadecadecadecadecadeca/rootfs.qcow2`

Ensure the VM controller is stopped before!
`sudo systemctl stop aleph-vm-controller@decadecadecadecadecadecadecadecadecadecadecadecadecadecadecadeca.service`

 Between your test you can also stop the execution by sending an empty allocation.
 `/control/allocations` requires an EIP-191 signature from a signer listed in
 `ALEPH_VM_AUTHORIZED_ALLOCATION_SIGNERS`; `scripts/sign_allocation_request.py`
 builds the header:

```shell
### Stop all VMs
BODY='{"persistent_vms": [], "instances": []}'
AUTH=$(printf '%s' "$BODY" | python3 scripts/sign_allocation_request.py \
    --key 0xYourSignerPrivateKey --path /control/allocations)
curl -X POST -H "Content-Type: application/json" -H "Authorization: $AUTH" \
    -d "$BODY" http://localhost:4020/control/allocations
```

## snphost and sevctl

`snphost` is the maintained host utility for AMD SEV-SNP. `sevctl` is
deprecated and remains available for the legacy SEV guest-owner workflow.
They are not drop-in replacements:

| Task | `sevctl` (legacy) | `snphost` (SNP) |
| --- | --- | --- |
| Platform generation | SEV, SEV-ES, SEV-SNP probe | SEV-SNP host |
| Platform certificate chain | `sevctl export FILE` | `snphost fetch ca` + `fetch vek`, then `import` to GHCB |
| GHCB certificate chain | no import/export | `snphost import` / `export` |
| Guest-owner OCA and launch sessions | `generate`, `provision`, `session` | not provided |
| Measurement / secret / VMSA build | `measurement build`, `secret build`, `vmsa` | not provided |
| Host state | `show flags`, `show guests`, `verify` | `show tcb`, `identifier`, `guests`, `verify certs` |
| SNP platform config | `reset` | `config set/reset`, `commit` |
| VLEK | not provided | `fetch`, `verify`, `vlek-load` |

Aleph-VM still uses `sevctl export` for the `/about/certificates` platform
certificate archive. `snphost export` decodes a GHCB chain instead and is not
a direct replacement for that endpoint yet.

## Sevctl (deprecated)

Most operations done by `sevctl` are implemented in [aleph-sdk-python](https://github.com/aleph-im/aleph-sdk-python), either by calling it, calling the relevant endpoint
or by reimplementing the functionality in python. Here is a primer in case you need to call it manually.

### Install `sevctl`
If you are not taking the version from the debian package, you can install sevctl manually with cargo

Requirements:
 * `cargo`

On Ubuntu/ Debian install it via `apt install cargo` (as root)

To build and install sevctl
```cargo install  sevctl```

Ensure $HOME/.cargo/bin is in your PATH to launch it manually.

To configure which bin aleph-vm use, set the environment variable
```
ALEPH_VM_SEV_CTL_PATH=/home/olivier/.cargo/bin/sevctl
```

Alternatively, `sevctl` can be build from `git` : ```cargo install  --git  https://github.com/virtee/sevctl```


## Example Commands
## Generate session key
You can generate the sessions keys using sevctl
1. Export the platform key
 `sudo sevctl export  platform.pem`
2. Create the sessions files
   `sevctl session platform.pem 0x1 dwdw`
   
This will create the files `vm_godh.b64`,  `vm_session.b64`,  `vm_tek.bin`,  `vm_tik.bin` in your current directory 

### Calculate measurement

```shell
RUST_LOG=trace sevctl measurement build
  --api-major 01 --api-minor 55 --build-id 24 --policy 1
  --tik ~/pycharm-aleph-sdk-python/decadecadecadecadecadecadecadecadecadecadecadecadecadecadecadeca_tik.bin
  --firmware /usr/share/ovmf/OVMF.fd
  --nonce URQNqJAqh/2ep4drjx/XvA
  ```

### Debug
To enable debugging log,  set the environment variable 
```env
RUST_LOG=trace
```