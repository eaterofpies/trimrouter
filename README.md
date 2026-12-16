# trimrouter

`trimrouter` is a lightweight, self-contained NATting router written in Rust, designed to run as the initialization process (PID 1) in a minimalist Linux virtual machine or bare-metal environment. 

It manages virtual filesystems, signal forwarding, orphan reaping, and launches an asynchronous network controller managing routing, firewall, and local network services without requiring any userspace helper utilities (such as `ip`, `iptables`, or `dnsmasq`).

---

## Warning & Disclaimer
> [!WARNING]
> **DO NOT TRUST OR USE THIS SOFTWARE IN PRODUCTION.**
> This project is an experimental prototype and learning exercise. It has not undergone formal security audits. Under no circumstances should this software be trusted to secure any real-world networks or production systems.

---

## Key Features

- **Init Process (PID 1)**: Mounts virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`), reaps orphaned processes, handles termination signals, integrates with hardware watchdog timers (`/dev/watchdog`) with asynchronous health checks, and monitors ACPI power button events to gracefully power down the virtual machine.
- **Kernel Module Autoloading**: Bundles a built-in `modprobe` emulator; listens for `NETLINK_KOBJECT_UEVENT` broadcasts and automatically loads required kernel modules at startup and on device hotplug, with no external `modprobe` binary required.
- **Dynamic Interface Lifecycle**: Monitors Linux kernel Netlink multicast link events to hotplug interfaces, rename them dynamically by MAC, configure IP addresses, and orchestrate service lifecycles.
- **Kernel-Space NAT & Routing**: Interacts directly with the Linux kernel using Netlink sockets (`NETLINK_ROUTE` and `NETLINK_NETFILTER`) to manage interface states, IP assignments, default routes, Source NAT (Masquerading), and Destination NAT (Inbound Port Forwarding).
- **Stateful Firewall**: Implements atomic `nftables` `filter_input` and `filter_forward` chains that drop all unsolicited incoming and forwarded traffic from the WAN interface by default, while supporting declarative port forwarding rules to LAN destinations.
- **Embedded Network Services**:
  - **DHCP Client (WAN)**: Handles dynamic leases and unicast renewals on the WAN interface, isolated in a sandboxed worker communicating with the parent raw socket router over IPC.
  - **DHCP Server (LAN)**: Manages LAN lease allocations, address conflicts, and static reservations via sandboxed worker IPC, with raw packet I/O and frame encoding handled by the parent supervisor.
  - **DNS Forwarder/Proxy (LAN)**: Accepts inbound queries over both UDP and TCP (RFC 7766), resolves local split-horizon hostnames (`.lan`), serves cached records at wire speed, enforces per-client token-bucket rate limiting, and delegates upstream UDP/TCP queries through the parent supervisor with ephemeral port randomization (RFC 5452) and spoofing defense.
  - **NTP Client (SNTP)**: Periodically synchronizes the router system time from `time.google.com`.
  - **Web Dashboard & Observability (LAN)**: Always-on, read-only HTTP status dashboard running in a sandboxed worker on port 80 of the LAN gateway (`http://router.lan`), providing a single-page HTML/CSS/JS interface with real-time aggregate and per-core CPU graphs, JSON status inspection API (`/api/status`), recent logs (`/api/logs`), and real-time log streaming via Server-Sent Events (`/api/logs/stream`).

---

## Getting Started

### Prerequisites

You need a Rust toolchain and the target `x86_64-unknown-linux-musl` installed:
```bash
rustup target add x86_64-unknown-linux-musl
```
You will also need `cpio`, `kmod` (`depmod`/`modprobe`), `xz-utils`, `zstd`, `qemu-system-x86_64`, `parted`, `mtools`, `binutils`, `systemd-boot-efi`, `ovmf`, `erofs-utils` (for `mkfs.erofs`), `clang` (for host/cross tooling), and `make` (plus `raspi-firmware` and `qemu-system-aarch64` when building/testing `arm64` images).

### Building and Packaging

Compile the static release binary, package it into a compressed `cpio` initramfs archive, and wrap it into a bootable UEFI VM disk image:
```bash
make
```
This generates the bootable raw VM disk image at `target/x86_64/trimrouter.img` (which bundles the Unified Kernel Image `EFI/BOOT/BOOTX64.EFI` containing the kernel, initramfs, and `trimrouter` binary, plus the full kernel module tree in `modules.erofs`).

#### Upgrade Archive
Build a `.tar.xz` upgrade archive containing all boot partition payloads except `config/trimrouter.toml` (supported for `x86_64` and `arm64`):
```bash
make upgrade-x86_64
```
This outputs `target/x86_64/trimrouter-upgrade.tar.xz`. To upgrade an existing device offline without overwriting its configuration, mount its boot partition and extract the archive over it:
```bash
sudo tar --no-same-owner --no-same-permissions -xJf target/x86_64/trimrouter-upgrade.tar.xz -C /mnt/boot
```

#### Custom Configuration Override
Build the image with a custom configuration:
```bash
make TRIMROUTER_CONFIG=path/to/custom_config.toml
```

Configuration is read from the TOML configuration file `/boot/config/trimrouter.toml` on the boot partition of the disk image:

```toml
[network]
# The MAC addresses used to map the WAN and LAN interfaces (Required)
wan_mac = "52:54:00:12:34:56"
lan_mac = "52:54:00:12:34:57"
# dns_servers = ["1.1.1.1", "1.0.0.1"] # Or configure via dedicated [dns] section below

# [dns]
# servers = ["1.1.1.1", "1.0.0.1"]

[lan]
# Primary and fallback network addressing (gateway derived automatically as .1)
primary_network = "192.168.1.0"      # Optional (default: "192.168.1.0")
fallback_network = "10.0.0.0"        # Optional (default: "10.0.0.0")
prefix_length = 24                   # Optional shared prefix length (default: 24)

[logging]
# Optional maximum size for active log before rotation in MiB (default: 100)
max_log_size_mb = 100
# Optional log level filter: "off", "error", "warn", "info", "debug", "trace" (default: "info")
level = "info"

# Optional static DHCP lease reservations by MAC address
# [[dhcp.reservations]]
# mac = "52:54:00:12:34:58"
# ip = "192.168.1.50"
# hostname = "printer"                # Optional single-label hostname for local DNS (.lan)

# Optional inbound port forwarding rules (DNAT)
# [[port_forwarding]]
# proto = "tcp"                   # "tcp", "udp", or "both" (default: "tcp")
# external_port = 8080            # External WAN port (1-65535)
# internal_ip = "192.168.1.50"    # Destination LAN host IP (auto-translated on fallback subnet)
# internal_port = 80              # Optional destination port (defaults to external_port)

[system]
# Optional hardware watchdog supervision (/dev/watchdog) (default: true)
# watchdog = true
```

### Testing

#### 1. Unit & Integration Test Suite
To run unit tests on the host:
```bash
cargo test --lib
```

To run the automated integration tests that boot the test image inside a micro-QEMU VM to verify routing, DNS forwarding, firewall drops, observability, and DHCP renewals:
```bash
make test-x86_64
# On an aarch64 host/container:
make test-arm64
```

#### 2. Interactive QEMU Emulation
To boot the image interactively inside QEMU and inspect console output:
```bash
make qemu-x86_64
# Or for ARM64:
make qemu-arm64
```
* Once booted, open `http://localhost:8080` in your host browser to access the live Web Dashboard and JSON API.
* Press `Ctrl+A` then `X` to exit the QEMU console.

---

## Raspberry Pi Image Pipeline

`trimrouter` includes a fully unprivileged pipeline to build bootable raw FAT32 SD card images for 64-bit Raspberry Pi hardware (Pi 3, Pi 4, Zero 2 W, including Compute Modules):

```bash
make image-arm64
```

This outputs a bootable flash image at `target/arm64/trimrouter.img` (and `make upgrade-arm64` produces an in-place boot partition upgrade tarball at `target/arm64/trimrouter-upgrade.tar.xz`).

### Flash to Hardware

```bash
sudo dd if=target/arm64/trimrouter.img of=/dev/sdX bs=4M status=progress conv=fsync
```

*(Replace `/dev/sdX` with the target block device. The log partition is created automatically on first boot.)*

### Test with QEMU (ARM64)

Boot using QEMU's generic `virt` machine for full virtio network support:

```bash
qemu-system-aarch64 \
    -M virt \
    -cpu cortex-a53 \
    -m 1024 \
    -kernel target/arm64/test_boot/vmlinuz \
    -initrd target/arm64/initramfs.cpio.gz \
    -drive file=target/arm64/trimrouter.img,format=raw,media=disk,if=virtio \
    -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:56 \
    -netdev user,id=wan0 \
    -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:57 \
    -netdev user,id=lan0 \
    -append "console=ttyAMA0,115200 root=/dev/ram0 rdinit=/init quiet net.ifnames=0 ipv6.disable=1" \
    -nographic
```
