# Specification: `trimrouter`

`trimrouter` is a lightweight, self-contained Rust application designed to run as the initialization process (PID 1) in a minimalist Linux container or virtual machine. It acts as a basic NATting router, providing essential network services (DHCP client/server, DNS forwarding, and IP masquerading) while performing standard init process duties. 

Crucially, **no external userspace utilities** (`iptables`, `nft`, `ip`, `dnsmasq`, `udev`, `acpid`, etc.) are required on the target filesystem—only the Linux kernel, its compressed module tree (`modules.erofs`), the statically linked `trimrouter` binary, and `/boot/config/trimrouter.toml`.

> [!NOTE]
> **Status: Implemented.** Core routing, DHCP, DNS, SNTP, NAT, privilege separation, interface lifecycle, partition layout, and structured logging with rotation and reclamation are all implemented.

---

## 1. System Architecture

```
             [ Start ]
                 │
                 ▼
         [ Init Manager ] ──────────────► [ Orphan Reaper Loop ]
   (Mount VFS, Parse TOML Config)       (Continuous zombie collection)
                 │
                 ▼
     [ Network Initialization ]
      (Enable IPv4 Forwarding)
                 │
                 ▼
       [ Service Controller (PID 1 Parent) ]
        ├── Interface Raw Sockets (AF_PACKET WAN/LAN Routing & Encoding)
        ├── DHCP WAN Client Worker (Sandboxed IPC, UID 10002)
        ├── DHCP LAN Server Worker (Sandboxed IPC, UID 10003)
        ├── DNS Forwarder Worker (Sandboxed UDP/TCP + Parent Upstream Relay, UID 10004)
        ├── SNTP Client Worker (Sandboxed UDP, UID 10001)
        ├── Observability Worker (Sandboxed HTTP/SSE Dashboard, UID 10005)
        └── NAT/Netlink Controller
```

---

## 2. Core Requirements

### 2.1 PID 1 (Init) Responsibilities

1. **Virtual Filesystem (VFS) Mounting**: Mount `/proc`, `/sys`, `/dev` (devtmpfs), `/run` (tmpfs with quota `size=8M,mode=0755`), and `/tmp` (tmpfs with quota `size=16M,mode=1777`) with `MS_NOSUID` and `MS_NODEV` security flags to prevent RAM exhaustion and privilege escalation. Boot and log partition mounting is specified in [`partition_layout_spec.md`](partition_layout_spec.md).
2. **Signal Handling**: Traps `SIGINT`, `SIGTERM`, `SIGPWR`. On receipt, sets the shutdown flag, flushes log buffers, synchronizes all filesystems to persistent storage via `sync()`, and calls `nix::sys::reboot::reboot(RebootMode::RB_POWER_OFF)` to halt.
3. **Orphan Reaping**: Runs a non-blocking reaping loop using `waitpid` to prevent zombie processes.
4. **Configuration Extraction**: Reads and parses `/boot/config/trimrouter.toml`. `wan_mac` and `lan_mac` are strictly required — if either is missing or the file cannot be read, PID 1 panics (halts). See §3 for the full configuration schema.
5. **Kernel Module Autoloading**: Probes required modules at startup via a built-in `modprobe` emulator. Listens for `NETLINK_KOBJECT_UEVENT` broadcasts and loads modules matching received `modalias` strings by resolving `modules.dep` with cycle detection and recursion depth caps (`MAX_DEP_RECURSION_DEPTH = 64`), non-recursive polynomial wildcard matching (eliminating ReDoS / stack exhaustion), and path traversal sanitization. The binary also acts as a drop-in `modprobe` replacement when invoked as `argv[0] == "modprobe"`.
6. **Panic Handling & Auto-Recovery**: Registers a custom panic hook via `std::panic::set_hook`. On panic in PID 1, the hook writes the panic cause and source location directly via non-blocking console/`try_lock` log output (preventing mutex deadlocks if a panic occurs inside the logger), runs two-phase child termination (`SIGTERM` with a 2-second grace period followed by `SIGKILL`), flushes log buffers, runs `sync()`, waits the remainder of `PANIC_REBOOT_DELAY` (10 seconds) to allow storage queues to settle and prevent reboot loops, and automatically reboots the system via `nix::sys::reboot::reboot(RebootMode::RB_AUTOBOOT)` for autonomous recovery.
7. **ACPI Power Button**: Monitors `/dev/input/event0`–`event31` via the `evdev` crate with a dynamic background discovery loop for `KEY_POWER`, `KEY_POWER2`, or `KEY_SLEEP` key-down events to trigger a clean shutdown (flushing log buffers and synchronizing filesystems via `sync()` before poweroff), since no `acpid` or `systemd-logind` is present.
8. **Local DNS Resolver Configuration**: Writes `/etc/resolv.conf` configured with `nameserver 127.0.0.1` so that standard library DNS lookups from PID 1 and local utilities resolve transparently through the embedded DNS forwarder. Failure to write `/etc/resolv.conf` is treated as a fatal initialization error (panic).
9. **Hardware Watchdog Integration**: Discovers and opens `/dev/watchdog` if present to protect against deadlocks and hangs. An asynchronous keepalive monitor pets the watchdog periodically upon successful health checks. On clean system shutdown or reboot, it sends the magic close character (`'V'`) to disarm the hardware watchdog. See [`watchdog_spec.md`](watchdog_spec.md).

### 2.1.1 Virtual Filesystems (VFS) & Runtime Memory Limits

At early startup, PID 1 mounts the required pseudo-filesystems before initializing any network interfaces or services:

| Target | Filesystem | Flags | Mount Options | Security & Sizing Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `/proc` | `proc` | Default | None | Kernel process and subsystem status. |
| `/sys` | `sysfs` | Default | None | Kernel device and driver topology. |
| `/dev` | `devtmpfs` | Default | None | Device nodes populated dynamically by kernel driver core. |
| `/run` | `tmpfs` | `MS_NOSUID \| MS_NODEV` | `size=8M,mode=0755` | Root-owned runtime IPC sockets, PID files, and state. Capped to 8 MiB to protect memory. |
| `/tmp` | `tmpfs` | `MS_NOSUID \| MS_NODEV` | `size=16M,mode=1777` | Shared scratchpad with POSIX sticky bit (`mode=1777`) allowing unprivileged sandboxed workers to create temporary files while preventing cross-user file deletion. Capped to 16 MiB to prevent RAM exhaustion (OOM) attacks. |

#### Security & Sizing Enforcement:
1. **RAM Quota Bounding (`size=8M` & `size=16M`)**: Unconfigured Linux `tmpfs` mounts default to **50% of total physical RAM**. On low-memory embedded routers (128–512 MiB), unbounded mounts expose the router to Out-Of-Memory (OOM) panics if a rogue or sandboxed process fills `/tmp`. Explicit bounds restrict memory consumption to safe, deterministic ceilings.
2. **Restricted Deletion (`mode=1777`)**: The sticky bit on `/tmp` ensures only root or the file's creator can delete or rename temporary files, preserving isolation between sandboxed workers.
3. **Privilege Boundary (`MS_NOSUID | MS_NODEV`)**: Setuid/setgid execution and character/block device node interpretation are disallowed on all runtime tmpfs instances, eliminating local privilege escalation via binaries or device nodes planted in temporary filesystems.

### 2.1.2 Shutdown, Poweroff, and Panic Recovery Lifecycle

`trimrouter` defines distinct deterministic workflows for orderly termination versus emergency panic recovery:

#### Orderly Shutdown / Poweroff (Signals & ACPI Power Button)
1. **Signal/Event Interception**: Receives `SIGINT`, `SIGTERM`, `SIGPWR`, or a key-down event (`KEY_POWER`, `KEY_POWER2`, `KEY_SLEEP`) from `/dev/input/event*`.
2. **Shutdown Coordination**: Sets atomic `shutdown_flag = true`, signaling asynchronous loops and service monitors to cease operations.
3. **Watchdog Disarm**: Writes the magic close character (`'V'`) to `/dev/watchdog` before closing its descriptor, preventing unwanted hardware resets during powerdown.
4. **Service Teardown**: Stops network services (DNS forwarder, LAN manager, DHCP client).
5. **Storage Flush & Poweroff**: Flushes in-memory log buffers to `/var/log/system.log`, executes `sync()` across all mounted filesystems, and invokes `nix::sys::reboot::reboot(RebootMode::RB_POWER_OFF)`.

#### Emergency Panic Teardown & Recovery (Panic in PID 1)
1. **Diagnostic Persistence**: Captures panic payload (reason) and source location (file, line, column), writing the diagnostic report directly to `/dev/console` and `/var/log/system.log` via non-blocking `try_lock` (preventing logger mutex deadlocks).
2. **Two-Phase Process Teardown**:
   - Sends `SIGTERM` to all child processes (`kill(-1, SIGTERM)`), giving active workers a 2-second grace period (`PANIC_GRACE_PERIOD = 2s`) to finalize in-flight log records and shut down cleanly.
   - Actively reaps exiting child processes via non-blocking `waitpid(-1, WNOHANG)`.
   - If any child processes remain alive after the 2-second grace period, forcefully terminates them with `SIGKILL` (`kill(-1, SIGKILL)`).
3. **Storage Flush & Sync**: Flushes all pending log records and invokes `sync()` to ensure post-mortem traces are fully committed to Partition 2.
4. **Stabilization Delay**: Waits the remaining time of a fixed 10-second period (`PANIC_REBOOT_DELAY = 10s`) to allow flash storage controllers to finalize write cycles and prevent rapid reboot thrashing.
5. **Automated Recovery Reboot**: Calls `nix::sys::reboot::reboot(RebootMode::RB_AUTOBOOT)` to power-cycle/reboot the appliance, restoring normal routing operations autonomously.

### 2.2 Routing, Address & NAT Configuration

`trimrouter` configures the kernel entirely via Netlink — no external binaries required.

#### 2.2.1 IP Forwarding & Reverse Path Filtering (Anti-Spoofing)
1. **IP Forwarding**: Writes `"1"` to `/proc/sys/net/ipv4/ip_forward` at startup.
2. **Reverse Path Filtering (BCP 38 / RFC 3704 Anti-Spoofing)**: Enables strict reverse path filtering at startup by writing `"1"` to `/proc/sys/net/ipv4/conf/all/rp_filter` and `/proc/sys/net/ipv4/conf/default/rp_filter`. Because Linux evaluates `max(conf.all.rp_filter, conf.<iface>.rp_filter)`, setting `all` and `default` to `1` enforces strict reverse-path filtering across all existing and dynamically hotplugged interfaces.

#### 2.2.2 Netlink Interface & Route Management (`NETLINK_ROUTE`)

1. **Loopback (`lo`)**: Brings link `UP`. The kernel assigns `127.0.0.1/8` automatically.
2. **LAN interface**: Brings link `UP`, clears existing addresses, assigns the static IP (e.g. `192.168.1.1/24`), and adds the subnet route.
3. **WAN interface**: Brings link `UP`. Address is assigned dynamically by the DHCP client.
4. **Dynamic WAN routing**:
   - *Lease obtained*: Assigns the leased IP, adds a default gateway route (`0.0.0.0/0`). Replaces the route if the lease changes.
   - *Lease lost/expired*: Removes the leased IP and default route to prevent routing blackholes.

#### 2.2.3 Netfilter / nftables NAT Configuration (`NETLINK_NETFILTER`)

Atomically creates/replaces an IPv4 table named `trimrouter` in a single netlink batch transaction containing four chains:

**`nat_prerouting`** — type `nat`, hook `prerouting`, priority `-100`, policy `accept`:
- DNAT rules: matches inbound traffic on the WAN interface (`iif == wan`), protocol (`tcp`, `udp`), and destination port (`dport == external_port`), rewriting the destination IP to the target LAN host (`internal_ip`) and destination port (`internal_port`). When `LanManager` shifts to `backup_lan_ip`, DNAT target IPs are automatically remapped to the fallback subnet using host-offset translation and re-applied atomically to the Netfilter table.

**`nat_postrouting`** — type `nat`, hook `postrouting`, priority `100`, policy `accept`:
- Masquerade rule: matches outbound traffic on the WAN interface (`oif`) and applies `masquerade`.

**`filter_input`** — type `filter`, hook `input`, priority `0`, policy `drop`:
- Drop `ct state invalid`
- Accept `iif == lo`
- Accept `ct state { established, related }`
- Accept `iif == lan`
- Accept UDP `dport 68` on WAN (DHCP client replies)
- Accept ICMP on all interfaces
- Drop all other inbound traffic

**`filter_forward`** — type `filter`, hook `forward`, priority `0`, policy `drop`:
- Drop `ct state invalid`
- Accept `ct state { established, related }`
- Accept `iif == lan` and `oif == wan` (outbound LAN-to-WAN traffic)
- Accept `iif == wan` and `oif == lan` only for flows tagged by `nat_prerouting` DNAT (`ct mark == 1`) targeting explicitly configured destinations (`daddr == internal_ip`, matching protocol and `dport == internal_port`)
- Drop all other forwarded traffic (blocking unsolicited WAN-to-LAN routing)

### 2.3 Network Services

| Service | Spec |
| :--- | :--- |
| DHCP Client (WAN) | [`dhcp_client_spec.md`](dhcp_client_spec.md) |
| DHCP Server (LAN) | [`dhcp_server_spec.md`](dhcp_server_spec.md) |
| DNS Forwarder | [`dns_forwarder_spec.md`](dns_forwarder_spec.md) |
| NTP Client (SNTP) | [`sntp_client_spec.md`](sntp_client_spec.md) |
| Observability & Dashboard | [`observability_spec.md`](observability_spec.md) |
| Interface Lifecycle | [`interface_spec.md`](interface_spec.md) |
| Hardware Watchdog | [`watchdog_spec.md`](watchdog_spec.md) |

### 2.4 Privilege Separation

Network-facing services run as unprivileged child processes isolated via chroot, UID/GID dropping, capability clearing, and seccomp-BPF filters. See [`privilege_separation_spec.md`](privilege_separation_spec.md).

### 2.5 Logging

Unified logging to `/var/log/system.log` on the dedicated log partition, with log rotation and oldest-first space reclamation. See [`logging_spec.md`](logging_spec.md).

---

## 3. Configuration

Settings are read from `/boot/config/trimrouter.toml` on the boot partition:

```toml
[network]
wan_mac = "52:54:00:12:34:56"   # Required — maps WAN interface, renames it to "wan"
lan_mac = "52:54:00:12:34:57"   # Required — maps LAN interface, renames it to "lan"
dns_servers = ["1.1.1.1", "1.0.0.1"] # Optional — custom upstream DNS resolvers (overrides WAN DHCP DNS)

[lan]
primary_network = "192.168.1.0"      # Optional — base address for primary LAN (default: "192.168.1.0")
fallback_network = "10.0.0.0"        # Optional — base address for WAN conflict fallback (default: "10.0.0.0")
prefix_length = 24                   # Optional — shared prefix length (8-30, default: 24)

[logging]
max_log_size_mb = 100                # Optional — maximum active log size before rotation (default: 100)
level = "info"                       # Optional — log filter level ("off", "error", "warn", "info", "debug", "trace"; default: "info")

[system]
watchdog = true                      # Optional — enable /dev/watchdog hardware supervisor (default: true)

# Optional static DHCP lease reservations by MAC address
# [[dhcp.reservations]]
# mac = "52:54:00:12:34:58"
# ip = "192.168.1.50"
# hostname = "printer"                # Optional — authoritative single-label hostname for DNS (.lan)

[[port_forwarding]]
proto = "tcp"                   # Optional — "tcp", "udp", or "both" (default: "tcp")
external_port = 8080            # Required — external WAN port (1-65535)
internal_ip = "192.168.1.50"    # Required — destination LAN host IP (auto-translated on fallback subnet)
internal_port = 80              # Optional — destination port (defaults to external_port)
description = "Web Server"      # Optional — human-readable description
```

If `wan_mac` or `lan_mac` is missing, invalid (e.g. zero, broadcast, multicast, or identical MACs), if `primary_network`/`fallback_network` overlap or have invalid prefix lengths, if `dns_servers` contains invalid IP addresses, if static leases or port forwarding targets are invalid or conflict with primary/fallback subnets, or if the configuration file cannot be read, PID 1 prints a descriptive configuration error and halts.

---

## 4. Compilation

The binary must be compiled as a fully static MUSL target. See the README for build and test instructions.
