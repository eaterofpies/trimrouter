# Specification: Privilege Separation

This document specifies the privilege separation architecture for `trimrouter`.

To protect against remote code execution vulnerabilities in third-party packet and HTTP parsing libraries (such as `dhcproto`, `hickory-proto`, `sntpc`, and `hyper`/`axum`), `trimrouter` runs PID 1 as a minimal privileged supervisor while isolating all five network-facing services into unprivileged, chrooted, seccomp-sandboxed child worker processes.

> [!NOTE]
> **Status: Implemented.** Pre-runtime chroot jail, `setgroups(&[])` + `setresgid`/`setresuid`, capability clearing, `PR_SET_NO_NEW_PRIVS`, `KillProcess` seccomp-BPF with argument filters, console-only worker logging, socket passing, strongly typed `postcard` IPC, and process supervision are all in place and verified in live QEMU tests.

---

## 1. Threat Model & Security Goals

### 1.1 Threat Model
*   **Primary Vectors**: Malicious DHCP packets on the WAN or LAN interface, or malicious/poisoned DNS responses from upstream or local clients.
*   **Vulnerability Type**: Memory corruption, buffer overflows, or logical panics in parser dependencies (such as `dhcproto`).
*   **Attacker Objective**: Remote code execution (RCE) or Denial of Service (DoS) leading to total control of the gateway.

### 1.2 Security Goals
1.  **Least Privilege**: The process parsing network inputs must not run as UID 0 and must not possess capabilities to modify routing tables, firewall rules, load kernel modules, or mount filesystems.
2.  **Compromise Isolation**: A compromise of the DNS Forwarder or DHCP services must not allow access to other host processes, network interfaces, or filesystem states.
3.  **Minimal Privileged Core**: The privileged parent process (PID 1) must only handle configuration, virtual filesystem management, kernel module loading, and netlink configuration (routing, interfaces, firewall).

---

## 2. Process Architecture

`trimrouter` separates privileged kernel orchestration from unprivileged network protocol parsing across a PID 1 supervisor and five isolated worker processes:

```text
                             [ trimrouter PID 1 (root) ]
                     (VFS, Kmod, Netlink Router, Firewall, IPC)
                   /        /            |            \         \
                  v        v             v             v         v
        [ sntp-client ] [ dhcp-client ] [ dhcp-server ] [ dns-forwarder ] [ observability ]
          (UID 10001)    (UID 10002)     (UID 10003)      (UID 10004)       (UID 10005)
```

### 2.1 The Privileged Parent (PID 1 Manager)
*   **Permissions**: Runs as `root` (UID 0, GID 0).
*   **Duties**:
    *   Mounts virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`) and storage partitions (`/boot`, `/var/log`).
    *   Loads required kernel modules and ingests `/dev/kmsg`.
    *   Configures firewall tables/chains (`rustables`) and routing/addresses via a shared serialized `rtnetlink` handle.
    *   Manages interface-bound raw packet sockets (`AF_PACKET`) on WAN and LAN, routing incoming frames to DHCP workers over IPC and encoding/transmitting outgoing frames requested by workers.
    *   Relays upstream DNS UDP (ephemeral per-query sockets for RFC 5452 port randomization) and TCP fallback queries on behalf of the DNS worker.
    *   Binds privileged sockets (`UDP/TCP :53`, LAN `TCP :80`, SNTP UDP client socket) and passes only the required descriptors to workers at launch (`stdin` redirected to `/dev/null`, `stdout`/`stderr` piped to PID 1's logger).
    *   Reaps zombie child processes and supervises worker restarts with exponential backoff.
    *   **Netlink Neighbor Listener**: Subscribes to kernel neighbor updates via `MulticastGroup::Neigh` (`CAP_NET_ADMIN`) and forwards discovered IP/MAC associations to the unprivileged DHCP Server worker via IPC.
    *   **Observability Snapshot Collector**: Samples `/proc`, `/sys`, `/var/log`, and subsystem watch channels every 1 second and pushes typed snapshots and log entries unidirectionally to the observability worker.

### 2.2 Unprivileged Child Workers
Every network-facing service runs as an isolated child process that constructs a single-threaded Tokio runtime (`Builder::new_current_thread`) and then completes privilege dropping synchronously while strictly single-threaded **before** entering `rt.block_on(...)`:

| Worker Service | Target UID/GID | Inherited Non-Stdio FDs | Required Capabilities | Sandboxing Mechanics |
| :--- | :--- | :--- | :--- | :--- |
| **SNTP Client** | `sntp` (`10001`) | IPC socket, pre-bound UDP socket | None | Chroot (`/run/empty`), UID/GID drop, cap clear, `KillProcess` seccomp-BPF |
| **DHCP Client** | `dhcp-client` (`10002`) | IPC socket only (raw socket stays in parent) | None | Chroot (`/run/empty`), UID/GID drop, cap clear, `KillProcess` seccomp-BPF |
| **DHCP Server** | `dhcp-server` (`10003`) | IPC socket only (raw socket stays in parent) | None | Chroot (`/run/empty`), UID/GID drop, cap clear, `KillProcess` seccomp-BPF |
| **DNS Forwarder** | `dns-forwarder` (`10004`) | IPC socket, LAN/lo UDP `:53`, LAN/lo TCP `:53` (upstream UDP/TCP relayed via parent) | None | Chroot (`/run/empty`), UID/GID drop, cap clear, `KillProcess` seccomp-BPF |
| **Observability** | `observability` (`10005`) | IPC socket, LAN-bound TCP `:80` listener | None | Chroot (`/run/empty`), UID/GID drop, cap clear, `KillProcess` seccomp-BPF |

---

## 3. Sandboxing & Privilege Dropping Mechanics

Because `trimrouter` runs on a read-only filesystem with no external binaries or user directories, sandboxing is initialized programmatically using system calls.

### 3.1 Socket Passing and Raw Socket Isolation
Unprivileged services cannot bind to privileged ports (like port 53 or 80) or open raw sockets (`AF_PACKET`):
1.  **Pre-Bound Sockets (DNS, SNTP, Observability)**: The Privileged Parent opens and binds UDP/TCP port 53 for the DNS forwarder (upstream UDP/TCP queries are relayed over IPC by the parent for RFC 5452 ephemeral source-port randomization), the UDP client socket for SNTP, and the LAN-scoped TCP port 80 listener for Observability before spawning each worker. Inherited FD numbers are strictly validated (`>= 3`, live via `F_DUPFD_CLOEXEC`, deduplicated) before use.
2.  **Raw Packet Sockets (DHCP Client, DHCP Server)**: Raw packet sockets (`AF_PACKET`) are **retained entirely in the Privileged Parent** and are never passed to child workers. The parent opens interface-bound raw sockets on WAN and LAN bound to `ETH_P_IP` and installs an in-kernel Classic BPF filter (`SO_ATTACH_FILTER`) restricting incoming traffic strictly to the service's target UDP port (68 for client, 67 for server), dropping all non-DHCP transit traffic directly in the kernel. Inbound frames are routed to workers over IPC, and the parent encodes and transmits outbound frames on behalf of workers.

#### 3.1.1 Security Justification of Raw Socket Isolation
Retaining raw packet sockets in the privileged parent and restricting workers to IPC yields critical security benefits:
*   **Total Capability and Descriptor Stripping**: Child workers never hold an `AF_PACKET` file descriptor or any open `/var/log/system.log` file descriptor (`init_worker_logging` keeps worker logging console/pipe-only, and `stdin` is bound to `/dev/null`). Without a raw socket descriptor, a compromised worker cannot sniff arbitrary transit traffic, configure promiscuous mode, or inject raw Ethernet frames onto the physical wire.
*   **Asymmetric Processing Model (Decode in Child, Constrained Encode in Parent)**:
    *   *Inbound Decode*: The parent routes raw Layer-2 Ethernet frames to the child via IPC (`RawPacket`). The unprivileged child worker performs full packet decoding in userspace (Ethernet, IPv4, UDP, and DHCP options), applies anti-spoofing checks, and advances its protocol state machine.
    *   *Outbound Constrained Encode*: The worker cannot emit arbitrary raw bytes or forged packet headers. Instead, it sends specific, strongly typed semantic domain messages over IPC (such as `SendOffer`, `SendAck`, `SendNak`, `ProbeArpConflict`, `SendDiscover`, `SendRequest`).
    *   *Parent Gatekeeping*: The privileged parent validates every request (verifying offered IPs are valid non-network/non-broadcast hosts within the configured LAN subnet, rejecting zero/broadcast MACs, sanitizing DNS hostnames and blocking `router`/static reservations, and filtering WAN DNS resolvers with `is_valid_upstream_resolver`), encodes the DHCP message and authoritative options, encapsulates UDP/IPv4/Ethernet headers, and transmits the frame.
*   **Per-Profile `KillProcess` Seccomp-BPF Filters**: As documented in [`non_goals.md`](non_goals.md), workers enforce strict `SeccompAction::KillProcess` (`SIGSYS`) allowlists split by role: `SeccompProfile::Base` (UDP/IPC-only workers: `sntp-client`, `dhcp-client`, `dhcp-server`) and `SeccompProfile::TcpServer` (adds `accept`, `accept4`, `getpeername` for `dns-forwarder` and `observability`). Both profiles block socket creation (`socket`, `connect`, `bind`), filesystem opening (`open`, `openat`), process execution (`execve`, `fork`, `clone`), pipe creation (`pipe`, `pipe2`), `rt_sigqueueinfo`, executable memory mappings (`mmap`/`mprotect` with `PROT_EXEC`), and unsafe `prctl` operations.

### 3.2 Programmatic Privilege Reduction
Each worker initializes console-only logging (`init_worker_logging`, inheriting the configured log level via `TRIMROUTER_LOG_LEVEL`), builds a single-threaded Tokio runtime (`Builder::new_current_thread`) so Tokio initializes its internal epoll/eventfd descriptors while single-threaded, and then completes the following irreversible privilege drop synchronously **before** entering `rt.block_on(...)`:
1.  **Chroot (TOCTOU-safe)**: Refuses root target IDs (`uid == 0 || gid == 0`), opens `/run/empty` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, enforces `0555` permissions via `fchmod`, moves into the verified descriptor via `fchdir`, calls `chroot(".")` + `chdir("/")`, and drops the directory descriptor.
2.  **Supplementary Groups & UID/GID Drop**: Clears supplementary groups (`setgroups(&[])`) and drops real, effective, and saved IDs via `setresgid` and `setresuid` to the worker's unique unprivileged UID/GID (`10001`–`10005`).
3.  **Capability Clearing**: Clears all Linux capability sets (`Bounding`, `Inheritable`, `Effective`, `Permitted`, and `Ambient`).
4.  **No-New-Privs & Seccomp-BPF**: Sets `PR_SET_NO_NEW_PRIVS` and installs the worker's `SeccompProfile` allowlist via `seccompiler::apply_filter_all_threads` with `SeccompAction::KillProcess` (including argument filters rejecting `PROT_EXEC` on `mmap`/`mprotect` and allowing only safe read-only/thread-name `prctl` options).

### 3.3 Helper Libraries (Rust Ecosystem)
The privilege dropping sequence uses:
*   **[`nix`](https://docs.rs/nix)**: Performs low-level POSIX and Linux system operations (`chroot`, `chdir`, `setgroups`, `setresgid`, `setresuid`, signal handling, and process termination) safely in Rust.
*   **[`caps`](https://docs.rs/caps)**: Clears Linux process capability sets (`Bounding`, `Inheritable`, `Effective`, `Permitted`, `Ambient`).
*   **[`seccompiler`](https://docs.rs/seccompiler)**: A pure-Rust Seccomp-BPF filter compiler from the `rust-vmm` project. Generates and applies BPF filters with argument-level rules directly in Rust without C `libseccomp` dependencies (`x86_64` and `aarch64`).
*   **[`pktbaffle`](https://docs.rs/pktbaffle)**: A pure-Rust libpcap-compatible packet filter compiler. Compiles filter expressions (e.g. `ip and udp dst port 67`) directly into Classic BPF (`cBPF`) bytecode loaded via `SO_ATTACH_FILTER`.

### 3.4 Service Lifecycle & Process Supervision
Starting, stopping, and reconfiguring services corresponds directly to executing and terminating their respective child processes:
1.  **One-Way Privilege Dropping**: Because privilege dropping actions (`chroot`, `setuid`, dropping capabilities, and especially `seccomp` system call filters) are **one-way, irreversible operations** in the Linux kernel, a process cannot regain root permissions or relax its seccomp restrictions once they are applied. Consequently, a worker process cannot be "recycled" or reconfigured in-place.
2.  **Lifecycle Transitions**:
    *   **Start**: The parent binds required network/raw sockets, creates the IPC socket pair, forks/spawns a fresh child process, passes the file descriptors, and the child drops privileges immediately at startup.
    *   **Stop**: The parent sends a graceful `SIGTERM` signal to the worker's PID, grants a 500ms shutdown window, escalates to `SIGKILL` if needed, reaps it via the orphan reaper loop to prevent zombie processes, and closes the associated IPC and socket descriptors via RAII.
    *   **Reconfigure / Restart** (e.g., during a LAN/WAN subnet shift): The parent stops the active worker process, tears down the old interface parameters, opens new socket descriptors matching the updated configuration, and spawns a fresh worker instance.
3.  **Process Supervision**: The parent process tracks active child worker PIDs. If a child process terminates unexpectedly (e.g., due to a panic, segmentation fault, or out-of-memory kill), the parent's reaper loop traps the `SIGCHLD` signal, cleans up associated states (such as routes or IP leases), and executes an exponential back-off restart strategy (up to 60s max delay). If the worker runs stably for $\ge 60$ seconds, the restart backoff attempt counter automatically resets to 0.

---

## 4. Inter-Process Communication (IPC) Protocol

Workers communicate with the Privileged Parent over standard bidirectional **Unix Domain Sequenced-Packet Sockets** (`AF_UNIX` / `SOCK_SEQPACKET`) created via `UnixSeqpacket::pair` before fork.

### 4.1 Serialization & Message Boundaries
Rather than parsing complex and potentially vulnerable JSON strings, IPC relies on a **strongly-typed binary serialization** format:
1.  **Format**: Messages are serialized using **`postcard`**, a compact, non-self-describing binary format. Deserialization uses `postcard::take_from_bytes` and rejects frames containing unexpected trailing bytes (`ErrorKind::InvalidData`).
2.  **Kernel Datagram Framing**: Sockets use Linux `SOCK_SEQPACKET`, which preserves discrete message boundaries in the kernel. Each atomic `recv` reuses a pre-allocated buffer inside `IpcEndpoint` (avoiding per-poll 64 KiB allocations) and returns an exact complete datagram, eliminating manual length-prefix framing while retaining connection-oriented EOF lifecycle detection when a peer closes or crashes.
3.  **Payload Length Cap**: IPC messages are strictly limited to `MAX_IPC_MSG_LEN = 66560` bytes (`65536 + 1024`, accommodating maximum 65,535-byte TCP DNS replies plus `postcard` framing overhead). Outgoing or incoming payloads exceeding this bound are rejected immediately with `io::ErrorKind::InvalidData`, preventing memory exhaustion (OOM) attacks against the privileged supervisor.
4.  **Security Benefit**: Since the parent and child are instances of the same compiled Rust binary, they share identical enum schemas in [`src/services/ipc.rs`](../src/services/ipc.rs) enforced at compile time by bidirectional `IpcEndpoint<InMsg, OutMsg>` endpoints with private socket internals, eliminating text-parser vulnerability surfaces in PID 1.

### 4.2 Parent-to-Worker Protocol Summary
Each worker receives only the strongly typed parent-to-worker enum defined for its channel in [`src/services/ipc.rs`](../src/services/ipc.rs):

| Worker Channel | Parent-to-Worker Messages | Purpose |
| :--- | :--- | :--- |
| **DHCP Client** | `RawPacket`, `LeaseRejected` | Delivers inbound WAN Ethernet frames matching the kernel BPF filter for userspace decode, and notifies the worker if an applied lease is rejected so it resets to discovery |
| **DHCP Server** | `RawPacket`, `AddNeighbor`, `SetStaticLeases` | Delivers LAN DHCP frames, kernel neighbor IP/MAC updates, and static lease reservations |
| **DNS Forwarder** | `SetUpstreamResolvers`, `RegisterLocalHost`, `DeregisterLocalHost`, `InitComplete`, `UpstreamUdpReply`, `UpstreamTcpReply` | Pushes upstream resolvers and `.lan` hosts, signals startup config readiness, and returns parent-relayed upstream DNS responses |
| **SNTP Client** | `TimeServerResolved` | Returns the parent-resolved IPv4 address (or error) for the configured NTP server |
| **Observability** | `StatusSnapshot`, `LogBatch`, `LogLine` | Unidirectionally pushes periodic `StatusResponse` snapshots and log ring-buffer updates |

### 4.3 Worker-to-Parent Protocol Summary
Workers can emit only semantic domain requests scoped to their own channel in [`src/services/ipc.rs`](../src/services/ipc.rs); the privileged parent validates every field before touching kernel state or transmitting packets:

| Worker Channel | Worker-to-Parent Messages | Parent Validation & Action |
| :--- | :--- | :--- |
| **DHCP Client** | `SendDiscover`, `SendRequest`, `ApplyWanLease`, `ClearWanLease`, `Heartbeat` | Encodes/transmits DHCP frames (raw broadcast or unicast UDP for RENEWING), validates lease IP/prefix/gateway/DNS resolvers before Netlink config, and relays watchdog heartbeats |
| **DHCP Server** | `SendOffer`, `SendAck`, `SendNak`, `ProbeArpConflict`, `Heartbeat`, `RegisterLocalHost`, `DeregisterLocalHost` | Validates LAN host IP/MAC bounds before encoding DHCP/ARP frames, sanitizes `.lan` hostnames (blocking `router` and static conflicts), publishes active leases, and relays watchdog heartbeats |
| **DNS Forwarder** | `Heartbeat`, `UpstreamUdpQuery`, `UpstreamTcpQuery` | Publishes aggregate DNS counters, relays watchdog heartbeats, and executes ephemeral-port upstream UDP/TCP queries to validated resolvers |
| **SNTP Client** | `SetSystemTime`, `ResolveTimeServer` | Enforces epoch bounds and post-sync step limits before `clock_settime`, updates SNTP observability status (including stratum), and resolves `time.google.com` |
| **Observability** | `Heartbeat` | Keepalive only (data flow is unidirectional parent -> worker; HTTP requests never trigger privileged work in PID 1) |

### 4.4 Channel Isolation & Endpoint Verification
To enforce this security boundary:
1.  **Dedicated Socketpairs**: The parent creates a dedicated, private `socketpair` for each worker immediately before spawning it. Sockets are never shared between different workers.
2.  **Compile-Time Deserialization Guard**: The parent's event loop binds each worker socket reader strictly to that worker's specific enum type. For example, the reader on the DHCP Client socket only compiles and deserializes payloads using `DhcpClientToParentMsg`.
3.  **Exploit Prevention**: If a compromised DNS Forwarder worker attempts to send an `ApplyWanLease` message, the parent's DNS reader fails to deserialize the byte stream (resulting in a parsing error and immediate termination of the offending child process).

---

## 5. Verification & FD Hygiene

Live QEMU integration tests verify:
*   **Seccomp Enforcement**: Disallowed syscalls (`ptrace`, `socket`), executable memory mappings (`mmap` with `PROT_EXEC`), and disallowed `prctl` options terminate sandboxed children with `SIGSYS` (`KillProcess`).
*   **Descriptor Hygiene**: Inspecting `/proc/<pid>/fd` on live `dns-forwarder` and `observability` workers verifies strict FD bounds with zero leaked `/var/log/system.log`, `/dev/console`, or extra socket descriptors.

---

## 6. Trade-offs & Security Risks

While privilege separation increases the overall security posture, it introduces secondary risks and operational complexities:

1.  **IPC Attack Surface Expansion (Privilege Escalation)**:
    *   *Risk*: Shifting from monolithic calls to IPC (binary enums over Unix sockets) exposes an API in the privileged parent (PID 1) that processes input from unprivileged processes. If the parent has bugs in binary deserialization or logic validation, a compromised worker can exploit the IPC channel to execute code or change settings as root.
    *   *Mitigation*: Implement strict range/bounds checks and input sanitization on all incoming IPC message payloads in the parent. Treat all worker payloads as untrusted.

2.  **File Descriptor Leakage**:
    *   *Risk*: If the parent process opens sensitive system configurations, kernel log descriptors, or supervisor sockets, and forks workers without setting the `O_CLOEXEC` flag, the child workers inherit access to these resources.
    *   *Mitigation*: Enforce `O_CLOEXEC` on all descriptors opened by the parent. Programmatically close all file descriptors except standard streams (0, 1, 2) and explicitly passed sockets before spawning workers.

3.  **State Desynchronization (Split-Brain)**:
    *   *Risk*: If a child worker crashes and restarts, or if communication fails, the parent's kernel state and the worker's application state can diverge (e.g., a DHCP client crashes but the default route remains configured in the kernel).
    *   *Mitigation*: Actively supervise worker lifecycles. On worker crash/exit, the parent must tear down any transient network configurations (routes, IP addresses) associated with that worker before restarting it.

4.  **Resource Exhaustion (Denial of Service)**:
    *   *Risk*: A compromised worker could flood the Unix Domain socket with requests, causing memory exhaustion or blocking PID 1 execution.
    *   *Mitigation*: Enforce strict rate-limiting, non-blocking reads, and maximum payload buffer bounds on the IPC server.

