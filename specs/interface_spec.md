# Specification: Network Interface Lifecycle & Dependency Injection

This specification details the architecture for unifying WAN and LAN interface lifecycles. Instead of separate event loops, watchdogs, and hardcoded service initializations, both interfaces will be managed by a common runtime component that dynamically spawns, monitors, and deletes relevant service containers depending on interface presence.

> [!NOTE]
> **Status: Implemented.**

---
## 1. Architectural Overview

The network interface lifecycle management system employs an event-driven architecture utilizing the Linux kernel Netlink subsystem combined with periodic hardware carrier polling. A single global Netlink monitoring task establishes a socket subscribed to the `RTNLGRP_LINK` multicast group, routing kernel link broadcasts (`RTM_NEWLINK` or `RTM_DELLINK`) to the respective interface event handler. In addition, the interface monitor periodically polls physical carrier state (`/sys/class/net/<ifname>/carrier`) on every watchdog heartbeat interval to ensure link state synchronization even if kernel Netlink broadcasts are delayed or dropped.

This design combines instantaneous event-driven response with periodic hardware watchdog verification:

```text
                     +---------------------------------------+
                     | Netlink Event Received (RTNLGRP_LINK) |
                     +-------------------+-------------------+
                                         |
                                         v
                         +---------------+---------------+
                         |   Is it NewLink or DelLink?   |
                         +---------------+---------------+
                                         |
                +------------------------+------------------------+
                | [NewLink]                                       | [DelLink]
                v                                                 v
    +-----------+-----------+                         +-----------+-----------+
    |   Does event MAC match|                         |   Does event Index    |
    |   target interface?   |                         |   match active_index? |
    +-----------+-----------+                         +-----------+-----------+
                |                                                 |
         +------+------+                                   +------+------+
         |             |                                   |             |
      [ Yes ]        [ No ]                             [ Yes ]        [ No ]
         |             |                                   |             |
  +------v------+   +--v----------+                 +------v------+    +--v---+
  | Is active?  |   | Does name   |                 | Stop active |    | Ignore|
  +------+------+   | collide?    |                 | services,   |    +------+
         |          +------+------+                 | clear index |
     +---+---+             |                        +-------------+
     |       |          [ Yes ]
  [ Yes ]  [ No ]          |
     |       |      +------v-------+
+----v----+  |      | Rename other |
|Watchdog:|  |      | interface to |
|Ensure   |  |      | "<name>_old" |
|Link UP  |  |      +--------------+
+---------+  |
     +-------v-------------------------+
     | Rename interface to target name |
     | Bring interface Link UP         |
     | Start injected services         |
     | Save active_index = index       |
     +---------------------------------+
```

---

## 2. Common Data Structure

The network stack represents both WAN and LAN boundaries using a unified `ManagedInterface` model. The unique behaviors and network services of each interface are injected dynamically upon link state activation.

The structure encapsulates:
- **Target Interface Name**: The target system name mapped in the host kernel (e.g. `"wan"`, `"lan"`).
- **Hardware MAC Address**: The unique hardware MAC address used to discover, identify, and bind the physical link.
- **Active Service Suite**: A list of running network service controllers (`RouterService` instances such as `DhcpClient`, `SntpClient`, or `LanManager`) dynamically bound to this interface's lifecycle.
- **Active Kernel Index**: The dynamic kernel-level interface index (registered once the device is detected on netlink).

> [!NOTE]
> Static IP configuration and WAN/LAN subnet conflict handling are owned by `LanManager` rather than stored on `ManagedInterface`. [`DnsForwarder`](dns_forwarder_spec.md) is **not** part of the `RouterService` enum; it is a global singleton started once during init before interface monitoring begins and is not tied to the LAN interface lifecycle.

### Dynamic Service Mapping (Dependency Injection)

On interface discovery, the controller instantiates the service suite:

| Interface Type | Configured IP | Dynamic Services Injected |
| :--- | :--- | :--- |
| **WAN** | None (DHCP Assigned) | 1. [`DhcpClient`](dhcp_client_spec.md) (retrieves lease)<br>2. [`SntpClient`](sntp_client_spec.md) (synchronizes system time) |
| **LAN** | Static (e.g. `192.168.1.1/24`, managed by `LanManager`) | 1. `LanManager` (configures LAN IP, supervises [`DhcpServer`](dhcp_server_spec.md) and [`ObservabilityService`](observability_spec.md), and resolves WAN/LAN subnet collisions) |

---

## 3. Lifecycle States & Transitions

Each interface task transitions through the following state machine:

```text
            +------------------------+
            |      [*] / Start       |
            +-----------+------------+
                        |
                        v
            +------------------------+
            |         ABSENT         | <---------------------+
            +-----------+------------+                       |
                        | (MAC detected in Netlink)          |
                        v                                    |
            +------------------------+                       | (Interface
            |        PRESENT         |                       |  removed/
            +-----------+------------+                       |  unplugged)
                        | (Link UP)                          |
                        v                                    |
            +------------------------+                       |
            |       CONFIGURED       | ----------------------+
            +-----------+------------+                       |
                        | (Services started)                 |
                        v                                    |
            +------------------------+
            |         ACTIVE         | ----------------------+
            +------------------------+
```

> [!NOTE]
> In the implementation, these states are represented implicitly rather than via an explicit Rust state `enum`:
> * **`ABSENT`**: Indicated by `active_index` being `None` (injected service instances are stopped and idle, ready to restart on hot-replug).
> * **`ACTIVE`**: Indicated by `active_index` being `Some(index)` with the interface's injected `services` running.
> * **`PRESENT` / `CONFIGURED`**: Transient states handled sequentially inside the linear asynchronous execution of the `activate_interface` helper function.

### Action Table

- **MAC Detected**:
  1. Match the interface's MAC against configured `ManagedInterface` entries first (avoiding collision renames against already-matched managed NICs).
  2. If an unmanaged interface currently holds the target name, rename the colliding interface to `<name>_old_<idx>`.
  3. Rename the matching interface to the target name (bringing the link back `UP` if rename fails).
  4. Ensure the interface link is `UP` (IP configuration is delegated to `DhcpClient` on WAN and `LanManager` on LAN).
  5. Call `.start().await` on each injected service and record `active_index = Some(index)`.
- **MAC Disappeared (`DelLink`) or Clean Shutdown**:
  1. Invoke `.stop().await` on all active services (reaping child workers and clearing lease state).
  2. Reset `active_index = None` while retaining the injected service handles so hot-replugging the NIC cleanly restarts them.

---

## 4. Implementation Code Layout

The interface lifecycle logic is isolated in [`src/interface.rs`](../src/interface.rs) and wired into early boot in [`src/init/mod.rs`](../src/init/mod.rs):

### Interface Controller Module (`src/interface.rs`)
The interface manager exposes an entry point that accepts the list of managed interfaces and the shared watchdog heartbeat sender. It maintains a unified Netlink link listener, periodically checks carrier state, renames colliding interfaces via the shared `rtnetlink` handle, and manages service lifecycle activation and teardown routines.

### System Startup Initialization (`src/init/mod.rs`)
At startup, the initialization sequence performs the following high-level tasks:
1. Instantiates shared watch channels (WAN lease, DHCP leases, DNS stats, SNTP status, watchdog state) and starts the global `DnsForwarder`.
2. Constructs the `ManagedInterface` configurations for WAN (`DhcpClient`, `SntpClient`) and LAN (`LanManager`, which owns LAN IP assignment, `DhcpServer`, and `ObservabilityService`).
3. Runs the interface monitoring loop with the collection of managed interfaces.

---

## 5. Benefits

1. **Zero Resource Leaks**: Services are dropped entirely when an interface disappears, freeing sockets, memory, and background tasks.
2. **Unified Watchdog Code**: WAN and LAN hotplug logic share the same parsing and Link configuration flow.
3. **Flat Nested Logic**: All helpers comply with Rule 4 (Indentations at most 2 layers deep) and Rule 5 (Small, single-purpose functions).
