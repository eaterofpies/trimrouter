use crate::config::{PortForwardRule, StaticLease};
use crate::init::firewall;
use crate::init::watchdog::{HeartbeatSender, MonitoredService, send_service_heartbeat};
use crate::network;
use crate::services::ipc::LocalHostSender;
use crate::services::observability::{DhcpLeasesSender, ObservabilityReceivers};
use crate::services::supervisor::ServiceController;
use crate::services::utils::mask_to_prefix_len;
use crate::services::{DhcpServer, ObservabilityService, Service, ServiceError};
use futures_util::StreamExt;
use ipnet::Ipv4Net;
use log::{debug, error, info, warn};
use rtnetlink::MulticastGroup;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::RouteNetlinkMessage;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::watch::Receiver;
use tokio::time::sleep;

const LAN_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);

pub struct LanManager {
    lan_interface: String,
    wan_interface: String,
    initial_ip: String,
    backup_ip: String,
    receivers: ObservabilityReceivers,
    controller: ServiceController,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts_tx: Option<LocalHostSender>,
    dhcp_leases_tx: DhcpLeasesSender,
    static_leases: Vec<StaticLease>,
    port_forwards: Vec<PortForwardRule>,
}

impl LanManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        lan_interface: String,
        wan_interface: String,
        initial_ip: String,
        backup_ip: String,
        receivers: ObservabilityReceivers,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_tx: Option<LocalHostSender>,
        dhcp_leases_tx: DhcpLeasesSender,
        static_leases: Vec<StaticLease>,
        port_forwards: Vec<PortForwardRule>,
    ) -> Self {
        Self {
            lan_interface,
            wan_interface,
            initial_ip,
            backup_ip,
            receivers,
            controller: ServiceController::new(),
            heartbeat_tx,
            local_hosts_tx,
            dhcp_leases_tx,
            static_leases,
            port_forwards,
        }
    }
}

impl Service for LanManager {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let mut runner = LanRunner::new(
            self.lan_interface.clone(),
            self.wan_interface.clone(),
            self.initial_ip.clone(),
            self.backup_ip.clone(),
            self.receivers.clone(),
            self.heartbeat_tx.clone(),
            self.local_hosts_tx.clone(),
            self.dhcp_leases_tx.clone(),
            self.static_leases.clone(),
            self.port_forwards.clone(),
        );

        self.controller.start(|shutdown_rx| async move {
            runner.run(shutdown_rx).await;
        })
    }

    async fn stop(&mut self) -> Result<(), ServiceError> {
        self.controller.stop().await
    }
}

struct LanRunner {
    lan_interface: String,
    wan_interface: String,
    initial_ip: String,
    current_ip: String,
    backup_ip: String,
    receivers: ObservabilityReceivers,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts_tx: Option<LocalHostSender>,
    dhcp_leases_tx: DhcpLeasesSender,
    static_leases: Vec<StaticLease>,
    port_forwards: Vec<PortForwardRule>,
    dhcp_server: DhcpServer,
    observability_service: ObservabilityService,
}

impl LanRunner {
    #[allow(clippy::too_many_arguments)]
    fn new(
        lan_interface: String,
        wan_interface: String,
        initial_ip: String,
        backup_ip: String,
        receivers: ObservabilityReceivers,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_tx: Option<LocalHostSender>,
        dhcp_leases_tx: DhcpLeasesSender,
        static_leases: Vec<StaticLease>,
        port_forwards: Vec<PortForwardRule>,
    ) -> Self {
        let dhcp_server = DhcpServer::new(
            lan_interface.clone(),
            initial_ip.clone(),
            heartbeat_tx.clone(),
            local_hosts_tx.clone(),
            dhcp_leases_tx.clone(),
            static_leases.clone(),
        );
        let observability_service = ObservabilityService::new(
            lan_interface.clone(),
            initial_ip.clone(),
            receivers.clone(),
            crate::services::observability::HTTP_PORT,
        );
        Self {
            lan_interface,
            wan_interface,
            initial_ip: initial_ip.clone(),
            current_ip: initial_ip,
            backup_ip,
            receivers,
            heartbeat_tx,
            local_hosts_tx,
            dhcp_leases_tx,
            static_leases,
            port_forwards,
            dhcp_server,
            observability_service,
        }
    }

    async fn stop_services(&mut self) {
        info!("[lan-manager] Stopping LAN services...");
        if let Err(e) = self.dhcp_server.stop().await {
            error!("[lan-manager] Failed to stop LAN DHCP server: {}", e);
        }
        if let Err(e) = self.observability_service.stop().await {
            error!("[lan-manager] Failed to stop Observability service: {}", e);
        }
    }

    async fn start_initial_services(&mut self) -> bool {
        if let Err(e) = network::configure_interface_ip(&self.lan_interface, &self.current_ip).await
        {
            error!("[lan-manager] Failed to configure initial LAN IP: {}", e);
            return false;
        }
        if let Err(e) = self.dhcp_server.start().await {
            error!("[lan-manager] Failed to start LAN DHCP server: {}", e);
            return false;
        }
        if let Err(e) = self.observability_service.start().await {
            error!("[lan-manager] Failed to start Observability service: {}", e);
        }
        true
    }

    async fn run(&mut self, mut shutdown_rx: Receiver<bool>) {
        send_service_heartbeat(self.heartbeat_tx.as_ref(), MonitoredService::LanManager);
        info!(
            "[lan-manager] Starting LAN manager service on {}...",
            self.lan_interface
        );
        if !self.start_initial_services().await {
            return;
        }

        let Some((conn_handle, mut messages)) = start_lan_netlink_listener() else {
            self.stop_services().await;
            return;
        };

        debug!("[lan-manager] Conflict monitoring started.");
        self.check_and_resolve().await;

        loop {
            send_service_heartbeat(self.heartbeat_tx.as_ref(), MonitoredService::LanManager);
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = sleep(LAN_HEARTBEAT_INTERVAL) => {
                    send_service_heartbeat(self.heartbeat_tx.as_ref(), MonitoredService::LanManager);
                }
                res = self.receivers.wan_lease.changed() => {
                    if res.is_err() {
                        break;
                    }
                    send_service_heartbeat(self.heartbeat_tx.as_ref(), MonitoredService::LanManager);
                    self.check_and_resolve().await;
                }
                next_msg = messages.next() => match next_msg {
                    Some((message, _addr)) => {
                        if is_address_or_link_event(&message.payload) {
                            self.check_and_resolve().await;
                        }
                    }
                    None => {
                        error!("[lan-manager] Netlink multicast stream closed unexpectedly; stopping LAN manager.");
                        break;
                    }
                }
            }
        }

        conn_handle.abort();
        self.stop_services().await;
        info!("[lan-manager] LAN manager service stopped.");
    }

    async fn shift_lan_subnet(&mut self, new_ip: String) {
        self.stop_services().await;

        if let Err(e) = self.reconfigure_lan_interface_ip(&new_ip).await {
            error!(
                "[lan-manager] Aborting LAN subnet shift to {}: {}. Restoring services on {}.",
                new_ip, e, self.current_ip
            );
            let current = self.current_ip.clone();
            if let Err(restore_err) = self.reconfigure_lan_interface_ip(&current).await {
                error!(
                    "[lan-manager] Failed to restore previous LAN IP {}: {}",
                    current, restore_err
                );
                return;
            }
            let (current_leases, _) = self.compute_remapped_rules(&current);
            self.restart_dhcp_server_on_subnet(current_leases).await;
            self.restart_observability_on_subnet().await;
            return;
        }
        self.current_ip = new_ip.clone();
        self.notify_router_dns_host(&new_ip).await;

        let (remapped_leases, remapped_forwards) = self.compute_remapped_rules(&new_ip);
        self.notify_static_lease_dns_hosts(&remapped_leases).await;
        self.update_firewall_for_subnet(remapped_forwards).await;
        self.restart_dhcp_server_on_subnet(remapped_leases).await;
        self.restart_observability_on_subnet().await;

        info!("[lan-manager] LAN subnet shifted successfully.");
    }

    async fn reconfigure_lan_interface_ip(
        &self,
        new_ip: &str,
    ) -> Result<(), crate::error::RouterError> {
        let Some(index) = network::get_interface_index(&self.lan_interface).await else {
            return Err(crate::error::RouterError::Generic(format!(
                "Failed to get index for LAN interface {}",
                self.lan_interface
            )));
        };
        debug!(
            "[lan-manager] Cleaning up IP addresses on interface {}...",
            self.lan_interface
        );
        network::flush_ipv4_addresses(&self.lan_interface, index).await?;

        info!(
            "[lan-manager] Reconfiguring interface {} with new subnet {}...",
            self.lan_interface, new_ip
        );
        network::configure_interface_ip(&self.lan_interface, new_ip)
            .await
            .map(|_| ())
    }

    async fn send_local_host_event(&self, event: crate::services::LocalHostEvent) {
        let Some(ref tx) = self.local_hosts_tx else {
            return;
        };
        match tokio::time::timeout(LOCAL_HOST_NOTIFY_TIMEOUT, tx.send(event)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn!(
                    "[lan-manager] Failed to send local DNS host update (channel closed): {}",
                    e
                );
            }
            Err(_) => {
                warn!(
                    "[lan-manager] Timed out sending local DNS host update after {:?}",
                    LOCAL_HOST_NOTIFY_TIMEOUT
                );
            }
        }
    }

    async fn notify_router_dns_host(&self, new_ip: &str) {
        if let Ok(new_net) = new_ip.parse::<Ipv4Net>() {
            self.send_local_host_event(crate::services::LocalHostEvent::Register {
                name: crate::services::utils::ROUTER_HOSTNAME.to_string(),
                ip: new_net.addr(),
            })
            .await;
        }
    }

    async fn notify_static_lease_dns_hosts(&self, remapped_leases: &[StaticLease]) {
        if self.local_hosts_tx.is_none() {
            return;
        }
        let mut active_names = std::collections::HashSet::new();
        for lease in remapped_leases {
            if let Some(ref name) = lease.hostname {
                active_names.insert(name.as_str());
                self.send_local_host_event(crate::services::LocalHostEvent::Register {
                    name: name.clone(),
                    ip: lease.ip,
                })
                .await;
            }
        }
        // Deregister static hostnames that could not be mapped onto the fallback subnet
        // so stale primary-subnet A/PTR records are not left in DNS.
        for orig in &self.static_leases {
            if let Some(ref name) = orig.hostname
                && !active_names.contains(name.as_str())
            {
                self.send_local_host_event(crate::services::LocalHostEvent::Deregister {
                    name: name.clone(),
                })
                .await;
            }
        }
    }

    fn compute_remapped_rules(&self, new_ip: &str) -> (Vec<StaticLease>, Vec<PortForwardRule>) {
        let Ok(primary_net) = self.initial_ip.parse::<Ipv4Net>() else {
            error!("[lan-manager] Invalid initial IP: {}", self.initial_ip);
            return (self.static_leases.clone(), self.port_forwards.clone());
        };
        let Ok(target_net) = new_ip.parse::<Ipv4Net>() else {
            error!("[lan-manager] Invalid target IP: {}", new_ip);
            return (self.static_leases.clone(), self.port_forwards.clone());
        };

        let remapped_leases =
            remap_static_leases_for_subnet(&self.static_leases, &primary_net, &target_net);
        let remapped_forwards =
            remap_port_forwards_for_subnet(&self.port_forwards, &primary_net, &target_net);
        (remapped_leases, remapped_forwards)
    }

    async fn update_firewall_for_subnet(&self, remapped_forwards: Vec<PortForwardRule>) {
        let wan_iface = self.wan_interface.clone();
        let lan_iface = self.lan_interface.clone();
        let res = tokio::task::spawn_blocking(move || {
            firewall::configure_firewall(&wan_iface, &lan_iface, &remapped_forwards)
        })
        .await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(
                    "[lan-manager] Failed to update firewall rules for fallback subnet: {}",
                    e
                );
            }
            Err(e) => {
                error!(
                    "[lan-manager] Firewall update task panicked during fallback shift: {}",
                    e
                );
            }
        }
    }

    async fn restart_dhcp_server_on_subnet(&mut self, remapped_leases: Vec<StaticLease>) {
        info!("[lan-manager] Restarting LAN DHCP server on new subnet...");
        self.dhcp_server = DhcpServer::new(
            self.lan_interface.clone(),
            self.current_ip.clone(),
            self.heartbeat_tx.clone(),
            self.local_hosts_tx.clone(),
            self.dhcp_leases_tx.clone(),
            remapped_leases,
        );
        if let Err(e) = self.dhcp_server.start().await {
            error!("[lan-manager] Failed to start LAN DHCP server: {}", e);
        }
    }

    async fn restart_observability_on_subnet(&mut self) {
        info!("[lan-manager] Restarting Observability service on new subnet...");
        let is_backup_mode = self.current_ip != self.initial_ip;
        self.observability_service = ObservabilityService::new(
            self.lan_interface.clone(),
            self.current_ip.clone(),
            self.receivers.clone(),
            crate::services::observability::HTTP_PORT,
        )
        .with_backup_mode(is_backup_mode);
        if let Err(e) = self.observability_service.start().await {
            error!("[lan-manager] Failed to start Observability service: {}", e);
        }
    }

    fn current_wan_subnet(&self) -> Option<Ipv4Net> {
        let (wan_ip, wan_mask) = {
            let lease = self.receivers.wan_lease.borrow();
            lease.ip.zip(lease.mask)?
        };
        let wan_prefix = mask_to_prefix_len(wan_mask).ok()?;
        is_valid_subnet_prefix(wan_prefix)
            .then(|| Ipv4Net::new(wan_ip, wan_prefix).ok())
            .flatten()
    }

    fn conflict_shift_target(&self) -> Option<String> {
        let wan_net = self.current_wan_subnet()?;
        let Ok(current_net) = self.current_ip.parse::<Ipv4Net>() else {
            error!(
                "[lan-manager] Invalid current IP format: {}",
                self.current_ip
            );
            return None;
        };
        if !is_subnet_overlap(&wan_net, &current_net) {
            return None;
        }

        warn!(
            "[lan-manager] CONFLICT DETECTED: WAN subnet ({}) overlaps with LAN subnet ({}).",
            wan_net, current_net
        );
        if self.current_ip == self.backup_ip {
            error!(
                "[lan-manager] Already operating on backup subnet {}. Cannot shift further.",
                self.backup_ip
            );
            return None;
        }
        let Ok(backup_net) = self.backup_ip.parse::<Ipv4Net>() else {
            error!("[lan-manager] Invalid backup IP format: {}", self.backup_ip);
            return None;
        };
        if is_subnet_overlap(&wan_net, &backup_net) {
            error!(
                "[lan-manager] ERROR: Backup subnet ({}) also conflicts with WAN ({}).",
                backup_net, wan_net
            );
            return None;
        }

        Some(self.backup_ip.clone())
    }

    /// Checks for IP subnet collisions between the active WAN lease and current LAN subnet.
    ///
    /// If an overlap is detected (e.g., both WAN and LAN are on 192.168.1.0/24), this function
    /// resolves the conflict by migrating the LAN interface and its DHCP server to `backup_ip`.
    async fn check_and_resolve(&mut self) {
        if let Some(new_ip) = self.conflict_shift_target() {
            self.shift_lan_subnet(new_ip).await;
        }
    }
}

const LOCAL_HOST_NOTIFY_TIMEOUT: Duration = Duration::from_secs(1);

type LanNetlinkEvent = (
    rtnetlink::packet_core::NetlinkMessage<RouteNetlinkMessage>,
    rtnetlink::sys::SocketAddr,
);

fn start_lan_netlink_listener() -> Option<(
    tokio::task::JoinHandle<()>,
    impl futures_util::Stream<Item = LanNetlinkEvent> + Unpin,
)> {
    let (connection, _handle, messages) = match rtnetlink::new_multicast_connection(&[
        MulticastGroup::Link,
        MulticastGroup::Ipv4Ifaddr,
    ]) {
        Ok(res) => res,
        Err(e) => {
            error!("[lan-manager] Failed to create multicast netlink: {}", e);
            return None;
        }
    };
    let conn_handle = tokio::spawn(connection);
    Some((conn_handle, messages))
}

fn is_address_or_link_event(payload: &NetlinkPayload<RouteNetlinkMessage>) -> bool {
    let NetlinkPayload::InnerMessage(rtnl_msg) = payload else {
        return false;
    };
    matches!(
        rtnl_msg,
        RouteNetlinkMessage::NewLink(_)
            | RouteNetlinkMessage::NewAddress(_)
            | RouteNetlinkMessage::DelAddress(_)
    )
}

fn is_valid_subnet_prefix(prefix: u8) -> bool {
    (1..=32).contains(&prefix)
}

fn is_subnet_overlap(net1: &Ipv4Net, net2: &Ipv4Net) -> bool {
    net1.contains(&net2.network()) || net2.contains(&net1.network())
}

/// Translates an IPv4 address from `from_net` to `to_net` by preserving the host offset from the network base address.
///
/// Returns `Some(mapped_ip)` if `mapped_ip` is within `to_net`, is not the network address (`to_net.network()`),
/// is not the gateway (`to_net.addr()`), and is not the broadcast address (`to_net.broadcast()`).
/// Returns `None` otherwise.
pub fn translate_ip_to_subnet(
    ip: Ipv4Addr,
    from_net: &Ipv4Net,
    to_net: &Ipv4Net,
) -> Option<Ipv4Addr> {
    if !from_net.contains(&ip) {
        return None;
    }
    let from_base = u32::from(from_net.network());
    let ip_u32 = u32::from(ip);
    let offset = ip_u32.checked_sub(from_base)?;
    if offset == 0 {
        return None;
    }
    let to_base = u32::from(to_net.network());
    let mapped_u32 = to_base.checked_add(offset)?;
    let mapped_ip = Ipv4Addr::from(mapped_u32);

    if to_net.contains(&mapped_ip)
        && mapped_ip != to_net.network()
        && mapped_ip != to_net.addr()
        && mapped_ip != to_net.broadcast()
    {
        Some(mapped_ip)
    } else {
        None
    }
}

pub fn remap_static_leases_for_subnet(
    static_leases: &[StaticLease],
    primary_net: &Ipv4Net,
    target_net: &Ipv4Net,
) -> Vec<StaticLease> {
    if primary_net == target_net {
        return static_leases.to_vec();
    }
    let mut remapped = Vec::new();
    for lease in static_leases {
        if let Some(mapped_ip) = translate_ip_to_subnet(lease.ip, primary_net, target_net) {
            remapped.push(StaticLease {
                mac: lease.mac,
                ip: mapped_ip,
                hostname: lease.hostname.clone(),
            });
        } else {
            warn!(
                "[lan-manager] Static lease for MAC {} ({}) cannot be mapped to fallback subnet {}. Falling back to dynamic allocation.",
                lease.mac, lease.ip, target_net
            );
        }
    }
    remapped
}

pub fn remap_port_forwards_for_subnet(
    port_forwards: &[PortForwardRule],
    primary_net: &Ipv4Net,
    target_net: &Ipv4Net,
) -> Vec<PortForwardRule> {
    if primary_net == target_net {
        return port_forwards.to_vec();
    }
    let mut remapped = Vec::new();
    for rule in port_forwards {
        if let Some(mapped_ip) = translate_ip_to_subnet(rule.internal_ip, primary_net, target_net) {
            let mut new_rule = rule.clone();
            new_rule.internal_ip = mapped_ip;
            remapped.push(new_rule);
        } else {
            warn!(
                "[lan-manager] Port forward {} (target {}) cannot be mapped to fallback subnet {}. Skipping rule.",
                rule.external_port, rule.internal_ip, target_net
            );
        }
    }
    remapped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ForwardProtocol;
    use crate::services::utils::{WanLease, WanLeaseReceiver};
    use pnet::util::MacAddr;
    use rtnetlink::packet_core::NetlinkPayload;
    use rtnetlink::packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_route::address::AddressMessage;
    use rtnetlink::packet_route::link::LinkMessage;
    use rtnetlink::packet_route::route::RouteMessage;
    use std::net::Ipv4Addr;

    fn create_test_runner(
        current_ip: &str,
        backup_ip: &str,
        lease_rx: WanLeaseReceiver,
    ) -> LanRunner {
        LanRunner::new(
            "lan".to_string(),
            "wan".to_string(),
            current_ip.to_string(),
            backup_ip.to_string(),
            ObservabilityReceivers::from_wan_lease(lease_rx),
            None,
            None,
            crate::services::observability::null_dhcp_leases_sender(),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn test_is_address_or_link_event_new_link_returns_true() {
        let msg = RouteNetlinkMessage::NewLink(LinkMessage::default());
        let payload = NetlinkPayload::InnerMessage(msg);
        assert!(is_address_or_link_event(&payload));
    }

    #[test]
    fn test_is_address_or_link_event_del_address_returns_true() {
        let msg = RouteNetlinkMessage::DelAddress(AddressMessage::default());
        let payload = NetlinkPayload::InnerMessage(msg);
        assert!(is_address_or_link_event(&payload));
    }

    #[test]
    fn test_is_address_or_link_event_unrelated_returns_false() {
        let msg = RouteNetlinkMessage::NewRoute(RouteMessage::default());
        let payload = NetlinkPayload::InnerMessage(msg);
        assert!(!is_address_or_link_event(&payload));
    }

    #[tokio::test]
    async fn test_check_and_resolve_no_wan_lease_no_shift() {
        let (_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let mut runner = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "192.168.1.1/24");
    }

    #[tokio::test]
    async fn test_check_and_resolve_disjoint_subnets_no_shift() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(10, 0, 2, 15)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
            dns_servers: vec![],
        };
        let (_tx, lease_rx) = tokio::sync::watch::channel(lease);
        let mut runner = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "192.168.1.1/24");
    }

    #[tokio::test]
    async fn test_check_and_resolve_invalid_wan_mask_no_shift() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(192, 168, 1, 50)),
            mask: Some(Ipv4Addr::new(255, 0, 255, 0)), // Non-contiguous mask
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx, lease_rx) = tokio::sync::watch::channel(lease);
        let mut runner = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "192.168.1.1/24");
    }

    #[test]
    fn test_is_subnet_overlap() {
        let net1: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let net2: Ipv4Net = "192.168.1.0/25".parse().unwrap();
        let net3: Ipv4Net = "10.0.0.0/24".parse().unwrap();

        // Subnet 1 and Subnet 2 overlap (subset/superset)
        assert!(is_subnet_overlap(&net1, &net2));
        assert!(is_subnet_overlap(&net2, &net1));

        // Subnet 1 and Subnet 3 are disjoint
        assert!(!is_subnet_overlap(&net1, &net3));
        assert!(!is_subnet_overlap(&net3, &net1));
    }

    #[test]
    fn test_is_valid_subnet_prefix() {
        assert!(is_valid_subnet_prefix(1));
        assert!(is_valid_subnet_prefix(8));
        assert!(is_valid_subnet_prefix(24));
        assert!(is_valid_subnet_prefix(30));
        assert!(is_valid_subnet_prefix(31));
        assert!(is_valid_subnet_prefix(32));

        assert!(!is_valid_subnet_prefix(0));
        assert!(!is_valid_subnet_prefix(33));

        // Verify /31 and /32 WAN leases overlapping LAN are detected
        let lan: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let wan_31: Ipv4Net = "192.168.1.50/31".parse().unwrap();
        let wan_32: Ipv4Net = "192.168.1.50/32".parse().unwrap();
        assert!(is_subnet_overlap(&wan_31, &lan));
        assert!(is_subnet_overlap(&wan_32, &lan));
    }

    #[tokio::test]
    async fn test_check_and_resolve_wan_prefix_zero_ignored() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(192, 168, 1, 50)),
            mask: Some(Ipv4Addr::new(0, 0, 0, 0)), // /0 default route mask
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx, lease_rx) = tokio::sync::watch::channel(lease);
        let mut runner = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "192.168.1.1/24"); // Not shifted
    }

    #[tokio::test]
    async fn test_conflict_shift_target_detects_overlapping_slash32_and_ignores_disjoint_slash32() {
        // Overlapping /32 WAN host IP inside LAN subnet MUST trigger shift to backup
        let overlapping = WanLease {
            ip: Some(Ipv4Addr::new(192, 168, 1, 50)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 255)),
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx1, lease_rx1) = tokio::sync::watch::channel(overlapping);
        let runner1 = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx1);
        assert_eq!(
            runner1.conflict_shift_target().as_deref(),
            Some("10.0.0.1/24")
        );

        // Disjoint /32 WAN host IP must NOT trigger shift
        let disjoint = WanLease {
            ip: Some(Ipv4Addr::new(203, 0, 113, 50)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 255)),
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx2, lease_rx2) = tokio::sync::watch::channel(disjoint);
        let runner2 = create_test_runner("192.168.1.1/24", "10.0.0.1/24", lease_rx2);
        assert_eq!(runner2.conflict_shift_target(), None);
    }

    #[tokio::test]
    async fn test_check_and_resolve_backup_also_conflicts_does_not_shift() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(192, 168, 1, 50)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)), // 192.168.1.0/24
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx, lease_rx) = tokio::sync::watch::channel(lease);
        let mut runner = create_test_runner("192.168.1.1/24", "192.168.1.100/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "192.168.1.1/24"); // Refuses to shift to another conflicting IP
    }

    #[tokio::test]
    async fn test_check_and_resolve_already_on_backup_no_op() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(10, 0, 0, 50)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: None,
            dns_servers: vec![],
        };
        let (_tx, lease_rx) = tokio::sync::watch::channel(lease);
        let mut runner = create_test_runner("10.0.0.1/24", "10.0.0.1/24", lease_rx);

        runner.check_and_resolve().await;

        assert_eq!(runner.current_ip, "10.0.0.1/24");
    }

    #[test]
    fn test_lan_manager_constructors() {
        let (_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let (hb_tx, _hb_rx) = tokio::sync::mpsc::channel(1);
        let (lh_tx, _lh_rx) = tokio::sync::mpsc::channel(1);
        let _mgr = LanManager::new(
            "lan".to_string(),
            "wan".to_string(),
            "192.168.1.1/24".to_string(),
            "10.0.0.1/24".to_string(),
            ObservabilityReceivers::from_wan_lease(lease_rx),
            Some(hb_tx),
            Some(lh_tx),
            crate::services::observability::null_dhcp_leases_sender(),
            Vec::new(),
            Vec::new(),
        );
    }

    #[test]
    fn test_translate_ip_to_subnet_valid() {
        let from_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let to_net: Ipv4Net = "10.0.0.1/24".parse().unwrap();

        let mapped = translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 50), &from_net, &to_net);
        assert_eq!(mapped, Some(Ipv4Addr::new(10, 0, 0, 50)));

        let mapped_high =
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 200), &from_net, &to_net);
        assert_eq!(mapped_high, Some(Ipv4Addr::new(10, 0, 0, 200)));
    }

    #[test]
    fn test_translate_ip_to_subnet_rejects_gateway_and_broadcast() {
        let from_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let to_net: Ipv4Net = "10.0.0.1/24".parse().unwrap();

        // 192.168.1.1 maps to 10.0.0.1 (gateway), which should be rejected
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 1), &from_net, &to_net),
            None
        );

        // 192.168.1.255 maps to 10.0.0.255 (broadcast), which should be rejected
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 255), &from_net, &to_net),
            None
        );

        // Off-subnet IP should be rejected
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(172, 16, 0, 1), &from_net, &to_net),
            None
        );
    }

    #[test]
    fn test_translate_ip_to_subnet_narrower_subnet_overflow() {
        let from_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let to_net: Ipv4Net = "10.0.0.1/28".parse().unwrap(); // hosts .1 to .14

        // Host .50 exceeds /28 range -> rejected
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 50), &from_net, &to_net),
            None
        );

        // Host .5 is within /28 range -> accepted
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 5), &from_net, &to_net),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
    }

    #[test]
    fn test_remap_static_leases_and_port_forwards() {
        let primary_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let backup_net: Ipv4Net = "10.0.0.1/24".parse().unwrap();

        let mac1 = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let mac2 = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x66);
        let static_leases = vec![
            StaticLease {
                mac: mac1,
                ip: Ipv4Addr::new(192, 168, 1, 50),
                hostname: Some("printer".to_string()),
            },
            StaticLease {
                mac: mac2,
                ip: Ipv4Addr::new(192, 168, 1, 60),
                hostname: None,
            },
        ];

        let remapped_leases =
            remap_static_leases_for_subnet(&static_leases, &primary_net, &backup_net);
        assert_eq!(remapped_leases.len(), 2);
        assert_eq!(remapped_leases[0].mac, mac1);
        assert_eq!(remapped_leases[0].ip, Ipv4Addr::new(10, 0, 0, 50));
        assert_eq!(remapped_leases[0].hostname.as_deref(), Some("printer"));

        assert_eq!(remapped_leases[1].mac, mac2);
        assert_eq!(remapped_leases[1].ip, Ipv4Addr::new(10, 0, 0, 60));
        assert_eq!(remapped_leases[1].hostname, None);

        let port_forwards = vec![PortForwardRule {
            protocol: ForwardProtocol::Tcp,
            external_port: 8080,
            internal_ip: Ipv4Addr::new(192, 168, 1, 50),
            internal_port: 80,
            description: Some("HTTP".to_string()),
        }];

        let remapped_forwards =
            remap_port_forwards_for_subnet(&port_forwards, &primary_net, &backup_net);
        assert_eq!(remapped_forwards.len(), 1);
        assert_eq!(
            remapped_forwards[0].internal_ip,
            Ipv4Addr::new(10, 0, 0, 50)
        );
        assert_eq!(remapped_forwards[0].external_port, 8080);
        assert_eq!(remapped_forwards[0].internal_port, 80);
    }

    #[test]
    fn test_remap_static_leases_and_port_forwards_identical_subnets() {
        let primary_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let mac1 = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let static_leases = vec![StaticLease {
            mac: mac1,
            ip: Ipv4Addr::new(192, 168, 1, 50),
            hostname: Some("printer".to_string()),
        }];

        let remapped_leases =
            remap_static_leases_for_subnet(&static_leases, &primary_net, &primary_net);
        assert_eq!(remapped_leases.len(), 1);
        assert_eq!(remapped_leases[0].mac, mac1);
        assert_eq!(remapped_leases[0].ip, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(remapped_leases[0].hostname.as_deref(), Some("printer"));

        let port_forwards = vec![PortForwardRule {
            protocol: ForwardProtocol::Tcp,
            external_port: 8080,
            internal_ip: Ipv4Addr::new(192, 168, 1, 50),
            internal_port: 80,
            description: None,
        }];
        let remapped_forwards =
            remap_port_forwards_for_subnet(&port_forwards, &primary_net, &primary_net);
        assert_eq!(remapped_forwards.len(), 1);
        assert_eq!(
            remapped_forwards[0].internal_ip,
            Ipv4Addr::new(192, 168, 1, 50)
        );
    }

    #[test]
    fn test_remap_static_leases_and_port_forwards_unmappable_skipped() {
        let primary_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let backup_net: Ipv4Net = "10.0.0.1/28".parse().unwrap(); // hosts .1 to .14

        let mac1 = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let mac2 = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x66);
        let static_leases = vec![
            StaticLease {
                mac: mac1,
                ip: Ipv4Addr::new(192, 168, 1, 5), // offset 5 -> valid
                hostname: Some("valid-host".to_string()),
            },
            StaticLease {
                mac: mac2,
                ip: Ipv4Addr::new(192, 168, 1, 50), // offset 50 -> out of /28 bounds
                hostname: Some("overflow-host".to_string()),
            },
        ];

        let remapped_leases =
            remap_static_leases_for_subnet(&static_leases, &primary_net, &backup_net);
        assert_eq!(remapped_leases.len(), 1);
        assert_eq!(remapped_leases[0].mac, mac1);
        assert_eq!(remapped_leases[0].ip, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(remapped_leases[0].hostname.as_deref(), Some("valid-host"));

        let port_forwards = vec![
            PortForwardRule {
                protocol: ForwardProtocol::Tcp,
                external_port: 8080,
                internal_ip: Ipv4Addr::new(192, 168, 1, 5),
                internal_port: 80,
                description: None,
            },
            PortForwardRule {
                protocol: ForwardProtocol::Tcp,
                external_port: 9090,
                internal_ip: Ipv4Addr::new(192, 168, 1, 50),
                internal_port: 90,
                description: None,
            },
        ];

        let remapped_forwards =
            remap_port_forwards_for_subnet(&port_forwards, &primary_net, &backup_net);
        assert_eq!(remapped_forwards.len(), 1);
        assert_eq!(remapped_forwards[0].external_port, 8080);
        assert_eq!(remapped_forwards[0].internal_ip, Ipv4Addr::new(10, 0, 0, 5));
    }

    #[test]
    fn test_translate_ip_to_subnet_rejects_network_address_offset_zero() {
        let from_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let to_net: Ipv4Net = "10.0.0.1/24".parse().unwrap();
        assert_eq!(
            translate_ip_to_subnet(Ipv4Addr::new(192, 168, 1, 0), &from_net, &to_net),
            None
        );
    }

    #[tokio::test]
    async fn test_notify_static_lease_dns_hosts_deregisters_unmappable_entries() {
        let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(16);
        let static_leases = vec![
            StaticLease {
                mac: MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55),
                ip: Ipv4Addr::new(192, 168, 1, 5),
                hostname: Some("kept".to_string()),
            },
            StaticLease {
                mac: MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x66),
                ip: Ipv4Addr::new(192, 168, 1, 50),
                hostname: Some("dropped".to_string()),
            },
        ];
        let state = LanRunner::new(
            "wan".to_string(),
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            "10.0.0.1/28".to_string(),
            ObservabilityReceivers::default(),
            None,
            Some(local_tx),
            crate::services::observability::null_dhcp_leases_sender(),
            static_leases,
            Vec::new(),
        );
        let (remapped, _) = state.compute_remapped_rules("10.0.0.1/28");
        state.notify_static_lease_dns_hosts(&remapped).await;

        let mut events = Vec::new();
        while let Ok(ev) = local_rx.try_recv() {
            events.push(ev);
        }
        assert!(events.contains(&crate::services::LocalHostEvent::Register {
            name: "kept".to_string(),
            ip: Ipv4Addr::new(10, 0, 0, 5),
        }));
        assert!(
            events.contains(&crate::services::LocalHostEvent::Deregister {
                name: "dropped".to_string(),
            })
        );
    }
}
