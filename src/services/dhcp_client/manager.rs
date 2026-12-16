use super::worker::DhcpError;
use crate::init::watchdog::{HeartbeatSender, MonitoredService, send_service_heartbeat};
use crate::packet::build_raw_packet;
use crate::services::DHCP_CLIENT_SERVICE_NAME;
use crate::services::ipc::{DhcpClientParentToWorkerMsg, DhcpClientToParentMsg, IpcEndpoint};
use crate::services::supervisor::{ExternalWorker, Service, ServiceError};
use crate::services::utils::{
    CleanOption, RawPacketSocket, RawSocketErrorBackoff, WanLease, WanLeaseSender,
    get_interface_mac, is_valid_upstream_resolver, mask_to_prefix_len, prefix_len_to_mask,
    setup_worker_sockets,
};
use dhcproto::v4::CLIENT_PORT;
use dhcproto::{Encodable, Encoder};
use ipnet::Ipv4Net;
use log::{debug, error, info, warn};
use pnet::util::MacAddr;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::task::JoinHandle;

const MIN_WAN_PREFIX_LEN: u8 = 1;
const MAX_WAN_PREFIX_LEN: u8 = 32;
const POINT_TO_POINT_PREFIX_LEN: u8 = 31;

pub struct DhcpClient {
    pub(super) wan_interface: String,
    pub(super) lease_tx: WanLeaseSender,
    state: ExternalWorker,
    heartbeat_tx: Option<HeartbeatSender>,
}

impl DhcpClient {
    pub fn new(wan_interface: String, lease_tx: WanLeaseSender) -> Self {
        Self {
            wan_interface,
            lease_tx,
            state: ExternalWorker::new(DHCP_CLIENT_SERVICE_NAME),
            heartbeat_tx: None,
        }
    }

    pub fn with_heartbeat(
        wan_interface: String,
        lease_tx: WanLeaseSender,
        heartbeat_tx: HeartbeatSender,
    ) -> Self {
        Self {
            wan_interface,
            lease_tx,
            state: ExternalWorker::new(DHCP_CLIENT_SERVICE_NAME),
            heartbeat_tx: Some(heartbeat_tx),
        }
    }

    pub fn get_worker_pid(&self) -> u32 {
        self.state.get_worker_pid()
    }
}

async fn apply_parent_lease_with<F, Fut>(
    lease_tx: &WanLeaseSender,
    wan_interface: &str,
    ip_address: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
    configure_fn: F,
) -> Result<(), String>
where
    F: FnOnce(String, Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>) -> Fut,
    Fut: std::future::Future<Output = Result<(), DhcpError>>,
{
    let new_lease = WanLease {
        ip: Some(ip_address),
        mask: Some(mask),
        gateway,
        dns_servers,
    };

    let current = lease_tx.borrow().clone();
    if current == new_lease {
        return Ok(());
    }

    let net_config_changed = current.ip != new_lease.ip
        || current.mask != new_lease.mask
        || current.gateway != new_lease.gateway;
    if net_config_changed
        && let Err(e) = configure_fn(wan_interface.to_string(), ip_address, mask, gateway).await
    {
        error!("[dhcp-client-parent] Failed to configure WAN: {}", e);
        return Err(format!("Failed to configure WAN: {}", e));
    }

    info!(
        "[dhcp-client-parent] Applied WAN lease configuration: {:?}",
        new_lease
    );
    let _ = lease_tx.send(new_lease);
    Ok(())
}

async fn apply_parent_lease(
    lease_tx: &WanLeaseSender,
    wan_interface: &str,
    ip_address: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
) -> Result<(), String> {
    apply_parent_lease_with(
        lease_tx,
        wan_interface,
        ip_address,
        mask,
        gateway,
        dns_servers,
        |iface, ip, mask, gw| async move { configure_wan(&iface, ip, mask, gw).await },
    )
    .await
}

async fn clear_parent_lease(lease_tx: &WanLeaseSender, wan_interface: &str) {
    let (ip, mask) = {
        let current = lease_tx.borrow();
        (current.ip, current.mask)
    };

    let _ = lease_tx.send(WanLease::default());

    if let Some(ip) = ip
        && let Some(mask) = mask
        && let Err(e) = deconfigure_wan(wan_interface, ip, mask).await
    {
        error!("[dhcp-client-parent] Failed to deconfigure WAN: {}", e);
    }
}

struct DhcpClientMonitorParams {
    child_pid: u32,
    wan_interface: String,
    lease_tx: WanLeaseSender,
    heartbeat_tx: Option<HeartbeatSender>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
}

fn start_parent_supervisor_task(
    parent_ipc: IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    raw_sock: RawPacketSocket,
    params: DhcpClientMonitorParams,
) -> Result<JoinHandle<()>, ServiceError> {
    let handle = tokio::spawn(run_parent_dhcp_monitor(parent_ipc, raw_sock, params));
    Ok(handle)
}

async fn handle_send_discover(raw_sock: &RawPacketSocket, wan_mac: MacAddr, xid: u32) {
    let discover = super::worker::build_discover_message(wan_mac, xid);
    let mut payload = Vec::new();
    if let Err(e) = discover.encode(&mut Encoder::new(&mut payload)) {
        error!("[dhcp-client-parent] Failed to encode DHCPDISCOVER: {}", e);
        return;
    }
    match build_raw_packet(
        wan_mac,
        MacAddr::broadcast(),
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        dhcproto::v4::CLIENT_PORT,
        dhcproto::v4::SERVER_PORT,
        &payload,
    ) {
        Ok(frame) => raw_sock.send(&frame).await,
        Err(e) => error!(
            "[dhcp-client-parent] Failed to build discover packet: {}",
            e
        ),
    }
}

fn bind_unicast_renew_udp(
    wan_interface: &str,
    ciaddr: Ipv4Addr,
) -> Result<TokioUdpSocket, std::io::Error> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    if !wan_interface.is_empty() {
        sock.bind_device(Some(wan_interface.as_bytes()))?;
    }
    let bind_addr = SocketAddr::new(IpAddr::V4(ciaddr), CLIENT_PORT);
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    TokioUdpSocket::from_std(std_sock)
}

async fn send_unicast_renew_udp(
    renew_udp_sock: &mut Option<(Ipv4Addr, TokioUdpSocket)>,
    wan_interface: &str,
    ciaddr: Ipv4Addr,
    server_ip: Ipv4Addr,
    payload: &[u8],
) -> Result<(), std::io::Error> {
    if renew_udp_sock
        .as_ref()
        .is_none_or(|(bound_ip, _)| *bound_ip != ciaddr)
    {
        // Drop any old socket before rebinding UDP/68 to the new leased IP
        *renew_udp_sock = None;
        let udp = bind_unicast_renew_udp(wan_interface, ciaddr)?;
        *renew_udp_sock = Some((ciaddr, udp));
    }
    let Some((_, udp)) = renew_udp_sock.as_ref() else {
        return Err(std::io::Error::other("missing renewal UDP socket"));
    };
    // Drain any buffered unicast replies (already received via AF_PACKET) so the
    // persistent UDP/68 socket keeps the port open without emitting ICMP Port Unreachable.
    let mut discard = [0u8; 64];
    for _ in 0..16 {
        if udp.try_recv(&mut discard).is_err() {
            break;
        }
    }
    let dest = SocketAddr::new(IpAddr::V4(server_ip), dhcproto::v4::SERVER_PORT);
    if let Err(e) = udp.send_to(payload, dest).await {
        *renew_udp_sock = None;
        return Err(e);
    }
    Ok(())
}

struct DhcpRequestParams {
    xid: u32,
    requested_ip: Ipv4Addr,
    server_ip: Option<Ipv4Addr>,
    ciaddr: Ipv4Addr,
}

async fn handle_send_request(
    raw_sock: &RawPacketSocket,
    renew_udp_sock: &mut Option<(Ipv4Addr, TokioUdpSocket)>,
    wan_interface: &str,
    wan_mac: MacAddr,
    req: DhcpRequestParams,
) {
    let request = super::worker::build_request_message(
        wan_mac,
        req.xid,
        req.requested_ip,
        req.server_ip,
        req.ciaddr,
    );
    let mut payload = Vec::new();
    if let Err(e) = request.encode(&mut Encoder::new(&mut payload)) {
        error!("[dhcp-client-parent] Failed to encode DHCPREQUEST: {}", e);
        return;
    }

    // RFC 2131 §4.3.2: In RENEWING (ciaddr set and server IP known), send via kernel
    // unicast UDP so ARP/routing resolves the L2 next-hop MAC (supports L3 relays).
    if !req.ciaddr.is_unspecified()
        && let Some(srv_ip) = req.server_ip
    {
        match send_unicast_renew_udp(renew_udp_sock, wan_interface, req.ciaddr, srv_ip, &payload)
            .await
        {
            Ok(()) => return,
            Err(e) => {
                debug!(
                    "[dhcp-client-parent] Unicast UDP renewal to {} failed ({}); falling back to broadcast raw frame",
                    srv_ip, e
                );
            }
        }
    }

    // Raw L2-broadcast fallback must pair with L3 broadcast (never L2 broadcast + L3 unicast).
    let src_ip = if req.ciaddr.is_unspecified() {
        Ipv4Addr::UNSPECIFIED
    } else {
        req.ciaddr
    };
    match build_raw_packet(
        wan_mac,
        MacAddr::broadcast(),
        src_ip,
        Ipv4Addr::BROADCAST,
        dhcproto::v4::CLIENT_PORT,
        dhcproto::v4::SERVER_PORT,
        &payload,
    ) {
        Ok(frame) => raw_sock.send(&frame).await,
        Err(e) => error!("[dhcp-client-parent] Failed to build request packet: {}", e),
    }
}

async fn handle_apply_wan_lease_ipc(
    ipc: &IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    lease_tx: &WanLeaseSender,
    wan_interface: &str,
    ip_address: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
) {
    let apply_res = match validate_wan_lease_ipc(ip_address, prefix_len, gateway, dns_servers) {
        Ok((valid_ip, mask, valid_gw, sanitized_dns)) => {
            apply_parent_lease(
                lease_tx,
                wan_interface,
                valid_ip,
                mask,
                valid_gw,
                sanitized_dns,
            )
            .await
        }
        Err(reason) => {
            warn!(
                "[dhcp-client-parent] Rejected invalid ApplyWanLease from worker: {}",
                reason
            );
            Err(reason)
        }
    };

    if let Err(reason) = apply_res
        && let Err(e) = ipc
            .send(&DhcpClientParentToWorkerMsg::LeaseRejected { reason })
            .await
    {
        debug!(
            "[dhcp-client-parent] Failed to send LeaseRejected to worker: {}",
            e
        );
    }
}

async fn handle_client_ipc_msg(
    msg: DhcpClientToParentMsg,
    ipc: &IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    raw_sock: &RawPacketSocket,
    renew_udp_sock: &mut Option<(Ipv4Addr, TokioUdpSocket)>,
    wan_mac: MacAddr,
    params: &DhcpClientMonitorParams,
) {
    send_service_heartbeat(params.heartbeat_tx.as_ref(), MonitoredService::DhcpClient);
    match msg {
        DhcpClientToParentMsg::SendDiscover { xid } => {
            handle_send_discover(raw_sock, wan_mac, xid).await;
        }
        DhcpClientToParentMsg::SendRequest {
            xid,
            requested_ip,
            server_ip,
            ciaddr,
        } => {
            handle_send_request(
                raw_sock,
                renew_udp_sock,
                &params.wan_interface,
                wan_mac,
                DhcpRequestParams {
                    xid,
                    requested_ip,
                    server_ip,
                    ciaddr,
                },
            )
            .await;
        }
        DhcpClientToParentMsg::ApplyWanLease {
            ip_address,
            prefix_len,
            gateway,
            dns_servers,
        } => {
            handle_apply_wan_lease_ipc(
                ipc,
                &params.lease_tx,
                &params.wan_interface,
                ip_address,
                prefix_len,
                gateway,
                dns_servers,
            )
            .await;
        }
        DhcpClientToParentMsg::Heartbeat => {}
        DhcpClientToParentMsg::ClearWanLease => {
            *renew_udp_sock = None;
            clear_parent_lease(&params.lease_tx, &params.wan_interface).await;
        }
    }
}

async fn forward_raw_client_read(
    read_res: std::io::Result<usize>,
    raw_buf: &[u8],
    ipc: &IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    backoff: &mut RawSocketErrorBackoff,
) -> bool {
    match read_res {
        Ok(n) => {
            backoff.record_success();
            let msg = DhcpClientParentToWorkerMsg::RawPacket {
                frame: raw_buf[..n].to_vec(),
            };
            if let Err(e) = ipc.send(&msg).await {
                error!("[dhcp-client-parent] Failed to forward raw packet: {}", e);
                return false;
            }
        }
        Err(e) => {
            let delay = backoff.record_error();
            warn!(
                "[dhcp-client-parent] Socket read error: {}. Backing off for {:?}.",
                e, delay
            );
        }
    }
    true
}

async fn sleep_optional_backoff(deadline: Option<tokio::time::Instant>) {
    if let Some(until) = deadline {
        tokio::time::sleep_until(until).await;
    }
}

async fn handle_client_ipc_event(
    ipc_msg: std::io::Result<Option<DhcpClientToParentMsg>>,
    ipc: &IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    raw_sock: &RawPacketSocket,
    renew_udp_sock: &mut Option<(Ipv4Addr, TokioUdpSocket)>,
    wan_mac: MacAddr,
    params: &DhcpClientMonitorParams,
) -> bool {
    match ipc_msg {
        Ok(Some(msg)) => {
            handle_client_ipc_msg(msg, ipc, raw_sock, renew_udp_sock, wan_mac, params).await;
            true
        }
        Ok(None) => {
            info!("[dhcp-client-parent] Worker IPC socket closed.");
            false
        }
        Err(e) => {
            error!("[dhcp-client-parent] IPC recv error: {}", e);
            false
        }
    }
}

async fn run_parent_dhcp_monitor(
    ipc: IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>,
    raw_sock: RawPacketSocket,
    mut params: DhcpClientMonitorParams,
) {
    info!(
        "[dhcp-client-parent] Supervising DHCP client worker (PID {})",
        params.child_pid
    );
    let Ok(wan_mac) = get_interface_mac(&params.wan_interface)
        .await
        .inspect_err(|e| {
            error!(
                "[dhcp-client-parent] Failed to get WAN interface MAC: {}",
                e
            );
        })
    else {
        return;
    };

    let mut raw_buf = [0u8; 2048];
    let mut raw_recv_backoff = RawSocketErrorBackoff::new();
    let mut renew_udp_sock: Option<(Ipv4Addr, TokioUdpSocket)> = None;
    while !*params.shutdown_rx.borrow() {
        let raw_recv_enabled = !raw_recv_backoff.is_paused();
        let raw_backoff_deadline = raw_recv_backoff.deadline();
        tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            _ = sleep_optional_backoff(raw_backoff_deadline), if raw_backoff_deadline.is_some() => {
                raw_recv_backoff.clear_deadline();
            }
            read_res = raw_sock.recv(&mut raw_buf), if raw_recv_enabled => {
                if !forward_raw_client_read(read_res, &raw_buf, &ipc, &mut raw_recv_backoff).await {
                    break;
                }
            }
            ipc_msg = ipc.recv() => {
                if !handle_client_ipc_event(ipc_msg, &ipc, &raw_sock, &mut renew_udp_sock, wan_mac, &params).await {
                    break;
                }
            }
        }
    }
}

type DhcpClientParentIpc = IpcEndpoint<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>;

fn setup_dhcp_client_attempt(
    wan_interface: &str,
) -> Result<
    (
        crate::cli::WorkerService,
        (DhcpClientParentIpc, RawPacketSocket),
    ),
    ServiceError,
> {
    let (raw_sock, parent_ipc, child_ipc) = setup_worker_sockets(wan_interface, CLIENT_PORT)
        .map_err(|e| ServiceError::FailedToStart(format!("Socket setup failed: {}", e)))?;

    let worker_service = crate::cli::WorkerService::DhcpClient {
        ipc_fd: child_ipc.into(),
        wan_interface: wan_interface.to_string(),
    };

    Ok((worker_service, (parent_ipc, raw_sock)))
}

impl Service for DhcpClient {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let wan_interface = self.wan_interface.clone();
        let wan_interface_setup = wan_interface.clone();
        let lease_tx = self.lease_tx.clone();
        let heartbeat_tx = self.heartbeat_tx.clone();

        self.state.start_supervised(
            move || setup_dhcp_client_attempt(&wan_interface_setup),
            move |(parent_ipc, raw_sock), child_pid, shutdown_rx| {
                start_parent_supervisor_task(
                    parent_ipc,
                    raw_sock,
                    DhcpClientMonitorParams {
                        child_pid,
                        wan_interface: wan_interface.clone(),
                        lease_tx: lease_tx.clone(),
                        heartbeat_tx: heartbeat_tx.clone(),
                        shutdown_rx,
                    },
                )
            },
        )
    }

    async fn stop(&mut self) -> Result<(), ServiceError> {
        let res = self.state.stop().await;
        clear_parent_lease(&self.lease_tx, &self.wan_interface).await;
        res
    }
}

pub async fn deconfigure_wan(
    wan_interface: &str,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
) -> Result<(), DhcpError> {
    let prefix_len = mask_to_prefix_len(mask).map_err(|e| DhcpError::Protocol(e.to_string()))?;
    info!(
        "[dhcp-client] Deconfiguring WAN interface via netlink: removing IP {}/{}",
        ip, prefix_len
    );

    let index = match crate::network::get_interface_index(wan_interface).await {
        Some(idx) => idx,
        None => return Err(DhcpError::InterfaceNotFound(wan_interface.to_string())),
    };

    crate::network::flush_ipv4_addresses(wan_interface, index)
        .await
        .map_err(|e| DhcpError::Protocol(e.to_string()))?;
    Ok(())
}

async fn configure_wan_default_route(
    handle: &rtnetlink::Handle,
    index: u32,
    ip: Ipv4Addr,
    prefix_len: u8,
    gw: Ipv4Addr,
) -> Result<(), DhcpError> {
    if !is_valid_gateway(gw, ip, prefix_len) {
        warn!(
            "[dhcp-client] Ignoring invalid or off-subnet gateway IP: {}",
            gw
        );
        return Ok(());
    }
    if prefix_len == MAX_WAN_PREFIX_LEN {
        let host_route = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(gw, MAX_WAN_PREFIX_LEN)
            .output_interface(index)
            .scope(rtnetlink::packet_route::route::RouteScope::Link)
            .build();
        handle.route().add(host_route).replace().execute().await?;
    }
    let route = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .gateway(gw)
        .output_interface(index)
        .build();
    handle.route().add(route).replace().execute().await?;
    Ok(())
}

pub async fn configure_wan(
    wan_interface: &str,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
) -> Result<(), DhcpError> {
    let prefix_len = mask_to_prefix_len(mask).map_err(|e| DhcpError::Protocol(e.to_string()))?;
    info!(
        "[dhcp-client] Configuring WAN interface via netlink: IP={}/{}, Gateway={:?}",
        ip,
        prefix_len,
        CleanOption(&gateway)
    );

    let index = match crate::network::get_interface_index(wan_interface).await {
        Some(idx) => idx,
        None => return Err(DhcpError::InterfaceNotFound(wan_interface.to_string())),
    };

    crate::network::flush_ipv4_addresses(wan_interface, index)
        .await
        .map_err(|e| DhcpError::Protocol(e.to_string()))?;

    let handle = crate::network::shared_rtnetlink_handle().await?;

    let message = rtnetlink::LinkUnspec::new_with_index(index).up().build();
    handle.link().change(message).execute().await?;

    handle
        .address()
        .add(index, IpAddr::V4(ip), prefix_len)
        .execute()
        .await?;

    if let Some(gw) = gateway {
        configure_wan_default_route(&handle, index, ip, prefix_len, gw).await?;
    }

    Ok(())
}

fn is_valid_unicast_wan_ip(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_link_local()
}

fn is_valid_gateway(gw: Ipv4Addr, ip: Ipv4Addr, prefix_len: u8) -> bool {
    if !is_valid_unicast_wan_ip(gw) || gw == ip {
        return false;
    }
    if prefix_len == MAX_WAN_PREFIX_LEN {
        return true;
    }
    let Ok(net) = Ipv4Net::new(ip, prefix_len) else {
        return false;
    };
    if !net.contains(&gw) {
        return false;
    }
    if prefix_len < POINT_TO_POINT_PREFIX_LEN && (gw == net.network() || gw == net.broadcast()) {
        return false;
    }
    true
}

fn validate_wan_lease_ipc(
    ip_address: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
) -> Result<(Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>, Vec<Ipv4Addr>), String> {
    if !(MIN_WAN_PREFIX_LEN..=MAX_WAN_PREFIX_LEN).contains(&prefix_len) {
        return Err(format!("Invalid WAN prefix length: {}", prefix_len));
    }
    if !is_valid_unicast_wan_ip(ip_address) {
        return Err(format!("Invalid WAN unicast IP: {}", ip_address));
    }
    let net = Ipv4Net::new(ip_address, prefix_len)
        .map_err(|e| format!("Invalid WAN subnet {}/{}: {}", ip_address, prefix_len, e))?;
    if prefix_len < POINT_TO_POINT_PREFIX_LEN
        && (ip_address == net.network() || ip_address == net.broadcast())
    {
        return Err(format!(
            "WAN IP {} cannot be network or broadcast address for /{}",
            ip_address, prefix_len
        ));
    }
    if let Some(gw) = gateway
        && !is_valid_gateway(gw, ip_address, prefix_len)
    {
        return Err(format!(
            "Invalid WAN gateway {} for {}/{}",
            gw, ip_address, prefix_len
        ));
    }

    let mut sanitized_dns = Vec::new();
    for server in dns_servers {
        if is_valid_upstream_resolver(server) && !sanitized_dns.contains(&server) {
            sanitized_dns.push(server);
        }
    }

    let mask = prefix_len_to_mask(prefix_len);
    Ok((ip_address, mask, gateway, sanitized_dns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_apply_parent_lease_ordering_dns_only_renewal_and_failure_non_broadcast() {
        let (lease_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let ip = Ipv4Addr::new(192, 168, 100, 5);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let gw = Some(Ipv4Addr::new(192, 168, 100, 1));
        let dns1 = vec![Ipv4Addr::new(1, 1, 1, 1)];
        let dns2 = vec![Ipv4Addr::new(8, 8, 8, 8)];

        // 1. Failing configure_wan must NOT broadcast the lease
        let err = apply_parent_lease(&lease_tx, "nonexistent_wan", ip, mask, gw, dns1.clone())
            .await
            .expect_err("Missing interface must fail apply_parent_lease");
        assert!(err.contains("Failed to configure WAN"));
        assert_eq!(*lease_rx.borrow(), WanLease::default());

        // 2. Successful configure_wan applies once and broadcasts lease
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_ref = std::sync::Arc::clone(&calls);
        apply_parent_lease_with(
            &lease_tx,
            "wan0",
            ip,
            mask,
            gw,
            dns1.clone(),
            move |_, _, _, _| {
                calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(lease_rx.borrow().ip, Some(ip));
        assert_eq!(lease_rx.borrow().gateway, gw);
        assert_eq!(lease_rx.borrow().dns_servers, dns1);

        // 3. DNS-only renewal skips configure_wan (no IP flush!) and updates DNS
        let calls_ref = std::sync::Arc::clone(&calls);
        apply_parent_lease_with(
            &lease_tx,
            "wan0",
            ip,
            mask,
            gw,
            dns2.clone(),
            move |_, _, _, _| {
                calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "DNS-only renewal must not re-run configure_wan"
        );
        assert_eq!(lease_rx.borrow().dns_servers, dns2);

        // 4. Clearing lease resets watch channel
        clear_parent_lease(&lease_tx, "nonexistent_wan").await;
        assert_eq!(*lease_rx.borrow(), WanLease::default());
    }

    #[tokio::test]
    async fn test_handle_apply_wan_lease_ipc_sends_lease_rejected_on_invalid_or_failed_apply() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let (lease_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());

        // Invalid gateway triggers LeaseRejected back to worker
        handle_apply_wan_lease_ipc(
            &parent_ipc,
            &lease_tx,
            "nonexistent_wan",
            Ipv4Addr::new(203, 0, 113, 10),
            24,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            vec![],
        )
        .await;
        let msg = child_ipc.recv().await.unwrap().unwrap();
        assert!(matches!(
            msg,
            DhcpClientParentToWorkerMsg::LeaseRejected { .. }
        ));
        assert_eq!(*lease_rx.borrow(), WanLease::default());

        // Valid lease that fails configure_wan also triggers LeaseRejected without broadcasting
        handle_apply_wan_lease_ipc(
            &parent_ipc,
            &lease_tx,
            "nonexistent_wan",
            Ipv4Addr::new(203, 0, 113, 10),
            24,
            Some(Ipv4Addr::new(203, 0, 113, 1)),
            vec![Ipv4Addr::new(1, 1, 1, 1)],
        )
        .await;
        let msg = child_ipc.recv().await.unwrap().unwrap();
        assert!(matches!(
            msg,
            DhcpClientParentToWorkerMsg::LeaseRejected { .. }
        ));
        assert_eq!(*lease_rx.borrow(), WanLease::default());
    }

    #[tokio::test]
    async fn test_dhcp_client_stop_clears_stale_lease() {
        let (lease_tx, lease_rx) = tokio::sync::watch::channel(WanLease {
            ip: Some(Ipv4Addr::new(203, 0, 113, 10)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: Some(Ipv4Addr::new(203, 0, 113, 1)),
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
        });
        let mut client = DhcpClient::new("nonexistent_wan".to_string(), lease_tx);
        assert!(matches!(client.stop().await, Err(ServiceError::NotRunning)));
        assert_eq!(*lease_rx.borrow(), WanLease::default());
    }

    #[tokio::test]
    async fn test_interface_not_found_errors() {
        let ip = Ipv4Addr::new(10, 0, 0, 10);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let gw = Some(Ipv4Addr::new(10, 0, 0, 1));

        let res_cfg = configure_wan("nonexistent_wan_999", ip, mask, gw).await;
        assert!(matches!(res_cfg, Err(DhcpError::InterfaceNotFound(_))));

        let res_decfg = deconfigure_wan("nonexistent_wan_999", ip, mask).await;
        assert!(matches!(res_decfg, Err(DhcpError::InterfaceNotFound(_))));
    }

    #[test]
    fn test_is_valid_gateway_validation() {
        let ip = Ipv4Addr::new(192, 168, 1, 100);
        let prefix_len = 24;

        // Valid gateway within subnet
        assert!(is_valid_gateway(
            Ipv4Addr::new(192, 168, 1, 1),
            ip,
            prefix_len
        ));
        assert!(is_valid_gateway(
            Ipv4Addr::new(192, 168, 1, 254),
            ip,
            prefix_len
        ));

        // Off-subnet gateway (rogue or misconfigured DHCP server)
        assert!(!is_valid_gateway(
            Ipv4Addr::new(10, 0, 0, 1),
            ip,
            prefix_len
        ));
        assert!(!is_valid_gateway(
            Ipv4Addr::new(192, 168, 2, 1),
            ip,
            prefix_len
        ));

        // Unspecified (0.0.0.0), broadcast (255.255.255.255), self, network, and subnet broadcast
        assert!(!is_valid_gateway(Ipv4Addr::UNSPECIFIED, ip, prefix_len));
        assert!(!is_valid_gateway(Ipv4Addr::BROADCAST, ip, prefix_len));
        assert!(!is_valid_gateway(ip, ip, prefix_len));
        assert!(!is_valid_gateway(
            Ipv4Addr::new(192, 168, 1, 0),
            ip,
            prefix_len
        ));
        assert!(!is_valid_gateway(
            Ipv4Addr::new(192, 168, 1, 255),
            ip,
            prefix_len
        ));

        // RFC 3021 /31 point-to-point subnet allows both endpoints
        assert!(is_valid_gateway(
            Ipv4Addr::new(198, 51, 100, 0),
            Ipv4Addr::new(198, 51, 100, 1),
            31
        ));

        // /32 host-route lease allows any distinct valid unicast on-link gateway
        assert!(is_valid_gateway(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 10),
            32
        ));
        assert!(!is_valid_gateway(
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(203, 0, 113, 10),
            32
        ));
        assert!(!is_valid_gateway(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(203, 0, 113, 10),
            32
        ));
    }

    #[test]
    fn test_validate_wan_lease_ipc_bounds_and_dns_sanitization() {
        let valid_ip = Ipv4Addr::new(203, 0, 113, 10);
        let valid_gw = Some(Ipv4Addr::new(203, 0, 113, 1));

        // Valid lease filters out invalid/duplicate DNS servers
        let (ip, mask, gw, dns) = validate_wan_lease_ipc(
            valid_ip,
            24,
            valid_gw,
            vec![
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
            ],
        )
        .unwrap();
        assert_eq!(ip, valid_ip);
        assert_eq!(mask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(gw, valid_gw);
        assert_eq!(
            dns,
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
        );

        // Routerless lease (gateway = None) is accepted
        let (_, _, routerless_gw, _) = validate_wan_lease_ipc(valid_ip, 24, None, vec![]).unwrap();
        assert_eq!(routerless_gw, None);

        // /32 lease with off-subnet on-link gateway is accepted
        let (_, mask32, gw32, _) =
            validate_wan_lease_ipc(valid_ip, 32, Some(Ipv4Addr::new(10, 0, 0, 1)), vec![]).unwrap();
        assert_eq!(mask32, Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(gw32, Some(Ipv4Addr::new(10, 0, 0, 1)));

        // Invalid prefix_len (0 or > 32)
        assert!(validate_wan_lease_ipc(valid_ip, 0, valid_gw, vec![]).is_err());
        assert!(validate_wan_lease_ipc(valid_ip, 33, valid_gw, vec![]).is_err());

        // Invalid WAN IPs (loopback, unspecified, multicast, link-local, network, broadcast)
        for bad_ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 10),
            Ipv4Addr::new(203, 0, 113, 0),
            Ipv4Addr::new(203, 0, 113, 255),
        ] {
            assert!(validate_wan_lease_ipc(bad_ip, 24, valid_gw, vec![]).is_err());
        }

        // Invalid gateways (same as IP, off-subnet for /24, subnet network/broadcast)
        for bad_gw in [
            valid_ip,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(203, 0, 113, 0),
            Ipv4Addr::new(203, 0, 113, 255),
        ] {
            assert!(validate_wan_lease_ipc(valid_ip, 24, Some(bad_gw), vec![]).is_err());
        }
    }

    #[test]
    fn test_dhcp_client_constructors_and_pid() {
        let (lease_tx, _lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let client = DhcpClient::new("wan".to_string(), lease_tx.clone());
        assert_eq!(client.get_worker_pid(), 0);

        let (hb_tx, _hb_rx) = tokio::sync::mpsc::channel(1);
        let client_hb = DhcpClient::with_heartbeat("wan".to_string(), lease_tx, hb_tx);
        assert_eq!(client_hb.get_worker_pid(), 0);
    }
}
