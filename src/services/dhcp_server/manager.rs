use crate::config::StaticLease;
use crate::init::watchdog::{
    HeartbeatSender, MonitoredService, register_monitored_service, send_service_heartbeat,
    unregister_monitored_service,
};
use crate::packet::build_raw_packet;
use crate::services::DHCP_SERVER_SERVICE_NAME;
use crate::services::ipc::{
    DhcpLeaseInfo, DhcpServerParentToWorkerMsg, DhcpServerWorkerToParentMsg, IpcEndpoint,
    LocalHostEvent, LocalHostSender,
};
use crate::services::observability::DhcpLeasesSender;
use crate::services::supervisor::{ExternalWorker, Service, ServiceError};
use crate::services::utils::{
    ROUTER_HOSTNAME, RawPacketSocket, RawSocketErrorBackoff, get_interface_mac, sanitize_hostname,
    setup_worker_sockets,
};
use dhcproto::v4::{MessageType, SERVER_PORT};
use futures_util::StreamExt;
use ipnet::Ipv4Net;
use log::{error, info, warn};
use pnet::util::MacAddr;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, MulticastGroup};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::watch::Receiver;
use tokio::task::JoinHandle;

pub struct DhcpServer {
    lan_interface: String,
    lan_ip: String,
    state: ExternalWorker,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts_tx: Option<LocalHostSender>,
    leases_tx: DhcpLeasesSender,
    static_leases: Vec<StaticLease>,
}

impl DhcpServer {
    pub fn new(
        lan_interface: String,
        lan_ip: String,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_tx: Option<LocalHostSender>,
        leases_tx: DhcpLeasesSender,
        static_leases: Vec<StaticLease>,
    ) -> Self {
        Self {
            lan_interface,
            lan_ip,
            state: ExternalWorker::new(DHCP_SERVER_SERVICE_NAME),
            heartbeat_tx,
            local_hosts_tx,
            leases_tx,
            static_leases,
        }
    }

    pub fn reconfigure_lan_ip(&mut self, new_ip: String) {
        self.lan_ip = new_ip;
    }

    pub fn get_worker_pid(&self) -> u32 {
        self.state.get_worker_pid()
    }
}

fn start_parent_arp_listener(
    parent_ipc: IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
    raw_sock: RawPacketSocket,
    params: DhcpMonitorParams,
) -> Result<JoinHandle<()>, ServiceError> {
    let handle = tokio::spawn(run_parent_dhcp_server_monitor(parent_ipc, raw_sock, params));
    Ok(handle)
}

struct DhcpMonitorParams {
    child_pid: u32,
    shutdown_rx: Receiver<bool>,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts_tx: Option<LocalHostSender>,
    leases_tx: DhcpLeasesSender,
    static_leases: Vec<StaticLease>,
    lan_interface: String,
    lan_ip: String,
}

fn read_lan_ifindex(lan_interface: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", lan_interface))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

#[derive(Clone, Copy)]
struct ServerNetworkConfig {
    server_mac: MacAddr,
    server_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    lan_net: Ipv4Net,
}

fn is_valid_lan_client_ip(ip: Ipv4Addr, lan_net: &Ipv4Net, server_ip: Ipv4Addr) -> bool {
    lan_net.contains(&ip) && ip != server_ip && ip != lan_net.network() && ip != lan_net.broadcast()
}

fn is_valid_unicast_client_mac(mac: MacAddr) -> bool {
    !mac.is_zero() && mac != MacAddr::broadcast() && (mac.0 & 1) == 0
}

fn validate_worker_local_hostname(name: &str) -> Option<String> {
    let sanitized = sanitize_hostname(name)?;
    if sanitized != name || sanitized == ROUTER_HOSTNAME {
        return None;
    }
    Some(sanitized)
}

fn validate_register_local_host(
    name: &str,
    ip: Ipv4Addr,
    lan_net: &Ipv4Net,
    server_ip: Ipv4Addr,
    static_leases: &[StaticLease],
) -> Option<(String, Ipv4Addr)> {
    let valid_name = validate_worker_local_hostname(name)?;
    if !is_valid_lan_client_ip(ip, lan_net, server_ip) {
        return None;
    }
    let conflicts_with_static = static_leases
        .iter()
        .any(|s| s.hostname.as_deref() == Some(valid_name.as_str()) && s.ip != ip);
    if conflicts_with_static {
        return None;
    }
    Some((valid_name, ip))
}

fn validate_deregister_local_host(name: &str, static_leases: &[StaticLease]) -> Option<String> {
    let valid_name = validate_worker_local_hostname(name)?;
    let is_static = static_leases
        .iter()
        .any(|s| s.hostname.as_deref() == Some(valid_name.as_str()));
    if is_static {
        return None;
    }
    Some(valid_name)
}

fn validate_lease_reply_target(
    config: &ServerNetworkConfig,
    label: &str,
    client_mac: MacAddr,
    target_ip: Ipv4Addr,
) -> bool {
    if !is_valid_unicast_client_mac(client_mac) {
        warn!(
            "[dhcp-server-parent] Rejected invalid client MAC {} in {}",
            client_mac, label
        );
        return false;
    }
    if !is_valid_lan_client_ip(target_ip, &config.lan_net, config.server_ip) {
        warn!(
            "[dhcp-server-parent] Rejected invalid IP {} outside usable LAN host range in {}",
            target_ip, label
        );
        return false;
    }
    true
}

fn validate_lease_reply(config: &ServerNetworkConfig, label: &str, reply: &LeaseReplyArgs) -> bool {
    if !validate_lease_reply_target(config, label, reply.client_mac, reply.target_ip) {
        return false;
    }
    if reply.msg_type == MessageType::Ack
        && !reply.ciaddr.is_unspecified()
        && reply.ciaddr != reply.target_ip
    {
        warn!(
            "[dhcp-server-parent] Rejected mismatched ciaddr {} for leased IP {} in SendAck",
            reply.ciaddr, reply.target_ip
        );
        return false;
    }
    true
}

struct LeaseReplyArgs {
    msg_type: MessageType,
    client_mac: MacAddr,
    xid: u32,
    ciaddr: Ipv4Addr,
    target_ip: Ipv4Addr,
    broadcast: bool,
}

async fn handle_send_lease_reply(
    raw_sock: &RawPacketSocket,
    config: &ServerNetworkConfig,
    reply: LeaseReplyArgs,
) {
    let label = match reply.msg_type {
        MessageType::Offer => "SendOffer",
        MessageType::Ack => "SendAck",
        _ => "SendReply",
    };
    if !validate_lease_reply(config, label, &reply) {
        return;
    }
    let params = super::worker::DhcpReplyParams {
        msg_type: reply.msg_type,
        client_mac: reply.client_mac,
        xid: reply.xid,
        broadcast: reply.broadcast,
        ciaddr: reply.ciaddr,
        leased_ip: reply.target_ip,
        server_ip: config.server_ip,
        subnet_mask: config.subnet_mask,
    };
    let Ok(payload) = super::worker::build_dhcp_reply_payload(params).inspect_err(|e| {
        error!(
            "[dhcp-server-parent] Failed to build {} payload: {}",
            label, e
        );
    }) else {
        return;
    };
    let (dest_mac, dest_ip) = get_dest_mac_ip(reply.broadcast, reply.client_mac, reply.target_ip);
    match build_raw_packet(
        config.server_mac,
        dest_mac,
        config.server_ip,
        dest_ip,
        dhcproto::v4::SERVER_PORT,
        dhcproto::v4::CLIENT_PORT,
        &payload,
    ) {
        Ok(frame) => raw_sock.send(&frame).await,
        Err(e) => error!(
            "[dhcp-server-parent] Failed to build raw {} packet: {}",
            label, e
        ),
    }
}

fn get_dest_mac_ip(
    broadcast: bool,
    client_mac: MacAddr,
    target_ip: Ipv4Addr,
) -> (MacAddr, Ipv4Addr) {
    if broadcast {
        (MacAddr::broadcast(), Ipv4Addr::BROADCAST)
    } else {
        (client_mac, target_ip)
    }
}

async fn handle_send_nak(
    raw_sock: &RawPacketSocket,
    server_mac: MacAddr,
    server_ip: Ipv4Addr,
    client_mac: MacAddr,
    xid: u32,
) {
    if !is_valid_unicast_client_mac(client_mac) {
        warn!(
            "[dhcp-server-parent] Rejected invalid client MAC {} in SendNak",
            client_mac
        );
        return;
    }
    let payload = match super::worker::build_dhcp_nak_payload(client_mac, xid, server_ip) {
        Ok(p) => p,
        Err(e) => {
            error!("[dhcp-server-parent] Failed to build nak payload: {}", e);
            return;
        }
    };
    match build_raw_packet(
        server_mac,
        MacAddr::broadcast(),
        server_ip,
        Ipv4Addr::BROADCAST,
        dhcproto::v4::SERVER_PORT,
        dhcproto::v4::CLIENT_PORT,
        &payload,
    ) {
        Ok(frame) => raw_sock.send(&frame).await,
        Err(e) => error!("[dhcp-server-parent] Failed to build raw nak packet: {}", e),
    }
}

fn create_arp_probe_socket(
    lan_interface: &str,
    server_ip: Ipv4Addr,
) -> Result<TokioUdpSocket, std::io::Error> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if !lan_interface.is_empty()
        && let Err(e) = sock.bind_device(Some(lan_interface.as_bytes()))
    {
        warn!(
            "[dhcp-server-parent] SO_BINDTODEVICE on '{}' failed for ARP probe socket: {}",
            lan_interface, e
        );
    }
    let bind_addr = SocketAddr::new(IpAddr::V4(server_ip), 0);
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    TokioUdpSocket::from_std(std_sock)
}

async fn handle_probe_arp(
    probe_sock: &mut Option<TokioUdpSocket>,
    lan_interface: &str,
    server_ip: Ipv4Addr,
    lan_net: &Ipv4Net,
    target_ip: Ipv4Addr,
) {
    if !is_valid_lan_client_ip(target_ip, lan_net, server_ip) {
        warn!(
            "[dhcp-server-parent] Rejected invalid probe IP {} outside usable LAN host range",
            target_ip
        );
        return;
    }
    if probe_sock.is_none() {
        match create_arp_probe_socket(lan_interface, server_ip) {
            Ok(sock) => *probe_sock = Some(sock),
            Err(e) => {
                warn!(
                    "[dhcp-server-parent] Failed to bind kernel ARP probe socket on {} ({}): {}",
                    lan_interface, server_ip, e
                );
                return;
            }
        }
    }
    let Some(sock) = probe_sock.as_ref() else {
        return;
    };
    let dest = SocketAddr::new(IpAddr::V4(target_ip), super::worker::DISCARD_PORT);
    if let Err(e) = sock.send_to(&[0u8], dest).await {
        warn!(
            "[dhcp-server-parent] Failed to send kernel ARP probe UDP datagram to {}: {}; resetting probe socket",
            target_ip, e
        );
        *probe_sock = None;
    }
}

async fn sync_initial_lan_neighbors(
    handle: &Handle,
    ipc: &IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
    lan_ifindex: Option<u32>,
    lan_net: &Ipv4Net,
    lan_gateway_ip: Ipv4Addr,
) {
    let mut neighbours = handle
        .neighbours()
        .get()
        .set_address_family(AddressFamily::Inet)
        .execute();
    while let Some(res) = neighbours.next().await {
        let Ok(msg) = res else {
            continue;
        };
        if let Some((ip, mac)) =
            parse_neighbour_message(&msg, lan_ifindex, Some(lan_net), Some(lan_gateway_ip))
        {
            let ipc_msg = DhcpServerParentToWorkerMsg::AddNeighbor {
                ip_address: ip,
                mac_address: mac,
            };
            if let Err(e) = ipc.send(&ipc_msg).await {
                error!(
                    "[dhcp-server-parent] Failed to send initial neighbor update over IPC: {}",
                    e
                );
                break;
            }
        }
    }
}

async fn handle_register_local_host_ipc(
    params: &DhcpMonitorParams,
    lan_net: &Ipv4Net,
    server_ip: Ipv4Addr,
    name: &str,
    ip: Ipv4Addr,
) {
    let Some((valid_name, valid_ip)) =
        validate_register_local_host(name, ip, lan_net, server_ip, &params.static_leases)
    else {
        warn!(
            "[dhcp-server-parent] Rejected invalid RegisterLocalHost ('{}' -> {}) from worker",
            name, ip
        );
        return;
    };
    if let Some(ref tx) = params.local_hosts_tx {
        let _ = tx
            .send(LocalHostEvent::Register {
                name: valid_name,
                ip: valid_ip,
            })
            .await;
    }
}

async fn handle_deregister_local_host_ipc(params: &DhcpMonitorParams, name: &str) {
    let Some(valid_name) = validate_deregister_local_host(name, &params.static_leases) else {
        warn!(
            "[dhcp-server-parent] Rejected invalid DeregisterLocalHost ('{}') from worker",
            name
        );
        return;
    };
    if let Some(ref tx) = params.local_hosts_tx {
        let _ = tx
            .send(LocalHostEvent::Deregister { name: valid_name })
            .await;
    }
}

fn lease_reply_from_ipc(
    msg: DhcpServerWorkerToParentMsg,
) -> Result<LeaseReplyArgs, DhcpServerWorkerToParentMsg> {
    match msg {
        DhcpServerWorkerToParentMsg::SendOffer {
            client_mac,
            xid,
            offered_ip,
            broadcast,
        } => Ok(LeaseReplyArgs {
            msg_type: MessageType::Offer,
            client_mac,
            xid,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            target_ip: offered_ip,
            broadcast,
        }),
        DhcpServerWorkerToParentMsg::SendAck {
            client_mac,
            xid,
            ciaddr,
            leased_ip,
            broadcast,
        } => Ok(LeaseReplyArgs {
            msg_type: MessageType::Ack,
            client_mac,
            xid,
            ciaddr,
            target_ip: leased_ip,
            broadcast,
        }),
        other => Err(other),
    }
}

async fn handle_worker_packet_ipc_msg(
    msg: DhcpServerWorkerToParentMsg,
    config: &ServerNetworkConfig,
    lan_interface: &str,
    raw_sock: &RawPacketSocket,
    probe_sock: &mut Option<TokioUdpSocket>,
) {
    match lease_reply_from_ipc(msg) {
        Ok(reply) => handle_send_lease_reply(raw_sock, config, reply).await,
        Err(DhcpServerWorkerToParentMsg::SendNak { client_mac, xid }) => {
            handle_send_nak(
                raw_sock,
                config.server_mac,
                config.server_ip,
                client_mac,
                xid,
            )
            .await;
        }
        Err(DhcpServerWorkerToParentMsg::ProbeArpConflict { target_ip }) => {
            handle_probe_arp(
                probe_sock,
                lan_interface,
                config.server_ip,
                &config.lan_net,
                target_ip,
            )
            .await;
        }
        Err(_) => unreachable!("handled in handle_worker_ipc_msg"),
    }
}

const MAX_REPORTED_DHCP_LEASES: usize = 256;
const MAX_REPORTED_HOSTNAME_LEN: usize = 63;

fn sanitize_reported_leases(
    leases: Vec<DhcpLeaseInfo>,
    lan_net: &Ipv4Net,
    server_ip: Ipv4Addr,
) -> Vec<DhcpLeaseInfo> {
    leases
        .into_iter()
        .filter(|l| {
            is_valid_unicast_client_mac(l.mac) && is_valid_lan_client_ip(l.ip, lan_net, server_ip)
        })
        .take(MAX_REPORTED_DHCP_LEASES)
        .map(|mut l| {
            if let Some(ref mut h) = l.hostname
                && h.len() > MAX_REPORTED_HOSTNAME_LEN
            {
                let mut cut = MAX_REPORTED_HOSTNAME_LEN;
                while cut > 0 && !h.is_char_boundary(cut) {
                    cut -= 1;
                }
                h.truncate(cut);
            }
            l
        })
        .collect()
}

async fn handle_worker_ipc_msg(
    msg: DhcpServerWorkerToParentMsg,
    params: &DhcpMonitorParams,
    raw_sock: &RawPacketSocket,
    probe_sock: &mut Option<TokioUdpSocket>,
    server_mac: MacAddr,
    lan_net: &Ipv4Net,
) {
    let server_ip = lan_net.addr();
    let config = ServerNetworkConfig {
        server_mac,
        server_ip,
        subnet_mask: lan_net.netmask(),
        lan_net: *lan_net,
    };
    match msg {
        DhcpServerWorkerToParentMsg::Heartbeat { leases } => {
            send_service_heartbeat(params.heartbeat_tx.as_ref(), MonitoredService::DhcpServer);
            let sanitized = sanitize_reported_leases(leases, lan_net, server_ip);
            let _ = params.leases_tx.send(sanitized);
        }
        DhcpServerWorkerToParentMsg::RegisterLocalHost { name, ip } => {
            handle_register_local_host_ipc(params, lan_net, server_ip, &name, ip).await;
        }
        DhcpServerWorkerToParentMsg::DeregisterLocalHost { name } => {
            handle_deregister_local_host_ipc(params, &name).await;
        }
        other => {
            handle_worker_packet_ipc_msg(
                other,
                &config,
                &params.lan_interface,
                raw_sock,
                probe_sock,
            )
            .await;
        }
    }
}

async fn forward_raw_server_read(
    read_res: std::io::Result<usize>,
    raw_buf: &[u8],
    ipc: &IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
    backoff: &mut RawSocketErrorBackoff,
) -> bool {
    match read_res {
        Ok(n) => {
            backoff.record_success();
            let msg = DhcpServerParentToWorkerMsg::RawPacket {
                frame: raw_buf[..n].to_vec(),
            };
            if let Err(e) = ipc.send(&msg).await {
                error!("[dhcp-server-parent] Failed to forward raw packet: {}", e);
                return false;
            }
        }
        Err(e) => {
            let delay = backoff.record_error();
            warn!(
                "[dhcp-server-parent] Socket read error: {}. Backing off for {:?}.",
                e, delay
            );
        }
    }
    true
}

async fn forward_neighbor_update(
    payload: &NetlinkPayload<RouteNetlinkMessage>,
    lan_ifindex: Option<u32>,
    lan_net: &Ipv4Net,
    lan_gateway_ip: Ipv4Addr,
    ipc: &IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
) -> bool {
    let Some((ip, mac)) =
        parse_neighbor_update(payload, lan_ifindex, Some(lan_net), Some(lan_gateway_ip))
    else {
        return true;
    };
    let ipc_msg = DhcpServerParentToWorkerMsg::AddNeighbor {
        ip_address: ip,
        mac_address: mac,
    };
    if let Err(e) = ipc.send(&ipc_msg).await {
        error!(
            "[dhcp-server-parent] Failed to send neighbor update over IPC: {}",
            e
        );
        return false;
    }
    true
}

struct DhcpServerMonitorRuntime {
    lan_net: Ipv4Net,
    lan_gateway_ip: Ipv4Addr,
    server_mac: MacAddr,
    lan_ifindex: Option<u32>,
    probe_sock: Option<TokioUdpSocket>,
}

async fn init_dhcp_server_monitor(
    ipc: &IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
    params: &DhcpMonitorParams,
    handle: &Handle,
) -> Option<DhcpServerMonitorRuntime> {
    let msg = DhcpServerParentToWorkerMsg::SetStaticLeases {
        leases: params.static_leases.clone(),
    };
    if let Err(e) = ipc.send(&msg).await {
        error!(
            "[dhcp-server-parent] Failed to send static leases to worker: {}",
            e
        );
        return None;
    }

    let Ok(lan_net) = params.lan_ip.parse::<Ipv4Net>() else {
        error!(
            "[dhcp-server-parent] Invalid LAN IP configuration: {}",
            params.lan_ip
        );
        return None;
    };
    let lan_gateway_ip = lan_net.addr();
    let Ok(server_mac) = get_interface_mac(&params.lan_interface)
        .await
        .inspect_err(|e| {
            error!(
                "[dhcp-server-parent] Failed to get LAN interface MAC: {}",
                e
            )
        })
    else {
        return None;
    };

    let lan_ifindex = read_lan_ifindex(&params.lan_interface);
    sync_initial_lan_neighbors(handle, ipc, lan_ifindex, &lan_net, lan_gateway_ip).await;
    let probe_sock = create_arp_probe_socket(&params.lan_interface, lan_gateway_ip)
        .inspect_err(|e| {
            warn!(
                "[dhcp-server-parent] Failed to bind kernel ARP probe socket on {} ({}): {}",
                params.lan_interface, lan_gateway_ip, e
            );
        })
        .ok();

    Some(DhcpServerMonitorRuntime {
        lan_net,
        lan_gateway_ip,
        server_mac,
        lan_ifindex,
        probe_sock,
    })
}

async fn handle_server_ipc_event(
    ipc_msg: std::io::Result<Option<DhcpServerWorkerToParentMsg>>,
    params: &DhcpMonitorParams,
    raw_sock: &RawPacketSocket,
    rt: &mut DhcpServerMonitorRuntime,
) -> bool {
    match ipc_msg {
        Ok(Some(msg)) => {
            handle_worker_ipc_msg(
                msg,
                params,
                raw_sock,
                &mut rt.probe_sock,
                rt.server_mac,
                &rt.lan_net,
            )
            .await;
            true
        }
        Ok(None) => {
            info!("[dhcp-server-parent] Worker closed IPC. Shutting down.");
            false
        }
        Err(e) => {
            error!("[dhcp-server-parent] IPC recv error: {}", e);
            false
        }
    }
}

async fn sleep_optional_deadline(deadline: Option<tokio::time::Instant>) {
    if let Some(until) = deadline {
        tokio::time::sleep_until(until).await;
    }
}

async fn run_parent_dhcp_server_monitor(
    ipc: IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>,
    raw_sock: RawPacketSocket,
    mut params: DhcpMonitorParams,
) {
    let Ok((connection, handle, mut messages)) =
        rtnetlink::new_multicast_connection(&[MulticastGroup::Neigh]).inspect_err(|e| {
            error!(
                "[dhcp-server-parent] Failed to start Netlink ARP listener: {}",
                e
            );
        })
    else {
        return;
    };
    let conn_handle = tokio::spawn(connection);

    let Some(mut rt) = init_dhcp_server_monitor(&ipc, &params, &handle).await else {
        conn_handle.abort();
        return;
    };
    info!(
        "[dhcp-server-parent] Supervising DHCP server worker (PID {})",
        params.child_pid
    );

    let mut raw_buf = [0u8; 2048];
    let mut backoff = RawSocketErrorBackoff::new();
    loop {
        let raw_enabled = !backoff.is_paused();
        let deadline = backoff.deadline();
        tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            _ = sleep_optional_deadline(deadline), if deadline.is_some() => backoff.clear_deadline(),
            res = raw_sock.recv(&mut raw_buf), if raw_enabled => {
                if !forward_raw_server_read(res, &raw_buf, &ipc, &mut backoff).await { break; }
            }
            ipc_msg = ipc.recv() => {
                if !handle_server_ipc_event(ipc_msg, &params, &raw_sock, &mut rt).await { break; }
            }
            next_msg = messages.next() => match next_msg {
                Some((msg, _)) => {
                    if !forward_neighbor_update(&msg.payload, rt.lan_ifindex, &rt.lan_net, rt.lan_gateway_ip, &ipc).await {
                        break;
                    }
                }
                None => {
                    error!("[dhcp-server-parent] Netlink neighbor stream closed unexpectedly; restarting monitor.");
                    break;
                }
            }
        }
    }

    conn_handle.abort();
}

fn parse_neighbour_message(
    msg: &NeighbourMessage,
    lan_ifindex: Option<u32>,
    lan_net: Option<&Ipv4Net>,
    lan_gateway_ip: Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, MacAddr)> {
    if matches!(
        msg.header.state,
        NeighbourState::Failed | NeighbourState::Incomplete
    ) {
        return None;
    }
    if let Some(target_idx) = lan_ifindex
        && msg.header.ifindex != target_idx
    {
        return None;
    }
    let mut ip_opt = None;
    let mut mac_opt = None;
    for nla in &msg.attributes {
        match nla {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) => {
                ip_opt = Some(*ip);
            }
            NeighbourAttribute::LinkLayerAddress(mac_bytes) => {
                if let Ok(bytes) = mac_bytes.as_slice().try_into() {
                    let [b0, b1, b2, b3, b4, b5] = bytes;
                    mac_opt = Some(MacAddr::new(b0, b1, b2, b3, b4, b5));
                }
            }
            _ => {}
        }
    }
    let (ip, mac) = ip_opt.zip(mac_opt)?;
    if let (Some(net), Some(gw)) = (lan_net, lan_gateway_ip)
        && (!net.contains(&ip) || ip == gw)
    {
        return None;
    }
    Some((ip, mac))
}

pub fn parse_neighbor_update(
    payload: &NetlinkPayload<RouteNetlinkMessage>,
    lan_ifindex: Option<u32>,
    lan_net: Option<&Ipv4Net>,
    lan_gateway_ip: Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, MacAddr)> {
    let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg)) = payload else {
        return None;
    };
    parse_neighbour_message(msg, lan_ifindex, lan_net, lan_gateway_ip)
}

type DhcpServerParentIpc = IpcEndpoint<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>;

fn setup_dhcp_server_attempt(
    lan_interface: &str,
    lan_ip: &str,
) -> Result<
    (
        crate::cli::WorkerService,
        (DhcpServerParentIpc, RawPacketSocket),
    ),
    ServiceError,
> {
    let (raw_sock, parent_ipc, child_ipc) = setup_worker_sockets(lan_interface, SERVER_PORT)
        .map_err(|e| ServiceError::FailedToStart(format!("Socket setup failed: {}", e)))?;
    Ok((
        crate::cli::WorkerService::DhcpServer {
            ipc_fd: child_ipc.into(),
            wan_interface: lan_interface.to_string(),
            lan_ip: lan_ip.to_string(),
        },
        (parent_ipc, raw_sock),
    ))
}

impl Service for DhcpServer {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let lan_interface = self.lan_interface.clone();
        let lan_ip = self.lan_ip.clone();
        let lan_interface_spawn = self.lan_interface.clone();
        let lan_ip_spawn = self.lan_ip.clone();
        let heartbeat_tx = self.heartbeat_tx.clone();
        let local_hosts_tx = self.local_hosts_tx.clone();
        let leases_tx = self.leases_tx.clone();
        let static_leases = self.static_leases.clone();

        let res = self.state.start_supervised(
            move || setup_dhcp_server_attempt(&lan_interface, &lan_ip),
            move |(parent_ipc, raw_sock), child_pid, shutdown_rx| {
                let params = DhcpMonitorParams {
                    child_pid,
                    shutdown_rx,
                    heartbeat_tx: heartbeat_tx.clone(),
                    local_hosts_tx: local_hosts_tx.clone(),
                    leases_tx: leases_tx.clone(),
                    static_leases: static_leases.clone(),
                    lan_interface: lan_interface_spawn.clone(),
                    lan_ip: lan_ip_spawn.clone(),
                };
                start_parent_arp_listener(parent_ipc, raw_sock, params)
            },
        );
        if res.is_ok() {
            register_monitored_service(self.heartbeat_tx.as_ref(), MonitoredService::DhcpServer)
                .await;
        }
        res
    }

    async fn stop(&mut self) -> Result<(), ServiceError> {
        unregister_monitored_service(self.heartbeat_tx.as_ref(), MonitoredService::DhcpServer)
            .await;
        self.state.stop().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_route::neighbour::NeighbourMessage;

    #[test]
    fn test_dhcp_server_constructors_and_pid() {
        let (hb_tx, _hb_rx) = tokio::sync::mpsc::channel(1);
        let (lh_tx, _lh_rx) = tokio::sync::mpsc::channel(1);
        let srv = DhcpServer::new(
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            Some(hb_tx),
            Some(lh_tx),
            crate::services::observability::null_dhcp_leases_sender(),
            Vec::new(),
        );
        assert_eq!(srv.get_worker_pid(), 0);
    }

    #[test]
    fn test_parse_neighbor_update_valid_and_invalid() {
        let lan_net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let lan_gw = Ipv4Addr::new(192, 168, 1, 1);
        let target_ifindex = Some(2);

        // Non-NewNeighbour payload
        let non_neigh = NetlinkPayload::Noop;
        assert_eq!(
            parse_neighbor_update(&non_neigh, target_ifindex, Some(&lan_net), Some(lan_gw)),
            None
        );

        // Valid NewNeighbour message with IP and MAC on matching interface and inside LAN subnet
        let mut msg = NeighbourMessage::default();
        msg.header.ifindex = 2;
        msg.attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
                Ipv4Addr::new(192, 168, 1, 50),
            )));
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            ]));

        let payload = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg));
        let parsed = parse_neighbor_update(&payload, target_ifindex, Some(&lan_net), Some(lan_gw));
        assert_eq!(
            parsed,
            Some((
                Ipv4Addr::new(192, 168, 1, 50),
                MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
            ))
        );

        // Rejects mismatched interface index (e.g. WAN interface 3)
        let parsed_wrong_if =
            parse_neighbor_update(&payload, Some(3), Some(&lan_net), Some(lan_gw));
        assert_eq!(parsed_wrong_if, None);

        // Rejects off-subnet WAN neighbor (e.g. 100.66.208.1)
        let mut wan_msg = NeighbourMessage::default();
        wan_msg.header.ifindex = 2;
        wan_msg
            .attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
                Ipv4Addr::new(100, 66, 208, 1),
            )));
        wan_msg
            .attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![
                0x1c, 0x90, 0xbe, 0xda, 0x13, 0xc2,
            ]));
        let wan_payload = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(wan_msg));
        let parsed_wan =
            parse_neighbor_update(&wan_payload, target_ifindex, Some(&lan_net), Some(lan_gw));
        assert_eq!(parsed_wan, None);

        // Rejects router's own gateway IP (192.168.1.1)
        let mut gw_msg = NeighbourMessage::default();
        gw_msg.header.ifindex = 2;
        gw_msg
            .attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
                Ipv4Addr::new(192, 168, 1, 1),
            )));
        gw_msg
            .attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            ]));
        let gw_payload = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(gw_msg));
        let parsed_gw =
            parse_neighbor_update(&gw_payload, target_ifindex, Some(&lan_net), Some(lan_gw));
        assert_eq!(parsed_gw, None);

        // Missing MAC attribute
        let mut msg_no_mac = NeighbourMessage::default();
        msg_no_mac.header.ifindex = 2;
        msg_no_mac
            .attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
                Ipv4Addr::new(192, 168, 1, 50),
            )));
        let payload_no_mac =
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg_no_mac));
        assert_eq!(
            parse_neighbor_update(
                &payload_no_mac,
                target_ifindex,
                Some(&lan_net),
                Some(lan_gw)
            ),
            None
        );
    }

    #[test]
    fn test_get_dest_mac_ip_broadcast_and_unicast() {
        let client_mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let leased_ip = Ipv4Addr::new(192, 168, 1, 100);

        let (b_mac, b_ip) = get_dest_mac_ip(true, client_mac, leased_ip);
        assert_eq!(b_mac, MacAddr::broadcast());
        assert_eq!(b_ip, Ipv4Addr::BROADCAST);

        let (u_mac, u_ip) = get_dest_mac_ip(false, client_mac, leased_ip);
        assert_eq!(u_mac, client_mac);
        assert_eq!(u_ip, leased_ip);
    }

    #[test]
    fn test_is_valid_lan_client_ip_bounds() {
        let lan_net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);

        assert!(is_valid_lan_client_ip(
            Ipv4Addr::new(192, 168, 1, 10),
            &lan_net,
            server_ip
        ));
        // Network, gateway, broadcast, and off-subnet IPs must be rejected
        assert!(!is_valid_lan_client_ip(
            Ipv4Addr::new(192, 168, 1, 0),
            &lan_net,
            server_ip
        ));
        assert!(!is_valid_lan_client_ip(server_ip, &lan_net, server_ip));
        assert!(!is_valid_lan_client_ip(
            Ipv4Addr::new(192, 168, 1, 255),
            &lan_net,
            server_ip
        ));
        assert!(!is_valid_lan_client_ip(
            Ipv4Addr::new(10, 0, 0, 5),
            &lan_net,
            server_ip
        ));
    }

    #[test]
    fn test_validate_worker_local_host_registration_and_deregistration() {
        let lan_net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);
        let static_leases = vec![StaticLease {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ip: Ipv4Addr::new(192, 168, 1, 50),
            hostname: Some("nas".to_string()),
        }];

        // Valid dynamic registration & deregistration
        assert_eq!(
            validate_register_local_host(
                "laptop",
                Ipv4Addr::new(192, 168, 1, 20),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            Some(("laptop".to_string(), Ipv4Addr::new(192, 168, 1, 20)))
        );
        assert_eq!(
            validate_deregister_local_host("laptop", &static_leases),
            Some("laptop".to_string())
        );

        // Rejects "router" registration and deregistration
        assert_eq!(
            validate_register_local_host(
                ROUTER_HOSTNAME,
                Ipv4Addr::new(192, 168, 1, 20),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            None
        );
        assert_eq!(
            validate_deregister_local_host(ROUTER_HOSTNAME, &static_leases),
            None
        );

        // Rejects unsanitized names (uppercase, dots, invalid chars)
        assert_eq!(
            validate_register_local_host(
                "Laptop",
                Ipv4Addr::new(192, 168, 1, 20),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            None
        );
        assert_eq!(
            validate_register_local_host(
                "evil.lan",
                Ipv4Addr::new(192, 168, 1, 20),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            None
        );

        // Rejects invalid IPs (gateway, network, broadcast, off-subnet)
        for bad_ip in [
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 255),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            assert_eq!(
                validate_register_local_host("laptop", bad_ip, &lan_net, server_ip, &static_leases),
                None
            );
        }

        // Rejects pointing static hostname to wrong IP or deregistering static hostname
        assert_eq!(
            validate_register_local_host(
                "nas",
                Ipv4Addr::new(192, 168, 1, 99),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            None
        );
        assert_eq!(
            validate_register_local_host(
                "nas",
                Ipv4Addr::new(192, 168, 1, 50),
                &lan_net,
                server_ip,
                &static_leases,
            ),
            Some(("nas".to_string(), Ipv4Addr::new(192, 168, 1, 50)))
        );
        assert_eq!(validate_deregister_local_host("nas", &static_leases), None);
    }

    #[test]
    fn test_parse_neighbour_message_ignores_failed_and_incomplete() {
        let lan_net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let lan_gw = Ipv4Addr::new(192, 168, 1, 1);

        for state in [NeighbourState::Failed, NeighbourState::Incomplete] {
            let mut msg = NeighbourMessage::default();
            msg.header.ifindex = 2;
            msg.header.state = state;
            msg.attributes
                .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
                    Ipv4Addr::new(192, 168, 1, 50),
                )));
            msg.attributes
                .push(NeighbourAttribute::LinkLayerAddress(vec![
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                ]));
            assert_eq!(
                parse_neighbour_message(&msg, Some(2), Some(&lan_net), Some(lan_gw)),
                None
            );
        }
    }

    #[tokio::test]
    async fn test_create_arp_probe_socket_and_reject_invalid_target() {
        let probe_sock = create_arp_probe_socket("", Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(
            probe_sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // Invalid probe IP (gateway/broadcast) returns cleanly without error
        let lan_net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let mut probe_opt = Some(probe_sock);
        handle_probe_arp(
            &mut probe_opt,
            "",
            Ipv4Addr::new(192, 168, 1, 1),
            &lan_net,
            Ipv4Addr::new(192, 168, 1, 255),
        )
        .await;
        assert!(probe_opt.is_some());

        // Lazy rebind: starting from None recovers socket on demand for a valid target
        let mut lazy_probe = None;
        let lo_net: Ipv4Net = "127.0.0.0/24".parse().unwrap();
        handle_probe_arp(
            &mut lazy_probe,
            "",
            Ipv4Addr::LOCALHOST,
            &lo_net,
            Ipv4Addr::new(127, 0, 0, 2),
        )
        .await;
        assert!(lazy_probe.is_some());
    }

    #[test]
    fn test_is_valid_unicast_client_mac() {
        assert!(is_valid_unicast_client_mac(MacAddr::new(
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55
        )));
        assert!(!is_valid_unicast_client_mac(MacAddr::zero()));
        assert!(!is_valid_unicast_client_mac(MacAddr::broadcast()));
        assert!(!is_valid_unicast_client_mac(MacAddr::new(
            0x01, 0x00, 0x5e, 0x00, 0x00, 0x01
        )));
    }

    #[tokio::test]
    async fn test_init_dhcp_server_monitor_fails_closed_when_static_lease_send_fails() {
        let (parent_sock, worker_sock) = tokio_seqpacket::UnixSeqpacket::pair().unwrap();
        drop(worker_sock); // Close peer so SetStaticLeases IPC send fails immediately
        let parent_ipc =
            IpcEndpoint::<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>::new(
                parent_sock,
            );
        let (_conn, handle, _msgs) = rtnetlink::new_connection().unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (leases_tx, _leases_rx) = tokio::sync::watch::channel(Vec::new());
        let (host_tx, _host_rx) = tokio::sync::mpsc::channel(4);
        let params = DhcpMonitorParams {
            lan_interface: "lo".to_string(),
            lan_ip: "192.168.1.1/24".to_string(),
            static_leases: vec![StaticLease {
                mac: MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55),
                ip: Ipv4Addr::new(192, 168, 1, 50),
                hostname: Some("nas".to_string()),
            }],
            leases_tx,
            local_hosts_tx: Some(host_tx),
            heartbeat_tx: None,
            shutdown_rx,
            child_pid: 1234,
        };

        assert!(
            init_dhcp_server_monitor(&parent_ipc, &params, &handle)
                .await
                .is_none(),
            "Parent monitor must abort startup when initial SetStaticLeases IPC send fails"
        );
    }

    #[test]
    fn test_sanitize_reported_leases_filters_invalid_and_bounds_count() {
        let lan_net: Ipv4Net = "192.168.1.1/24".parse().unwrap();
        let server_ip = lan_net.addr();
        let mut raw = vec![
            // Invalid multicast MAC
            DhcpLeaseInfo {
                mac: MacAddr::new(0x01, 0x00, 0x5e, 0x00, 0x00, 0x01),
                ip: Ipv4Addr::new(192, 168, 1, 20),
                hostname: Some("bad-mac".to_string()),
                expires_in_seconds: 60,
                is_static: false,
            },
            // Invalid out-of-subnet IP
            DhcpLeaseInfo {
                mac: MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, 0x01),
                ip: Ipv4Addr::new(10, 0, 0, 5),
                hostname: Some("bad-ip".to_string()),
                expires_in_seconds: 60,
                is_static: false,
            },
        ];
        for i in 0..(MAX_REPORTED_DHCP_LEASES + 20) {
            raw.push(DhcpLeaseInfo {
                mac: MacAddr::new(
                    0x02,
                    0x00,
                    0x00,
                    0x00,
                    (i / 250) as u8,
                    ((i % 250) + 1) as u8,
                ),
                ip: Ipv4Addr::new(192, 168, 1, ((i % 250) + 2) as u8),
                hostname: Some("a".repeat(100)),
                expires_in_seconds: 60,
                is_static: false,
            });
        }
        let sanitized = sanitize_reported_leases(raw, &lan_net, server_ip);
        assert_eq!(sanitized.len(), MAX_REPORTED_DHCP_LEASES);
        assert!(
            sanitized
                .iter()
                .all(|l| l.hostname.as_deref().unwrap().len() == MAX_REPORTED_HOSTNAME_LEN)
        );
    }
}
