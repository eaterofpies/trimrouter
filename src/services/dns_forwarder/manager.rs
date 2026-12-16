use crate::init::watchdog::{HeartbeatSender, MonitoredService, send_service_heartbeat};
use crate::services::DNS_FORWARDER_SERVICE_NAME;
use crate::services::dns_forwarder::{
    DNS_HEADER_SIZE, TCP_MAX_MESSAGE_SIZE, UPSTREAM_TCP_TIMEOUT, get_upstream_resolvers,
    read_tcp_dns_message, write_tcp_dns_message,
};
use crate::services::ipc::{
    DnsParentToWorkerMsg, DnsWorkerToParentMsg, IpcEndpoint, LocalHostEvent, LocalHostReceiver,
    create_ipc_channel,
};
use crate::services::observability::{DnsStatsSender, null_dns_stats_sender};
use crate::services::supervisor::{ExternalWorker, Service, ServiceError};
use crate::services::utils::{DNS_PORT, WanLeaseReceiver, is_valid_upstream_resolver};
use log::{debug, error, info, warn};
use std::collections::HashMap;
use std::io::Error as IoError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream as TokioTcpStream, UdpSocket as TokioUdpSocket};
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender, channel as mpsc_channel};
use tokio::sync::watch::Receiver;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant as TokioInstant;

const MAX_CONCURRENT_UPSTREAM_UDP_QUERIES: usize = 64;
const MAX_CONCURRENT_UPSTREAM_TCP_QUERIES: usize = 16;
const MAX_UPSTREAM_UDP_QUERY_BYTES: usize = 4096;
const MAX_UPSTREAM_TCP_QUERY_BYTES: usize = 4096;
const UPSTREAM_UDP_RECV_BUF_SIZE: usize = 4096;
const UPSTREAM_UDP_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_FLAG_QR_MASK: u8 = 0x80;
const RELAY_REPLY_CHANNEL_CAPACITY: usize =
    (MAX_CONCURRENT_UPSTREAM_UDP_QUERIES + MAX_CONCURRENT_UPSTREAM_TCP_QUERIES) * 2;

#[derive(Clone)]
struct LocalHostsState {
    rx: Arc<Mutex<Option<LocalHostReceiver>>>,
    cache: Arc<Mutex<HashMap<String, Ipv4Addr>>>,
}

pub struct DnsForwarder {
    lease_rx: WanLeaseReceiver,
    custom_dns: Vec<Ipv4Addr>,
    state: ExternalWorker,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts: LocalHostsState,
    stats_tx: DnsStatsSender,
}

impl DnsForwarder {
    pub fn new(
        lease_rx: WanLeaseReceiver,
        custom_dns: Vec<Ipv4Addr>,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_rx: Option<LocalHostReceiver>,
        stats_tx: DnsStatsSender,
    ) -> Self {
        Self {
            lease_rx,
            custom_dns,
            state: ExternalWorker::new(DNS_FORWARDER_SERVICE_NAME),
            heartbeat_tx,
            local_hosts: LocalHostsState {
                rx: Arc::new(Mutex::new(local_hosts_rx)),
                cache: Arc::new(Mutex::new(HashMap::new())),
            },
            stats_tx,
        }
    }

    pub fn with_custom_dns(
        lease_rx: WanLeaseReceiver,
        custom_dns: Vec<Ipv4Addr>,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_rx: Option<LocalHostReceiver>,
    ) -> Self {
        Self::new(
            lease_rx,
            custom_dns,
            heartbeat_tx,
            local_hosts_rx,
            null_dns_stats_sender(),
        )
    }

    pub fn with_local_hosts(
        lease_rx: WanLeaseReceiver,
        heartbeat_tx: Option<HeartbeatSender>,
        local_hosts_rx: Option<LocalHostReceiver>,
    ) -> Self {
        Self::new(
            lease_rx,
            Vec::new(),
            heartbeat_tx,
            local_hosts_rx,
            null_dns_stats_sender(),
        )
    }

    pub fn with_heartbeat(lease_rx: WanLeaseReceiver, heartbeat_tx: HeartbeatSender) -> Self {
        Self::new(
            lease_rx,
            Vec::new(),
            Some(heartbeat_tx),
            None,
            null_dns_stats_sender(),
        )
    }

    pub fn get_worker_pid(&self) -> u32 {
        self.state.get_worker_pid()
    }
}

struct DnsMonitorParams {
    child_pid: u32,
    lease_rx: WanLeaseReceiver,
    custom_dns: Vec<Ipv4Addr>,
    shutdown_rx: Receiver<bool>,
    heartbeat_tx: Option<HeartbeatSender>,
    local_hosts: LocalHostsState,
    stats_tx: DnsStatsSender,
}

struct UpstreamRelayContext {
    udp_semaphore: Arc<Semaphore>,
    tcp_semaphore: Arc<Semaphore>,
    reply_tx: MpscSender<DnsParentToWorkerMsg>,
}

async fn sync_initial_dns_worker_state(
    ipc: &IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>,
    params: &mut DnsMonitorParams,
) -> Option<Vec<Ipv4Addr>> {
    let initial_servers = if !params.custom_dns.is_empty() {
        params.custom_dns.clone()
    } else {
        params.lease_rx.borrow_and_update().dns_servers.clone()
    };

    let mut last_dns_servers = Vec::new();
    if !initial_servers.is_empty() {
        if let Err(e) = update_upstream_resolvers(ipc, &initial_servers).await {
            error!(
                "[dns-forwarder-parent] Failed to send initial upstream resolvers: {}",
                e
            );
            return None;
        }
        last_dns_servers = initial_servers;
    }

    let cached = params.local_hosts.cache.lock().await.clone();
    for (name, ip) in cached {
        let msg = DnsParentToWorkerMsg::RegisterLocalHost { name, ip };
        if let Err(e) = ipc.send(&msg).await {
            error!(
                "[dns-forwarder-parent] Failed to send cached host to worker: {}",
                e
            );
            return None;
        }
    }

    if let Err(e) = ipc.send(&DnsParentToWorkerMsg::InitComplete).await {
        error!(
            "[dns-forwarder-parent] Failed to send InitComplete to worker: {}",
            e
        );
        return None;
    }
    Some(last_dns_servers)
}

fn handle_dns_worker_ipc_event(
    ipc_msg: Result<Option<DnsWorkerToParentMsg>, IoError>,
    params: &DnsMonitorParams,
    last_dns_servers: &[Ipv4Addr],
    relay: &UpstreamRelayContext,
) -> bool {
    match ipc_msg {
        Ok(Some(DnsWorkerToParentMsg::Heartbeat { stats })) => {
            send_service_heartbeat(params.heartbeat_tx.as_ref(), MonitoredService::DnsForwarder);
            let _ = params.stats_tx.send(stats);
            true
        }
        Ok(Some(DnsWorkerToParentMsg::UpstreamUdpQuery {
            request_id,
            server,
            query,
        })) => {
            spawn_upstream_udp_relay(
                request_id,
                server,
                query,
                last_dns_servers,
                &relay.udp_semaphore,
                &relay.reply_tx,
            );
            true
        }
        Ok(Some(DnsWorkerToParentMsg::UpstreamTcpQuery {
            request_id,
            server,
            query,
        })) => {
            spawn_upstream_tcp_relay(
                request_id,
                server,
                query,
                last_dns_servers,
                &relay.tcp_semaphore,
                &relay.reply_tx,
            );
            true
        }
        Ok(None) | Err(_) => {
            info!("[dns-forwarder-parent] Worker closed IPC. Shutting down monitor.");
            false
        }
    }
}

fn spawn_parent_ipc_writer(
    ipc: Arc<IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>>,
    mut outbound_rx: MpscReceiver<DnsParentToWorkerMsg>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(msg) = outbound_rx.recv().await {
            if let Err(e) = ipc.send(&msg).await {
                error!(
                    "[dns-forwarder-parent] Failed to send IPC message to worker: {}",
                    e
                );
                break;
            }
        }
    })
}

fn handle_dns_lease_change(
    outbound_tx: &MpscSender<DnsParentToWorkerMsg>,
    params: &mut DnsMonitorParams,
    last_dns_servers: &mut Vec<Ipv4Addr>,
) -> bool {
    if !params.custom_dns.is_empty() {
        return true;
    }
    let current_servers = params.lease_rx.borrow_and_update().dns_servers.clone();
    if current_servers == *last_dns_servers {
        return true;
    }
    info!(
        "[dns-forwarder-parent] Upstream DNS servers updated: {:?}",
        current_servers
    );
    let msg = DnsParentToWorkerMsg::SetUpstreamResolvers {
        servers: current_servers.clone(),
    };
    if let Err(e) = outbound_tx.try_send(msg) {
        error!(
            "[dns-forwarder-parent] Failed to enqueue SetUpstreamResolvers: {}",
            e
        );
        return false;
    }
    *last_dns_servers = current_servers;
    true
}

async fn recv_local_host_event(local_hosts: &LocalHostsState) -> Option<LocalHostEvent> {
    let mut guard = local_hosts.rx.lock().await;
    if let Some(ref mut rx) = *guard {
        match rx.recv().await {
            Some(ev) => Some(ev),
            None => {
                *guard = None;
                futures_util::future::pending().await
            }
        }
    } else {
        futures_util::future::pending().await
    }
}

async fn handle_local_host_event(
    outbound_tx: &MpscSender<DnsParentToWorkerMsg>,
    local_hosts: &LocalHostsState,
    event: LocalHostEvent,
) {
    let msg = match event {
        LocalHostEvent::Register { name, ip } => {
            local_hosts.cache.lock().await.insert(name.clone(), ip);
            DnsParentToWorkerMsg::RegisterLocalHost { name, ip }
        }
        LocalHostEvent::Deregister { name } => {
            local_hosts.cache.lock().await.remove(&name);
            DnsParentToWorkerMsg::DeregisterLocalHost { name }
        }
    };
    if let Err(e) = outbound_tx.try_send(msg) {
        error!(
            "[dns-forwarder-parent] Failed to enqueue local host update: {}",
            e
        );
    }
}

async fn run_parent_dns_monitor(
    ipc: IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>,
    mut params: DnsMonitorParams,
) {
    info!(
        "[dns-forwarder-parent] Supervising DNS forwarder worker (PID {})",
        params.child_pid
    );

    let Some(mut last_dns_servers) = sync_initial_dns_worker_state(&ipc, &mut params).await else {
        return;
    };

    let ipc = Arc::new(ipc);
    let (outbound_tx, outbound_rx) =
        mpsc_channel::<DnsParentToWorkerMsg>(RELAY_REPLY_CHANNEL_CAPACITY);
    let writer_handle = spawn_parent_ipc_writer(ipc.clone(), outbound_rx);
    let relay = UpstreamRelayContext {
        udp_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM_UDP_QUERIES)),
        tcp_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM_TCP_QUERIES)),
        reply_tx: outbound_tx.clone(),
    };

    while !*params.shutdown_rx.borrow() {
        tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            ipc_msg = ipc.recv() => {
                if !handle_dns_worker_ipc_event(ipc_msg, &params, &last_dns_servers, &relay) {
                    break;
                }
            }
            res = params.lease_rx.changed() => {
                if res.is_err() || !handle_dns_lease_change(&outbound_tx, &mut params, &mut last_dns_servers) {
                    break;
                }
            }
            Some(event) = recv_local_host_event(&params.local_hosts) => {
                handle_local_host_event(&outbound_tx, &params.local_hosts, event).await;
            }
        }
    }

    drop(outbound_tx);
    drop(relay);
    writer_handle.abort();
}

fn validate_upstream_target(server: Ipv4Addr, active_servers: &[Ipv4Addr]) -> Result<(), String> {
    let allowed = get_upstream_resolvers(active_servers);
    if !is_valid_upstream_resolver(server) || !allowed.contains(&server) {
        return Err(format!(
            "Target {} is not an active upstream DNS resolver",
            server
        ));
    }
    Ok(())
}

async fn relay_upstream_udp_query(
    dest: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if !(DNS_HEADER_SIZE..=MAX_UPSTREAM_UDP_QUERY_BYTES).contains(&query.len()) {
        return Err(format!("Invalid DNS UDP query length: {}", query.len()));
    }

    // Bind a fresh ephemeral UDP socket per query for RFC 5452 source-port randomization
    // and connect() to enforce kernel-level source IP/port filtering.
    let sock = TokioUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|e| format!("Failed to bind ephemeral upstream UDP socket: {}", e))?;
    sock.connect(dest)
        .await
        .map_err(|e| format!("Failed to connect upstream UDP socket to {}: {}", dest, e))?;
    sock.send(query)
        .await
        .map_err(|e| format!("Failed to send upstream UDP query to {}: {}", dest, e))?;

    let deadline = TokioInstant::now() + timeout;
    let mut buf = [0u8; UPSTREAM_UDP_RECV_BUF_SIZE];
    loop {
        let recv_res = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await;
        match recv_res {
            Ok(Ok(len))
                if len >= DNS_HEADER_SIZE
                    && buf[..2] == query[..2]
                    && (buf[2] & DNS_FLAG_QR_MASK) != 0 =>
            {
                return Ok(buf[..len].to_vec());
            }
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => return Err(format!("Upstream UDP recv failed: {}", e)),
            Err(_) => return Err("Upstream UDP query timed out".to_string()),
        }
    }
}

fn spawn_upstream_udp_relay(
    request_id: u64,
    server: Ipv4Addr,
    query: Vec<u8>,
    active_servers: &[Ipv4Addr],
    semaphore: &Arc<Semaphore>,
    reply_tx: &MpscSender<DnsParentToWorkerMsg>,
) {
    if let Err(reason) = validate_upstream_target(server, active_servers) {
        warn!(
            "[dns-forwarder-parent] Rejecting upstream UDP query {} from worker: {}",
            request_id, reason
        );
        return;
    }

    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
        warn!(
            "[dns-forwarder-parent] Upstream UDP relay concurrency limit reached; dropping query {}",
            request_id
        );
        return;
    };

    let tx = reply_tx.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let dest = SocketAddr::new(IpAddr::V4(server), DNS_PORT);
        match relay_upstream_udp_query(dest, &query, UPSTREAM_UDP_TIMEOUT).await {
            Ok(reply) => {
                if let Err(e) = tx.try_send(DnsParentToWorkerMsg::UpstreamUdpReply {
                    request_id,
                    from_server: server,
                    reply,
                }) {
                    warn!(
                        "[dns-forwarder-parent] Dropping upstream UDP reply {} from {}: {}",
                        request_id, server, e
                    );
                }
            }
            Err(e) => {
                debug!(
                    "[dns-forwarder-parent] Upstream UDP relay {} to {} failed: {}",
                    request_id, server, e
                );
            }
        }
    });
}

async fn relay_upstream_tcp_query(
    dest: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if !(DNS_HEADER_SIZE..=MAX_UPSTREAM_TCP_QUERY_BYTES).contains(&query.len()) {
        return Err(format!("Invalid DNS query length: {}", query.len()));
    }

    let deadline = TokioInstant::now() + timeout;
    let mut stream = tokio::time::timeout_at(deadline, TokioTcpStream::connect(dest))
        .await
        .map_err(|_| "Upstream TCP connect timed out".to_string())?
        .map_err(|e| format!("Upstream TCP connect failed: {}", e))?;

    tokio::time::timeout_at(deadline, write_tcp_dns_message(&mut stream, query))
        .await
        .map_err(|_| "Upstream TCP write timed out".to_string())?
        .map_err(|e| format!("Upstream TCP write failed: {}", e))?;

    let remaining = deadline.saturating_duration_since(TokioInstant::now());
    if remaining.is_zero() {
        return Err("Upstream TCP query timed out before reading reply".to_string());
    }
    let (mut reader, _) = stream.into_split();
    read_tcp_dns_message(&mut reader, remaining, TCP_MAX_MESSAGE_SIZE)
        .await
        .ok_or_else(|| "Failed to read upstream TCP DNS reply".to_string())
}

fn spawn_upstream_tcp_relay(
    request_id: u64,
    server: Ipv4Addr,
    query: Vec<u8>,
    active_servers: &[Ipv4Addr],
    semaphore: &Arc<Semaphore>,
    reply_tx: &MpscSender<DnsParentToWorkerMsg>,
) {
    if let Err(reason) = validate_upstream_target(server, active_servers) {
        warn!(
            "[dns-forwarder-parent] Rejecting upstream TCP query {} from worker: {}",
            request_id, reason
        );
        let _ = reply_tx.try_send(DnsParentToWorkerMsg::UpstreamTcpReply {
            request_id,
            reply: Err(reason),
        });
        return;
    }

    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
        let _ = reply_tx.try_send(DnsParentToWorkerMsg::UpstreamTcpReply {
            request_id,
            reply: Err("Upstream TCP relay concurrency limit reached".to_string()),
        });
        return;
    };

    let tx = reply_tx.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let dest = SocketAddr::new(IpAddr::V4(server), DNS_PORT);
        let reply = relay_upstream_tcp_query(dest, &query, UPSTREAM_TCP_TIMEOUT).await;
        let _ = tx
            .send(DnsParentToWorkerMsg::UpstreamTcpReply { request_id, reply })
            .await;
    });
}

async fn update_upstream_resolvers(
    ipc: &IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>,
    servers: &[Ipv4Addr],
) -> Result<(), IoError> {
    info!(
        "[dns-forwarder-parent] Upstream DNS servers updated: {:?}",
        servers
    );
    let msg = DnsParentToWorkerMsg::SetUpstreamResolvers {
        servers: servers.to_vec(),
    };
    ipc.send(&msg).await
}

fn start_parent_dns_monitor(
    parent_ipc: IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>,
    params: DnsMonitorParams,
) -> Result<JoinHandle<()>, ServiceError> {
    let handle = tokio::spawn(run_parent_dns_monitor(parent_ipc, params));
    Ok(handle)
}

fn setup_dns_forwarder_attempt() -> Result<
    (
        crate::cli::WorkerService,
        IpcEndpoint<DnsWorkerToParentMsg, DnsParentToWorkerMsg>,
    ),
    ServiceError,
> {
    let (parent_ipc, child_ipc) = create_ipc_channel()?;
    // Bind wildcard port 53 so both `lo` (`127.0.0.1` in `/etc/resolv.conf`) and `lan`
    // (including across dynamic LAN subnet conflict shifts) are served; the default-drop
    // nftables `input` chain is installed prior to DNS startup and blocks WAN ingress.
    let dns_socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DNS_PORT))?;
    let dns_tcp_listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, DNS_PORT))?;

    Ok((
        crate::cli::WorkerService::DnsForwarder {
            ipc_fd: child_ipc.into(),
            dns_socket_fd: dns_socket.into(),
            dns_tcp_listener_fd: dns_tcp_listener.into(),
        },
        parent_ipc,
    ))
}

impl Service for DnsForwarder {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let lease_rx = self.lease_rx.clone();
        let custom_dns = self.custom_dns.clone();
        let heartbeat_tx = self.heartbeat_tx.clone();
        let local_hosts = self.local_hosts.clone();
        let stats_tx = self.stats_tx.clone();

        self.state.start_supervised(
            setup_dns_forwarder_attempt,
            move |parent_ipc, child_pid, shutdown_rx| {
                let params = DnsMonitorParams {
                    child_pid,
                    lease_rx: lease_rx.clone(),
                    custom_dns: custom_dns.clone(),
                    shutdown_rx,
                    heartbeat_tx: heartbeat_tx.clone(),
                    local_hosts: local_hosts.clone(),
                    stats_tx: stats_tx.clone(),
                };
                start_parent_dns_monitor(parent_ipc, params)
            },
        )
    }

    async fn stop(&mut self) -> Result<(), ServiceError> {
        self.state.stop().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::WanLease;

    #[test]
    fn test_dns_forwarder_constructors_and_pid() {
        let (_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let fwd = DnsForwarder::new(
            lease_rx.clone(),
            Vec::new(),
            None,
            None,
            null_dns_stats_sender(),
        );
        assert_eq!(fwd.get_worker_pid(), 0);

        let (hb_tx, _hb_rx) = tokio::sync::mpsc::channel(1);
        let fwd_hb = DnsForwarder::with_heartbeat(lease_rx.clone(), hb_tx);
        assert_eq!(fwd_hb.get_worker_pid(), 0);

        let (_lh_tx, lh_rx) = tokio::sync::mpsc::channel(1);
        let fwd_lh = DnsForwarder::with_local_hosts(lease_rx.clone(), None, Some(lh_rx));
        assert_eq!(fwd_lh.get_worker_pid(), 0);

        let custom = vec![Ipv4Addr::new(1, 1, 1, 1)];
        let fwd_custom = DnsForwarder::with_custom_dns(lease_rx, custom, None, None);
        assert_eq!(fwd_custom.get_worker_pid(), 0);
    }

    #[tokio::test]
    async fn test_update_upstream_resolvers_ipc_message() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>().unwrap();
        let child_ipc: IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        let servers = vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)];
        let res = update_upstream_resolvers(&parent_ipc, &servers).await;
        assert!(res.is_ok());

        let received: Option<DnsParentToWorkerMsg> = child_ipc.recv().await.unwrap();
        assert_eq!(
            received,
            Some(DnsParentToWorkerMsg::SetUpstreamResolvers { servers })
        );
    }

    #[test]
    fn test_validate_upstream_target() {
        let active = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
        assert!(validate_upstream_target(Ipv4Addr::new(1, 1, 1, 1), &active).is_ok());
        assert!(validate_upstream_target(Ipv4Addr::new(9, 9, 9, 9), &active).is_ok());

        // Non-active external IP must be rejected
        assert!(validate_upstream_target(Ipv4Addr::new(8, 8, 8, 8), &active).is_err());
        // Loopback / unspecified must always be rejected even if somehow listed
        assert!(validate_upstream_target(Ipv4Addr::LOCALHOST, &[Ipv4Addr::LOCALHOST]).is_err());
        // Empty active list falls back to 8.8.8.8
        assert!(validate_upstream_target(Ipv4Addr::new(8, 8, 8, 8), &[]).is_ok());
        assert!(validate_upstream_target(Ipv4Addr::new(1, 1, 1, 1), &[]).is_err());
    }

    #[tokio::test]
    async fn test_relay_upstream_udp_query_randomizes_source_port_and_filters_xid() {
        use std::collections::HashSet;

        let server = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut observed_ports = HashSet::new();
            let mut buf = [0u8; 512];
            for _ in 0..16 {
                let (len, src) = server.recv_from(&mut buf).await.unwrap();
                assert!(len >= DNS_HEADER_SIZE);
                observed_ports.insert(src.port());

                // First send a stray reply with mismatched XID — relay must ignore it
                let mut wrong_xid = vec![0x80u8; 24];
                wrong_xid[0] = buf[0] ^ 0xFF;
                wrong_xid[1] = buf[1] ^ 0xFF;
                server.send_to(&wrong_xid, src).await.unwrap();

                // Next send a matching-XID query packet (QR=0) — relay must ignore it
                let mut qr_zero = vec![0x00u8; 24];
                qr_zero[0] = buf[0];
                qr_zero[1] = buf[1];
                server.send_to(&qr_zero, src).await.unwrap();

                // Then send the valid matching-XID response (QR=1)
                let mut valid_reply = vec![0x8Au8; 32];
                valid_reply[0] = buf[0];
                valid_reply[1] = buf[1];
                server.send_to(&valid_reply, src).await.unwrap();
            }
            observed_ports
        });

        for i in 0u16..16 {
            let mut query = vec![0x11u8; 24];
            query[0..2].copy_from_slice(&(0x2000 + i).to_be_bytes());
            let reply = relay_upstream_udp_query(addr, &query, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(reply.len(), 32);
            assert_eq!(&reply[0..2], &query[0..2]);
            assert_eq!(reply[2], 0x8A);
        }

        let observed_ports = server_task.await.unwrap();
        assert!(
            observed_ports.len() > 1,
            "expected randomized ephemeral source ports across queries, got {:?}",
            observed_ports
        );

        // Reject out-of-bounds UDP query lengths
        assert!(
            relay_upstream_udp_query(addr, &[0u8; 4], Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            relay_upstream_udp_query(
                addr,
                &vec![0u8; MAX_UPSTREAM_UDP_QUERY_BYTES + 1],
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_spawn_upstream_udp_relay_rejects_unauthorized_server_and_semaphore_limit() {
        let active = vec![Ipv4Addr::new(1, 1, 1, 1)];
        let semaphore = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc_channel(8);

        // Unauthorized server is dropped immediately without acquiring permit or sending reply
        spawn_upstream_udp_relay(
            99,
            Ipv4Addr::new(192, 168, 1, 10),
            vec![0u8; 24],
            &active,
            &semaphore,
            &tx,
        );
        assert_eq!(semaphore.available_permits(), 1);
        assert!(rx.try_recv().is_err());

        // Saturated semaphore drops immediately without spawning
        let _held = semaphore.clone().acquire_owned().await.unwrap();
        spawn_upstream_udp_relay(
            100,
            Ipv4Addr::new(1, 1, 1, 1),
            vec![0u8; 24],
            &active,
            &semaphore,
            &tx,
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_relay_upstream_udp_query_does_not_leak_fds() {
        let count_open_fds = || -> usize {
            std::fs::read_dir("/proc/self/fd")
                .expect("read /proc/self/fd")
                .count()
        };

        let responder = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder_addr = responder.local_addr().unwrap();
        let responder_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..64 {
                let (len, src) = responder.recv_from(&mut buf).await.unwrap();
                buf[2] |= DNS_FLAG_QR_MASK;
                responder.send_to(&buf[..len], src).await.unwrap();
            }
        });

        // Silent socket that never replies so timeout cleanup is exercised too
        let blackhole = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        let before = count_open_fds();

        for i in 0u16..64 {
            let mut query = vec![0x22u8; 24];
            query[0..2].copy_from_slice(&i.to_be_bytes());
            let reply = relay_upstream_udp_query(responder_addr, &query, Duration::from_secs(2))
                .await
                .expect("UDP relay succeeds");
            let mut expected = query;
            expected[2] |= DNS_FLAG_QR_MASK;
            assert_eq!(reply, expected);
        }
        responder_task.await.unwrap();

        for i in 0u16..64 {
            let mut query = vec![0x33u8; 24];
            query[0..2].copy_from_slice(&i.to_be_bytes());
            let err = relay_upstream_udp_query(blackhole_addr, &query, Duration::from_millis(5))
                .await
                .unwrap_err();
            assert!(err.contains("timed out"));
        }

        let after = count_open_fds();
        assert!(
            after.saturating_sub(before) < 32,
            "FD count grew significantly across 128 UDP relays (before={}, after={})",
            before,
            after
        );
    }

    #[tokio::test]
    async fn test_relay_upstream_tcp_query_roundtrip_and_bounds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let expected_query = vec![0x12u8; 32];
        let expected_reply = vec![0x34u8; 64];
        let reply_for_server = expected_reply.clone();

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req =
                read_tcp_dns_message(&mut stream, Duration::from_secs(2), TCP_MAX_MESSAGE_SIZE)
                    .await
                    .unwrap();
            assert_eq!(req, vec![0x12u8; 32]);
            write_tcp_dns_message(&mut stream, &reply_for_server)
                .await
                .unwrap();
        });

        let got = relay_upstream_tcp_query(addr, &expected_query, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(got, expected_reply);
        server_task.await.unwrap();

        // Reject query shorter than DNS header or larger than max query bytes
        assert!(
            relay_upstream_tcp_query(addr, &[0u8; 4], Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            relay_upstream_tcp_query(
                addr,
                &vec![0u8; MAX_UPSTREAM_TCP_QUERY_BYTES + 1],
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_spawn_upstream_tcp_relay_rejects_unauthorized_server_and_semaphore_limit() {
        let active = vec![Ipv4Addr::new(1, 1, 1, 1)];
        let semaphore = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc_channel(8);

        // Unauthorized server is rejected immediately without spawning
        spawn_upstream_tcp_relay(
            7,
            Ipv4Addr::new(192, 168, 1, 10),
            vec![0u8; 24],
            &active,
            &semaphore,
            &tx,
        );
        let msg = rx.recv().await.unwrap();
        match msg {
            DnsParentToWorkerMsg::UpstreamTcpReply {
                request_id,
                reply: Err(reason),
            } => {
                assert_eq!(request_id, 7);
                assert!(reason.contains("not an active upstream DNS resolver"));
            }
            other => panic!("Unexpected IPC reply: {:?}", other),
        }

        // Saturated semaphore rejects immediately without spawning
        let _held = semaphore.clone().acquire_owned().await.unwrap();
        spawn_upstream_tcp_relay(
            8,
            Ipv4Addr::new(1, 1, 1, 1),
            vec![0u8; 24],
            &active,
            &semaphore,
            &tx,
        );
        let msg = rx.recv().await.unwrap();
        match msg {
            DnsParentToWorkerMsg::UpstreamTcpReply {
                request_id,
                reply: Err(reason),
            } => {
                assert_eq!(request_id, 8);
                assert!(reason.contains("concurrency limit"));
            }
            other => panic!("Unexpected IPC reply: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_sync_initial_dns_worker_state_fails_closed_on_ipc_error() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>().unwrap();
        drop(child_fd);

        let (_lease_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut params = DnsMonitorParams {
            child_pid: 999_999,
            lease_rx,
            custom_dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            shutdown_rx,
            heartbeat_tx: None,
            local_hosts: LocalHostsState {
                rx: Arc::new(Mutex::new(None)),
                cache: Arc::new(Mutex::new(HashMap::new())),
            },
            stats_tx: null_dns_stats_sender(),
        };

        assert!(
            sync_initial_dns_worker_state(&parent_ipc, &mut params)
                .await
                .is_none(),
            "startup sync must fail closed when initial IPC send fails"
        );
    }

    #[tokio::test]
    async fn test_bidirectional_ipc_writer_tasks_do_not_deadlock_under_large_burst() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>().unwrap();
        let worker_ipc: IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        let parent_ipc = Arc::new(parent_ipc);
        let worker_ipc = Arc::new(worker_ipc);
        let (p_tx, p_rx) = mpsc_channel::<DnsParentToWorkerMsg>(64);
        let (w_tx, mut w_rx) = mpsc_channel::<DnsWorkerToParentMsg>(64);

        let p_writer = spawn_parent_ipc_writer(parent_ipc.clone(), p_rx);
        let worker_ipc_writer = worker_ipc.clone();
        let w_writer = tokio::spawn(async move {
            while let Some(msg) = w_rx.recv().await {
                if worker_ipc_writer.send(&msg).await.is_err() {
                    break;
                }
            }
        });

        // Push 32 large (~32 KiB = ~1 MiB total, >> kernel SO_SNDBUF) messages simultaneously
        // in BOTH directions; decoupled writer + reader loops must complete without deadlocking.
        let count = 32usize;
        let payload = vec![0xABu8; 32 * 1024];
        for i in 0..count {
            p_tx.try_send(DnsParentToWorkerMsg::UpstreamTcpReply {
                request_id: i as u64,
                reply: Ok(payload.clone()),
            })
            .unwrap();
            w_tx.try_send(DnsWorkerToParentMsg::UpstreamTcpQuery {
                request_id: i as u64,
                server: Ipv4Addr::new(1, 1, 1, 1),
                query: vec![0x11u8; 4096],
            })
            .unwrap();
        }

        let parent_reader = tokio::spawn(async move {
            for _ in 0..count {
                assert!(parent_ipc.recv().await.unwrap().is_some());
            }
        });
        let worker_reader = tokio::spawn(async move {
            for _ in 0..count {
                assert!(worker_ipc.recv().await.unwrap().is_some());
            }
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            parent_reader.await.unwrap();
            worker_reader.await.unwrap();
        })
        .await
        .expect("bidirectional IPC burst must not deadlock");

        drop(p_tx);
        drop(w_tx);
        p_writer.abort();
        w_writer.abort();
    }
}
