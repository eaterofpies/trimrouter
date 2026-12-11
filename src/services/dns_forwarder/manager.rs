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
use crate::services::utils::{
    DNS_PORT, WanLeaseReceiver, is_valid_upstream_resolver, terminate_worker,
};
use log::{error, info, warn};
use std::collections::HashMap;
use std::io::Error as IoError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::mpsc::{Sender as MpscSender, channel as mpsc_channel};
use tokio::sync::watch::Receiver;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinHandle;

const MAX_CONCURRENT_UPSTREAM_TCP_QUERIES: usize = 16;
const MAX_UPSTREAM_TCP_QUERY_BYTES: usize = 4096;
const TCP_REPLY_CHANNEL_CAPACITY: usize = MAX_CONCURRENT_UPSTREAM_TCP_QUERIES * 2;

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

async fn run_parent_dns_monitor(
    ipc: IpcEndpoint<DnsWorkerToParentMsg>,
    mut params: DnsMonitorParams,
) {
    info!(
        "[dns-forwarder-parent] Supervising DNS forwarder worker (PID {})",
        params.child_pid
    );

    let mut last_dns_servers: Vec<Ipv4Addr> = Vec::new();

    // 1. Initial sync of upstream resolvers on startup (custom DNS takes priority)
    {
        let initial_servers = if !params.custom_dns.is_empty() {
            params.custom_dns.clone()
        } else {
            params.lease_rx.borrow_and_update().dns_servers.clone()
        };

        if !initial_servers.is_empty() {
            if let Err(e) = update_upstream_resolvers(&ipc, &initial_servers).await {
                error!(
                    "[dns-forwarder-parent] Failed to send initial upstream resolvers: {}",
                    e
                );
            }
            last_dns_servers = initial_servers;
        }
    }

    // 2. Initial sync of cached local hostnames to worker
    {
        let cached = params.local_hosts.cache.lock().await.clone();
        for (name, ip) in cached {
            let msg = DnsParentToWorkerMsg::RegisterLocalHost { name, ip };
            if let Err(e) = ipc.send(&msg).await {
                error!(
                    "[dns-forwarder-parent] Failed to send cached host to worker: {}",
                    e
                );
            }
        }
    }

    // 3. Reactive supervisor loop
    let tcp_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM_TCP_QUERIES));
    let (tcp_reply_tx, mut tcp_reply_rx) =
        mpsc_channel::<DnsParentToWorkerMsg>(TCP_REPLY_CHANNEL_CAPACITY);

    while !*params.shutdown_rx.borrow() {
        tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            Some(reply_msg) = tcp_reply_rx.recv() => {
                if let Err(e) = ipc.send(&reply_msg).await {
                    error!("[dns-forwarder-parent] Failed to send UpstreamTcpReply: {}", e);
                }
            }
            ipc_msg = ipc.recv() => {
                match ipc_msg {
                    Ok(Some(DnsWorkerToParentMsg::Heartbeat { stats })) => {
                        send_service_heartbeat(
                            params.heartbeat_tx.as_ref(),
                            MonitoredService::DnsForwarder,
                        );
                        let _ = params.stats_tx.send(stats);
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
                            &last_dns_servers,
                            &tcp_semaphore,
                            &tcp_reply_tx,
                        );
                    }
                    Ok(None) | Err(_) => {
                        info!("[dns-forwarder-parent] Worker closed IPC. Shutting down monitor.");
                        break;
                    }
                }
            }
            res = params.lease_rx.changed() => {
                if res.is_err() {
                    break;
                }
                if params.custom_dns.is_empty() {
                    let current_servers = params.lease_rx.borrow_and_update().dns_servers.clone();
                    if current_servers != last_dns_servers {
                        if update_upstream_resolvers(&ipc, &current_servers).await.is_err() {
                            break;
                        }
                        last_dns_servers = current_servers;
                    }
                }
            }
            Some(event) = async {
                let mut guard = params.local_hosts.rx.lock().await;
                if let Some(ref mut rx) = *guard {
                    rx.recv().await
                } else {
                    futures_util::future::pending().await
                }
            } => {
                match event {
                    LocalHostEvent::Register { name, ip } => {
                        params.local_hosts.cache.lock().await.insert(name.clone(), ip);
                        let msg = DnsParentToWorkerMsg::RegisterLocalHost { name, ip };
                        if let Err(e) = ipc.send(&msg).await {
                            error!("[dns-forwarder-parent] Failed to send RegisterLocalHost: {}", e);
                        }
                    }
                    LocalHostEvent::Deregister { name } => {
                        params.local_hosts.cache.lock().await.remove(&name);
                        let msg = DnsParentToWorkerMsg::DeregisterLocalHost { name };
                        if let Err(e) = ipc.send(&msg).await {
                            error!("[dns-forwarder-parent] Failed to send DeregisterLocalHost: {}", e);
                        }
                    }
                }
            }
        }
    }

    terminate_worker(params.child_pid).await;
}

fn validate_upstream_tcp_target(
    server: Ipv4Addr,
    active_servers: &[Ipv4Addr],
) -> Result<(), String> {
    let allowed = get_upstream_resolvers(active_servers);
    if !is_valid_upstream_resolver(server) || !allowed.contains(&server) {
        return Err(format!(
            "Target {} is not an active upstream DNS resolver",
            server
        ));
    }
    Ok(())
}

async fn relay_upstream_tcp_query(
    dest: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if !(DNS_HEADER_SIZE..=MAX_UPSTREAM_TCP_QUERY_BYTES).contains(&query.len()) {
        return Err(format!("Invalid DNS query length: {}", query.len()));
    }

    let mut stream = tokio::time::timeout(timeout, TokioTcpStream::connect(dest))
        .await
        .map_err(|_| "Upstream TCP connect timed out".to_string())?
        .map_err(|e| format!("Upstream TCP connect failed: {}", e))?;

    tokio::time::timeout(timeout, write_tcp_dns_message(&mut stream, query))
        .await
        .map_err(|_| "Upstream TCP write timed out".to_string())?
        .map_err(|e| format!("Upstream TCP write failed: {}", e))?;

    let (mut reader, _) = stream.into_split();
    read_tcp_dns_message(&mut reader, timeout, TCP_MAX_MESSAGE_SIZE)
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
    if let Err(reason) = validate_upstream_tcp_target(server, active_servers) {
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
    ipc: &IpcEndpoint<DnsWorkerToParentMsg>,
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
    parent_ipc: IpcEndpoint<DnsWorkerToParentMsg>,
    params: DnsMonitorParams,
) -> Result<JoinHandle<()>, ServiceError> {
    let handle = tokio::spawn(run_parent_dns_monitor(parent_ipc, params));
    Ok(handle)
}

fn setup_dns_forwarder_attempt()
-> Result<(crate::cli::WorkerService, IpcEndpoint<DnsWorkerToParentMsg>), ServiceError> {
    let (parent_ipc, child_ipc) = create_ipc_channel()?;
    // Bind wildcard port 53 so both `lo` (`127.0.0.1` in `/etc/resolv.conf`) and `lan`
    // (including across dynamic LAN subnet conflict shifts) are served; the default-drop
    // nftables `input` chain is installed prior to DNS startup and blocks WAN ingress.
    let dns_socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DNS_PORT))?;
    let dns_tcp_listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, DNS_PORT))?;
    let upstream_socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;

    Ok((
        crate::cli::WorkerService::DnsForwarder {
            ipc_fd: child_ipc.into(),
            dns_socket_fd: dns_socket.into(),
            upstream_socket_fd: upstream_socket.into(),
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
        let (parent_ipc, child_fd) = create_ipc_channel::<DnsWorkerToParentMsg>().unwrap();
        let child_ipc: IpcEndpoint<DnsParentToWorkerMsg> =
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
    fn test_validate_upstream_tcp_target() {
        let active = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
        assert!(validate_upstream_tcp_target(Ipv4Addr::new(1, 1, 1, 1), &active).is_ok());
        assert!(validate_upstream_tcp_target(Ipv4Addr::new(9, 9, 9, 9), &active).is_ok());

        // Non-active external IP must be rejected
        assert!(validate_upstream_tcp_target(Ipv4Addr::new(8, 8, 8, 8), &active).is_err());
        // Loopback / unspecified must always be rejected even if somehow listed
        assert!(validate_upstream_tcp_target(Ipv4Addr::LOCALHOST, &[Ipv4Addr::LOCALHOST]).is_err());
        // Empty active list falls back to 8.8.8.8
        assert!(validate_upstream_tcp_target(Ipv4Addr::new(8, 8, 8, 8), &[]).is_ok());
        assert!(validate_upstream_tcp_target(Ipv4Addr::new(1, 1, 1, 1), &[]).is_err());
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
}
