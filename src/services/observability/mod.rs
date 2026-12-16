pub mod html;
pub mod server;
pub mod status;
pub mod worker;

pub use html::{DASHBOARD_HTML, DASHBOARD_JS};
pub use server::{HTTP_PORT, HttpServer, LogFilterParam};
pub use status::{
    ArpEntry, CpuStatSnapshot, CpuTimes, CpuUsageReading, CpuUsageSampler, DEFAULT_LAN_INTERFACE,
    DEFAULT_WAN_INTERFACE, DhcpLeasesReceiver, DhcpLeasesSender, DnsStatsReceiver, DnsStatsSender,
    ObservabilityReceivers, SntpStatus, SntpStatusReceiver, SntpStatusSender, StatusResponse,
    WatchdogActiveReceiver, WatchdogActiveSender, collect_status_response,
    collect_status_response_with_cpu, null_dhcp_leases_sender, null_dns_stats_sender,
    null_sntp_status_sender, null_watchdog_active_sender,
};
pub use worker::run_observability_worker;

use crate::cli::WorkerService;
use crate::logging::{MAX_RING_BUFFER_LINES, get_recent_logs, subscribe_logs};
use crate::services::ipc::{
    IpcEndpoint, MAX_IPC_MSG_LEN, ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg,
    create_ipc_channel,
};
use crate::services::supervisor::{ExternalWorker, Service, ServiceError};
use futures_util::future::pending;
use log::{debug, error, info, warn};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::Error as IoError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::watch::Receiver;
use tokio::task::JoinHandle;

pub const OBSERVABILITY_SERVICE_NAME: &str = "observability";
pub const TCP_LISTEN_BACKLOG: i32 = 128;
const STATUS_PUSH_INTERVAL: Duration = Duration::from_secs(1);
const INITIAL_LOG_BATCH_SIZE: usize = 20;
const MAX_IPC_LOG_LINE_BYTES: usize = 4096;
const MAX_IPC_LOG_BATCH_BYTES: usize = MAX_IPC_MSG_LEN - 1024;
const IPC_LOG_LINE_OVERHEAD_BYTES: usize = 8;

pub struct ObservabilityService {
    lan_interface: String,
    lan_ip: String,
    is_backup_mode: bool,
    receivers: ObservabilityReceivers,
    port: u16,
    state: ExternalWorker,
}

impl ObservabilityService {
    pub fn new(
        lan_interface: String,
        lan_ip: String,
        receivers: ObservabilityReceivers,
        port: u16,
    ) -> Self {
        Self {
            lan_interface,
            lan_ip,
            is_backup_mode: false,
            receivers,
            port,
            state: ExternalWorker::new(OBSERVABILITY_SERVICE_NAME),
        }
    }

    pub fn with_backup_mode(mut self, is_backup_mode: bool) -> Self {
        self.is_backup_mode = is_backup_mode;
        self
    }

    pub fn get_worker_pid(&self) -> u32 {
        self.state.get_worker_pid()
    }
}

fn resolve_bind_socket_addr(lan_ip: &str, port: u16) -> Result<SocketAddr, ServiceError> {
    let ip_str = lan_ip.split('/').next().unwrap_or("").trim();
    let ip_addr = ip_str.parse::<Ipv4Addr>().map_err(|e| {
        ServiceError::FailedToStart(format!(
            "Invalid observability LAN bind IP '{}': {}",
            lan_ip, e
        ))
    })?;
    if ip_addr.is_unspecified() {
        return Err(ServiceError::FailedToStart(
            "Refusing to bind observability dashboard to unspecified address 0.0.0.0".to_string(),
        ));
    }
    Ok(SocketAddr::new(IpAddr::V4(ip_addr), port))
}

fn configure_socket_binding(
    socket: &Socket,
    lan_interface: &str,
    lan_ip: &str,
    port: u16,
) -> Result<(), ServiceError> {
    socket.set_reuse_address(true).map_err(ServiceError::Io)?;
    socket.set_nonblocking(true).map_err(ServiceError::Io)?;

    if !lan_interface.is_empty()
        && let Err(e) = socket.bind_device(Some(lan_interface.as_bytes()))
    {
        debug!(
            "[observability] SO_BINDTODEVICE on '{}' failed ({}), continuing with IP-scoped bind",
            lan_interface, e
        );
    }

    let bind_addr = resolve_bind_socket_addr(lan_ip, port)?;
    socket.bind(&bind_addr.into()).map_err(ServiceError::Io)?;

    socket
        .listen(TCP_LISTEN_BACKLOG)
        .map_err(ServiceError::Io)?;
    Ok(())
}

fn create_bound_std_tcp_listener(
    lan_interface: &str,
    lan_ip: &str,
    port: u16,
) -> Result<StdTcpListener, ServiceError> {
    let socket =
        Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(ServiceError::Io)?;
    configure_socket_binding(&socket, lan_interface, lan_ip, port)?;
    Ok(socket.into())
}

fn truncate_log_line(mut line: String) -> String {
    if line.len() <= MAX_IPC_LOG_LINE_BYTES {
        return line;
    }
    let mut cut = MAX_IPC_LOG_LINE_BYTES;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    line.truncate(cut);
    line
}

async fn push_status_snapshot(
    ipc: &IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
    params: &ObservabilityMonitorParams,
    cpu_sampler: &mut CpuUsageSampler,
) -> Result<(), IoError> {
    let mut sampler = std::mem::take(cpu_sampler);
    let receivers_owned = params.receivers.clone();
    let lan_iface = params.lan_interface.clone();
    let lan_ip_owned = params.lan_ip.clone();
    let is_backup_mode = params.is_backup_mode;
    let (updated_sampler, status) = tokio::task::spawn_blocking(move || {
        let cpu_reading = sampler.sample();
        let status = collect_status_response_with_cpu(
            &receivers_owned,
            &lan_iface,
            &lan_ip_owned,
            is_backup_mode,
            &cpu_reading,
        );
        (sampler, status)
    })
    .await
    .map_err(|e| IoError::other(format!("observability status collector task failed: {}", e)))?;
    *cpu_sampler = updated_sampler;
    ipc.send(&ObservabilityParentToWorkerMsg::StatusSnapshot(Box::new(
        status,
    )))
    .await
}

fn chunk_log_lines_for_ipc(lines: Vec<String>, max_batch_bytes: usize) -> Vec<Vec<String>> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;

    for raw in lines {
        let line = truncate_log_line(raw);
        let line_cost = line.len().saturating_add(IPC_LOG_LINE_OVERHEAD_BYTES);
        let exceeds_budget = !current.is_empty()
            && (current.len() >= INITIAL_LOG_BATCH_SIZE
                || current_bytes.saturating_add(line_cost) > max_batch_bytes);
        if exceeds_budget {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(line_cost);
        current.push(line);
    }

    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

async fn push_initial_logs(
    ipc: &IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
) -> Result<(), IoError> {
    let recent = get_recent_logs(MAX_RING_BUFFER_LINES, None);
    for lines in chunk_log_lines_for_ipc(recent, MAX_IPC_LOG_BATCH_BYTES) {
        ipc.send(&ObservabilityParentToWorkerMsg::LogBatch { lines })
            .await?;
    }
    Ok(())
}

struct ObservabilityMonitorParams {
    child_pid: u32,
    lan_interface: String,
    lan_ip: String,
    is_backup_mode: bool,
    receivers: ObservabilityReceivers,
    shutdown_rx: Receiver<bool>,
}

async fn wait_watch_change<T>(rx: &mut Receiver<T>) {
    if rx.changed().await.is_err() {
        pending::<()>().await;
    }
}

async fn wait_any_status_change(receivers: &mut ObservabilityReceivers) {
    tokio::select! {
        () = wait_watch_change(&mut receivers.wan_lease) => {}
        () = wait_watch_change(&mut receivers.dhcp_leases) => {}
        () = wait_watch_change(&mut receivers.dns_stats) => {}
        () = wait_watch_change(&mut receivers.sntp_status) => {}
        () = wait_watch_change(&mut receivers.watchdog_active) => {}
    }
}

async fn forward_log_broadcast(
    log_res: Result<String, RecvError>,
    ipc: &IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
) -> bool {
    match log_res {
        Ok(line) => {
            let msg = ObservabilityParentToWorkerMsg::LogLine {
                line: truncate_log_line(line),
            };
            if let Err(e) = ipc.send(&msg).await {
                warn!("[observability-parent] Failed to forward log line: {}", e);
                return false;
            }
            true
        }
        Err(RecvError::Lagged(_)) => true,
        Err(RecvError::Closed) => false,
    }
}

async fn sync_initial_observability_state(
    ipc: &IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
    params: &ObservabilityMonitorParams,
    cpu_sampler: &mut CpuUsageSampler,
) -> bool {
    // Push initial log history BEFORE the initial StatusSnapshot so the worker
    // populates its log ring buffer before starting the HTTP server.
    if let Err(e) = push_initial_logs(ipc).await {
        error!(
            "[observability-parent] Failed to send initial log history: {}",
            e
        );
        return false;
    }
    if let Err(e) = push_status_snapshot(ipc, params, cpu_sampler).await {
        error!(
            "[observability-parent] Failed to send initial status snapshot: {}",
            e
        );
        return false;
    }
    true
}

async fn run_parent_observability_monitor(
    ipc: IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
    mut params: ObservabilityMonitorParams,
) {
    info!(
        "[observability-parent] Supervising observability worker (PID {})",
        params.child_pid
    );
    let mut log_rx = subscribe_logs();
    let mut cpu_sampler = CpuUsageSampler::new();

    if !sync_initial_observability_state(&ipc, &params, &mut cpu_sampler).await {
        return;
    }

    let mut status_timer = tokio::time::interval(STATUS_PUSH_INTERVAL);
    status_timer.tick().await;

    while !*params.shutdown_rx.borrow() {
        tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            _ = status_timer.tick() => {
                if let Err(e) = push_status_snapshot(&ipc, &params, &mut cpu_sampler).await {
                    warn!("[observability-parent] Failed to push status snapshot: {}", e);
                    break;
                }
            }
            () = wait_any_status_change(&mut params.receivers) => {
                if push_status_snapshot(&ipc, &params, &mut cpu_sampler).await.is_err() {
                    break;
                }
            }
            log_res = log_rx.recv() => {
                if !forward_log_broadcast(log_res, &ipc).await { break; }
            }
            ipc_res = ipc.recv() => match ipc_res {
                Ok(Some(never)) => match never {},
                Ok(None) | Err(_) => {
                    info!("[observability-parent] Worker closed IPC. Shutting down monitor.");
                    break;
                }
            }
        }
    }

    drop(ipc);
    info!("[observability] Observability service stopped.");
}

fn setup_observability_attempt(
    lan_interface: &str,
    lan_ip: &str,
    port: u16,
) -> Result<
    (
        WorkerService,
        IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
    ),
    ServiceError,
> {
    let listener = create_bound_std_tcp_listener(lan_interface, lan_ip, port)?;
    let bind_addr = listener.local_addr().map_err(ServiceError::Io)?;
    let (parent_ipc, child_ipc) = create_ipc_channel()?;

    info!(
        "[observability] Observability service listening on {} (interface: {})",
        bind_addr, lan_interface
    );

    Ok((
        WorkerService::Observability {
            ipc_fd: child_ipc.into(),
            http_listener_fd: listener.into(),
            lan_ip: lan_ip.to_string(),
        },
        parent_ipc,
    ))
}

fn start_parent_observability_monitor(
    parent_ipc: IpcEndpoint<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>,
    params: ObservabilityMonitorParams,
) -> Result<JoinHandle<()>, ServiceError> {
    Ok(tokio::spawn(run_parent_observability_monitor(
        parent_ipc, params,
    )))
}

impl Service for ObservabilityService {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let lan_interface = self.lan_interface.clone();
        let lan_ip = self.lan_ip.clone();
        let is_backup_mode = self.is_backup_mode;
        let port = self.port;
        let setup_iface = lan_interface.clone();
        let setup_ip = lan_ip.clone();
        let receivers = self.receivers.clone();

        self.state.start_supervised(
            move || setup_observability_attempt(&setup_iface, &setup_ip, port),
            move |parent_ipc, child_pid, shutdown_rx| {
                let params = ObservabilityMonitorParams {
                    child_pid,
                    lan_interface: lan_interface.clone(),
                    lan_ip: lan_ip.clone(),
                    is_backup_mode,
                    receivers: receivers.clone(),
                    shutdown_rx,
                };
                start_parent_observability_monitor(parent_ipc, params)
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
    use crate::services::ipc::DnsStatsInfo;
    use tokio::sync::watch;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_observability_service_initial_pid_and_setup_attempt() {
        let svc = ObservabilityService::new(
            String::new(),
            "127.0.0.1/32".to_string(),
            ObservabilityReceivers::default(),
            0,
        );
        assert_eq!(svc.get_worker_pid(), 0);

        let (worker_service, _parent_ipc) =
            setup_observability_attempt("", "127.0.0.1/32", 0).unwrap();
        assert_eq!(worker_service.child_fds().len(), 2);
        assert_eq!(worker_service.to_args().len(), 3);
    }

    #[tokio::test]
    async fn test_push_status_snapshot_and_truncate_log_line() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>()
                .unwrap();
        let child_ipc: IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        let (_lease_tx, lease_rx) = watch::channel(crate::services::WanLease::default());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let params = ObservabilityMonitorParams {
            child_pid: 0,
            lan_interface: "lan".to_string(),
            lan_ip: "192.168.1.1/24".to_string(),
            is_backup_mode: true,
            receivers: ObservabilityReceivers::from_wan_lease(lease_rx),
            shutdown_rx,
        };
        let mut cpu_sampler = CpuUsageSampler::new();
        push_status_snapshot(&parent_ipc, &params, &mut cpu_sampler)
            .await
            .unwrap();

        match child_ipc.recv().await.unwrap() {
            Some(ObservabilityParentToWorkerMsg::StatusSnapshot(status)) => {
                assert_eq!(status.network.lan.ip, "192.168.1.1");
                assert_eq!(status.network.lan.prefix_len, 24);
                assert_eq!(status.network.lan.mode, "backup");
                assert!((0.0..=100.0).contains(&status.system.cpu_usage_percent));
                assert!(!status.system.cpu_cores_percent.is_empty());
                assert!(
                    status
                        .system
                        .cpu_cores_percent
                        .iter()
                        .all(|p| (0.0..=100.0).contains(p))
                );
            }
            other => panic!("Unexpected IPC message: {:?}", other),
        }

        // Verify UTF-8 safe truncation on oversized log line
        let oversized = "é".repeat(MAX_IPC_LOG_LINE_BYTES);
        let truncated = truncate_log_line(oversized);
        assert!(truncated.len() <= MAX_IPC_LOG_LINE_BYTES);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn test_resolve_bind_socket_addr_rejects_invalid_and_unspecified() {
        assert_eq!(
            resolve_bind_socket_addr("192.168.1.1/24", 80).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80)
        );
        assert!(resolve_bind_socket_addr("0.0.0.0/24", 80).is_err());
        assert!(resolve_bind_socket_addr("0.0.0.0", 80).is_err());
        assert!(resolve_bind_socket_addr("not-an-ip", 80).is_err());
        assert!(resolve_bind_socket_addr("", 80).is_err());
    }

    #[test]
    fn test_observability_bind_does_not_fallback_to_wildcard() {
        // 198.51.100.1 (TEST-NET-2) is not assigned on the host; binding must fail instead of falling back to 0.0.0.0
        let res = create_bound_std_tcp_listener("", "198.51.100.1/24", 0);
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_wait_any_status_change_does_not_busy_spin_on_dropped_sender() {
        let (_wan_tx, wan_rx) = watch::channel(WanLease::default());
        let (_dhcp_tx, dhcp_rx) = watch::channel(Vec::new());
        let (dns_tx, dns_rx) = watch::channel(DnsStatsInfo::default());
        let (_sntp_tx, sntp_rx) = watch::channel(SntpStatus::default());
        let (watchdog_tx, watchdog_rx) = watch::channel(false);

        // Mirror PID 1 boot: init_and_spawn_watchdog sends once and drops watchdog_tx.
        watchdog_tx.send(true).unwrap();
        drop(watchdog_tx);

        let mut receivers =
            ObservabilityReceivers::new(wan_rx, dhcp_rx, dns_rx, sntp_rx, watchdog_rx);

        // Consume the single pending watchdog update.
        let first_change = timeout(
            Duration::from_millis(50),
            wait_any_status_change(&mut receivers),
        )
        .await;
        assert_eq!(first_change, Ok(()));

        // After the closed channel's final value is seen, wait_any_status_change MUST stay pending
        // rather than resolving immediately in a 100% CPU busy-spin loop.
        let second_poll = timeout(
            Duration::from_millis(50),
            wait_any_status_change(&mut receivers),
        )
        .await;
        assert!(
            second_poll.is_err(),
            "wait_any_status_change busy-spun on dropped watchdog_active sender: returned {:?}",
            second_poll
        );

        // Live senders (including dns_stats) must still wake wait_any_status_change promptly.
        let wake_task = tokio::spawn(async move {
            let woke = timeout(
                Duration::from_millis(200),
                wait_any_status_change(&mut receivers),
            )
            .await;
            assert_eq!(woke, Ok(()));
        });

        tokio::task::yield_now().await;
        dns_tx
            .send(DnsStatsInfo {
                queries_total: 1,
                ..DnsStatsInfo::default()
            })
            .unwrap();
        wake_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_chunk_log_lines_for_ipc_stays_within_max_ipc_msg_len() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>()
                .unwrap();
        let child_ipc: IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        // 20 max-length (4096-byte) lines total ~82 KB > MAX_IPC_MSG_LEN (66,560 bytes)
        let lines = vec!["x".repeat(MAX_IPC_LOG_LINE_BYTES); INITIAL_LOG_BATCH_SIZE];
        let batches = chunk_log_lines_for_ipc(lines, MAX_IPC_LOG_BATCH_BYTES);
        assert!(
            batches.len() >= 2,
            "20x4KiB lines must split across multiple IPC batches"
        );

        let mut received_total = 0usize;
        for batch in batches {
            parent_ipc
                .send(&ObservabilityParentToWorkerMsg::LogBatch { lines: batch })
                .await
                .expect("every chunked LogBatch must fit in MAX_IPC_MSG_LEN");
            match child_ipc.recv().await.unwrap() {
                Some(ObservabilityParentToWorkerMsg::LogBatch { lines }) => {
                    received_total += lines.len();
                }
                other => panic!("Unexpected IPC message: {:?}", other),
            }
        }
        assert_eq!(received_total, INITIAL_LOG_BATCH_SIZE);
    }
}
