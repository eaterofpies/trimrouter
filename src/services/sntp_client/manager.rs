use crate::cli::WorkerService;
use crate::services::ipc::{
    IpcEndpoint, SntpClientToParentMsg, SntpParentToClientMsg, create_ipc_channel,
};
use crate::services::observability::{SntpStatus, SntpStatusSender};
use crate::services::supervisor::{ExternalWorker, Service, ServiceController, ServiceError};
use crate::services::utils::{
    NTP_PORT, WanLeaseReceiver, calculate_supervisor_restart_delay, is_valid_ntp_server_ip,
    terminate_worker,
};
use log::{error, info, warn};
use nix::sys::time::TimeSpec;
use nix::time::{ClockId, clock_settime};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use tokio::sync::watch::Receiver;

const MIN_SANE_EPOCH_SECS: i64 = 1_700_000_000; // ~Nov 2023
const MAX_SANE_EPOCH_SECS: i64 = 4_102_444_800; // Jan 1, 2100
const MAX_POST_SYNC_STEP_SECS: i64 = 86_400; // 24 hours max single-packet step after initial sync
const MIN_VALID_NTP_STRATUM: u8 = 1;
const MAX_VALID_NTP_STRATUM: u8 = 15;
const WORKER_HEALTHY_RESET_SECS: u64 = 60;
const NANOS_PER_SEC: i64 = 1_000_000_000;
const DNS_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(4);
const MIN_POST_SYNC_SET_INTERVAL: Duration = Duration::from_secs(60);
const MIN_RESOLVE_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_NTP_SERVER: &str = "time.google.com";

pub struct SntpClient {
    lease_rx: WanLeaseReceiver,
    status_tx: SntpStatusSender,
    controller: ServiceController,
}

impl SntpClient {
    pub fn new(lease_rx: WanLeaseReceiver, status_tx: SntpStatusSender) -> Self {
        Self {
            lease_rx,
            status_tx,
            controller: ServiceController::new(),
        }
    }
}

async fn resolve_host(host: &str) -> Result<Ipv4Addr, String> {
    let addrs = tokio::net::lookup_host((host, NTP_PORT))
        .await
        .map_err(|e| format!("Failed to resolve {}: {}", host, e))?;

    for addr in addrs {
        if let IpAddr::V4(ip) = addr.ip()
            && is_valid_ntp_server_ip(ip)
        {
            return Ok(ip);
        }
    }
    Err(format!(
        "No valid routable IPv4 address resolved for {}",
        host
    ))
}

async fn resolve_time_server_ip() -> Result<Ipv4Addr, String> {
    match tokio::time::timeout(DNS_RESOLUTION_TIMEOUT, resolve_host(DEFAULT_NTP_SERVER)).await {
        Ok(res) => res,
        Err(_) => Err(format!(
            "DNS resolution timed out for {}",
            DEFAULT_NTP_SERVER
        )),
    }
}

type ActiveSntpWorker = (
    u32,
    IpcEndpoint<SntpClientToParentMsg, SntpParentToClientMsg>,
    Instant,
);

enum SntpIpcOutcome {
    Continue,
    WorkerExited,
    ShutdownRequested,
}

fn is_cooldown_elapsed(last_at: Option<Instant>, min_interval: Duration, now: Instant) -> bool {
    last_at.is_none_or(|prev| now.saturating_duration_since(prev) >= min_interval)
}

async fn resolve_time_server_cancellable(
    shutdown_rx: &mut Receiver<bool>,
    lease_rx: &mut WanLeaseReceiver,
) -> Option<Result<Ipv4Addr, String>> {
    tokio::select! {
        _ = shutdown_rx.changed() => None,
        res = lease_rx.changed() => {
            if res.is_err() || lease_rx.borrow_and_update().ip.is_none() {
                None
            } else {
                Some(resolve_time_server_ip().await)
            }
        }
        result = resolve_time_server_ip() => Some(result),
    }
}

fn schedule_sntp_respawn(
    has_wan: bool,
    restart_attempt: &mut u32,
    respawn_deadline: &mut Option<tokio::time::Instant>,
) {
    if !has_wan {
        *respawn_deadline = None;
        return;
    }
    *restart_attempt = restart_attempt.saturating_add(1);
    let delay = calculate_supervisor_restart_delay(*restart_attempt);
    warn!(
        "[sntp-client-parent] SNTP worker exited unexpectedly. Respawning in {:?}...",
        delay
    );
    *respawn_deadline = Some(tokio::time::Instant::now() + delay);
}

#[derive(Default)]
struct SntpSupervisorState {
    active_child: Option<ActiveSntpWorker>,
    already_synced: bool,
    last_clock_set: Option<Instant>,
    last_resolve: Option<Instant>,
    restart_attempt: u32,
    respawn_deadline: Option<tokio::time::Instant>,
}

impl SntpSupervisorState {
    fn try_spawn_or_schedule_retry(&mut self, context: &str) {
        match spawn_sntp_worker() {
            Ok(worker) => self.active_child = Some(worker),
            Err(e) => {
                error!("[sntp-client-parent] {}: {}", context, e);
                schedule_sntp_respawn(true, &mut self.restart_attempt, &mut self.respawn_deadline);
            }
        }
    }

    async fn handle_wan_change(&mut self, has_wan: bool) {
        if has_wan && self.active_child.is_none() {
            info!("[sntp-client-parent] WAN lease acquired. Spawning worker.");
            self.restart_attempt = 0;
            self.respawn_deadline = None;
            self.try_spawn_or_schedule_retry("Failed to spawn SNTP worker");
        } else if !has_wan {
            self.respawn_deadline = None;
            self.restart_attempt = 0;
            if let Some((pid, _, _)) = self.active_child.take() {
                info!("[sntp-client-parent] WAN lease lost. Stopping worker.");
                terminate_worker(pid).await;
            }
        }
    }

    fn handle_set_system_time(
        &mut self,
        seconds: i64,
        nanoseconds: i64,
        stratum: u8,
        status_tx: &SntpStatusSender,
    ) {
        let now = Instant::now();
        if self.already_synced
            && !is_cooldown_elapsed(self.last_clock_set, MIN_POST_SYNC_SET_INTERVAL, now)
        {
            warn!(
                "[sntp-client-parent] Rejecting rate-limited post-sync SetSystemTime request (cooldown {:?}).",
                MIN_POST_SYNC_SET_INTERVAL
            );
            return;
        }
        if set_system_clock(
            seconds,
            nanoseconds,
            stratum,
            self.already_synced,
            status_tx,
        ) {
            self.already_synced = true;
            self.last_clock_set = Some(now);
        }
    }

    async fn handle_resolve_time_server(
        &mut self,
        shutdown_rx: &mut Receiver<bool>,
        lease_rx: &mut WanLeaseReceiver,
    ) -> SntpIpcOutcome {
        let now = Instant::now();
        let result = if !is_cooldown_elapsed(self.last_resolve, MIN_RESOLVE_INTERVAL, now) {
            warn!(
                "[sntp-client-parent] Rate-limiting ResolveTimeServer request (cooldown {:?}).",
                MIN_RESOLVE_INTERVAL
            );
            Err("Time server resolution rate-limited".to_string())
        } else {
            self.last_resolve = Some(now);
            let Some(res) = resolve_time_server_cancellable(shutdown_rx, lease_rx).await else {
                if *shutdown_rx.borrow() {
                    return SntpIpcOutcome::ShutdownRequested;
                }
                self.handle_wan_change(false).await;
                return SntpIpcOutcome::Continue;
            };
            if let Err(err_msg) = &res {
                error!(
                    "[sntp-client-parent] Failed to resolve time server {}: {}",
                    DEFAULT_NTP_SERVER, err_msg
                );
            }
            res
        };

        if let Some((_, ipc, _)) = self.active_child.as_mut() {
            let response = SntpParentToClientMsg::TimeServerResolved { result };
            if let Err(e) = ipc.send(&response).await {
                error!(
                    "[sntp-client-parent] Failed to send TimeServerResolved IPC msg: {}",
                    e
                );
            }
        }
        SntpIpcOutcome::Continue
    }

    async fn process_ipc_event(
        &mut self,
        msg: std::io::Result<Option<SntpClientToParentMsg>>,
        status_tx: &SntpStatusSender,
        lease_rx: &mut WanLeaseReceiver,
        shutdown_rx: &mut Receiver<bool>,
    ) -> bool {
        let uptime_ok = self.active_child.as_ref().is_some_and(|(_, _, started)| {
            started.elapsed().as_secs() >= WORKER_HEALTHY_RESET_SECS
        });
        let outcome = match msg {
            Ok(Some(SntpClientToParentMsg::SetSystemTime {
                seconds,
                nanoseconds,
                stratum,
            })) => {
                self.handle_set_system_time(seconds, nanoseconds, stratum, status_tx);
                SntpIpcOutcome::Continue
            }
            Ok(Some(SntpClientToParentMsg::ResolveTimeServer)) => {
                self.handle_resolve_time_server(shutdown_rx, lease_rx).await
            }
            _ => {
                if let Some((pid, _, _)) = self.active_child.take() {
                    terminate_worker(pid).await;
                }
                SntpIpcOutcome::WorkerExited
            }
        };

        match outcome {
            SntpIpcOutcome::Continue => true,
            SntpIpcOutcome::ShutdownRequested => false,
            SntpIpcOutcome::WorkerExited => {
                if uptime_ok {
                    self.restart_attempt = 0;
                }
                let has_wan = lease_rx.borrow().ip.is_some();
                schedule_sntp_respawn(
                    has_wan,
                    &mut self.restart_attempt,
                    &mut self.respawn_deadline,
                );
                true
            }
        }
    }
}

async fn wait_optional_respawn_deadline(deadline: Option<tokio::time::Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    } else {
        futures_util::future::pending::<()>().await;
    }
}

async fn recv_active_sntp_ipc(
    active_child: &mut Option<ActiveSntpWorker>,
) -> std::io::Result<Option<SntpClientToParentMsg>> {
    match active_child.as_mut() {
        Some((_, ipc, _)) => ipc.recv().await,
        None => futures_util::future::pending().await,
    }
}

async fn run_sntp_manager_loop(
    mut lease_rx: WanLeaseReceiver,
    mut shutdown_rx: Receiver<bool>,
    status_tx: SntpStatusSender,
) {
    let mut state = SntpSupervisorState::default();

    if lease_rx.borrow_and_update().ip.is_some() {
        state.try_spawn_or_schedule_retry("Initial SNTP worker spawn failed");
    }

    while !*shutdown_rx.borrow() {
        let respawn_deadline = state.respawn_deadline;
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = wait_optional_respawn_deadline(respawn_deadline), if respawn_deadline.is_some() => {
                state.respawn_deadline = None;
                if lease_rx.borrow().ip.is_some() && state.active_child.is_none() {
                    state.try_spawn_or_schedule_retry("SNTP worker respawn failed");
                }
            }
            res = lease_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let has_wan = lease_rx.borrow_and_update().ip.is_some();
                state.handle_wan_change(has_wan).await;
            }
            msg = recv_active_sntp_ipc(&mut state.active_child) => {
                if !state.process_ipc_event(msg, &status_tx, &mut lease_rx, &mut shutdown_rx).await {
                    break;
                }
            }
        }
    }

    if let Some((pid, _, _)) = state.active_child.take() {
        terminate_worker(pid).await;
    }
}

fn spawn_sntp_worker() -> Result<ActiveSntpWorker, ServiceError> {
    let (parent_ipc, child_ipc) = create_ipc_channel()?;
    let ntp_socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(ServiceError::Io)?;

    let worker_service = WorkerService::SntpClient {
        ipc_fd: child_ipc.into(),
        ntp_socket_fd: ntp_socket.into(),
    };
    let args = worker_service.to_args();
    let arg_strs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let child_fds = worker_service.child_fds();

    let child = ExternalWorker::spawn_process("sntp-client", &arg_strs, &child_fds)
        .map_err(ServiceError::Io)?;
    let child_pid = child.id();

    info!(
        "[sntp-client-parent] Spawned SNTP worker process PID {}",
        child_pid
    );
    Ok((child_pid, parent_ipc, Instant::now()))
}

fn is_within_post_sync_step(new_seconds: i64, current_seconds: i64) -> bool {
    new_seconds.abs_diff(current_seconds) <= MAX_POST_SYNC_STEP_SECS as u64
}

fn set_system_clock(
    seconds: i64,
    nanoseconds: i64,
    stratum: u8,
    already_synced: bool,
    status_tx: &SntpStatusSender,
) -> bool {
    if !is_valid_system_time(seconds, nanoseconds) {
        warn!(
            "[sntp-client-parent] Rejecting invalid/insane system time: seconds={}, nanoseconds={}",
            seconds, nanoseconds
        );
        return false;
    }
    if !(MIN_VALID_NTP_STRATUM..=MAX_VALID_NTP_STRATUM).contains(&stratum) {
        warn!(
            "[sntp-client-parent] Rejecting invalid NTP stratum {} from worker",
            stratum
        );
        return false;
    }
    if already_synced {
        let current_secs = chrono::Utc::now().timestamp();
        if !is_within_post_sync_step(seconds, current_secs) {
            warn!(
                "[sntp-client-parent] Rejecting excessive post-sync clock step (current={}, proposed={})",
                current_secs, seconds
            );
            return false;
        }
    }
    let timespec = TimeSpec::new(seconds as _, nanoseconds as _);
    if let Err(e) = clock_settime(ClockId::CLOCK_REALTIME, timespec) {
        error!("[sntp-client-parent] Failed to set system clock: {}", e);
        false
    } else {
        info!(
            "[sntp-client-parent] Successfully set system clock (stratum {}).",
            stratum
        );
        let _ = status_tx.send(SntpStatus {
            synchronized: true,
            last_sync_timestamp: Some(chrono::Utc::now().to_rfc3339()),
            stratum: Some(stratum),
            server: Some(DEFAULT_NTP_SERVER.to_string()),
        });
        true
    }
}

fn is_valid_system_time(seconds: i64, nanoseconds: i64) -> bool {
    (MIN_SANE_EPOCH_SECS..=MAX_SANE_EPOCH_SECS).contains(&seconds)
        && (0..NANOS_PER_SEC).contains(&nanoseconds)
}

impl Service for SntpClient {
    async fn start(&mut self) -> Result<(), ServiceError> {
        let lease_rx = self.lease_rx.clone();
        let status_tx = self.status_tx.clone();
        self.controller.start(|shutdown_rx| async move {
            run_sntp_manager_loop(lease_rx, shutdown_rx, status_tx).await;
        })
    }

    async fn stop(&mut self) -> Result<(), ServiceError> {
        self.controller.stop().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_valid_system_time_valid_bounds() {
        // Year 2024 timestamp (~1.72 billion)
        assert!(is_valid_system_time(1_720_000_000, 0));
        // Year 2033 timestamp (~2.0 billion)
        assert!(is_valid_system_time(2_011_000_000, 500_000_000));
        // Max valid boundary (Jan 1, 2100)
        assert!(is_valid_system_time(MAX_SANE_EPOCH_SECS, 999_999_999));
        // Min valid boundary (~Nov 2023)
        assert!(is_valid_system_time(MIN_SANE_EPOCH_SECS, 0));
    }

    #[test]
    fn test_is_valid_system_time_rejects_insane_timestamps() {
        // Pre-2023 or 1970 timestamp (CVE-2015-5300 time warp / TLS invalidation attack)
        assert!(!is_valid_system_time(0, 0));
        assert!(!is_valid_system_time(-100, 0));
        assert!(!is_valid_system_time(1_000_000_000, 0)); // Year 2001

        // Far future timestamp (beyond year 2100)
        assert!(!is_valid_system_time(5_000_000_000, 0));
        assert!(!is_valid_system_time(i64::MAX, 0));

        // Invalid nanoseconds (>= 1_000_000_000 or negative)
        assert!(!is_valid_system_time(1_720_000_000, 1_000_000_000));
        assert!(!is_valid_system_time(1_720_000_000, -1));
    }

    #[tokio::test]
    async fn test_resolve_host_invalid_domain_returns_err() {
        let res = resolve_host("invalid.nonexistent.domain.example.invalid").await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Failed to resolve"));
    }

    #[test]
    fn test_sntp_client_new() {
        let (_tx, lease_rx) = tokio::sync::watch::channel(crate::services::WanLease::default());
        let _client = SntpClient::new(
            lease_rx,
            crate::services::observability::null_sntp_status_sender(),
        );
    }

    #[test]
    fn test_post_sync_step_limit_and_respawn_scheduling() {
        let now = 1_750_000_000i64;
        assert!(is_within_post_sync_step(now + 3600, now));
        assert!(is_within_post_sync_step(now - MAX_POST_SYNC_STEP_SECS, now));
        assert!(!is_within_post_sync_step(
            now + MAX_POST_SYNC_STEP_SECS + 1,
            now
        ));
        assert!(!is_within_post_sync_step(
            now - MAX_POST_SYNC_STEP_SECS - 1,
            now
        ));

        let mut attempt = 0;
        let mut deadline = None;
        schedule_sntp_respawn(true, &mut attempt, &mut deadline);
        assert_eq!(attempt, 1);
        assert!(deadline.is_some());

        schedule_sntp_respawn(false, &mut attempt, &mut deadline);
        assert!(deadline.is_none());
    }

    #[tokio::test]
    async fn test_sntp_ipc_cooldowns_and_shutdown_cancellation() {
        let now = Instant::now();
        assert!(is_cooldown_elapsed(None, MIN_POST_SYNC_SET_INTERVAL, now));
        assert!(!is_cooldown_elapsed(
            Some(now - Duration::from_secs(10)),
            MIN_POST_SYNC_SET_INTERVAL,
            now
        ));
        assert!(is_cooldown_elapsed(
            Some(now - MIN_POST_SYNC_SET_INTERVAL),
            MIN_POST_SYNC_SET_INTERVAL,
            now
        ));

        // Rate-limited ResolveTimeServer returns error immediately over IPC without DNS lookup
        let (parent_ipc, child_fd) =
            create_ipc_channel::<SntpClientToParentMsg, SntpParentToClientMsg>().unwrap();
        let child_ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let (_lease_tx, mut lease_rx) =
            tokio::sync::watch::channel(crate::services::WanLease::default());
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let mut state = SntpSupervisorState {
            active_child: Some((999_999, parent_ipc, now)),
            already_synced: true,
            last_clock_set: Some(now),
            last_resolve: Some(now),
            ..SntpSupervisorState::default()
        };

        let outcome = state
            .handle_resolve_time_server(&mut shutdown_rx, &mut lease_rx)
            .await;
        assert!(matches!(outcome, SntpIpcOutcome::Continue));
        match child_ipc.recv().await.unwrap() {
            Some(SntpParentToClientMsg::TimeServerResolved { result: Err(msg) }) => {
                assert!(msg.contains("rate-limited"));
            }
            other => panic!("Expected rate-limited TimeServerResolved, got {:?}", other),
        }

        // Post-sync SetSystemTime within cooldown must not update status_tx
        let (status_tx, status_rx) = tokio::sync::watch::channel(SntpStatus::default());
        state.handle_set_system_time(chrono::Utc::now().timestamp(), 0, 2, &status_tx);
        assert!(!status_rx.borrow().synchronized);

        // Shutdown cancels in-flight resolve_time_server_cancellable promptly
        shutdown_tx.send(true).unwrap();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(100),
            resolve_time_server_cancellable(&mut shutdown_rx, &mut lease_rx),
        )
        .await;
        assert_eq!(cancelled, Ok(None));
    }
}
