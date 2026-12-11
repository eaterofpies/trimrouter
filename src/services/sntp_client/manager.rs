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

type ActiveSntpWorker = (u32, IpcEndpoint<SntpClientToParentMsg>, Instant);

enum SntpIpcOutcome {
    Continue,
    WorkerExited,
}

async fn handle_sntp_ipc_msg(
    msg: Result<Option<SntpClientToParentMsg>, std::io::Error>,
    active_child: &mut Option<ActiveSntpWorker>,
    status_tx: &SntpStatusSender,
    already_synced: &mut bool,
) -> SntpIpcOutcome {
    match msg {
        Ok(Some(SntpClientToParentMsg::SetSystemTime {
            seconds,
            nanoseconds,
            stratum,
        })) => {
            if set_system_clock(seconds, nanoseconds, stratum, *already_synced, status_tx) {
                *already_synced = true;
            }
            SntpIpcOutcome::Continue
        }
        Ok(Some(SntpClientToParentMsg::ResolveTimeServer)) => {
            if let Some((_, ipc, _)) = active_child.as_mut() {
                let result = resolve_time_server_ip().await;
                if let Err(err_msg) = &result {
                    error!(
                        "[sntp-client-parent] Failed to resolve time server {}: {}",
                        DEFAULT_NTP_SERVER, err_msg
                    );
                }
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
        _ => {
            if let Some((pid, _, _)) = active_child.take() {
                terminate_worker(pid).await;
            }
            SntpIpcOutcome::WorkerExited
        }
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

async fn run_sntp_manager_loop(
    mut lease_rx: WanLeaseReceiver,
    mut shutdown_rx: Receiver<bool>,
    status_tx: SntpStatusSender,
) {
    let mut active_child: Option<ActiveSntpWorker> = None;
    let mut already_synced = false;
    let mut restart_attempt: u32 = 0;
    let mut respawn_deadline: Option<tokio::time::Instant> = None;

    // 1. Initial check on startup
    if lease_rx.borrow_and_update().ip.is_some() {
        match spawn_sntp_worker() {
            Ok(worker) => active_child = Some(worker),
            Err(e) => {
                error!(
                    "[sntp-client-parent] Initial SNTP worker spawn failed: {}",
                    e
                );
                schedule_sntp_respawn(true, &mut restart_attempt, &mut respawn_deadline);
            }
        }
    }

    // 2. Single unified event loop
    while !*shutdown_rx.borrow() {
        let respawn_sleep = async {
            if let Some(deadline) = respawn_deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                futures_util::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = shutdown_rx.changed() => break,

            // Branch A: Respawn crashed worker after exponential backoff while WAN is up
            _ = respawn_sleep, if respawn_deadline.is_some() => {
                respawn_deadline = None;
                if lease_rx.borrow().ip.is_some() && active_child.is_none() {
                    match spawn_sntp_worker() {
                        Ok(worker) => active_child = Some(worker),
                        Err(e) => {
                            error!("[sntp-client-parent] SNTP worker respawn failed: {}", e);
                            schedule_sntp_respawn(true, &mut restart_attempt, &mut respawn_deadline);
                        }
                    }
                }
            }

            // Branch B: React to WAN lease changes
            res = lease_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let has_wan = lease_rx.borrow_and_update().ip.is_some();
                if has_wan && active_child.is_none() {
                    info!("[sntp-client-parent] WAN lease acquired. Spawning worker.");
                    restart_attempt = 0;
                    respawn_deadline = None;
                    match spawn_sntp_worker() {
                        Ok(worker) => active_child = Some(worker),
                        Err(e) => {
                            error!("[sntp-client-parent] Failed to spawn SNTP worker: {}", e);
                            schedule_sntp_respawn(true, &mut restart_attempt, &mut respawn_deadline);
                        }
                    }
                } else if !has_wan {
                    respawn_deadline = None;
                    restart_attempt = 0;
                    if let Some((pid, _, _)) = active_child.take() {
                        info!("[sntp-client-parent] WAN lease lost. Stopping worker.");
                        terminate_worker(pid).await;
                    }
                }
            }

            // Branch C: Process IPC messages from child
            msg = async {
                match active_child.as_mut() {
                    Some((_, ipc, _)) => ipc.recv().await,
                    None => futures_util::future::pending().await,
                }
            } => {
                let uptime_ok = active_child
                    .as_ref()
                    .is_some_and(|(_, _, started)| started.elapsed().as_secs() >= WORKER_HEALTHY_RESET_SECS);
                if let SntpIpcOutcome::WorkerExited =
                    handle_sntp_ipc_msg(msg, &mut active_child, &status_tx, &mut already_synced).await
                {
                    if uptime_ok {
                        restart_attempt = 0;
                    }
                    let has_wan = lease_rx.borrow().ip.is_some();
                    schedule_sntp_respawn(has_wan, &mut restart_attempt, &mut respawn_deadline);
                }
            }
        }
    }

    if let Some((pid, _, _)) = active_child.take() {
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
}
