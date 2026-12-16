use crate::services::SNTP_CLIENT_SERVICE_NAME;
use crate::services::ipc::{IpcEndpoint, SntpClientToParentMsg, SntpParentToClientMsg};
use crate::services::utils::{
    NTP_PORT, SNTP_GID, SNTP_UID, is_valid_ntp_server_ip, run_sandboxed_worker,
};
use chrono::{DateTime, TimeZone, Utc};
use log::{error, info, warn};
use sntpc::{
    Error as SntpError, NtpContext, NtpResult as SntpResult, NtpUdpSocket, StdTimestampGen,
    fraction_to_microseconds, get_time,
};
use std::io::Error as IoError;
use std::net::SocketAddr;
use std::os::unix::io::OwnedFd;
use std::time::Duration;
use tokio::net::UdpSocket;

const SYNC_INTERVAL: Duration = Duration::from_secs(1800); // 30 minutes
const RETRY_INTERVAL: Duration = Duration::from_secs(60); // 60 seconds
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(900); // 15 minutes
const NTP_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DRAIN_DATAGRAMS: usize = 64;
const DRAIN_BUF_SIZE: usize = 64;
const NANOS_PER_MICRO: u32 = 1_000;
const NTP_LEAP_ALARM: u8 = 3;
const NTP_MIN_VALID_STRATUM: u8 = 1;
const NTP_MAX_VALID_STRATUM: u8 = 15;
const MAX_NTP_ROUNDTRIP_MICROS: u64 = 5_000_000; // 5 seconds

#[derive(Debug, PartialEq, Eq)]
struct VerifiedNtpTime {
    datetime: DateTime<Utc>,
    stratum: u8,
}

#[derive(Debug, PartialEq, Eq)]
struct SyncScheduleResult {
    next_sync_delay: Duration,
    next_retry_delay: Duration,
}

#[derive(Debug, PartialEq, Eq)]
struct TimeComponents {
    seconds: i64,
    nanoseconds: i64,
}

pub struct TokioUdpSocketRef<'a> {
    socket: &'a UdpSocket,
    expected_peer: Option<SocketAddr>,
}

impl<'a> TokioUdpSocketRef<'a> {
    pub fn new(socket: &'a UdpSocket) -> Self {
        Self {
            socket,
            expected_peer: None,
        }
    }

    pub fn for_peer(socket: &'a UdpSocket, expected_peer: SocketAddr) -> Self {
        Self {
            socket,
            expected_peer: Some(expected_peer),
        }
    }
}

impl NtpUdpSocket for TokioUdpSocketRef<'_> {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize, SntpError> {
        self.socket
            .send_to(buf, addr)
            .await
            .map_err(|_| SntpError::Network)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), SntpError> {
        loop {
            let (len, src) = self
                .socket
                .recv_from(buf)
                .await
                .map_err(|_| SntpError::Network)?;
            if self.expected_peer.is_none_or(|expected| src == expected) {
                return Ok((len, src));
            }
            warn!(
                "[sntp-client-worker] Ignoring unexpected UDP datagram ({} bytes) from {}",
                len, src
            );
        }
    }
}

fn drain_pending_udp_datagrams(socket: &UdpSocket) -> usize {
    let mut drain_buf = [0u8; DRAIN_BUF_SIZE];
    let mut drained = 0;
    while drained < MAX_DRAIN_DATAGRAMS {
        match socket.try_recv_from(&mut drain_buf) {
            Ok(_) => drained += 1,
            Err(_) => break,
        }
    }
    drained
}

pub fn run_sntp_client_worker(ipc_fd: OwnedFd, ntp_socket_fd: OwnedFd) -> Result<(), IoError> {
    run_sandboxed_worker(
        SNTP_CLIENT_SERVICE_NAME,
        SNTP_UID,
        SNTP_GID,
        ipc_fd,
        |ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg>| async move {
            let ntp_socket = crate::services::utils::async_udp_socket(ntp_socket_fd)?;
            run_sntp_worker_loop(ipc, &ntp_socket).await;
            Ok(())
        },
    )
}

async fn run_sntp_worker_loop(
    ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg>,
    ntp_socket: &UdpSocket,
) {
    let mut current_retry_delay = RETRY_INTERVAL;
    // `tokio::time::interval` ticks immediately at t=0, triggering the initial startup sync
    // without duplicating `ResolveTimeServer`.
    let mut sync_timer = tokio::time::interval(SYNC_INTERVAL);

    loop {
        tokio::select! {
            _ = sync_timer.tick() => {
                if let Err(e) = ipc.send(&SntpClientToParentMsg::ResolveTimeServer).await {
                    error!("[sntp-client-worker] Failed to send ResolveTimeServer: {}", e);
                    break;
                }
            }
            ipc_msg = ipc.recv() => {
                match ipc_msg {
                    Ok(Some(SntpParentToClientMsg::TimeServerResolved { result })) => {
                        let schedule = handle_time_server_resolved(
                            result,
                            &ipc,
                            ntp_socket,
                            current_retry_delay,
                        ).await;
                        current_retry_delay = schedule.next_retry_delay;
                        sync_timer = tokio::time::interval_at(
                            tokio::time::Instant::now() + schedule.next_sync_delay,
                            SYNC_INTERVAL,
                        );
                    }
                    Ok(None) | Err(_) => {
                        info!("[sntp-client-worker] Parent IPC closed. Shutting down.");
                        break;
                    }
                }
            }
        }
    }
}

fn retry_sync_schedule(current_retry_delay: Duration) -> SyncScheduleResult {
    SyncScheduleResult {
        next_sync_delay: current_retry_delay,
        next_retry_delay: calculate_next_retry_delay(current_retry_delay),
    }
}

async fn handle_time_server_resolved(
    result: Result<std::net::Ipv4Addr, String>,
    ipc: &IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg>,
    ntp_socket: &UdpSocket,
    current_retry_delay: Duration,
) -> SyncScheduleResult {
    match result {
        Ok(ntp_server_ip) if is_valid_ntp_server_ip(ntp_server_ip) => {
            let ntp_addr = std::net::SocketAddr::new(std::net::IpAddr::V4(ntp_server_ip), NTP_PORT);
            match query_ntp_time(ntp_addr, ntp_socket).await {
                Ok(verified) => {
                    info!(
                        "[sntp-client-worker] Successfully fetched NTP time: {} (stratum {})",
                        verified.datetime, verified.stratum
                    );
                    send_time_to_parent(ipc, verified.datetime, verified.stratum).await;
                    SyncScheduleResult {
                        next_sync_delay: SYNC_INTERVAL,
                        next_retry_delay: RETRY_INTERVAL,
                    }
                }
                Err(e) => {
                    warn!(
                        "[sntp-client] Time synchronization failed: {}. Retrying in {}s...",
                        e,
                        current_retry_delay.as_secs()
                    );
                    retry_sync_schedule(current_retry_delay)
                }
            }
        }
        Ok(invalid_ip) => {
            warn!(
                "[sntp-client] Resolved unroutable NTP server IP {}. Retrying in {}s...",
                invalid_ip,
                current_retry_delay.as_secs()
            );
            retry_sync_schedule(current_retry_delay)
        }
        Err(e) => {
            warn!(
                "[sntp-client] DNS resolution failed: {}. Retrying in {}s...",
                e,
                current_retry_delay.as_secs()
            );
            retry_sync_schedule(current_retry_delay)
        }
    }
}

fn calculate_next_retry_delay(current: Duration) -> Duration {
    std::cmp::min(current.saturating_mul(2), MAX_RETRY_INTERVAL)
}

fn datetime_to_time_components(chrono_dt: DateTime<Utc>) -> Option<TimeComponents> {
    let duration = chrono_dt.signed_duration_since(DateTime::UNIX_EPOCH);
    let std_duration = duration.to_std().ok()?;
    Some(TimeComponents {
        seconds: std_duration.as_secs() as i64,
        nanoseconds: std_duration.subsec_nanos() as i64,
    })
}

async fn send_time_to_parent(
    ipc: &IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg>,
    chrono_dt: DateTime<Utc>,
    stratum: u8,
) {
    if let Some(components) = datetime_to_time_components(chrono_dt) {
        let msg = SntpClientToParentMsg::SetSystemTime {
            seconds: components.seconds,
            nanoseconds: components.nanoseconds,
            stratum,
        };
        if let Err(e) = ipc.send(&msg).await {
            error!("[sntp-client] Failed to send SetSystemTime IPC msg: {}", e);
        }
    }
}

fn validate_ntp_metadata(leap_indicator: u8, stratum: u8, roundtrip_us: u64) -> Result<(), String> {
    if leap_indicator == NTP_LEAP_ALARM {
        return Err("NTP server reports unsynchronized alarm condition (LI=3)".to_string());
    }
    if !(NTP_MIN_VALID_STRATUM..=NTP_MAX_VALID_STRATUM).contains(&stratum) {
        return Err(format!(
            "Invalid NTP stratum {} (expected {}..={})",
            stratum, NTP_MIN_VALID_STRATUM, NTP_MAX_VALID_STRATUM
        ));
    }
    if roundtrip_us > MAX_NTP_ROUNDTRIP_MICROS {
        return Err(format!(
            "Excessive NTP roundtrip delay {}us (limit {}us)",
            roundtrip_us, MAX_NTP_ROUNDTRIP_MICROS
        ));
    }
    Ok(())
}

async fn query_ntp_time(
    ntp_addr: SocketAddr,
    ntp_socket: &UdpSocket,
) -> Result<VerifiedNtpTime, String> {
    let _ = drain_pending_udp_datagrams(ntp_socket);
    let ntp_context = NtpContext::new(StdTimestampGen::default());
    let socket_wrapper = TokioUdpSocketRef::for_peer(ntp_socket, ntp_addr);

    let result: SntpResult = tokio::time::timeout(
        NTP_QUERY_TIMEOUT,
        get_time(ntp_addr, &socket_wrapper, ntp_context),
    )
    .await
    .map_err(|_| "Timeout while waiting for SNTP server reply".to_string())?
    .map_err(|e| format!("SNTP get_time failed: {:?}", e))?;

    validate_ntp_metadata(
        result.leap_indicator(),
        result.stratum(),
        result.roundtrip(),
    )?;

    let unix_secs = result.sec() as i64;
    let micros = fraction_to_microseconds(result.sec_fraction());
    let nanos = micros.saturating_mul(NANOS_PER_MICRO);

    let datetime = Utc
        .timestamp_opt(unix_secs, nanos)
        .single()
        .ok_or_else(|| format!("Invalid timestamp: secs={}, nanos={}", unix_secs, nanos))?;
    Ok(VerifiedNtpTime {
        datetime,
        stratum: result.stratum(),
    })
}

// =========================================================================
// Tests
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_tokio_udp_socket_ref_send_recv() {
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let wrapper_a = TokioUdpSocketRef::new(&sock_a);
        let wrapper_b = TokioUdpSocketRef::new(&sock_b);

        let sent = wrapper_a.send_to(b"ping", addr_b).await.unwrap();
        assert_eq!(sent, 4);

        let mut buf = [0u8; 16];
        let (recv_len, src) = wrapper_b.recv_from(&mut buf).await.unwrap();
        assert_eq!(recv_len, 4);
        assert_eq!(&buf[..recv_len], b"ping");
        assert_eq!(src, sock_a.local_addr().unwrap());
    }

    #[tokio::test]
    async fn test_tokio_udp_socket_ref_drains_and_ignores_stray_packets() {
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let rogue_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        // Pre-queue stale noise and verify drain removes it
        rogue_sock
            .send_to(b"stale-noise", client_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(drain_pending_udp_datagrams(&client_sock), 1);

        // Send stray packet from rogue peer followed by expected server reply
        rogue_sock
            .send_to(b"rogue-packet", client_addr)
            .await
            .unwrap();
        server_sock
            .send_to(b"valid-ntp", client_addr)
            .await
            .unwrap();

        let wrapper = TokioUdpSocketRef::for_peer(&client_sock, server_addr);
        let mut buf = [0u8; 32];
        let (len, src) =
            tokio::time::timeout(Duration::from_millis(200), wrapper.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(src, server_addr);
        assert_eq!(&buf[..len], b"valid-ntp");
    }

    #[tokio::test]
    async fn test_handle_time_server_resolved_error_schedules_retry() {
        let (_parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            SntpClientToParentMsg,
            SntpParentToClientMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let retry_delay = Duration::from_secs(60);

        let schedule = handle_time_server_resolved(
            Err("DNS query failed".to_string()),
            &child_ipc,
            &udp_sock,
            retry_delay,
        )
        .await;

        assert_eq!(
            schedule,
            SyncScheduleResult {
                next_sync_delay: Duration::from_secs(60),
                next_retry_delay: Duration::from_secs(120),
            }
        );
    }

    #[test]
    fn test_datetime_to_time_components_conversion() {
        let dt = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap();
        let components = datetime_to_time_components(dt);
        assert_eq!(
            components,
            Some(TimeComponents {
                seconds: 1704067200,
                nanoseconds: 0,
            })
        );

        let pre_epoch_dt = Utc.with_ymd_and_hms(1969, 12, 31, 23, 59, 59).unwrap();
        assert_eq!(datetime_to_time_components(pre_epoch_dt), None);
    }

    #[test]
    fn test_calculate_next_retry_delay_exponential() {
        assert_eq!(
            calculate_next_retry_delay(Duration::from_secs(60)),
            Duration::from_secs(120)
        );
        assert_eq!(
            calculate_next_retry_delay(Duration::from_secs(120)),
            Duration::from_secs(240)
        );
        assert_eq!(
            calculate_next_retry_delay(Duration::from_secs(240)),
            Duration::from_secs(480)
        );
        assert_eq!(
            calculate_next_retry_delay(Duration::from_secs(480)),
            Duration::from_secs(900) // Capped at MAX_RETRY_INTERVAL (15 mins = 900s)
        );
        assert_eq!(
            calculate_next_retry_delay(Duration::from_secs(900)),
            Duration::from_secs(900)
        );
    }

    #[tokio::test]
    async fn test_handle_time_server_resolved_invalid_ip() {
        let (_parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            SntpClientToParentMsg,
            SntpParentToClientMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 127.0.0.1 is rejected as invalid NTP server IP
        let res = handle_time_server_resolved(
            Ok(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            &child_ipc,
            &udp_sock,
            Duration::from_secs(60),
        )
        .await;

        assert_eq!(
            res,
            SyncScheduleResult {
                next_sync_delay: Duration::from_secs(60),
                next_retry_delay: Duration::from_secs(120),
            }
        );
    }

    #[test]
    fn test_validate_ntp_metadata_rejects_alarm_kod_high_stratum_and_excessive_rtt() {
        assert!(validate_ntp_metadata(0, 1, 50_000).is_ok());
        assert!(validate_ntp_metadata(1, 15, MAX_NTP_ROUNDTRIP_MICROS).is_ok());

        // LI=3 unsynchronized alarm
        assert!(validate_ntp_metadata(3, 1, 50_000).is_err());
        // Stratum 0 (Kiss-o'-Death) and >= 16 (unsynchronized)
        assert!(validate_ntp_metadata(0, 0, 50_000).is_err());
        assert!(validate_ntp_metadata(0, 16, 50_000).is_err());
        // Excessive roundtrip > 5s
        assert!(validate_ntp_metadata(0, 2, MAX_NTP_ROUNDTRIP_MICROS + 1).is_err());
    }
}
