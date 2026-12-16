use crate::cli::{CliFd, WorkerService};
use crate::services::{
    DHCP_CLIENT_SERVICE_NAME, DHCP_SERVER_SERVICE_NAME, DNS_FORWARDER_SERVICE_NAME,
    OBSERVABILITY_SERVICE_NAME, SNTP_CLIENT_SERVICE_NAME, dhcp_client, dhcp_server, dns_forwarder,
    observability, sntp_client,
};
use log::error;
use std::collections::HashSet;
use std::fs;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::process::exit;

const MIN_WORKER_CLOSE_FD: RawFd = 3;

fn unexpected_fds_to_close<I>(open_fds: I, keep_fds: &[RawFd]) -> Vec<RawFd>
where
    I: IntoIterator<Item = RawFd>,
{
    let keep: HashSet<RawFd> = keep_fds.iter().copied().collect();
    open_fds
        .into_iter()
        .filter(|&fd| fd >= MIN_WORKER_CLOSE_FD && !keep.contains(&fd))
        .collect()
}

/// Closes any inherited file descriptors >= 3 not explicitly owned by `service`
/// (including pre-`F_DUPFD_CLOEXEC` descriptors and any leaked FDs) before sandboxing.
fn close_unexpected_fds(service: &WorkerService) {
    let keep: Vec<RawFd> = service
        .child_fds()
        .iter()
        .map(|fd| fd.as_raw_fd())
        .collect();
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return;
    };
    let open_fds = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<RawFd>().ok());
    for fd in unexpected_fds_to_close(open_fds, &keep) {
        // SAFETY: `fd` is not in `keep` (owned by `service`) and not stdio (`0..=2`);
        // closing unexpected descriptors before sandboxing prevents FD leaks.
        let _ = unsafe { libc::close(fd) };
    }
}

fn take_fd(fd: CliFd, service: &'static str) -> Result<OwnedFd, (&'static str, std::io::Error)> {
    fd.into_owned_fd().map_err(|e| (service, e))
}

fn dispatch_worker(service: WorkerService) -> Result<(), (&'static str, std::io::Error)> {
    close_unexpected_fds(&service);
    match service {
        WorkerService::SntpClient {
            ipc_fd,
            ntp_socket_fd,
        } => sntp_client::run_sntp_client_worker(
            take_fd(ipc_fd, SNTP_CLIENT_SERVICE_NAME)?,
            take_fd(ntp_socket_fd, SNTP_CLIENT_SERVICE_NAME)?,
        )
        .map_err(|e| (SNTP_CLIENT_SERVICE_NAME, e)),
        WorkerService::DhcpClient {
            ipc_fd,
            wan_interface,
        } => dhcp_client::run_dhcp_client_worker(
            take_fd(ipc_fd, DHCP_CLIENT_SERVICE_NAME)?,
            wan_interface,
        )
        .map_err(|e| (DHCP_CLIENT_SERVICE_NAME, e)),
        WorkerService::DhcpServer {
            ipc_fd,
            wan_interface,
            lan_ip,
        } => dhcp_server::run_dhcp_server_worker(
            take_fd(ipc_fd, DHCP_SERVER_SERVICE_NAME)?,
            wan_interface,
            lan_ip,
        )
        .map_err(|e| (DHCP_SERVER_SERVICE_NAME, e)),
        WorkerService::DnsForwarder {
            ipc_fd,
            dns_socket_fd,
            dns_tcp_listener_fd,
        } => dns_forwarder::run_dns_forwarder_worker(
            take_fd(ipc_fd, DNS_FORWARDER_SERVICE_NAME)?,
            take_fd(dns_socket_fd, DNS_FORWARDER_SERVICE_NAME)?,
            take_fd(dns_tcp_listener_fd, DNS_FORWARDER_SERVICE_NAME)?,
        )
        .map_err(|e| (DNS_FORWARDER_SERVICE_NAME, e)),
        WorkerService::Observability {
            ipc_fd,
            http_listener_fd,
            lan_ip,
        } => observability::run_observability_worker(
            take_fd(ipc_fd, OBSERVABILITY_SERVICE_NAME)?,
            take_fd(http_listener_fd, OBSERVABILITY_SERVICE_NAME)?,
            lan_ip,
        )
        .map_err(|e| (OBSERVABILITY_SERVICE_NAME, e)),
    }
}

pub fn run_worker(service: WorkerService) {
    crate::logging::init_worker_logging();
    if let Err((name, e)) = dispatch_worker(service) {
        error!("[{}-worker] ERROR: {}", name, e);
        crate::logging::flush();
        exit(1);
    }
    crate::logging::flush();
    exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliFd;

    #[test]
    fn test_worker_service_properties_all_variants() {
        let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s3, _s4) = std::os::unix::net::UnixStream::pair().unwrap();
        let udp_sock1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_sock2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        // 1. SntpClient
        let sntp = WorkerService::SntpClient {
            ipc_fd: CliFd::from(s1),
            ntp_socket_fd: CliFd::from(udp_sock1),
        };
        assert_eq!(sntp.child_fds().len(), 2);
        assert_eq!(sntp.to_args().len(), 2);

        // 2. DnsForwarder
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dns = WorkerService::DnsForwarder {
            ipc_fd: CliFd::from(s3),
            dns_socket_fd: CliFd::from(udp_sock2),
            dns_tcp_listener_fd: CliFd::from(tcp_listener),
        };
        assert_eq!(dns.child_fds().len(), 3);
        assert_eq!(dns.to_args().len(), 3);

        // 3. DhcpClient
        let (s5, _s6) = std::os::unix::net::UnixStream::pair().unwrap();
        let dhcp_cli = WorkerService::DhcpClient {
            ipc_fd: CliFd::from(s5),
            wan_interface: "wan".to_string(),
        };
        assert_eq!(dhcp_cli.child_fds().len(), 1);
        assert_eq!(dhcp_cli.to_args().len(), 2);

        // 4. DhcpServer
        let (s7, _s8) = std::os::unix::net::UnixStream::pair().unwrap();
        let dhcp_srv = WorkerService::DhcpServer {
            ipc_fd: CliFd::from(s7),
            wan_interface: "lan".to_string(),
            lan_ip: "192.168.1.1/24".to_string(),
        };
        assert_eq!(dhcp_srv.child_fds().len(), 1);
        assert_eq!(dhcp_srv.to_args().len(), 3);

        // 5. Observability
        let (s9, _s10) = std::os::unix::net::UnixStream::pair().unwrap();
        let http_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let obs = WorkerService::Observability {
            ipc_fd: CliFd::from(s9),
            http_listener_fd: CliFd::from(http_listener),
            lan_ip: "192.168.1.1/24".to_string(),
        };
        assert_eq!(obs.child_fds().len(), 2);
        assert_eq!(obs.to_args().len(), 3);
    }

    #[test]
    fn test_worker_logging_initialization_never_opens_log_file() {
        crate::logging::init_worker_logging();
        let unique_msg = format!("worker-log-test-{}", rand::random::<u64>());
        log::info!("{}", unique_msg);
        let recent = crate::logging::get_recent_logs(50, None);
        assert!(
            recent.iter().any(|line| line.contains(&unique_msg)),
            "Worker logging must capture log messages in the ring buffer"
        );
    }

    #[test]
    fn test_unexpected_fds_to_close_filters_stdio_and_owned_fds() {
        let mut to_close = unexpected_fds_to_close([0, 1, 2, 3, 4, 5, 7, 9, 42], &[4, 7]);
        to_close.sort_unstable();
        assert_eq!(to_close, vec![3, 5, 9, 42]);
    }
}
