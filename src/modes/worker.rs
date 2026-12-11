use crate::cli::WorkerService;
use crate::services::{
    DHCP_CLIENT_SERVICE_NAME, DHCP_SERVER_SERVICE_NAME, DNS_FORWARDER_SERVICE_NAME,
    SNTP_CLIENT_SERVICE_NAME, dhcp_client, dhcp_server, dns_forwarder, sntp_client,
};
use log::error;
use std::collections::HashSet;
use std::fs;
use std::os::unix::io::{AsRawFd, RawFd};
use std::process::exit;

const MIN_WORKER_CLOSE_FD: RawFd = 3;

/// Closes any inherited file descriptors >= 3 not explicitly owned by `service`
/// (including pre-`F_DUPFD_CLOEXEC` descriptors and any leaked FDs) before sandboxing.
fn close_unexpected_fds(service: &WorkerService) {
    let keep: HashSet<RawFd> = service
        .child_fds()
        .iter()
        .map(|fd| fd.as_raw_fd())
        .collect();
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return;
    };
    let to_close: Vec<RawFd> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<RawFd>().ok())
        .filter(|&fd| fd >= MIN_WORKER_CLOSE_FD && !keep.contains(&fd))
        .collect();
    for fd in to_close {
        // SAFETY: `fd` is not in `keep` (owned by `service`) and not stdio (`0..=2`);
        // closing unexpected descriptors before sandboxing prevents FD leaks.
        let _ = unsafe { libc::close(fd) };
    }
}

async fn dispatch_worker(service: WorkerService) -> Result<(), (&'static str, std::io::Error)> {
    close_unexpected_fds(&service);
    match service {
        WorkerService::SntpClient {
            ipc_fd,
            ntp_socket_fd,
        } => sntp_client::run_sntp_client_worker(ipc_fd.into(), ntp_socket_fd.into())
            .await
            .map_err(|e| (SNTP_CLIENT_SERVICE_NAME, e)),
        WorkerService::DhcpClient {
            ipc_fd,
            wan_interface,
        } => dhcp_client::run_dhcp_client_worker(ipc_fd.into(), wan_interface)
            .await
            .map_err(|e| (DHCP_CLIENT_SERVICE_NAME, e)),
        WorkerService::DhcpServer {
            ipc_fd,
            wan_interface,
            lan_ip,
        } => dhcp_server::run_dhcp_server_worker(ipc_fd.into(), wan_interface, lan_ip)
            .await
            .map_err(|e| (DHCP_SERVER_SERVICE_NAME, e)),
        WorkerService::DnsForwarder {
            ipc_fd,
            dns_socket_fd,
            upstream_socket_fd,
            dns_tcp_listener_fd,
        } => dns_forwarder::run_dns_forwarder_worker(
            ipc_fd.into(),
            dns_socket_fd.into(),
            upstream_socket_fd.into(),
            dns_tcp_listener_fd.into(),
        )
        .await
        .map_err(|e| (DNS_FORWARDER_SERVICE_NAME, e)),
    }
}

pub async fn run_worker(service: WorkerService) {
    crate::logging::init_early_logging();
    if let Err((name, e)) = dispatch_worker(service).await {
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
            ipc_fd: CliFd(s1.into()),
            ntp_socket_fd: CliFd(udp_sock1.into()),
        };
        assert_eq!(sntp.child_fds().len(), 2);
        assert_eq!(sntp.to_args().len(), 2);

        // 2. DnsForwarder
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dns = WorkerService::DnsForwarder {
            ipc_fd: CliFd(s3.into()),
            dns_socket_fd: CliFd(udp_sock2.into()),
            upstream_socket_fd: CliFd(std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into()),
            dns_tcp_listener_fd: CliFd(tcp_listener.into()),
        };
        assert_eq!(dns.child_fds().len(), 4);
        assert_eq!(dns.to_args().len(), 4);

        // 3. DhcpClient
        let (s5, _s6) = std::os::unix::net::UnixStream::pair().unwrap();
        let dhcp_cli = WorkerService::DhcpClient {
            ipc_fd: CliFd(s5.into()),
            wan_interface: "wan".to_string(),
        };
        assert_eq!(dhcp_cli.child_fds().len(), 1);
        assert_eq!(dhcp_cli.to_args().len(), 2);

        // 4. DhcpServer
        let (s7, _s8) = std::os::unix::net::UnixStream::pair().unwrap();
        let dhcp_srv = WorkerService::DhcpServer {
            ipc_fd: CliFd(s7.into()),
            wan_interface: "lan".to_string(),
            lan_ip: "192.168.1.1/24".to_string(),
        };
        assert_eq!(dhcp_srv.child_fds().len(), 1);
        assert_eq!(dhcp_srv.to_args().len(), 3);
    }

    #[test]
    fn test_worker_early_logging_initialization() {
        crate::logging::init_early_logging();
        let unique_msg = format!("worker-early-log-test-{}", rand::random::<u64>());
        log::info!("{}", unique_msg);
        let recent = crate::logging::get_recent_logs(50, None);
        assert!(
            recent.iter().any(|line| line.contains(&unique_msg)),
            "Early logging must capture log messages in the ring buffer"
        );
    }
}
