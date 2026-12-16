use clap::{Parser, Subcommand};
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct CliFd(Arc<OwnedFd>);

impl CliFd {
    /// Extracts exclusive ownership of the underlying descriptor, duplicating it
    /// via `try_clone()` only if another `CliFd` clone still holds a reference.
    pub fn into_owned_fd(self) -> std::io::Result<OwnedFd> {
        Arc::try_unwrap(self.0).or_else(|arc| arc.try_clone())
    }
}

impl From<OwnedFd> for CliFd {
    fn from(fd: OwnedFd) -> Self {
        Self(Arc::new(fd))
    }
}

impl From<std::net::UdpSocket> for CliFd {
    fn from(sock: std::net::UdpSocket) -> Self {
        Self(Arc::new(sock.into()))
    }
}

impl From<std::net::TcpListener> for CliFd {
    fn from(listener: std::net::TcpListener) -> Self {
        Self(Arc::new(listener.into()))
    }
}

impl From<std::os::unix::net::UnixStream> for CliFd {
    fn from(stream: std::os::unix::net::UnixStream) -> Self {
        Self(Arc::new(stream.into()))
    }
}

impl AsRawFd for CliFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for CliFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

const MIN_INHERITED_FD: RawFd = 3;

fn parse_cli_fd(s: &str) -> Result<CliFd, String> {
    let fd_num = s.parse::<RawFd>().map_err(|e| e.to_string())?;
    if fd_num < MIN_INHERITED_FD {
        return Err(format!(
            "invalid inherited file descriptor {}: must be >= {}",
            fd_num, MIN_INHERITED_FD
        ));
    }
    // Duplicate to a fresh CLOEXEC descriptor so ownership is strictly unique and
    // closed/invalid FD numbers are rejected with EBADF instead of causing UB.
    // SAFETY: `fd_num >= 3`; `F_DUPFD_CLOEXEC` validates liveness and returns a brand-new FD.
    let dup_fd = unsafe { libc::fcntl(fd_num, libc::F_DUPFD_CLOEXEC, MIN_INHERITED_FD) };
    if dup_fd < 0 {
        return Err(format!(
            "invalid or closed file descriptor {}: {}",
            fd_num,
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `dup_fd` is a newly created, open, exclusively owned descriptor (>= 3).
    Ok(CliFd::from(unsafe { OwnedFd::from_raw_fd(dup_fd) }))
}

#[derive(Parser, Debug)]
#[command(name = "trimrouter-multicall", multicall = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(
        name = "init",
        ignore_errors = true,
        disable_help_flag = true,
        disable_version_flag = true
    )]
    Init {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        _args: Vec<String>,
    },
    #[command(
        name = "modprobe",
        ignore_errors = true,
        disable_help_flag = true,
        disable_version_flag = true
    )]
    Modprobe {
        #[arg(short = 'q')]
        quiet: bool,

        #[arg(short = 's')]
        syslog: bool,

        #[arg(short = 'b')]
        use_blacklist: bool,

        module_name: String,

        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },
    Worker {
        #[command(subcommand)]
        service: WorkerService,
    },
    #[command(name = "trimrouter", alias = "exe")]
    Trimrouter {
        #[command(subcommand)]
        sub: Option<TrimrouterSubcommands>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TrimrouterSubcommands {
    #[command(
        name = "modprobe",
        ignore_errors = true,
        disable_help_flag = true,
        disable_version_flag = true
    )]
    Modprobe {
        #[arg(short = 'q')]
        quiet: bool,

        #[arg(short = 's')]
        syslog: bool,

        #[arg(short = 'b')]
        use_blacklist: bool,

        module_name: String,

        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },
    Worker {
        #[command(subcommand)]
        service: WorkerService,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum WorkerService {
    #[command(name = "sntp-client")]
    SntpClient {
        #[arg(value_parser = parse_cli_fd)]
        ipc_fd: CliFd,
        #[arg(value_parser = parse_cli_fd)]
        ntp_socket_fd: CliFd,
    },
    #[command(name = "dhcp-client")]
    DhcpClient {
        #[arg(value_parser = parse_cli_fd)]
        ipc_fd: CliFd,
        wan_interface: String,
    },
    #[command(name = "dhcp-server")]
    DhcpServer {
        #[arg(value_parser = parse_cli_fd)]
        ipc_fd: CliFd,
        wan_interface: String,
        lan_ip: String,
    },
    #[command(name = "dns-forwarder")]
    DnsForwarder {
        #[arg(value_parser = parse_cli_fd)]
        ipc_fd: CliFd,
        #[arg(value_parser = parse_cli_fd)]
        dns_socket_fd: CliFd,
        #[arg(value_parser = parse_cli_fd)]
        dns_tcp_listener_fd: CliFd,
    },
    #[command(name = "observability")]
    Observability {
        #[arg(value_parser = parse_cli_fd)]
        ipc_fd: CliFd,
        #[arg(value_parser = parse_cli_fd)]
        http_listener_fd: CliFd,
        lan_ip: String,
    },
}

impl WorkerService {
    pub fn to_args(&self) -> Vec<String> {
        match self {
            Self::SntpClient {
                ipc_fd,
                ntp_socket_fd,
            } => {
                vec![
                    ipc_fd.as_raw_fd().to_string(),
                    ntp_socket_fd.as_raw_fd().to_string(),
                ]
            }
            Self::DhcpClient {
                ipc_fd,
                wan_interface,
            } => {
                vec![ipc_fd.as_raw_fd().to_string(), wan_interface.clone()]
            }
            Self::DhcpServer {
                ipc_fd,
                wan_interface,
                lan_ip,
            } => {
                vec![
                    ipc_fd.as_raw_fd().to_string(),
                    wan_interface.clone(),
                    lan_ip.clone(),
                ]
            }
            Self::DnsForwarder {
                ipc_fd,
                dns_socket_fd,
                dns_tcp_listener_fd,
            } => {
                vec![
                    ipc_fd.as_raw_fd().to_string(),
                    dns_socket_fd.as_raw_fd().to_string(),
                    dns_tcp_listener_fd.as_raw_fd().to_string(),
                ]
            }
            Self::Observability {
                ipc_fd,
                http_listener_fd,
                lan_ip,
            } => {
                vec![
                    ipc_fd.as_raw_fd().to_string(),
                    http_listener_fd.as_raw_fd().to_string(),
                    lan_ip.clone(),
                ]
            }
        }
    }

    pub fn child_fds(&self) -> Vec<BorrowedFd<'_>> {
        match self {
            Self::SntpClient {
                ipc_fd,
                ntp_socket_fd,
            } => vec![ipc_fd.as_fd(), ntp_socket_fd.as_fd()],
            Self::DhcpClient { ipc_fd, .. } => vec![ipc_fd.as_fd()],
            Self::DhcpServer { ipc_fd, .. } => vec![ipc_fd.as_fd()],
            Self::DnsForwarder {
                ipc_fd,
                dns_socket_fd,
                dns_tcp_listener_fd,
            } => vec![
                ipc_fd.as_fd(),
                dns_socket_fd.as_fd(),
                dns_tcp_listener_fd.as_fd(),
            ],
            Self::Observability {
                ipc_fd,
                http_listener_fd,
                ..
            } => vec![ipc_fd.as_fd(), http_listener_fd.as_fd()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::IntoRawFd;

    #[test]
    fn test_worker_multicall_parsing() {
        let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd1 = s1.into_raw_fd();

        let args1 = vec![
            "trimrouter".to_string(),
            "worker".to_string(),
            "dhcp-client".to_string(),
            fd1.to_string(),
            "eth0".to_string(),
        ];
        assert!(Cli::try_parse_from(&args1).is_ok());

        let (s3, _s4) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd3 = s3.into_raw_fd();

        let args2 = vec![
            "/bin/trimrouter".to_string(),
            "worker".to_string(),
            "dhcp-client".to_string(),
            fd3.to_string(),
            "eth0".to_string(),
        ];
        assert!(Cli::try_parse_from(&args2).is_ok());

        let args3 = vec!["modprobe".to_string(), "net-pf-10".to_string()];
        assert!(Cli::try_parse_from(&args3).is_ok());
    }

    #[test]
    fn test_init_multicall_parsing() {
        let init_args1 = vec!["init".to_string()];
        let cli_init1 = Cli::try_parse_from(&init_args1).expect("Failed to parse init");
        assert!(matches!(cli_init1.command, Some(Commands::Init { .. })));

        let init_args2 = vec!["/init".to_string(), "--flag".to_string()];
        let cli_init2 = Cli::try_parse_from(&init_args2).expect("Failed to parse /init with flags");
        assert!(matches!(cli_init2.command, Some(Commands::Init { .. })));
    }

    #[test]
    fn test_proc_self_exe_worker_parsing() {
        let (s5, _s6) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s5b, _s6b) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd5 = s5.into_raw_fd();
        let fd5b = s5b.into_raw_fd();
        let exe_worker_args = vec![
            "/proc/self/exe".to_string(),
            "worker".to_string(),
            "sntp-client".to_string(),
            fd5.to_string(),
            fd5b.to_string(),
        ];
        assert!(Cli::try_parse_from(&exe_worker_args).is_ok());

        let (s7, s8) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s9, _s10) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd7 = s7.into_raw_fd();
        let fd8 = s8.into_raw_fd();
        let fd9 = s9.into_raw_fd();
        let exe_short_args = vec![
            "exe".to_string(),
            "worker".to_string(),
            "dns-forwarder".to_string(),
            fd7.to_string(),
            fd8.to_string(),
            fd9.to_string(),
        ];
        assert!(Cli::try_parse_from(&exe_short_args).is_ok());
    }

    #[test]
    fn test_worker_service_arg_strings_and_child_fds() {
        let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s3, _s4) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s5, _s6) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s7, _s8) = std::os::unix::net::UnixStream::pair().unwrap();

        let fd1 = CliFd::from(s1);
        let fd2 = CliFd::from(s3);
        let fd3 = CliFd::from(s5);
        let fd4 = CliFd::from(s7);

        let raw1 = fd1.as_raw_fd().to_string();
        let raw2 = fd2.as_raw_fd().to_string();
        let raw3 = fd3.as_raw_fd().to_string();
        let raw4 = fd4.as_raw_fd().to_string();

        // SntpClient
        let (sntp_sock, _sntp_sock_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let sntp_fd = CliFd::from(sntp_sock);
        let sntp_raw = sntp_fd.as_raw_fd().to_string();
        let sntp = WorkerService::SntpClient {
            ipc_fd: fd1,
            ntp_socket_fd: sntp_fd,
        };
        assert_eq!(sntp.to_args(), vec![raw1, sntp_raw]);
        assert_eq!(sntp.child_fds().len(), 2);

        // DhcpClient
        let (dc1, _dc2) = std::os::unix::net::UnixStream::pair().unwrap();
        let dc_raw1 = dc1.as_raw_fd().to_string();
        let dhcp_cli = WorkerService::DhcpClient {
            ipc_fd: CliFd::from(dc1),
            wan_interface: "wan0".to_string(),
        };
        assert_eq!(dhcp_cli.to_args(), vec![dc_raw1, "wan0".to_string()]);
        assert_eq!(dhcp_cli.child_fds().len(), 1);

        // DhcpServer
        let (ds1, _ds2) = std::os::unix::net::UnixStream::pair().unwrap();
        let ds_raw1 = ds1.as_raw_fd().to_string();
        let dhcp_srv = WorkerService::DhcpServer {
            ipc_fd: CliFd::from(ds1),
            wan_interface: "lan0".to_string(),
            lan_ip: "192.168.1.1/24".to_string(),
        };
        assert_eq!(
            dhcp_srv.to_args(),
            vec![ds_raw1, "lan0".to_string(), "192.168.1.1/24".to_string()]
        );
        assert_eq!(dhcp_srv.child_fds().len(), 1);

        // DnsForwarder
        let dns = WorkerService::DnsForwarder {
            ipc_fd: CliFd::from(std::os::unix::net::UnixStream::pair().unwrap().0),
            dns_socket_fd: fd2,
            dns_tcp_listener_fd: fd4,
        };
        assert_eq!(dns.child_fds().len(), 3);
        assert_eq!(dns.to_args()[1], raw2);
        assert_eq!(dns.to_args()[2], raw4);

        // Observability
        let obs = WorkerService::Observability {
            ipc_fd: CliFd::from(std::os::unix::net::UnixStream::pair().unwrap().0),
            http_listener_fd: fd3,
            lan_ip: "192.168.1.1/24".to_string(),
        };
        assert_eq!(obs.child_fds().len(), 2);
        assert_eq!(obs.to_args()[1], raw3);
        assert_eq!(obs.to_args()[2], "192.168.1.1/24");
    }

    #[test]
    fn test_parse_cli_fd_invalid() {
        assert!(parse_cli_fd("not-a-number").is_err());
        assert!(parse_cli_fd("-1").is_err());
        assert!(parse_cli_fd("-42").is_err());
        assert!(parse_cli_fd("0").is_err());
        assert!(parse_cli_fd("1").is_err());
        assert!(parse_cli_fd("2").is_err());
        assert!(parse_cli_fd("999999").is_err());
    }

    #[test]
    fn test_cli_fd_conversions_and_clone() {
        let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let owned_fd: OwnedFd = s1.into();
        let orig_raw = owned_fd.as_raw_fd();
        let cli_fd: CliFd = owned_fd.into();

        // Infallible Arc-backed clone shares the descriptor without panicking
        let cloned = cli_fd.clone();
        assert_eq!(cli_fd.as_raw_fd(), cloned.as_raw_fd());
        assert!(cli_fd.as_fd().as_raw_fd() >= 0);

        // Extracting while shared duplicates the descriptor cleanly
        let duplicated_owned = cli_fd.into_owned_fd().expect("into_owned_fd shared");
        assert_ne!(duplicated_owned.as_raw_fd(), cloned.as_raw_fd());

        // Extracting the last reference unwraps the original OwnedFd directly
        let unwrapped_owned = cloned.into_owned_fd().expect("into_owned_fd unique");
        assert_eq!(unwrapped_owned.as_raw_fd(), orig_raw);

        // From UdpSocket
        let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let cli_udp: CliFd = udp_sock.into();
        assert!(cli_udp.as_raw_fd() >= 0);
    }

    #[test]
    fn test_modprobe_cli_parsing_flags_and_params() {
        let args = vec![
            "modprobe".to_string(),
            "-q".to_string(),
            "-s".to_string(),
            "-b".to_string(),
            "e1000".to_string(),
            "param1=val1".to_string(),
            "param2=val2".to_string(),
        ];
        let cli = Cli::try_parse_from(&args).expect("parse modprobe");
        if let Some(Commands::Modprobe {
            quiet,
            syslog,
            use_blacklist,
            module_name,
            params,
        }) = cli.command
        {
            assert!(quiet);
            assert!(syslog);
            assert!(use_blacklist);
            assert_eq!(module_name, "e1000");
            assert_eq!(params, vec!["param1=val1", "param2=val2"]);
        } else {
            panic!("Expected Modprobe command variant");
        }
    }

    #[test]
    fn test_trimrouter_subcommands_modprobe() {
        let args = vec![
            "trimrouter".to_string(),
            "modprobe".to_string(),
            "-q".to_string(),
            "crc32c".to_string(),
        ];
        let cli = Cli::try_parse_from(&args).expect("parse trimrouter modprobe");
        if let Some(Commands::Trimrouter { sub }) = cli.command {
            if let Some(TrimrouterSubcommands::Modprobe {
                quiet, module_name, ..
            }) = sub
            {
                assert!(quiet);
                assert_eq!(module_name, "crc32c");
            } else {
                panic!("Expected TrimrouterSubcommands::Modprobe");
            }
        } else {
            panic!("Expected Commands::Trimrouter");
        }
    }
}
