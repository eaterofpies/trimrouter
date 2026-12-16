use super::ipc::{IpcEndpoint, create_ipc_channel};
use crate::error::RouterError;
use dhcproto::v4::Message;
use dhcproto::{Decodable, Decoder};
use futures_util::TryStreamExt;
use libc::{SO_ATTACH_FILTER, SOL_SOCKET, sock_filter, sock_fprog, socklen_t};
use log::{debug, info, warn};
use nix::fcntl::{FcntlArg, OFlag, fcntl, open};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Gid, Uid, chdir, chroot, fchdir, setgroups, setresgid, setresuid};
use pktbaffle::{LinkType, Program, Target, compile};
use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Flags, Ipv4Packet};
use pnet::packet::udp::UdpPacket;
use pnet::util::MacAddr;
use rtnetlink::packet_route::link::LinkAttribute;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::BTreeMap;
use std::convert::TryInto;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::time::Duration;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};
use tokio::runtime::Builder;

pub const CHROOT_JAIL_PATH: &str = "/run/empty";
pub const NOBODY_UID: u32 = 65534;
pub const NOBODY_GID: u32 = 65534;
pub const SELF_EXE_PATH: &str = "/proc/self/exe";
pub const ROUTER_BINARY_PATH: &str = "/bin/trimrouter";

// Unique isolated service UID/GID configurations
pub const SNTP_UID: u32 = 10001;
pub const SNTP_GID: u32 = 10001;
pub const DHCP_CLIENT_UID: u32 = 10002;
pub const DHCP_CLIENT_GID: u32 = 10002;
pub const DHCP_SERVER_UID: u32 = 10003;
pub const DHCP_SERVER_GID: u32 = 10003;
pub const DNS_FORWARDER_UID: u32 = 10004;
pub const DNS_FORWARDER_GID: u32 = 10004;
pub const OBSERVABILITY_UID: u32 = 10005;
pub const OBSERVABILITY_GID: u32 = 10005;

// Standard network protocol ports
pub const DNS_PORT: u16 = 53;
pub const NTP_PORT: u16 = 123;

// Local LAN domain, mDNS, and gateway host constants
pub const LOCAL_DOMAIN: &str = "lan";
pub const MDNS_DOMAIN: &str = "local";
pub const ROUTER_HOSTNAME: &str = "router";

pub fn is_valid_routable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let first_octet = ip.octets()[0];
    first_octet != 0
        && first_octet < 240
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_documentation()
}

pub fn is_valid_upstream_resolver(ip: Ipv4Addr) -> bool {
    is_valid_routable_unicast_ipv4(ip)
}

pub fn sanitize_hostname(raw: &str) -> Option<String> {
    let label = raw.split('.').next()?.trim();
    if label.is_empty() || label.len() > 63 {
        return None;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return None;
    }
    if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    Some(label.to_ascii_lowercase())
}

// =========================================================================
// Shared WAN Lease Info
// =========================================================================
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WanLease {
    pub ip: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
}

pub type WanLeaseSender = tokio::sync::watch::Sender<WanLease>;
pub type WanLeaseReceiver = tokio::sync::watch::Receiver<WanLease>;

pub struct CleanOption<'a, T>(pub &'a Option<T>);

impl<'a, T: std::fmt::Display> std::fmt::Debug for CleanOption<'a, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl<'a, T: std::fmt::Display> std::fmt::Display for CleanOption<'a, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(val) => write!(f, "\"{}\"", val),
            None => write!(f, "None"),
        }
    }
}

impl std::fmt::Debug for WanLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WanLease")
            .field("ip", &CleanOption(&self.ip))
            .field("mask", &CleanOption(&self.mask))
            .field("gateway", &CleanOption(&self.gateway))
            .field("dns_servers", &self.dns_servers)
            .finish()
    }
}

pub fn mask_to_prefix_len(mask: Ipv4Addr) -> Result<u8, RouterError> {
    let mask_u32 = u32::from(mask);
    let leading_ones = mask_u32.leading_ones();
    let trailing_zeros = mask_u32.trailing_zeros();

    if leading_ones + trailing_zeros != 32 {
        return Err(RouterError::Generic(format!(
            "Invalid non-contiguous subnet mask: {}",
            mask
        )));
    }
    Ok(leading_ones as u8)
}

pub fn prefix_len_to_mask(prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 || prefix_len > 32 {
        Ipv4Addr::UNSPECIFIED
    } else {
        let mask_u32 = u32::MAX << (32 - prefix_len);
        Ipv4Addr::from(mask_u32)
    }
}

// =========================================================================
// Helper Functions for Raw Sockets
// =========================================================================
pub fn mac_from_slice(slice: &[u8]) -> Result<MacAddr, RouterError> {
    if slice.len() == 6 {
        Ok(MacAddr(
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5],
        ))
    } else {
        Err(RouterError::Generic(format!(
            "Invalid MAC address length: expected 6, found {}",
            slice.len()
        )))
    }
}

fn find_mac_address_attribute(attributes: Vec<LinkAttribute>) -> Option<MacAddr> {
    attributes.into_iter().find_map(|attr| match attr {
        LinkAttribute::Address(mac_vec) => mac_from_slice(&mac_vec).ok(),
        _ => None,
    })
}

pub async fn get_interface_mac(ifname: &str) -> Result<MacAddr, String> {
    let handle = crate::network::shared_rtnetlink_handle()
        .await
        .map_err(|e| format!("Failed to open netlink connection: {}", e))?;

    let mut links = handle.link().get().match_name(ifname.to_string()).execute();
    let link = match links.try_next().await {
        Ok(Some(l)) => l,
        Ok(None) => return Err(format!("Interface {} not found", ifname)),
        Err(e) => return Err(format!("Netlink request failed: {}", e)),
    };

    find_mac_address_attribute(link.attributes).ok_or_else(|| {
        format!(
            "No hardware address attribute found for interface {}",
            ifname
        )
    })
}

pub fn read_interface_mac_sync(ifname: &str) -> Result<MacAddr, std::io::Error> {
    if ifname.is_empty() || ifname.contains('/') || ifname.contains("..") || ifname.contains('\0') {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("Invalid interface name: {}", ifname),
        ));
    }
    let path = format!("/sys/class/net/{}/address", ifname);
    let mac_str = fs::read_to_string(&path)?;
    mac_str.trim().parse::<MacAddr>().map_err(|e| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            format!("Invalid MAC address in {}: {}", path, e),
        )
    })
}

pub fn compile_dhcp_bpf_filter(target_port: u16) -> Result<Program, std::io::Error> {
    let filter_expr = format!("ip and udp dst port {}", target_port);
    compile(&filter_expr, LinkType::Ethernet, Target::Classic)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))
}

pub fn attach_dhcp_bpf_filter(fd: RawFd, target_port: u16) -> Result<(), std::io::Error> {
    let prog = compile_dhcp_bpf_filter(target_port)?;
    let mut filters: Vec<sock_filter> = prog
        .instructions()
        .iter()
        .map(|insn| sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    let len = u16::try_from(filters.len()).map_err(|_| {
        std::io::Error::new(ErrorKind::InvalidInput, "BPF filter exceeds u16 length")
    })?;
    let mut sock_prog = sock_fprog {
        len,
        filter: filters.as_mut_ptr(),
    };
    // SAFETY: `sock_prog` points to the live `filters` buffer of length `len` for the
    // duration of `setsockopt(SO_ATTACH_FILTER)`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            &mut sock_prog as *mut _ as *mut libc::c_void,
            std::mem::size_of::<sock_fprog>() as socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn open_raw_socket(ifname: &str, target_port: u16) -> Result<RawPacketSocket, String> {
    // Open with protocol 0 so the kernel delivers zero packets until the BPF filter is
    // attached and the socket is bound to the target interface and ETH_P_IP.
    let socket = Socket::new(
        Domain::from(libc::AF_PACKET),
        Type::RAW,
        Some(Protocol::from(0)),
    )
    .map_err(|e| format!("socket(AF_PACKET) failed: {}", e))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking mode: {}", e))?;

    attach_dhcp_bpf_filter(socket.as_raw_fd(), target_port)
        .map_err(|e| format!("SO_ATTACH_FILTER failed: {}", e))?;

    let c_ifname =
        std::ffi::CString::new(ifname).map_err(|e| format!("Invalid interface name: {}", e))?;
    // SAFETY: `c_ifname` is a valid NUL-terminated C string.
    let if_index = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) };
    if if_index == 0 {
        return Err(format!("Interface not found: {}", ifname));
    }

    // SAFETY: `libc::sockaddr_ll` is a plain-old-data C struct valid when zero-initialized.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    addr.sll_ifindex = if_index as i32;

    let mut storage = socket2::SockAddrStorage::zeroed();
    // SAFETY: `sockaddr_ll` fits within `SockAddrStorage` (verified by `size_of` at bind)
    // and both pointers are valid, non-overlapping stack allocations.
    let sockaddr = unsafe {
        let storage_ptr = &mut storage as *mut socket2::SockAddrStorage as *mut u8;
        std::ptr::copy_nonoverlapping(
            &addr as *const libc::sockaddr_ll as *const u8,
            storage_ptr,
            std::mem::size_of::<libc::sockaddr_ll>(),
        );
        SockAddr::new(
            storage,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };

    socket
        .bind(&sockaddr)
        .map_err(|e| format!("bind(AF_PACKET) failed: {}", e))?;

    RawPacketSocket::from_socket(socket)
        .map_err(|e| format!("AsyncFd::register(AF_PACKET) failed: {}", e))
}

const IPV4_VERSION: u8 = 4;
const IPV4_MIN_IHL_WORDS: u8 = 5;

pub fn parse_dhcp_payload(buf: &[u8], expected_port: u16) -> Option<Message> {
    let eth_pkt = EthernetPacket::new(buf)?;
    if eth_pkt.get_ethertype() != EtherTypes::Ipv4 {
        return None;
    }
    let ip_bytes = eth_pkt.payload();
    let ip_pkt = Ipv4Packet::new(ip_bytes)?;
    if ip_pkt.get_version() != IPV4_VERSION || ip_pkt.get_header_length() < IPV4_MIN_IHL_WORDS {
        return None;
    }
    if (ip_pkt.get_flags() & Ipv4Flags::MoreFragments) != 0 || ip_pkt.get_fragment_offset() != 0 {
        return None;
    }
    if ip_pkt.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
        return None;
    }
    let ip_header_len = usize::from(ip_pkt.get_header_length()) * 4;
    let ip_total_len = usize::from(ip_pkt.get_total_length());
    if ip_total_len < ip_header_len || ip_total_len > ip_bytes.len() {
        return None;
    }
    let udp_bytes = &ip_bytes[ip_header_len..ip_total_len];
    let udp_pkt = UdpPacket::new(udp_bytes)?;
    if udp_pkt.get_destination() != expected_port {
        return None;
    }
    let udp_header_len = UdpPacket::minimum_packet_size();
    let udp_len = usize::from(udp_pkt.get_length());
    if udp_len < udp_header_len || udp_len > udp_bytes.len() {
        return None;
    }
    let dhcp_bytes = &udp_bytes[udp_header_len..udp_len];
    Message::decode(&mut Decoder::new(dhcp_bytes)).ok()
}

const MAX_RAW_SEND_ENOBUFS_RETRIES: u32 = 3;
const RAW_ENOBUFS_BACKOFF: Duration = Duration::from_millis(5);

fn retry_on_eintr<F>(mut op: F) -> std::io::Result<usize>
where
    F: FnMut() -> std::io::Result<usize>,
{
    loop {
        match op() {
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn is_enobufs(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENOBUFS)
}

pub fn try_read_raw(
    guard: &mut AsyncFdReadyGuard<'_, Socket>,
    buf: &mut [u8],
) -> Result<Option<usize>, std::io::Error> {
    match guard.try_io(|inner| retry_on_eintr(|| inner.get_ref().read(buf))) {
        Ok(res) => res.map(Some),
        Err(_would_block) => Ok(None),
    }
}

pub fn try_write_raw(
    guard: &mut AsyncFdReadyGuard<'_, Socket>,
    frame: &[u8],
) -> Result<Option<usize>, std::io::Error> {
    match guard.try_io(|inner| retry_on_eintr(|| inner.get_ref().write(frame))) {
        Ok(res) => res.map(Some),
        Err(_would_block) => Ok(None),
    }
}

/// A generic asynchronous wrapper around an AF_PACKET raw socket for sending
/// and receiving raw Ethernet frames on a specific network interface.
pub struct RawPacketSocket {
    socket: AsyncFd<Socket>,
}

impl RawPacketSocket {
    pub fn from_socket(std_sock: Socket) -> Result<Self, std::io::Error> {
        std_sock.set_nonblocking(true)?;
        // SAFETY: `Socket` owns a valid, open, non-blocking file descriptor for its
        // entire lifetime and never replaces or closes it until dropped.
        let socket = unsafe { AsyncFd::register(std_sock) }?;
        Ok(Self { socket })
    }

    pub async fn send(&self, frame: &[u8]) {
        let mut enobufs_retries = 0;
        loop {
            let Ok(mut guard) = self.socket.writable().await else {
                break;
            };

            match try_write_raw(&mut guard, frame) {
                Ok(None) => continue,
                Ok(Some(_)) => break,
                Err(err) if is_enobufs(&err) && enobufs_retries < MAX_RAW_SEND_ENOBUFS_RETRIES => {
                    enobufs_retries += 1;
                    tokio::time::sleep(RAW_ENOBUFS_BACKOFF).await;
                }
                Err(err) => {
                    debug!("[raw-socket] Dropping outgoing frame: {}", err);
                    break;
                }
            }
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
        loop {
            let mut guard = self.socket.readable().await?;
            match try_read_raw(&mut guard, buf) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => continue,
                Err(err) if is_enobufs(&err) => {
                    debug!("[raw-socket] Transient ENOBUFS on receive; backing off briefly");
                    tokio::time::sleep(RAW_ENOBUFS_BACKOFF).await;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

const RAW_RECV_ERROR_INITIAL_BACKOFF: Duration = Duration::from_millis(50);
const RAW_RECV_ERROR_MAX_BACKOFF: Duration = Duration::from_millis(500);
const RAW_RECV_ERROR_MAX_SHIFT: u32 = 4;

/// Tracks bounded exponential backoff after persistent `RawPacketSocket::recv()` errors
/// (e.g. `ENETDOWN` / `ENODEV`) so parent `tokio::select!` loops avoid CPU spinning while
/// keeping IPC and shutdown handling responsive.
#[derive(Debug, Default)]
pub struct RawSocketErrorBackoff {
    consecutive_errors: u32,
    backoff_until: Option<tokio::time::Instant>,
}

impl RawSocketErrorBackoff {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_paused(&self) -> bool {
        self.backoff_until.is_some()
    }

    pub fn deadline(&self) -> Option<tokio::time::Instant> {
        self.backoff_until
    }

    pub fn record_success(&mut self) {
        self.consecutive_errors = 0;
        self.backoff_until = None;
    }

    pub fn record_error(&mut self) -> Duration {
        let delay = self.next_delay();
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        self.backoff_until = Some(tokio::time::Instant::now() + delay);
        delay
    }

    pub fn clear_deadline(&mut self) {
        self.backoff_until = None;
    }

    fn next_delay(&self) -> Duration {
        let shift = self.consecutive_errors.min(RAW_RECV_ERROR_MAX_SHIFT);
        let multiplier = 1u32 << shift;
        RAW_RECV_ERROR_INITIAL_BACKOFF
            .saturating_mul(multiplier)
            .min(RAW_RECV_ERROR_MAX_BACKOFF)
    }
}

pub fn get_timestamp_prefix() -> String {
    let now = chrono::Utc::now();
    now.format("[%Y-%m-%dT%H:%M:%S%.3fZ] ").to_string()
}

pub fn is_valid_ntp_server_ip(ip: Ipv4Addr) -> bool {
    is_valid_routable_unicast_ipv4(ip)
}

const SECCOMP_MMAP_PROT_ARG_IDX: u8 = 2;
const SECCOMP_MPROTECT_PROT_ARG_IDX: u8 = 2;
const SECCOMP_PRCTL_OPTION_ARG_IDX: u8 = 0;

const ALLOWED_PRCTL_OPTIONS: &[libc::c_int] = &[
    libc::PR_GET_NAME,
    libc::PR_SET_NAME,
    libc::PR_GET_DUMPABLE,
    libc::PR_GET_TIMERSLACK,
    libc::PR_GET_NO_NEW_PRIVS,
    libc::PR_GET_SECCOMP,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompProfile {
    /// Minimal syscall set for UDP/IPC-only workers (SNTP, DHCP client/server).
    Base,
    /// Extends `Base` with TCP listener syscalls (`accept`, `accept4`, `getpeername`).
    TcpServer,
}

const BASE_ALLOWED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_close,
    libc::SYS_fstat,
    libc::SYS_lseek,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_fcntl,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_getsockname,
    #[cfg(not(target_arch = "aarch64"))]
    libc::SYS_epoll_create,
    libc::SYS_epoll_ctl,
    #[cfg(not(target_arch = "aarch64"))]
    libc::SYS_epoll_wait,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_futex,
    libc::SYS_munmap,
    libc::SYS_brk,
    libc::SYS_sched_yield,
    libc::SYS_madvise,
    libc::SYS_gettid,
    libc::SYS_set_robust_list,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_arch_prctl,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_sched_getaffinity,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_clock_nanosleep,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_getpid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getrandom,
    libc::SYS_uname,
];

const TCP_SERVER_EXTRA_SYSCALLS: &[libc::c_long] = &[
    #[cfg(not(target_arch = "aarch64"))]
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_getpeername,
];

fn build_no_exec_prot_rule(arg_idx: u8) -> Result<SeccompRule, std::io::Error> {
    let cond = SeccompCondition::new(
        arg_idx,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
        0,
    )
    .map_err(std::io::Error::other)?;
    SeccompRule::new(vec![cond]).map_err(std::io::Error::other)
}

fn build_allowed_prctl_rules() -> Result<Vec<SeccompRule>, std::io::Error> {
    ALLOWED_PRCTL_OPTIONS
        .iter()
        .map(|&opt| {
            let cond = SeccompCondition::new(
                SECCOMP_PRCTL_OPTION_ARG_IDX,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                opt as u64,
            )
            .map_err(std::io::Error::other)?;
            SeccompRule::new(vec![cond]).map_err(std::io::Error::other)
        })
        .collect()
}

#[allow(clippy::useless_conversion)]
pub fn build_seccomp_program_for(profile: SeccompProfile) -> Result<BpfProgram, std::io::Error> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall in BASE_ALLOWED_SYSCALLS {
        rules.insert(i64::from(syscall), vec![]);
    }
    if profile == SeccompProfile::TcpServer {
        for &syscall in TCP_SERVER_EXTRA_SYSCALLS {
            rules.insert(i64::from(syscall), vec![]);
        }
    }

    // Disallow executable mappings (W^X / no-exec) on mmap and mprotect
    rules.insert(
        i64::from(libc::SYS_mmap),
        vec![build_no_exec_prot_rule(SECCOMP_MMAP_PROT_ARG_IDX)?],
    );
    rules.insert(
        i64::from(libc::SYS_mprotect),
        vec![build_no_exec_prot_rule(SECCOMP_MPROTECT_PROT_ARG_IDX)?],
    );
    // Restrict prctl to read-only metadata and thread naming
    rules.insert(i64::from(libc::SYS_prctl), build_allowed_prctl_rules()?);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess, // Immediately terminate on any sandbox violation (SIGSYS)
        SeccompAction::Allow,       // Match allows syscall
        std::env::consts::ARCH
            .try_into()
            .map_err(std::io::Error::other)?,
    )
    .map_err(std::io::Error::other)?;

    filter.try_into().map_err(std::io::Error::other)
}

pub fn build_seccomp_program() -> Result<BpfProgram, std::io::Error> {
    build_seccomp_program_for(SeccompProfile::Base)
}

pub fn apply_seccomp_for(profile: SeccompProfile) -> Result<(), std::io::Error> {
    let prog = build_seccomp_program_for(profile)?;
    seccompiler::apply_filter_all_threads(&prog).map_err(std::io::Error::other)?;
    Ok(())
}

pub fn apply_seccomp() -> Result<(), std::io::Error> {
    apply_seccomp_for(SeccompProfile::Base)
}

fn enter_chroot_jail() -> Result<(), std::io::Error> {
    fs::create_dir_all(CHROOT_JAIL_PATH)?;
    // Open jail with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC so symlink or non-dir races
    // fail atomically before fchmod/fchdir/chroot.
    let jail_fd = open(
        CHROOT_JAIL_PATH,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    fchmod(&jail_fd, Mode::from_bits_truncate(0o555)).map_err(std::io::Error::from)?;
    fchdir(&jail_fd).map_err(std::io::Error::from)?;
    chroot(".").map_err(std::io::Error::from)?;
    chdir("/").map_err(std::io::Error::from)?;
    drop(jail_fd);
    Ok(())
}

pub fn drop_privileges_with_profile(
    uid: u32,
    gid: u32,
    profile: SeccompProfile,
) -> Result<(), std::io::Error> {
    if uid == 0 || gid == 0 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "Refusing to drop worker privileges to root UID or GID 0",
        ));
    }

    enter_chroot_jail()?;

    caps::clear(None, caps::CapSet::Bounding).map_err(std::io::Error::other)?;
    caps::clear(None, caps::CapSet::Ambient).map_err(std::io::Error::other)?;

    let target_gid = Gid::from_raw(gid);
    let target_uid = Uid::from_raw(uid);
    setgroups(&[]).map_err(std::io::Error::other)?;
    setresgid(target_gid, target_gid, target_gid).map_err(std::io::Error::other)?;
    setresuid(target_uid, target_uid, target_uid).map_err(std::io::Error::other)?;

    caps::clear(None, caps::CapSet::Inheritable).map_err(std::io::Error::other)?;
    caps::clear(None, caps::CapSet::Effective).map_err(std::io::Error::other)?;
    caps::clear(None, caps::CapSet::Permitted).map_err(std::io::Error::other)?;

    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes `(1, 0, 0, 0)` and cannot cause memory unsafety.
    let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        return Err(std::io::Error::last_os_error());
    }

    apply_seccomp_for(profile)?;

    Ok(())
}

pub fn drop_privileges(uid: u32, gid: u32) -> Result<(), std::io::Error> {
    drop_privileges_with_profile(uid, gid, SeccompProfile::Base)
}

/// Runs an asynchronous worker function in an unprivileged sandboxed process environment.
///
/// Builds a single-threaded Tokio runtime first so Tokio can initialize its internal
/// epoll/eventfd descriptors, then drops privileges synchronously while strictly
/// single-threaded before executing `worker_fn`.
///
/// NOTE: The provided `IpcEndpoint` must remain in scope for the worker's entire execution.
/// Dropping it closes the Unix SEQPACKET socket, which the parent supervisor detects as EOF
/// and terminates the worker.
pub fn run_sandboxed_worker_with_profile<InMsg, OutMsg, F, Fut>(
    service_name: &str,
    uid: u32,
    gid: u32,
    profile: SeccompProfile,
    ipc_fd: OwnedFd,
    worker_fn: F,
) -> Result<(), std::io::Error>
where
    InMsg: for<'a> Deserialize<'a>,
    OutMsg: Serialize,
    F: FnOnce(IpcEndpoint<InMsg, OutMsg>) -> Fut,
    Fut: std::future::Future<Output = Result<(), std::io::Error>>,
{
    info!("[{}-worker] Starting unprivileged worker...", service_name);

    // Build a single-threaded Tokio runtime before installing seccomp so Tokio's
    // internal I/O and signal drivers can initialize their epoll/socketpair FDs
    // while keeping the process strictly single-threaded during privilege drop.
    let rt = Builder::new_current_thread().enable_all().build()?;

    drop_privileges_with_profile(uid, gid, profile)
        .map_err(|e| std::io::Error::new(ErrorKind::PermissionDenied, e))?;
    info!(
        "[{}-worker] Privileges dropped successfully (running as {} inside chroot jail).",
        service_name, service_name
    );

    rt.block_on(async move {
        let ipc = IpcEndpoint::from_owned_fd(ipc_fd)?;
        worker_fn(ipc).await
    })
}

pub fn run_sandboxed_worker<InMsg, OutMsg, F, Fut>(
    service_name: &str,
    uid: u32,
    gid: u32,
    ipc_fd: OwnedFd,
    worker_fn: F,
) -> Result<(), std::io::Error>
where
    InMsg: for<'a> Deserialize<'a>,
    OutMsg: Serialize,
    F: FnOnce(IpcEndpoint<InMsg, OutMsg>) -> Fut,
    Fut: std::future::Future<Output = Result<(), std::io::Error>>,
{
    run_sandboxed_worker_with_profile(
        service_name,
        uid,
        gid,
        SeccompProfile::Base,
        ipc_fd,
        worker_fn,
    )
}

pub fn setup_worker_sockets<InMsg: for<'a> Deserialize<'a>, OutMsg: Serialize>(
    interface: &str,
    target_port: u16,
) -> std::io::Result<(RawPacketSocket, IpcEndpoint<InMsg, OutMsg>, OwnedFd)> {
    let raw_socket = open_raw_socket(interface, target_port).map_err(std::io::Error::other)?;
    let (endpoint, child_fd) = create_ipc_channel()?;
    Ok((raw_socket, endpoint, child_fd))
}

/// Enables `O_NONBLOCK` using `fcntl(F_GETFL/F_SETFL)` instead of `std::net::*::set_nonblocking`,
/// which uses `ioctl(FIONBIO)` on Linux—allowing `SYS_ioctl` to stay blocked in worker seccomp.
fn set_fd_nonblocking_fcntl(fd: &OwnedFd) -> Result<(), std::io::Error> {
    let raw_flags = fcntl(fd, FcntlArg::F_GETFL).map_err(std::io::Error::from)?;
    let flags = OFlag::from_bits_retain(raw_flags);
    if !flags.contains(OFlag::O_NONBLOCK) {
        fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).map_err(std::io::Error::from)?;
    }
    Ok(())
}

pub fn async_udp_socket(fd: OwnedFd) -> Result<tokio::net::UdpSocket, std::io::Error> {
    set_fd_nonblocking_fcntl(&fd)?;
    let std_sock = std::net::UdpSocket::from(fd);
    tokio::net::UdpSocket::from_std(std_sock)
}

pub fn async_tcp_listener(fd: OwnedFd) -> Result<tokio::net::TcpListener, std::io::Error> {
    set_fd_nonblocking_fcntl(&fd)?;
    let std_listener = std::net::TcpListener::from(fd);
    tokio::net::TcpListener::from_std(std_listener)
}

pub const MAX_SUPERVISOR_RESTART_DELAY_SECS: u64 = 60;

pub fn calculate_supervisor_restart_delay(attempt: u32) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let shift = attempt.min(6);
    let secs = (1u64 << shift).min(MAX_SUPERVISOR_RESTART_DELAY_SECS);
    Duration::from_secs(secs)
}

pub async fn handle_supervisor_restart_delay(
    service_name: &str,
    attempt: &mut u32,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *attempt > 0 {
        let delay = calculate_supervisor_restart_delay(*attempt);
        warn!(
            "[{}-parent] Worker crashed/exited. Restarting in {:?}",
            service_name, delay
        );
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return false;
                }
            }
        }
    }
    *attempt = attempt.saturating_add(1);
    true
}

fn is_worker_reaped(pid: nix::unistd::Pid) -> bool {
    match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
        Ok(
            nix::sys::wait::WaitStatus::Exited(_, _)
            | nix::sys::wait::WaitStatus::Signaled(_, _, _),
        )
        | Err(nix::errno::Errno::ECHILD) => true,
        Ok(_) | Err(nix::errno::Errno::EINTR) => false,
        Err(e) => {
            warn!(
                "[utils] Unexpected waitpid error for worker process {}: {}",
                pid, e
            );
            true
        }
    }
}

pub async fn terminate_worker(pid: u32) {
    let Ok(raw_pid) = i32::try_from(pid) else {
        warn!(
            "[utils] Refusing to terminate out-of-range worker PID {}",
            pid
        );
        return;
    };
    if raw_pid <= 1 {
        warn!("[utils] Refusing to terminate invalid worker PID {}", pid);
        return;
    }

    let pid = nix::unistd::Pid::from_raw(raw_pid);
    if let Err(e) = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
        if e != nix::errno::Errno::ESRCH {
            warn!(
                "[utils] Failed to send SIGTERM to worker process {}: {}",
                pid, e
            );
        }
        return;
    }

    let start = std::time::Instant::now();
    let mut sigkill_sent = false;

    while !is_worker_reaped(pid) {
        if !sigkill_sent && start.elapsed() > std::time::Duration::from_secs(1) {
            sigkill_sent = true;
            if let Err(e) = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL)
                && e != nix::errno::Errno::ESRCH
            {
                warn!(
                    "[utils] Failed to send SIGKILL to worker process {}: {}",
                    pid, e
                );
            }
        }

        if start.elapsed() > std::time::Duration::from_secs(2) {
            break;
        }

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
#[allow(unused_imports)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn test_mask_to_prefix_len_valid() {
        assert_eq!(
            mask_to_prefix_len(Ipv4Addr::new(255, 255, 255, 0)).unwrap(),
            24
        );
        assert_eq!(
            mask_to_prefix_len(Ipv4Addr::new(255, 255, 255, 255)).unwrap(),
            32
        );
        assert_eq!(mask_to_prefix_len(Ipv4Addr::new(0, 0, 0, 0)).unwrap(), 0);
    }

    #[test]
    fn test_mask_to_prefix_len_invalid() {
        assert!(mask_to_prefix_len(Ipv4Addr::new(255, 255, 255, 10)).is_err());
        assert!(mask_to_prefix_len(Ipv4Addr::new(255, 0, 255, 0)).is_err());
    }

    #[tokio::test]
    async fn test_supervisor_restart_delay_zero_attempt() {
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let mut attempt = 0;
        let proceed = handle_supervisor_restart_delay("test-service", &mut attempt, &mut rx).await;
        assert!(proceed);
        assert_eq!(attempt, 1);
    }

    #[test]
    fn test_parse_dhcp_payload_truncated_packet_returns_none() {
        let truncated = [0u8; 10];
        assert!(parse_dhcp_payload(&truncated, dhcproto::v4::SERVER_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_non_ipv4_returns_none() {
        // Ethernet header with ARP ethertype
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&(libc::ETH_P_ARP as u16).to_be_bytes());
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::SERVER_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_non_udp_returns_none() {
        // Ethernet header (IPv4) + IPv4 header with TCP protocol
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        frame[14] = 0x45; // Version 4, IHL 5
        frame[23] = IpNextHeaderProtocols::Tcp.0;
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::SERVER_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_wrong_destination_port_returns_none() {
        // Ethernet (14) + IPv4 (20) + UDP (8) with destination port 80
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        frame[14] = 0x45; // Version 4, IHL 5
        frame[23] = IpNextHeaderProtocols::Udp.0;
        frame[36..38].copy_from_slice(&80u16.to_be_bytes());
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::SERVER_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_truncated_ip_header() {
        // Ethernet (14) + truncated IP header (10 bytes instead of 20)
        let mut frame = vec![0u8; 24];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        frame[14] = 0x45; // Version 4, IHL 5
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_truncated_udp_header() {
        // Ethernet (14) + IPv4 (20) + truncated UDP (4 bytes instead of 8)
        let mut frame = vec![0u8; 38];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        frame[14] = 0x45;
        frame[23] = IpNextHeaderProtocols::Udp.0;
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_truncated_dhcp_body() {
        // Ethernet (14) + IPv4 (20) + UDP (8) + only 10 bytes DHCP payload
        let mut frame = vec![0u8; 52];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        frame[14] = 0x45;
        frame[23] = IpNextHeaderProtocols::Udp.0;
        frame[36..38].copy_from_slice(&dhcproto::v4::CLIENT_PORT.to_be_bytes());
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_vlan_tagged_packet() {
        // 802.1Q VLAN tagged frame should return None
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&(libc::ETH_P_8021Q as u16).to_be_bytes());
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT).is_none());
    }

    #[test]
    fn test_parse_dhcp_payload_ipv6_packet() {
        // IPv6 frame should return None
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&(libc::ETH_P_IPV6 as u16).to_be_bytes());
        assert!(parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT).is_none());
    }

    #[test]
    fn test_calculate_supervisor_restart_delay_exponential_and_overflow_safe() {
        assert_eq!(calculate_supervisor_restart_delay(0), Duration::ZERO);
        assert_eq!(
            calculate_supervisor_restart_delay(1),
            Duration::from_secs(2)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(2),
            Duration::from_secs(4)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(3),
            Duration::from_secs(8)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(4),
            Duration::from_secs(16)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(5),
            Duration::from_secs(32)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(6),
            Duration::from_secs(60)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(10),
            Duration::from_secs(60)
        );

        // Overflow safety check: large attempts (>= 32) must NOT panic on bit-shift
        assert_eq!(
            calculate_supervisor_restart_delay(32),
            Duration::from_secs(60)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(64),
            Duration::from_secs(60)
        );
        assert_eq!(
            calculate_supervisor_restart_delay(u32::MAX),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn test_is_valid_upstream_resolver_all_classes() {
        assert!(is_valid_upstream_resolver(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(is_valid_upstream_resolver(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(is_valid_upstream_resolver(Ipv4Addr::new(9, 9, 9, 9)));

        assert!(!is_valid_upstream_resolver(Ipv4Addr::UNSPECIFIED));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::BROADCAST));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(203, 0, 113, 1)));
    }

    #[test]
    fn test_prefix_len_to_mask() {
        assert_eq!(prefix_len_to_mask(0), Ipv4Addr::UNSPECIFIED);
        assert_eq!(prefix_len_to_mask(8), Ipv4Addr::new(255, 0, 0, 0));
        assert_eq!(prefix_len_to_mask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(prefix_len_to_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(prefix_len_to_mask(30), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(prefix_len_to_mask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(prefix_len_to_mask(33), Ipv4Addr::UNSPECIFIED);
        assert_eq!(prefix_len_to_mask(255), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn test_clean_option_display_and_debug() {
        let some_ip: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 168, 1, 1));
        let none_ip: Option<Ipv4Addr> = None;

        assert_eq!(format!("{}", CleanOption(&some_ip)), "\"192.168.1.1\"");
        assert_eq!(format!("{:?}", CleanOption(&some_ip)), "\"192.168.1.1\"");
        assert_eq!(format!("{}", CleanOption(&none_ip)), "None");
        assert_eq!(format!("{:?}", CleanOption(&none_ip)), "None");
    }

    #[test]
    fn test_wan_lease_debug_formatting() {
        let lease = WanLease {
            ip: Some(Ipv4Addr::new(10, 0, 2, 15)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: None,
            dns_servers: vec![Ipv4Addr::new(8, 8, 8, 8)],
        };
        let debug_str = format!("{:?}", lease);
        assert!(debug_str.contains("ip: \"10.0.2.15\""));
        assert!(debug_str.contains("mask: \"255.255.255.0\""));
        assert!(debug_str.contains("gateway: None"));
        assert!(!debug_str.contains("Some("));
    }

    #[test]
    fn test_mac_from_slice_valid_and_invalid() {
        let valid_slice = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let mac = mac_from_slice(&valid_slice).expect("valid mac");
        assert_eq!(mac, MacAddr::new(0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC));

        let short_slice = [0x12, 0x34, 0x56];
        assert!(mac_from_slice(&short_slice).is_err());

        let long_slice = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE];
        assert!(mac_from_slice(&long_slice).is_err());

        let empty_slice: [u8; 0] = [];
        assert!(mac_from_slice(&empty_slice).is_err());
    }

    #[test]
    fn test_is_valid_ntp_server_ip_all_classes() {
        assert!(is_valid_ntp_server_ip(Ipv4Addr::new(216, 239, 35, 0))); // Google NTP
        assert!(is_valid_ntp_server_ip(Ipv4Addr::new(129, 6, 15, 28))); // NIST NTP

        assert!(!is_valid_ntp_server_ip(Ipv4Addr::UNSPECIFIED));
        assert!(!is_valid_ntp_server_ip(Ipv4Addr::BROADCAST));
        assert!(!is_valid_ntp_server_ip(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_ntp_server_ip(Ipv4Addr::new(224, 0, 1, 1))); // Multicast
        assert!(!is_valid_ntp_server_ip(Ipv4Addr::new(169, 254, 0, 1))); // Link-local
        assert!(!is_valid_ntp_server_ip(Ipv4Addr::new(192, 0, 2, 1))); // Documentation
    }

    fn run_in_seccomp_child<F: FnOnce()>(action: F) -> nix::sys::wait::WaitStatus {
        // Compile the BPF program in the parent before fork so the child does no heap allocation.
        let prog = build_seccomp_program().expect("seccomp BPF program compiles");
        match unsafe { nix::unistd::fork() } {
            Ok(nix::unistd::ForkResult::Child) => {
                if seccompiler::apply_filter_all_threads(&prog).is_err() {
                    unsafe { libc::_exit(1) };
                }
                action();
                unsafe { libc::_exit(0) };
            }
            Ok(nix::unistd::ForkResult::Parent { child }) => {
                nix::sys::wait::waitpid(child, None).expect("waitpid succeeds")
            }
            Err(e) => panic!("Fork failed: {}", e),
        }
    }

    #[test]
    fn test_apply_seccomp_kills_process_on_disallowed_syscalls_and_args() {
        use nix::sys::signal::Signal;
        use nix::sys::wait::WaitStatus;

        // 1. Disallowed syscall (ptrace) -> SIGSYS
        let status = run_in_seccomp_child(|| {
            unsafe { libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) };
        });
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGSYS, _)),
            "expected SIGSYS for SYS_ptrace, got {:?}",
            status
        );

        // 2. Disallowed socket creation -> SIGSYS
        let status = run_in_seccomp_child(|| {
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        });
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGSYS, _)),
            "expected SIGSYS for SYS_socket, got {:?}",
            status
        );

        // 3. Executable mmap (PROT_READ | PROT_EXEC) -> SIGSYS
        let status = run_in_seccomp_child(|| unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
        });
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGSYS, _)),
            "expected SIGSYS for executable mmap, got {:?}",
            status
        );

        // 4. Executable mprotect (PROT_READ | PROT_EXEC) -> SIGSYS
        let status = run_in_seccomp_child(|| {
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                unsafe { libc::_exit(2) };
            }
            unsafe { libc::mprotect(ptr, 4096, libc::PROT_READ | libc::PROT_EXEC) };
        });
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGSYS, _)),
            "expected SIGSYS for executable mprotect, got {:?}",
            status
        );

        // 5. Disallowed prctl option (PR_SET_DUMPABLE) -> SIGSYS
        let status = run_in_seccomp_child(|| {
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
        });
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGSYS, _)),
            "expected SIGSYS for PR_SET_DUMPABLE, got {:?}",
            status
        );

        // 6. Allowed non-exec mmap/mprotect and allowed prctl(PR_GET_NAME) -> clean exit 0
        let status = run_in_seccomp_child(|| {
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                unsafe { libc::_exit(3) };
            }
            if unsafe { libc::mprotect(ptr, 4096, libc::PROT_READ) } != 0 {
                unsafe { libc::_exit(4) };
            }
            if unsafe { libc::munmap(ptr, 4096) } != 0 {
                unsafe { libc::_exit(5) };
            }
            let mut name_buf = [0u8; 16];
            if unsafe { libc::prctl(libc::PR_GET_NAME, name_buf.as_mut_ptr(), 0, 0, 0) } != 0 {
                unsafe { libc::_exit(6) };
            }
        });
        assert!(
            matches!(status, WaitStatus::Exited(_, 0)),
            "expected clean exit 0 for allowed mmap/mprotect/prctl, got {:?}",
            status
        );
    }

    #[test]
    fn test_compile_dhcp_bpf_filter() {
        let prog =
            compile_dhcp_bpf_filter(dhcproto::v4::SERVER_PORT).expect("server filter compiles");
        assert!(!prog.is_empty());
        assert!(!prog.instructions().is_empty());

        let prog_client =
            compile_dhcp_bpf_filter(dhcproto::v4::CLIENT_PORT).expect("client filter compiles");
        assert!(!prog_client.is_empty());
        assert!(!prog_client.instructions().is_empty());
    }

    #[test]
    fn test_dhcp_bpf_filter_drop_and_accept() {
        let (s1, s2) = UnixDatagram::pair().expect("socket pair created");
        s1.set_nonblocking(true).unwrap();
        s2.set_nonblocking(true).unwrap();
        attach_dhcp_bpf_filter(s2.as_raw_fd(), dhcproto::v4::SERVER_PORT)
            .expect("attach filter succeeds");

        let check_frame = |frame: &[u8]| -> bool {
            s1.send(frame).unwrap();
            let mut buf = [0u8; 128];
            s2.recv(&mut buf).is_ok()
        };

        // Valid DHCP packet: Ethernet (14) + IPv4 (20) + UDP (8) to DHCP server port
        let mut valid = vec![0u8; 42];
        valid[12..14].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        valid[14] = 0x45; // Version 4, IHL 5 (20 bytes)
        valid[23] = IpNextHeaderProtocols::Udp.0;
        valid[36..38].copy_from_slice(&dhcproto::v4::SERVER_PORT.to_be_bytes());
        assert!(check_frame(&valid), "valid DHCP packet must be accepted");

        // Negative tests:
        // 1. Wrong port
        let mut wrong_port = valid.clone();
        wrong_port[36..38].copy_from_slice(&80u16.to_be_bytes());
        assert!(!check_frame(&wrong_port), "wrong port must be dropped");

        // 2. Non-IPv4 (ARP)
        let mut arp = valid.clone();
        arp[12..14].copy_from_slice(&(libc::ETH_P_ARP as u16).to_be_bytes());
        assert!(!check_frame(&arp), "non-IPv4 must be dropped");

        // 3. Non-UDP (TCP)
        let mut tcp = valid.clone();
        tcp[23] = IpNextHeaderProtocols::Tcp.0;
        assert!(!check_frame(&tcp), "non-UDP must be dropped");

        // 4. Fragmented
        let mut frag = valid.clone();
        frag[20..22].copy_from_slice(&1u16.to_be_bytes());
        assert!(!check_frame(&frag), "fragmented packet must be dropped");

        // 5. Truncated
        assert!(
            !check_frame(&valid[..20]),
            "truncated packet must be dropped"
        );
    }

    #[test]
    fn test_retry_on_eintr_retries_interrupted_without_masking_enobufs() {
        let mut attempts = 0;
        let res = retry_on_eintr(|| {
            attempts += 1;
            if attempts < 3 {
                Err(std::io::Error::new(ErrorKind::Interrupted, "EINTR"))
            } else {
                Ok(42)
            }
        });
        assert_eq!(res.expect("should succeed after EINTR"), 42);
        assert_eq!(attempts, 3);

        let enobufs_err =
            retry_on_eintr(|| Err(std::io::Error::from_raw_os_error(libc::ENOBUFS))).unwrap_err();
        assert!(is_enobufs(&enobufs_err));
        assert_ne!(enobufs_err.kind(), ErrorKind::WouldBlock);

        let perm_denied = std::io::Error::new(ErrorKind::PermissionDenied, "denied");
        assert!(!is_enobufs(&perm_denied));
    }

    #[tokio::test]
    async fn test_terminate_worker_rejects_invalid_pids() {
        terminate_worker(0).await;
        terminate_worker(1).await;
        terminate_worker(u32::MAX).await;
    }

    #[tokio::test]
    async fn test_raw_packet_socket_send_and_recv() {
        let (s1, s2) = Socket::pair(Domain::UNIX, Type::DGRAM, None).expect("socket pair");
        s1.set_nonblocking(true).expect("nonblocking s1");
        s2.set_nonblocking(true).expect("nonblocking s2");

        let raw1 = RawPacketSocket::from_socket(s1).expect("wrap s1");
        let raw2 = RawPacketSocket::from_socket(s2).expect("wrap s2");

        let payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        raw1.send(&payload).await;

        let mut buf = [0u8; 32];
        let n = raw2.recv(&mut buf).await.expect("recv succeeds");
        assert_eq!(&buf[..n], &payload);
    }

    #[test]
    fn test_parse_dhcp_payload_rejects_malformed_ipv4_and_udp_headers() {
        use dhcproto::{Encodable, Encoder};

        let mut msg = Message::default();
        msg.set_xid(0x11223344);
        let mut dhcp_payload = Vec::new();
        msg.encode(&mut Encoder::new(&mut dhcp_payload)).unwrap();

        let valid = crate::packet::build_raw_packet(
            MacAddr::new(0x02, 0, 0, 0, 0, 1),
            MacAddr::broadcast(),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            dhcproto::v4::CLIENT_PORT,
            dhcproto::v4::SERVER_PORT,
            &dhcp_payload,
        )
        .unwrap();
        assert!(parse_dhcp_payload(&valid, dhcproto::v4::SERVER_PORT).is_some());

        // Bad IPv4 version (6 in upper nibble)
        let mut bad_ver = valid.clone();
        bad_ver[14] = (6 << 4) | 5;
        assert!(parse_dhcp_payload(&bad_ver, dhcproto::v4::SERVER_PORT).is_none());

        // IHL < 5
        let mut bad_ihl = valid.clone();
        bad_ihl[14] = (4 << 4) | 4;
        assert!(parse_dhcp_payload(&bad_ihl, dhcproto::v4::SERVER_PORT).is_none());

        // Fragmented IPv4 (MF flag set)
        let mut mf_frag = valid.clone();
        mf_frag[20] = 0x20;
        assert!(parse_dhcp_payload(&mf_frag, dhcproto::v4::SERVER_PORT).is_none());

        // Fragmented IPv4 (non-zero offset)
        let mut off_frag = valid.clone();
        off_frag[21] = 0x01;
        assert!(parse_dhcp_payload(&off_frag, dhcproto::v4::SERVER_PORT).is_none());

        // IPv4 total_length exceeds Ethernet payload
        let mut bad_ip_len = valid.clone();
        bad_ip_len[16..18].copy_from_slice(&9999u16.to_be_bytes());
        assert!(parse_dhcp_payload(&bad_ip_len, dhcproto::v4::SERVER_PORT).is_none());

        // UDP length < 8
        let mut bad_udp_small = valid.clone();
        bad_udp_small[38..40].copy_from_slice(&4u16.to_be_bytes());
        assert!(parse_dhcp_payload(&bad_udp_small, dhcproto::v4::SERVER_PORT).is_none());

        // UDP length exceeds IPv4 payload
        let mut bad_udp_large = valid.clone();
        bad_udp_large[38..40].copy_from_slice(&9999u16.to_be_bytes());
        assert!(parse_dhcp_payload(&bad_udp_large, dhcproto::v4::SERVER_PORT).is_none());
    }

    #[tokio::test]
    async fn test_raw_socket_error_backoff_progression_and_reset() {
        let mut backoff = RawSocketErrorBackoff::new();
        assert!(!backoff.is_paused());
        assert!(backoff.deadline().is_none());

        assert_eq!(backoff.record_error(), Duration::from_millis(50));
        assert!(backoff.is_paused());
        assert!(backoff.deadline().is_some());

        // Clearing the expired deadline resumes recv without resetting error streak.
        backoff.clear_deadline();
        assert!(!backoff.is_paused());
        assert_eq!(backoff.record_error(), Duration::from_millis(100));
        assert_eq!(backoff.record_error(), Duration::from_millis(200));
        assert_eq!(backoff.record_error(), Duration::from_millis(400));
        assert_eq!(backoff.record_error(), Duration::from_millis(500));
        assert_eq!(backoff.record_error(), Duration::from_millis(500));

        // A successful recv resets the streak back to the initial delay.
        backoff.record_success();
        assert!(!backoff.is_paused());
        assert_eq!(backoff.record_error(), Duration::from_millis(50));
    }

    #[test]
    fn test_drop_privileges_rejects_root_uid_or_gid() {
        let err_uid = drop_privileges(0, SNTP_GID).expect_err("UID 0 must be rejected");
        assert_eq!(err_uid.kind(), ErrorKind::InvalidInput);
        let err_gid = drop_privileges(SNTP_UID, 0).expect_err("GID 0 must be rejected");
        assert_eq!(err_gid.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn test_seccomp_profiles_differentiate_base_and_tcp_server() {
        assert!(!BASE_ALLOWED_SYSCALLS.contains(&libc::SYS_rt_sigqueueinfo));
        assert!(!BASE_ALLOWED_SYSCALLS.contains(&libc::SYS_accept4));
        assert!(!BASE_ALLOWED_SYSCALLS.contains(&libc::SYS_pipe2));
        assert!(TCP_SERVER_EXTRA_SYSCALLS.contains(&libc::SYS_accept4));
        let base_prog = build_seccomp_program_for(SeccompProfile::Base).unwrap();
        let tcp_prog = build_seccomp_program_for(SeccompProfile::TcpServer).unwrap();
        assert!(tcp_prog.len() > base_prog.len());
    }
}
