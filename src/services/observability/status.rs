use crate::logging::get_partition_space;
use crate::services::ipc::{DhcpLeaseInfo, DnsStatsInfo};
use crate::services::utils::{WanLease, WanLeaseReceiver, mask_to_prefix_len};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tokio::sync::watch::{Receiver, Sender};

pub type DnsStatsSender = Sender<DnsStatsInfo>;
pub type DnsStatsReceiver = Receiver<DnsStatsInfo>;

pub type DhcpLeasesSender = Sender<Vec<DhcpLeaseInfo>>;
pub type DhcpLeasesReceiver = Receiver<Vec<DhcpLeaseInfo>>;

pub type SntpStatusSender = Sender<SntpStatus>;
pub type SntpStatusReceiver = Receiver<SntpStatus>;

pub type WatchdogActiveSender = Sender<bool>;
pub type WatchdogActiveReceiver = Receiver<bool>;

pub fn null_dhcp_leases_sender() -> DhcpLeasesSender {
    tokio::sync::watch::channel(Vec::new()).0
}

pub fn null_dns_stats_sender() -> DnsStatsSender {
    tokio::sync::watch::channel(DnsStatsInfo::default()).0
}

pub fn null_sntp_status_sender() -> SntpStatusSender {
    tokio::sync::watch::channel(SntpStatus::default()).0
}

pub fn null_watchdog_active_sender() -> WatchdogActiveSender {
    tokio::sync::watch::channel(false).0
}

#[derive(Clone)]
pub struct ObservabilityReceivers {
    pub wan_lease: WanLeaseReceiver,
    pub dhcp_leases: DhcpLeasesReceiver,
    pub dns_stats: DnsStatsReceiver,
    pub sntp_status: SntpStatusReceiver,
    pub watchdog_active: WatchdogActiveReceiver,
}

impl ObservabilityReceivers {
    pub fn new(
        wan_lease: WanLeaseReceiver,
        dhcp_leases: DhcpLeasesReceiver,
        dns_stats: DnsStatsReceiver,
        sntp_status: SntpStatusReceiver,
        watchdog_active: WatchdogActiveReceiver,
    ) -> Self {
        Self {
            wan_lease,
            dhcp_leases,
            dns_stats,
            sntp_status,
            watchdog_active,
        }
    }

    pub fn from_wan_lease(wan_lease: WanLeaseReceiver) -> Self {
        let (_tx2, dhcp_leases) = tokio::sync::watch::channel(Vec::new());
        let (_tx3, dns_stats) = tokio::sync::watch::channel(DnsStatsInfo::default());
        let (_tx4, sntp_status) = tokio::sync::watch::channel(SntpStatus::default());
        let (_tx5, watchdog_active) = tokio::sync::watch::channel(false);
        Self::new(
            wan_lease,
            dhcp_leases,
            dns_stats,
            sntp_status,
            watchdog_active,
        )
    }
}

impl Default for ObservabilityReceivers {
    fn default() -> Self {
        let (_tx1, wan_lease) = tokio::sync::watch::channel(WanLease::default());
        Self::from_wan_lease(wan_lease)
    }
}

pub const DEFAULT_WAN_INTERFACE: &str = "wan";
pub const DEFAULT_LAN_INTERFACE: &str = "lan";
pub const MAX_ARP_CACHE_ENTRIES: usize = 256;
const PROC_UPTIME_PATH: &str = "/proc/uptime";
const PROC_LOADAVG_PATH: &str = "/proc/loadavg";
const PROC_MEMINFO_PATH: &str = "/proc/meminfo";
const PROC_STAT_PATH: &str = "/proc/stat";
pub const PROC_NET_ARP_PATH: &str = "/proc/net/arp";
const SYS_CLASS_NET_PATH: &str = "/sys/class/net";
const CPU_USAGE_MIN_PERCENT: f64 = 0.0;
const CPU_USAGE_MAX_PERCENT: f64 = 100.0;
const CPU_STAT_MIN_FIELDS: usize = 4;
const CPU_STAT_NON_GUEST_FIELDS: usize = 8;
const CPU_PERCENT_ROUND_SCALE: f64 = 10.0;
const MAX_TRACKED_CPU_CORES: usize = 256;

pub const LOG_PARTITION_PATH: &str = "/var/log";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct StatusResponse {
    pub system: SystemStatus,
    pub network: NetworkStatus,
    pub dhcp_server: DhcpServerStatus,
    pub dns_forwarder: DnsForwarderStatus,
    pub sntp: SntpStatus,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SystemStatus {
    pub version: String,
    pub git_sha: String,
    pub uptime_seconds: u64,
    pub memory: MemoryStatus,
    pub storage: StorageStatus,
    pub cpu_usage_percent: f64,
    pub cpu_cores_percent: Vec<f64>,
    pub load_average: [f64; 3],
    pub watchdog_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuStatSnapshot {
    pub total: CpuTimes,
    pub cores: Vec<(usize, CpuTimes)>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct CpuUsageReading {
    pub total_percent: f64,
    pub per_core_percent: Vec<f64>,
}

#[derive(Debug, Default, Clone)]
pub struct CpuUsageSampler {
    prev_total: Option<CpuTimes>,
    last_total_percent: f64,
    prev_cores: HashMap<usize, CpuTimes>,
    last_cores_percent: HashMap<usize, f64>,
    last_ordered_cores_percent: Vec<f64>,
}

impl CpuUsageSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sample_from_snapshot(&mut self, current: Option<CpuStatSnapshot>) -> CpuUsageReading {
        let Some(curr) = current else {
            return CpuUsageReading {
                total_percent: self.last_total_percent,
                per_core_percent: self.last_ordered_cores_percent.clone(),
            };
        };

        let total_percent = match self.prev_total {
            Some(prev) if curr.total.total > prev.total => {
                calculate_cpu_usage_percent(prev, curr.total)
            }
            Some(_) => self.last_total_percent,
            None => CPU_USAGE_MIN_PERCENT,
        };
        self.prev_total = Some(curr.total);
        self.last_total_percent = total_percent;

        let mut per_core_percent = Vec::with_capacity(curr.cores.len());
        let mut next_prev_cores = HashMap::with_capacity(curr.cores.len());
        let mut next_last_percent = HashMap::with_capacity(curr.cores.len());
        for (core_idx, core_curr) in curr.cores {
            let pct = match self.prev_cores.get(&core_idx).copied() {
                Some(prev) if core_curr.total > prev.total => {
                    calculate_cpu_usage_percent(prev, core_curr)
                }
                Some(_) => self
                    .last_cores_percent
                    .get(&core_idx)
                    .copied()
                    .unwrap_or(CPU_USAGE_MIN_PERCENT),
                None => CPU_USAGE_MIN_PERCENT,
            };
            per_core_percent.push(pct);
            next_prev_cores.insert(core_idx, core_curr);
            next_last_percent.insert(core_idx, pct);
        }
        self.prev_cores = next_prev_cores;
        self.last_cores_percent = next_last_percent;
        self.last_ordered_cores_percent = per_core_percent.clone();

        CpuUsageReading {
            total_percent,
            per_core_percent,
        }
    }

    pub fn sample(&mut self) -> CpuUsageReading {
        let content = fs::read_to_string(PROC_STAT_PATH).unwrap_or_default();
        self.sample_from_snapshot(parse_proc_stat_all(&content))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MemoryStatus {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StorageStatus {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub flags: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct NetworkStatus {
    pub wan: WanStatus,
    pub lan: LanStatus,
    pub arp_cache: Vec<ArpEntry>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct WanStatus {
    pub interface: String,
    pub mac: String,
    pub ip: Option<String>,
    pub prefix_len: Option<u8>,
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub lease_expiry_seconds: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LanStatus {
    pub interface: String,
    pub mac: String,
    pub ip: String,
    pub prefix_len: u8,
    pub mode: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DhcpServerStatus {
    pub active_leases_count: usize,
    pub leases: Vec<DhcpLeaseEntry>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DhcpLeaseEntry {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub expires_in_seconds: u64,
    pub is_static: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DnsForwarderStatus {
    pub queries_total: u64,
    pub cache_hits_total: u64,
    pub cache_hit_ratio: f64,
    pub cached_entries_count: usize,
    pub rate_limited_drops_total: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct SntpStatus {
    pub synchronized: bool,
    pub last_sync_timestamp: Option<String>,
    pub stratum: Option<u8>,
    pub server: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LogsResponse {
    pub total_lines_available: usize,
    pub lines: Vec<String>,
}

fn parse_proc_stat_line(line: &str) -> Option<CpuTimes> {
    let mut cols = Vec::with_capacity(CPU_STAT_NON_GUEST_FIELDS);
    for token in line
        .split_whitespace()
        .skip(1)
        .take(CPU_STAT_NON_GUEST_FIELDS)
    {
        cols.push(token.parse::<u64>().ok()?);
    }
    if cols.len() < CPU_STAT_MIN_FIELDS {
        return None;
    }

    // Linux /proc/stat columns: user, nice, system, idle, iowait, irq, softirq, steal.
    // Guest columns (9 & 10) are already accounted for in user/nice, so summing the first 8
    // avoids double-counting while idle + iowait represents total non-busy CPU time.
    let idle = cols[3].saturating_add(cols.get(4).copied().unwrap_or(0));
    let total = cols.iter().fold(0u64, |acc, &v| acc.saturating_add(v));
    Some(CpuTimes { total, idle })
}

pub fn parse_proc_stat_all(content: &str) -> Option<CpuStatSnapshot> {
    let mut total = None;
    let mut indexed_cores: Vec<(usize, CpuTimes)> = Vec::new();

    for line in content.lines() {
        let Some(label) = line.split_whitespace().next() else {
            continue;
        };
        if label == "cpu" {
            total = parse_proc_stat_line(line);
        } else if let Some(core_str) = label.strip_prefix("cpu")
            && let Ok(core_idx) = core_str.parse::<usize>()
            && indexed_cores.len() < MAX_TRACKED_CPU_CORES
            && let Some(times) = parse_proc_stat_line(line)
        {
            indexed_cores.push((core_idx, times));
        }
    }

    indexed_cores.sort_by_key(|(idx, _)| *idx);
    Some(CpuStatSnapshot {
        total: total?,
        cores: indexed_cores,
    })
}

pub fn parse_proc_stat_cpu(content: &str) -> Option<CpuTimes> {
    parse_proc_stat_all(content).map(|s| s.total)
}

pub fn calculate_cpu_usage_percent(prev: CpuTimes, curr: CpuTimes) -> f64 {
    let total_delta = curr.total.saturating_sub(prev.total);
    if total_delta == 0 {
        return CPU_USAGE_MIN_PERCENT;
    }
    let idle_delta = curr.idle.saturating_sub(prev.idle);
    let active_delta = total_delta.saturating_sub(idle_delta);
    let raw_percent = (active_delta as f64 / total_delta as f64) * CPU_USAGE_MAX_PERCENT;
    let clamped = raw_percent.clamp(CPU_USAGE_MIN_PERCENT, CPU_USAGE_MAX_PERCENT);
    (clamped * CPU_PERCENT_ROUND_SCALE).round() / CPU_PERCENT_ROUND_SCALE
}

pub fn parse_uptime_str(content: &str) -> u64 {
    content
        .split_whitespace()
        .next()
        .and_then(|val| val.parse::<f64>().ok())
        .map(|f| f.max(0.0) as u64)
        .unwrap_or(0)
}

pub fn parse_loadavg_str(content: &str) -> [f64; 3] {
    let mut iter = content.split_whitespace();
    let l1 = iter
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let l2 = iter
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let l3 = iter
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    [l1, l2, l3]
}

pub fn parse_meminfo_str(content: &str) -> MemoryStatus {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    let mut has_avail = false;

    for line in content.lines() {
        let Some((key, val_str)) = line.split_once(':') else {
            continue;
        };
        let kb = val_str
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        match key.trim() {
            "MemTotal" => total_kb = kb,
            "MemAvailable" => {
                avail_kb = kb;
                has_avail = true;
            }
            "MemFree" => free_kb = kb,
            "Buffers" => buffers_kb = kb,
            "Cached" => cached_kb = kb,
            _ => {}
        }
    }

    let effective_avail_kb = if has_avail {
        avail_kb
    } else {
        free_kb.saturating_add(buffers_kb).saturating_add(cached_kb)
    };

    let total_bytes = total_kb.saturating_mul(1024);
    let free_bytes = effective_avail_kb.saturating_mul(1024);
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    MemoryStatus {
        total_bytes,
        used_bytes,
        free_bytes,
    }
}

pub fn read_storage_stats(path: &str) -> StorageStatus {
    match get_partition_space(Path::new(path)) {
        Ok((total_bytes, free_bytes)) => StorageStatus {
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free_bytes),
            free_bytes,
        },
        Err(_) => StorageStatus {
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
        },
    }
}

pub fn read_sysfs_u64(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn read_interface_mac(iface_name: &str) -> String {
    let path = format!("{}/{}/address", SYS_CLASS_NET_PATH, iface_name);
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "00:00:00:00:00:00".to_string())
}

pub fn read_interface_traffic(iface_name: &str) -> (u64, u64, u64, u64) {
    let stats_dir = Path::new(SYS_CLASS_NET_PATH)
        .join(iface_name)
        .join("statistics");
    let rx_bytes = read_sysfs_u64(&stats_dir.join("rx_bytes"));
    let tx_bytes = read_sysfs_u64(&stats_dir.join("tx_bytes"));
    let rx_packets = read_sysfs_u64(&stats_dir.join("rx_packets"));
    let tx_packets = read_sysfs_u64(&stats_dir.join("tx_packets"));
    (rx_bytes, tx_bytes, rx_packets, tx_packets)
}

pub fn collect_system_status(watchdog_active: bool, cpu: &CpuUsageReading) -> SystemStatus {
    let version = match option_env!("VERGEN_GIT_DESCRIBE") {
        Some(desc)
            if desc.starts_with('v') || desc.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
        {
            desc.strip_prefix('v').unwrap_or(desc).to_string()
        }
        _ => env!("CARGO_PKG_VERSION").to_string(),
    };
    let git_sha = option_env!("VERGEN_GIT_SHA")
        .unwrap_or("unknown")
        .to_string();

    let uptime_str = fs::read_to_string(PROC_UPTIME_PATH).unwrap_or_default();
    let uptime_seconds = parse_uptime_str(&uptime_str);

    let loadavg_str = fs::read_to_string(PROC_LOADAVG_PATH).unwrap_or_default();
    let load_average = parse_loadavg_str(&loadavg_str);

    let meminfo_str = fs::read_to_string(PROC_MEMINFO_PATH).unwrap_or_default();
    let memory = parse_meminfo_str(&meminfo_str);
    let storage = read_storage_stats(LOG_PARTITION_PATH);

    let cpu_cores_percent = cpu
        .per_core_percent
        .iter()
        .map(|p| p.clamp(CPU_USAGE_MIN_PERCENT, CPU_USAGE_MAX_PERCENT))
        .collect();

    SystemStatus {
        version,
        git_sha,
        uptime_seconds,
        memory,
        storage,
        cpu_usage_percent: cpu
            .total_percent
            .clamp(CPU_USAGE_MIN_PERCENT, CPU_USAGE_MAX_PERCENT),
        cpu_cores_percent,
        load_average,
        watchdog_active,
    }
}

pub fn collect_wan_status(wan_lease: &WanLease, wan_iface: &str) -> WanStatus {
    let wan_mac = read_interface_mac(wan_iface);
    let (rx_bytes, tx_bytes, rx_packets, tx_packets) = read_interface_traffic(wan_iface);
    let prefix_len = wan_lease.mask.and_then(|m| mask_to_prefix_len(m).ok());

    WanStatus {
        interface: wan_iface.to_string(),
        mac: wan_mac,
        ip: wan_lease.ip.map(|ip| ip.to_string()),
        prefix_len,
        gateway: wan_lease.gateway.map(|gw| gw.to_string()),
        dns_servers: wan_lease
            .dns_servers
            .iter()
            .map(|ip| ip.to_string())
            .collect(),
        lease_expiry_seconds: None,
        rx_bytes,
        tx_bytes,
        rx_packets,
        tx_packets,
    }
}

pub fn collect_lan_status(
    lan_iface: &str,
    current_lan_ip_str: &str,
    is_backup_mode: bool,
) -> LanStatus {
    let lan_mac = read_interface_mac(lan_iface);
    let (rx_bytes, tx_bytes, rx_packets, tx_packets) = read_interface_traffic(lan_iface);
    let (ip, prefix_len) = match current_lan_ip_str.parse::<ipnet::Ipv4Net>() {
        Ok(lan_net) => (lan_net.addr().to_string(), lan_net.prefix_len()),
        Err(_) => ("0.0.0.0".to_string(), 0),
    };
    let mode = if is_backup_mode {
        "backup".to_string()
    } else {
        "primary".to_string()
    };

    LanStatus {
        interface: lan_iface.to_string(),
        mac: lan_mac,
        ip,
        prefix_len,
        mode,
        rx_bytes,
        tx_bytes,
        rx_packets,
        tx_packets,
    }
}

pub fn parse_arp_cache_str(content: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 {
            entries.push(ArpEntry {
                ip: cols[0].to_string(),
                flags: cols[2].to_string(),
                mac: cols[3].to_string(),
                interface: cols[5].to_string(),
            });
        }
    }
    entries.sort_by(|a, b| a.interface.cmp(&b.interface).then_with(|| a.ip.cmp(&b.ip)));
    entries.truncate(MAX_ARP_CACHE_ENTRIES);
    entries
}

pub fn collect_arp_cache(arp_path: &str) -> Vec<ArpEntry> {
    fs::read_to_string(arp_path)
        .map(|c| parse_arp_cache_str(&c))
        .unwrap_or_default()
}

pub fn collect_network_status(
    wan_lease: &WanLease,
    wan_iface: &str,
    lan_iface: &str,
    current_lan_ip_str: &str,
    is_backup_mode: bool,
) -> NetworkStatus {
    NetworkStatus {
        wan: collect_wan_status(wan_lease, wan_iface),
        lan: collect_lan_status(lan_iface, current_lan_ip_str, is_backup_mode),
        arp_cache: collect_arp_cache(PROC_NET_ARP_PATH),
    }
}

pub fn collect_dhcp_status(leases_raw: &[DhcpLeaseInfo]) -> DhcpServerStatus {
    let leases: Vec<DhcpLeaseEntry> = leases_raw
        .iter()
        .map(|l| DhcpLeaseEntry {
            mac: l.mac.to_string(),
            ip: l.ip.to_string(),
            hostname: l.hostname.clone(),
            expires_in_seconds: l.expires_in_seconds,
            is_static: l.is_static,
        })
        .collect();

    DhcpServerStatus {
        active_leases_count: leases.len(),
        leases,
    }
}

pub fn collect_dns_status(stats: &DnsStatsInfo) -> DnsForwarderStatus {
    let cache_hit_ratio = if stats.queries_total > 0 {
        (stats.cache_hits_total as f64 / stats.queries_total as f64 * 1000.0).round() / 1000.0
    } else {
        0.0
    };

    DnsForwarderStatus {
        queries_total: stats.queries_total,
        cache_hits_total: stats.cache_hits_total,
        cache_hit_ratio,
        cached_entries_count: stats.cached_entries_count,
        rate_limited_drops_total: stats.rate_limited_drops_total,
    }
}

pub fn collect_sntp_status(sntp: &SntpStatus) -> SntpStatus {
    sntp.clone()
}

pub fn collect_status_response(
    receivers: &ObservabilityReceivers,
    lan_interface: &str,
    lan_ip: &str,
) -> StatusResponse {
    collect_status_response_with_cpu(
        receivers,
        lan_interface,
        lan_ip,
        false,
        &CpuUsageReading::default(),
    )
}

pub fn collect_status_response_with_cpu(
    receivers: &ObservabilityReceivers,
    lan_interface: &str,
    lan_ip: &str,
    is_backup_mode: bool,
    cpu: &CpuUsageReading,
) -> StatusResponse {
    // Snapshot watch channels and release all read guards before performing
    // synchronous `/proc`, `/sys`, and `statvfs` filesystem reads.
    let (wan_lease, dhcp_leases, dns_stats, sntp, watchdog_active) = (
        receivers.wan_lease.borrow().clone(),
        receivers.dhcp_leases.borrow().clone(),
        receivers.dns_stats.borrow().clone(),
        receivers.sntp_status.borrow().clone(),
        *receivers.watchdog_active.borrow(),
    );

    let system = collect_system_status(watchdog_active, cpu);
    let network = collect_network_status(
        &wan_lease,
        DEFAULT_WAN_INTERFACE,
        lan_interface,
        lan_ip,
        is_backup_mode,
    );
    let dhcp_server = collect_dhcp_status(&dhcp_leases);
    let dns_forwarder = collect_dns_status(&dns_stats);
    let sntp_status = collect_sntp_status(&sntp);

    StatusResponse {
        system,
        network,
        dhcp_server,
        dns_forwarder,
        sntp: sntp_status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::util::MacAddr;
    use std::net::Ipv4Addr;
    use tokio::sync::watch;

    #[test]
    fn test_parse_uptime_str() {
        assert_eq!(parse_uptime_str("86400.45 172800.90"), 86400);
        assert_eq!(parse_uptime_str("123.00 456.00"), 123);
        assert_eq!(parse_uptime_str("invalid"), 0);
        assert_eq!(parse_uptime_str(""), 0);
    }

    #[test]
    fn test_parse_loadavg_str() {
        let load = parse_loadavg_str("0.05 0.02 0.00 1/120 12345");
        assert_eq!(load, [0.05, 0.02, 0.00]);

        let load_fallback = parse_loadavg_str("invalid");
        assert_eq!(load_fallback, [0.0, 0.0, 0.0]);
    }

    #[test]
    fn test_parse_meminfo_str_with_available() {
        let meminfo = r#"
MemTotal:         131072 kB
MemFree:           10240 kB
MemAvailable:     116736 kB
Buffers:            4096 kB
Cached:            65536 kB
"#;
        let mem = parse_meminfo_str(meminfo);
        assert_eq!(mem.total_bytes, 131072 * 1024);
        assert_eq!(mem.free_bytes, 116736 * 1024);
        assert_eq!(mem.used_bytes, (131072 - 116736) * 1024);
    }

    #[test]
    fn test_parse_meminfo_str_fallback_free_buffers_cached() {
        let meminfo = r#"
MemTotal:         131072 kB
MemFree:           10240 kB
Buffers:            4096 kB
Cached:            65536 kB
"#;
        let mem = parse_meminfo_str(meminfo);
        assert_eq!(mem.total_bytes, 131072 * 1024);
        let avail = 10240 + 4096 + 65536;
        assert_eq!(mem.free_bytes, avail * 1024);
        assert_eq!(mem.used_bytes, (131072 - avail) * 1024);
    }

    #[test]
    fn test_read_storage_stats_root_or_nonexistent() {
        let storage = read_storage_stats("/");
        assert!(storage.total_bytes > 0);
        assert!(storage.free_bytes > 0);

        let invalid = read_storage_stats("/nonexistent_path_xyz_123");
        assert_eq!(invalid.total_bytes, 0);
        assert_eq!(invalid.used_bytes, 0);
        assert_eq!(invalid.free_bytes, 0);
    }

    #[test]
    fn test_collect_status_response_serialization() {
        let wan_lease = WanLease {
            ip: Some(Ipv4Addr::new(192, 0, 2, 100)),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)],
        };
        let (_wan_tx, wan_rx) = watch::channel(wan_lease);

        let (dns_tx, dns_rx) = watch::channel(DnsStatsInfo {
            queries_total: 100,
            cache_hits_total: 75,
            cached_entries_count: 10,
            rate_limited_drops_total: 0,
        });
        let _ = dns_tx;

        let (dhcp_tx, dhcp_rx) = watch::channel(vec![DhcpLeaseInfo {
            mac: MacAddr::new(0x52, 0x54, 0x00, 0xaa, 0xbb, 0x01),
            ip: Ipv4Addr::new(192, 168, 1, 100),
            hostname: Some("workstation-1".to_string()),
            expires_in_seconds: 3600,
            is_static: false,
        }]);
        let _ = dhcp_tx;

        let (sntp_tx, sntp_rx) = watch::channel(SntpStatus {
            synchronized: true,
            last_sync_timestamp: Some("2026-09-27T18:30:00Z".to_string()),
            stratum: Some(2),
            server: Some("time.google.com".to_string()),
        });
        let _ = sntp_tx;

        let (_watchdog_tx, watchdog_rx) = watch::channel(true);

        let receivers = ObservabilityReceivers::new(wan_rx, dhcp_rx, dns_rx, sntp_rx, watchdog_rx);

        let cpu = CpuUsageReading {
            total_percent: 37.5,
            per_core_percent: vec![50.0, 25.0],
        };
        let status =
            collect_status_response_with_cpu(&receivers, "lan", "10.20.0.1/24", false, &cpu);
        assert_eq!(status.network.lan.mode, "primary");
        assert_eq!(status.network.lan.ip, "10.20.0.1");
        assert!(status.system.watchdog_active);

        let backup_lan = collect_lan_status("lan", "192.168.1.1/24", true);
        assert_eq!(backup_lan.mode, "backup");
        let invalid_lan = collect_lan_status("lan", "not-a-cidr", false);
        assert_eq!(invalid_lan.ip, "0.0.0.0");
        assert_eq!(invalid_lan.prefix_len, 0);
        assert_eq!(invalid_lan.mode, "primary");
        assert_eq!(status.system.cpu_usage_percent, 37.5);
        assert_eq!(status.system.cpu_cores_percent, vec![50.0, 25.0]);
        assert_eq!(status.dns_forwarder.queries_total, 100);
        assert_eq!(status.dns_forwarder.cache_hits_total, 75);
        assert_eq!(status.dns_forwarder.cache_hit_ratio, 0.75);
        assert_eq!(status.dhcp_server.active_leases_count, 1);
        assert!(status.sntp.synchronized);
        assert_eq!(status.network.wan.ip, Some("192.0.2.100".to_string()));
        assert_eq!(status.network.wan.prefix_len, Some(24));

        let json = serde_json::to_string_pretty(&status).unwrap();
        assert!(json.contains("\"cpu_usage_percent\": 37.5"));
        assert!(json.contains("\"cpu_cores_percent\""));
        assert!(json.contains("\"queries_total\": 100"));
        assert!(json.contains("\"workstation-1\""));
        assert!(json.contains("\"time.google.com\""));
        assert!(json.contains("\"free_bytes\""));
        assert!(json.contains("\"storage\""));
        assert!(json.contains("\"arp_cache\""));
    }

    #[test]
    fn test_parse_arp_cache_str() {
        let arp_data = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.4      0x1         0x2         a4:08:01:5f:63:cd     *        lan
100.66.208.1     0x1         0x2         1c:90:be:da:13:c2     *        wan
192.168.1.5      0x1         0x0         00:00:00:00:00:00     *        lan
"#;
        let entries = parse_arp_cache_str(arp_data);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].ip, "192.168.1.4");
        assert_eq!(entries[0].flags, "0x2");
        assert_eq!(entries[0].mac, "a4:08:01:5f:63:cd");
        assert_eq!(entries[0].interface, "lan");

        assert_eq!(entries[1].ip, "192.168.1.5");
        assert_eq!(entries[1].flags, "0x0");
        assert_eq!(entries[1].mac, "00:00:00:00:00:00");
        assert_eq!(entries[1].interface, "lan");

        assert_eq!(entries[2].ip, "100.66.208.1");
        assert_eq!(entries[2].flags, "0x2");
        assert_eq!(entries[2].mac, "1c:90:be:da:13:c2");
        assert_eq!(entries[2].interface, "wan");

        let empty = parse_arp_cache_str("");
        assert!(empty.is_empty());
    }

    #[test]
    fn test_parse_proc_stat_cpu_valid_and_malformed() {
        let stat = "\
cpu  100 20 80 700 100 0 0 0 50 10
cpu1 40 10 30 300 20 0 0 0 15 5
cpu0 60 10 50 400 80 0 0 0 35 5
intr 12345
";
        // Only first 8 columns summed (guest 50 + guest_nice 10 excluded); cores sorted by index
        let snapshot = parse_proc_stat_all(stat).expect("valid /proc/stat");
        assert_eq!(
            snapshot.total,
            CpuTimes {
                total: 1000,
                idle: 800
            }
        );
        assert_eq!(
            snapshot.cores,
            vec![
                (
                    0,
                    CpuTimes {
                        total: 600,
                        idle: 480
                    }
                ),
                (
                    1,
                    CpuTimes {
                        total: 400,
                        idle: 320
                    }
                ),
            ]
        );
        assert_eq!(parse_proc_stat_cpu(stat), Some(snapshot.total));

        // Minimum 4 columns (user, nice, system, idle)
        let short = "cpu  10 5 15 70\n";
        assert_eq!(
            parse_proc_stat_cpu(short),
            Some(CpuTimes {
                total: 100,
                idle: 70
            })
        );

        // Rejects too-few columns, missing aggregate line, or non-numeric tokens
        assert_eq!(parse_proc_stat_cpu("cpu  10 20 30\n"), None);
        assert_eq!(parse_proc_stat_cpu("cpu0 10 20 30 40\n"), None);
        assert_eq!(parse_proc_stat_cpu("cpu  10 bad 30 40\n"), None);
        assert_eq!(parse_proc_stat_cpu(""), None);
    }

    #[test]
    fn test_calculate_cpu_usage_percent_and_sampler() {
        let t0 = CpuTimes {
            total: 1000,
            idle: 800,
        };
        let t1 = CpuTimes {
            total: 1400,
            idle: 1100,
        }; // +400 total, +300 idle => 25.0% active
        let t2 = CpuTimes {
            total: 1800,
            idle: 1100,
        }; // +400 total, +0 idle => 100.0% active
        let t3 = CpuTimes {
            total: 2000,
            idle: 1300,
        }; // +200 total, +200 idle => 0.0% active

        assert_eq!(calculate_cpu_usage_percent(t0, t1), 25.0);
        assert_eq!(calculate_cpu_usage_percent(t1, t2), 100.0);
        assert_eq!(calculate_cpu_usage_percent(t2, t3), 0.0);
        // Zero-delta and counter-regression guards
        assert_eq!(calculate_cpu_usage_percent(t1, t1), 0.0);
        assert_eq!(calculate_cpu_usage_percent(t2, t1), 0.0);

        let snap0 = CpuStatSnapshot {
            total: t0,
            cores: vec![
                (
                    0,
                    CpuTimes {
                        total: 500,
                        idle: 400,
                    },
                ),
                (
                    1,
                    CpuTimes {
                        total: 500,
                        idle: 400,
                    },
                ),
            ],
        };
        let snap1 = CpuStatSnapshot {
            total: t1,
            cores: vec![
                // Core 0: +200 total, +100 idle => 50.0%
                (
                    0,
                    CpuTimes {
                        total: 700,
                        idle: 500,
                    },
                ),
                // Core 1: +200 total, +200 idle => 0.0%
                (
                    1,
                    CpuTimes {
                        total: 700,
                        idle: 600,
                    },
                ),
            ],
        };
        let snap2 = CpuStatSnapshot {
            total: t2,
            cores: vec![
                // Core 0: +200 total, +0 idle => 100.0%
                (
                    0,
                    CpuTimes {
                        total: 900,
                        idle: 500,
                    },
                ),
                // Core 1: +200 total, +0 idle => 100.0%
                (
                    1,
                    CpuTimes {
                        total: 900,
                        idle: 600,
                    },
                ),
            ],
        };

        let mut sampler = CpuUsageSampler::new();
        // First sample establishes baseline -> 0.0% across total and all cores
        assert_eq!(
            sampler.sample_from_snapshot(Some(snap0)),
            CpuUsageReading {
                total_percent: 0.0,
                per_core_percent: vec![0.0, 0.0],
            }
        );
        // Second sample computes independent aggregate & per-core deltas
        assert_eq!(
            sampler.sample_from_snapshot(Some(snap1.clone())),
            CpuUsageReading {
                total_percent: 25.0,
                per_core_percent: vec![50.0, 0.0],
            }
        );
        // Same-jiffy duplicate sample preserves previous percentages
        assert_eq!(
            sampler.sample_from_snapshot(Some(snap1)),
            CpuUsageReading {
                total_percent: 25.0,
                per_core_percent: vec![50.0, 0.0],
            }
        );
        // Unreadable /proc/stat preserves last values
        assert_eq!(
            sampler.sample_from_snapshot(None),
            CpuUsageReading {
                total_percent: 25.0,
                per_core_percent: vec![50.0, 0.0],
            }
        );
        // Full load interval -> 100.0% on all cores
        assert_eq!(
            sampler.sample_from_snapshot(Some(snap2)),
            CpuUsageReading {
                total_percent: 100.0,
                per_core_percent: vec![100.0, 100.0],
            }
        );
    }

    #[test]
    fn test_parse_arp_cache_str_caps_entries_at_max_arp_cache_entries() {
        let mut content = String::from(
            "IP address       HW type     Flags       HW address            Mask     Device\n",
        );
        for idx in 0..(MAX_ARP_CACHE_ENTRIES + 64) {
            let third = idx / 256;
            let fourth = idx % 256;
            content.push_str(&format!(
                "192.168.{}.{}     0x1         0x2         00:11:22:33:{:02x}:{:02x}     *        lan\n",
                third, fourth, third, fourth
            ));
        }
        let entries = parse_arp_cache_str(&content);
        assert_eq!(entries.len(), MAX_ARP_CACHE_ENTRIES);
    }

    #[test]
    fn test_cpu_sampler_tracks_deltas_by_core_id_when_core_goes_offline() {
        let mut sampler = CpuUsageSampler::new();
        // Baseline with cpu0, cpu1, cpu2 online (distinct baselines)
        let snap_initial = CpuStatSnapshot {
            total: CpuTimes {
                total: 3000,
                idle: 2400,
            },
            cores: vec![
                (
                    0,
                    CpuTimes {
                        total: 1000,
                        idle: 800,
                    },
                ),
                (
                    1,
                    CpuTimes {
                        total: 500,
                        idle: 400,
                    },
                ),
                (
                    2,
                    CpuTimes {
                        total: 1500,
                        idle: 1200,
                    },
                ),
            ],
        };
        sampler.sample_from_snapshot(Some(snap_initial));

        // cpu1 goes offline; cpu2 shifts into positional index 1.
        // cpu0: +100 total, +50 idle => 50.0%
        // cpu2: +200 total, +150 idle => 25.0% (must compare against cpu2's 1500/1200, NOT cpu1's 500/400!)
        let snap_after_offline = CpuStatSnapshot {
            total: CpuTimes {
                total: 3300,
                idle: 2600,
            },
            cores: vec![
                (
                    0,
                    CpuTimes {
                        total: 1100,
                        idle: 850,
                    },
                ),
                (
                    2,
                    CpuTimes {
                        total: 1700,
                        idle: 1350,
                    },
                ),
            ],
        };
        let reading = sampler.sample_from_snapshot(Some(snap_after_offline));
        assert_eq!(reading.per_core_percent, vec![50.0, 25.0]);
    }
}
