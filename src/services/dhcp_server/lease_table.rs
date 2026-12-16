use crate::config::StaticLease;
use crate::services::utils::ROUTER_HOSTNAME;
use pnet::util::MacAddr;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

const CANDIDATE_HOLD_DURATION: Duration = Duration::from_secs(10);
const NEIGHBOR_HOLD_DURATION: Duration = Duration::from_secs(300);
const LEASE_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientLease {
    pub ip: Ipv4Addr,
    pub expiry: Instant,
    pub hostname: Option<String>,
}

/// Encapsulates the lease map and IP allocation index as a single unit.
///
/// `by_mac` and `allocated_ips` are private to this module. An IP is
/// always in `allocated_ips` **if and only if** there is a live
/// corresponding entry in `by_mac`. Use the public methods to mutate.
#[derive(Default)]
pub struct LeaseTable {
    by_mac: HashMap<MacAddr, ClientLease>,
    /// O(1) index of currently allocated IPs. Always kept in sync with `by_mac`.
    allocated_ips: HashSet<Ipv4Addr>,
    /// Active temporary conflict holds on IPs.
    conflicts: HashMap<Ipv4Addr, Instant>,
    /// Statically configured reservations (MAC -> StaticLease).
    static_leases: HashMap<MacAddr, StaticLease>,
    /// O(1) index of statically reserved IPs.
    reserved_ips: HashSet<Ipv4Addr>,
}

impl LeaseTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new `LeaseTable` pre-populated with static lease reservations.
    pub fn with_static_leases(static_leases: Vec<StaticLease>) -> Self {
        let mut map = HashMap::new();
        let mut reserved_ips = HashSet::new();
        for lease in static_leases {
            reserved_ips.insert(lease.ip);
            map.insert(lease.mac, lease);
        }
        Self {
            by_mac: HashMap::new(),
            allocated_ips: HashSet::new(),
            conflicts: HashMap::new(),
            static_leases: map,
            reserved_ips,
        }
    }

    /// Updates the static lease reservations mapping.
    pub fn set_static_leases(&mut self, static_leases: Vec<StaticLease>) {
        let mut map = HashMap::new();
        let mut reserved_ips = HashSet::new();
        for lease in static_leases {
            if let Some(existing) = self.by_mac.get(&lease.mac)
                && existing.ip != lease.ip
            {
                self.remove(&lease.mac);
            }
            reserved_ips.insert(lease.ip);
            map.insert(lease.mac, lease);
        }
        self.reserved_ips = reserved_ips;
        self.static_leases = map;
    }

    /// Returns the active lease for this MAC address, if one exists.
    pub fn get(&self, mac: &MacAddr) -> Option<&ClientLease> {
        self.by_mac.get(mac)
    }

    /// Returns `true` if `hostname` is reserved (router or another MAC's static lease)
    /// or actively leased to a MAC *other* than `client_mac`.
    pub fn is_hostname_taken_by_other(&self, hostname: &str, client_mac: MacAddr) -> bool {
        if hostname.eq_ignore_ascii_case(ROUTER_HOSTNAME) {
            return true;
        }
        let reserved_by_other = self.static_leases.iter().any(|(mac, static_lease)| {
            *mac != client_mac
                && static_lease
                    .hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(hostname))
        });
        if reserved_by_other {
            return true;
        }
        self.by_mac.iter().any(|(mac, lease)| {
            *mac != client_mac
                && lease.expiry > Instant::now()
                && lease
                    .hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(hostname))
        })
    }

    /// Inserts or replaces the lease for `mac`, updating the IP index atomically.
    pub fn insert(&mut self, mac: MacAddr, lease: ClientLease) {
        let new_ip = lease.ip;
        let old_ip = self.by_mac.insert(mac, lease).map(|old| old.ip);
        if let Some(prev_ip) = old_ip
            && prev_ip != new_ip
            && !self.by_mac.values().any(|l| l.ip == prev_ip)
        {
            self.allocated_ips.remove(&prev_ip);
        }
        self.allocated_ips.insert(new_ip);
    }

    /// Removes the lease for `mac` and updates the IP index atomically.
    pub fn remove(&mut self, mac: &MacAddr) -> Option<ClientLease> {
        let lease = self.by_mac.remove(mac)?;
        if !self.by_mac.values().any(|l| l.ip == lease.ip) {
            self.allocated_ips.remove(&lease.ip);
        }
        Some(lease)
    }

    /// Returns `true` if `ip` is not currently held by any client or under a conflict hold.
    pub fn is_ip_available(&self, ip: Ipv4Addr) -> bool {
        !self.allocated_ips.contains(&ip) && !self.is_conflict_active(ip)
    }

    /// Returns `true` if `ip` is available for dynamic allocation (not held and not statically reserved).
    pub fn is_ip_available_for_dynamic(&self, ip: Ipv4Addr) -> bool {
        self.is_ip_available(ip) && !self.reserved_ips.contains(&ip)
    }

    /// Returns `true` if `ip` is currently under an active conflict hold.
    pub fn is_conflict_active(&self, ip: Ipv4Addr) -> bool {
        self.conflicts
            .get(&ip)
            .is_some_and(|&expiry| expiry > Instant::now())
    }

    /// Records a conflict hold on `ip` for `duration`.
    pub fn record_conflict(&mut self, ip: Ipv4Addr, duration: Duration) {
        self.conflicts.insert(ip, Instant::now() + duration);
    }

    /// Returns `true` if `ip` is actively leased to a MAC *other* than `client_mac`.
    pub fn is_ip_taken_by_other(&self, ip: Ipv4Addr, client_mac: MacAddr) -> bool {
        self.by_mac
            .iter()
            .any(|(mac, l)| l.ip == ip && l.expiry > Instant::now() && *mac != client_mac)
    }

    /// Evicts all expired leases and conflict holds, returning a list of expired dynamic hostnames.
    pub fn evict_expired(&mut self) -> Vec<String> {
        let now = Instant::now();
        let mut expired_hostnames = Vec::new();
        let static_leases = &self.static_leases;
        self.by_mac.retain(|mac, l| {
            if l.expiry > now {
                true
            } else {
                if !static_leases.contains_key(mac)
                    && let Some(ref h) = l.hostname
                {
                    expired_hostnames.push(h.clone());
                }
                false
            }
        });
        self.allocated_ips = self.by_mac.values().map(|l| l.ip).collect();
        self.conflicts.retain(|_, expiry| *expiry > now);
        expired_hostnames
    }

    /// Evicts expired leases, then finds the first available host IP in
    /// `net` that is not `server_ip` and not reserved for static leases.
    pub fn next_available_ip(
        &mut self,
        net: ipnet::Ipv4Net,
        server_ip: Ipv4Addr,
    ) -> Option<Ipv4Addr> {
        self.evict_expired();
        net.hosts()
            .find(|&ip| ip != server_ip && self.is_ip_available_for_dynamic(ip))
    }

    /// Finds the MAC address that currently holds the lease for `ip`.
    pub fn get_mac_by_ip(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        self.by_mac
            .iter()
            .find(|(_, lease)| lease.ip == ip && lease.expiry > Instant::now())
            .map(|(&mac, _)| mac)
    }

    /// Allocates the next available candidate IP with a temporary hold.
    /// If `client_mac` has a static reservation, allocates its reserved IP.
    pub fn allocate_candidate(
        &mut self,
        client_mac: MacAddr,
        net: ipnet::Ipv4Net,
        server_ip: Ipv4Addr,
    ) -> Option<Ipv4Addr> {
        if let Some(static_lease) = self.static_leases.get(&client_mac) {
            let reserved_ip = static_lease.ip;
            if net.contains(&reserved_ip)
                && reserved_ip != server_ip
                && !self.is_ip_taken_by_other(reserved_ip, client_mac)
                && !self.is_conflict_active(reserved_ip)
            {
                self.insert(
                    client_mac,
                    ClientLease {
                        ip: reserved_ip,
                        expiry: Instant::now() + CANDIDATE_HOLD_DURATION,
                        hostname: None,
                    },
                );
                return Some(reserved_ip);
            }
            return None;
        }

        let ip = self.next_available_ip(net, server_ip)?;
        self.insert(
            client_mac,
            ClientLease {
                ip,
                expiry: Instant::now() + CANDIDATE_HOLD_DURATION,
                hostname: None,
            },
        );
        Some(ip)
    }

    /// Validates a requested IP (or existing lease) without committing a lease.
    pub fn validate_request_ip(
        &self,
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
    ) -> Option<Ipv4Addr> {
        let target_ip = requested_ip.or_else(|| self.get(&client_mac).map(|l| l.ip))?;
        if target_ip == server_ip
            || target_ip == net.network()
            || target_ip == net.broadcast()
            || !net.contains(&target_ip)
            || self.is_ip_taken_by_other(target_ip, client_mac)
            || self.is_conflict_active(target_ip)
        {
            return None;
        }

        // Static reservation validation
        if let Some(static_lease) = self.static_leases.get(&client_mac) {
            if target_ip != static_lease.ip {
                return None;
            }
        } else if self.reserved_ips.contains(&target_ip) {
            return None;
        }

        Some(target_ip)
    }

    /// Validates a requested IP (or existing lease) and confirms the lease duration.
    /// Returns `(assigned_ip, assigned_hostname, old_hostname_to_deregister)`.
    pub fn validate_and_confirm(
        &mut self,
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
        duration: Duration,
        requested_hostname: Option<String>,
    ) -> Option<LeaseConfirmation> {
        let target_ip = self.validate_request_ip(client_mac, requested_ip, server_ip, net)?;
        let static_lease_opt = self.static_leases.get(&client_mac);

        let old_hostname = self.get(&client_mac).and_then(|l| l.hostname.clone());
        let target_hostname = static_lease_opt
            .and_then(|s| s.hostname.clone())
            .or(requested_hostname);

        let effective_hostname =
            target_hostname.filter(|base| !self.is_hostname_taken_by_other(base, client_mac));

        let old_hostname_to_deregister = match (&old_hostname, &effective_hostname) {
            (Some(old), Some(new)) if old != new => Some(old.clone()),
            (Some(old), None) => Some(old.clone()),
            _ => None,
        };

        self.insert(
            client_mac,
            ClientLease {
                ip: target_ip,
                expiry: Instant::now() + duration,
                hostname: effective_hostname.clone(),
            },
        );
        Some(LeaseConfirmation {
            ip: target_ip,
            hostname: effective_hostname,
            old_hostname_to_deregister,
        })
    }

    /// Records an active neighbor mapping received from Netlink without overwriting
    /// an already-live DHCP lease for `mac`.
    pub fn update_from_neighbor(&mut self, mac: MacAddr, ip: Ipv4Addr) {
        if mac == MacAddr::zero() || mac == MacAddr::broadcast() || (mac.0 & 1) != 0 {
            return;
        }
        if let Some(static_lease) = self.static_leases.get(&mac)
            && ip != static_lease.ip
        {
            return;
        }
        if self
            .get(&mac)
            .is_some_and(|existing| existing.expiry > Instant::now())
        {
            return;
        }
        let static_hostname = self
            .static_leases
            .get(&mac)
            .and_then(|s| s.hostname.clone());
        self.insert(
            mac,
            ClientLease {
                ip,
                expiry: Instant::now() + NEIGHBOR_HOLD_DURATION,
                hostname: static_hostname,
            },
        );
    }

    /// Returns all active leases for telemetry and observability inspection.
    pub fn get_active_leases(&self) -> Vec<crate::services::ipc::DhcpLeaseInfo> {
        let now = Instant::now();
        let mut result = Vec::new();
        let mut active_macs = HashSet::new();
        for (&mac, lease) in &self.by_mac {
            if lease.expiry > now {
                active_macs.insert(mac);
                let remaining_secs = (lease.expiry - now).as_secs();
                let is_static = self.static_leases.contains_key(&mac);
                result.push(crate::services::ipc::DhcpLeaseInfo {
                    mac,
                    ip: lease.ip,
                    hostname: lease.hostname.clone(),
                    expires_in_seconds: remaining_secs,
                    is_static,
                });
            }
        }
        for (&mac, static_lease) in &self.static_leases {
            if !active_macs.contains(&mac) {
                result.push(crate::services::ipc::DhcpLeaseInfo {
                    mac,
                    ip: static_lease.ip,
                    hostname: static_lease.hostname.clone(),
                    expires_in_seconds: 0,
                    is_static: true,
                });
            }
        }
        result
    }

    /// Number of active leases. Used in tests.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_mac.len()
    }

    /// Whether the lease table has no active leases. Used in tests.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.by_mac.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseConfirmation {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub old_hostname_to_deregister: Option<String>,
}

pub enum LeaseCommand {
    GetExistingIp {
        client_mac: MacAddr,
        reply_tx: oneshot::Sender<Option<Ipv4Addr>>,
    },
    AllocateCandidate {
        client_mac: MacAddr,
        net: ipnet::Ipv4Net,
        server_ip: Ipv4Addr,
        reply_tx: oneshot::Sender<Option<Ipv4Addr>>,
    },
    ConfirmLease {
        client_mac: MacAddr,
        ip: Ipv4Addr,
        duration: Duration,
        hostname: Option<String>,
    },
    ValidateRequestIp {
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
        reply_tx: oneshot::Sender<Option<Ipv4Addr>>,
    },
    ValidateAndConfirmRequest {
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
        duration: Duration,
        requested_hostname: Option<String>,
        reply_tx: oneshot::Sender<Option<LeaseConfirmation>>,
    },
    CheckConflict {
        target_ip: Ipv4Addr,
        client_mac: MacAddr,
        reply_tx: oneshot::Sender<bool>,
    },
    RecordConflict {
        ip: Ipv4Addr,
        duration: Duration,
    },
    Release {
        client_mac: MacAddr,
        reply_tx: oneshot::Sender<Option<(Ipv4Addr, Option<String>)>>,
    },
    EvictExpired {
        reply_tx: oneshot::Sender<Vec<String>>,
    },
    AddNeighbor {
        mac: MacAddr,
        ip: Ipv4Addr,
    },
    SetStaticLeases {
        static_leases: Vec<StaticLease>,
        reply_tx: oneshot::Sender<()>,
    },
    GetActiveLeases {
        reply_tx: oneshot::Sender<Vec<crate::services::ipc::DhcpLeaseInfo>>,
    },
}

#[derive(Clone)]
pub struct LeaseHandle {
    sender: mpsc::Sender<LeaseCommand>,
}

impl LeaseHandle {
    pub async fn get_active_leases(&self) -> Vec<crate::services::ipc::DhcpLeaseInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .sender
            .send(LeaseCommand::GetActiveLeases { reply_tx })
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }
    pub async fn get_existing_ip(&self, client_mac: MacAddr) -> Option<Ipv4Addr> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(LeaseCommand::GetExistingIp {
                client_mac,
                reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok()?
    }

    pub async fn allocate_candidate(
        &self,
        client_mac: MacAddr,
        net: ipnet::Ipv4Net,
        server_ip: Ipv4Addr,
    ) -> Option<Ipv4Addr> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(LeaseCommand::AllocateCandidate {
                client_mac,
                net,
                server_ip,
                reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok()?
    }

    pub async fn confirm_lease(
        &self,
        client_mac: MacAddr,
        ip: Ipv4Addr,
        duration: Duration,
        hostname: Option<String>,
    ) {
        let _ = self
            .sender
            .send(LeaseCommand::ConfirmLease {
                client_mac,
                ip,
                duration,
                hostname,
            })
            .await;
    }

    pub async fn validate_request_ip(
        &self,
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
    ) -> Option<Ipv4Addr> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(LeaseCommand::ValidateRequestIp {
                client_mac,
                requested_ip,
                server_ip,
                net,
                reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok()?
    }

    pub async fn validate_and_confirm_request(
        &self,
        client_mac: MacAddr,
        requested_ip: Option<Ipv4Addr>,
        server_ip: Ipv4Addr,
        net: ipnet::Ipv4Net,
        duration: Duration,
        requested_hostname: Option<String>,
    ) -> Option<LeaseConfirmation> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(LeaseCommand::ValidateAndConfirmRequest {
                client_mac,
                requested_ip,
                server_ip,
                net,
                duration,
                requested_hostname,
                reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok()?
    }

    pub async fn check_conflict(&self, target_ip: Ipv4Addr, client_mac: MacAddr) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .sender
            .send(LeaseCommand::CheckConflict {
                target_ip,
                client_mac,
                reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    pub async fn record_conflict(&self, ip: Ipv4Addr, duration: Duration) {
        let _ = self
            .sender
            .send(LeaseCommand::RecordConflict { ip, duration })
            .await;
    }

    pub async fn release(&self, client_mac: MacAddr) -> Option<(Ipv4Addr, Option<String>)> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(LeaseCommand::Release {
                client_mac,
                reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok()?
    }

    pub async fn evict_expired(&self) -> Vec<String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .sender
            .send(LeaseCommand::EvictExpired { reply_tx })
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    pub async fn add_neighbor(&self, mac: MacAddr, ip: Ipv4Addr) {
        let _ = self
            .sender
            .send(LeaseCommand::AddNeighbor { mac, ip })
            .await;
    }

    pub async fn set_static_leases(&self, static_leases: Vec<StaticLease>) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .sender
            .send(LeaseCommand::SetStaticLeases {
                static_leases,
                reply_tx,
            })
            .await
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }
}

pub fn spawn_lease_actor() -> LeaseHandle {
    let (tx, rx) = mpsc::channel(LEASE_CHANNEL_CAPACITY);
    tokio::spawn(run_lease_actor_loop(rx));
    LeaseHandle { sender: tx }
}

async fn run_lease_actor_loop(mut rx: mpsc::Receiver<LeaseCommand>) {
    let mut leases = LeaseTable::new();
    while let Some(cmd) = rx.recv().await {
        handle_lease_command(cmd, &mut leases);
    }
}

fn resolve_existing_client_ip(leases: &LeaseTable, client_mac: MacAddr) -> Option<Ipv4Addr> {
    let now = Instant::now();
    if let Some(static_lease) = leases.static_leases.get(&client_mac) {
        return (!leases.is_conflict_active(static_lease.ip)).then_some(static_lease.ip);
    }
    leases
        .get(&client_mac)
        .and_then(|l| (l.expiry > now && !leases.is_conflict_active(l.ip)).then_some(l.ip))
}

fn handle_lease_command(cmd: LeaseCommand, leases: &mut LeaseTable) {
    match cmd {
        LeaseCommand::SetStaticLeases {
            static_leases,
            reply_tx,
        } => {
            leases.set_static_leases(static_leases);
            let _ = reply_tx.send(());
        }
        LeaseCommand::GetExistingIp {
            client_mac,
            reply_tx,
        } => {
            let _ = reply_tx.send(resolve_existing_client_ip(leases, client_mac));
        }
        LeaseCommand::AllocateCandidate {
            client_mac,
            net,
            server_ip,
            reply_tx,
        } => {
            let _ = reply_tx.send(leases.allocate_candidate(client_mac, net, server_ip));
        }
        LeaseCommand::ConfirmLease {
            client_mac,
            ip,
            duration,
            hostname,
        } => {
            leases.insert(
                client_mac,
                ClientLease {
                    ip,
                    expiry: Instant::now() + duration,
                    hostname,
                },
            );
        }
        other => handle_lease_validation_and_maintenance(other, leases),
    }
}

fn handle_lease_validation_and_maintenance(cmd: LeaseCommand, leases: &mut LeaseTable) {
    match cmd {
        LeaseCommand::ValidateRequestIp {
            client_mac,
            requested_ip,
            server_ip,
            net,
            reply_tx,
        } => {
            let _ =
                reply_tx.send(leases.validate_request_ip(client_mac, requested_ip, server_ip, net));
        }
        LeaseCommand::ValidateAndConfirmRequest {
            client_mac,
            requested_ip,
            server_ip,
            net,
            duration,
            requested_hostname,
            reply_tx,
        } => {
            let _ = reply_tx.send(leases.validate_and_confirm(
                client_mac,
                requested_ip,
                server_ip,
                net,
                duration,
                requested_hostname,
            ));
        }
        other => handle_lease_maintenance_command(other, leases),
    }
}

fn handle_lease_maintenance_command(cmd: LeaseCommand, leases: &mut LeaseTable) {
    match cmd {
        LeaseCommand::CheckConflict {
            target_ip,
            client_mac,
            reply_tx,
        } => {
            let _ = reply_tx.send(leases.is_ip_taken_by_other(target_ip, client_mac));
        }
        LeaseCommand::RecordConflict { ip, duration } => {
            leases.record_conflict(ip, duration);
        }
        LeaseCommand::Release {
            client_mac,
            reply_tx,
        } => {
            let _ = reply_tx.send(leases.remove(&client_mac).map(|l| (l.ip, l.hostname)));
        }
        LeaseCommand::EvictExpired { reply_tx } => {
            let _ = reply_tx.send(leases.evict_expired());
        }
        LeaseCommand::AddNeighbor { mac, ip } => {
            leases.update_from_neighbor(mac, ip);
        }
        LeaseCommand::GetActiveLeases { reply_tx } => {
            let _ = reply_tx.send(leases.get_active_leases());
        }
        _ => unreachable!("handled in handle_lease_command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;
    use std::collections::HashSet;

    fn seed_lease_table(
        table: &mut LeaseTable,
        count: u8,
    ) -> (Ipv4Net, Ipv4Addr, HashSet<Ipv4Addr>) {
        let net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);
        let mut allocated_ips = HashSet::new();

        for i in 1..=count {
            let mac = MacAddr(0x52, 0x54, 0x00, 0x12, 0x34, i);
            let hostname = Some(format!("client-{}", i));
            let ip = table
                .allocate_candidate(mac, net, server_ip)
                .expect("Must allocate candidate IP");

            assert!(
                ip >= Ipv4Addr::new(192, 168, 1, 2) && ip <= Ipv4Addr::new(192, 168, 1, 254),
                "Allocated IP {} must be in valid LAN pool range",
                ip
            );
            assert_ne!(ip, server_ip, "Allocated IP must not be server gateway IP");
            assert!(
                allocated_ips.insert(ip),
                "Duplicate IP {} allocated to client {}",
                ip,
                i
            );

            table.insert(
                mac,
                ClientLease {
                    ip,
                    expiry: Instant::now() + Duration::from_secs(3600),
                    hostname,
                },
            );
        }

        (net, server_ip, allocated_ips)
    }

    #[test]
    fn test_lease_table_is_empty_and_get_mac_by_ip() {
        let mut table = LeaseTable::new();
        assert!(table.is_empty());

        let mac1 = MacAddr::new(1, 2, 3, 4, 5, 6);
        let ip1 = Ipv4Addr::new(192, 168, 1, 10);

        table.insert(
            mac1,
            ClientLease {
                ip: ip1,
                expiry: Instant::now() + Duration::from_secs(3600),
                hostname: Some("printer".to_string()),
            },
        );
        assert!(!table.is_empty());
        assert_eq!(table.get_mac_by_ip(ip1), Some(mac1));
        assert_eq!(table.get_mac_by_ip(Ipv4Addr::new(192, 168, 1, 99)), None);
    }

    #[test]
    fn test_lease_table_is_hostname_taken_by_other() {
        let mut table = LeaseTable::new();
        let mac1 = MacAddr::new(1, 2, 3, 4, 5, 6);
        let mac2 = MacAddr::new(1, 2, 3, 4, 5, 7);

        table.insert(
            mac1,
            ClientLease {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                expiry: Instant::now() + Duration::from_secs(3600),
                hostname: Some("laptop".to_string()),
            },
        );

        // Taken by other
        assert!(table.is_hostname_taken_by_other("laptop", mac2));
        // Same client can renew its own hostname
        assert!(!table.is_hostname_taken_by_other("laptop", mac1));
        // Different hostname not taken
        assert!(!table.is_hostname_taken_by_other("desktop", mac2));

        // Expired lease does not block hostname
        table.insert(
            mac1,
            ClientLease {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                expiry: Instant::now() - Duration::from_secs(1),
                hostname: Some("laptop".to_string()),
            },
        );
        assert!(!table.is_hostname_taken_by_other("laptop", mac2));
    }

    #[test]
    fn test_lease_table_multi_client_allocation() {
        let mut table = LeaseTable::new();
        let (_net, _server_ip, _allocated_ips) = seed_lease_table(&mut table, 10);

        assert_eq!(table.len(), 10);
        assert!(!table.is_empty());

        for i in 1..=10u8 {
            let mac = MacAddr(0x52, 0x54, 0x00, 0x12, 0x34, i);
            let lease = table.get(&mac).expect("MAC must have an active lease");
            assert_eq!(table.get_mac_by_ip(lease.ip), Some(mac));
            let expected_hostname = format!("client-{}", i);
            assert_eq!(lease.hostname.as_deref(), Some(expected_hostname.as_str()));
        }
    }

    #[test]
    fn test_lease_table_release_and_reallocation() {
        let mut table = LeaseTable::new();
        let (net, server_ip, _allocated_ips) = seed_lease_table(&mut table, 10);

        // Release leases for odd clients
        for i in (1..=10u8).step_by(2) {
            let mac = MacAddr(0x52, 0x54, 0x00, 0x12, 0x34, i);
            assert!(table.remove(&mac).is_some());
        }
        assert_eq!(table.len(), 5);

        // Re-allocating for released clients succeeds
        for i in (1..=10u8).step_by(2) {
            let mac = MacAddr(0x52, 0x54, 0x00, 0x12, 0x34, i);
            let ip = table
                .allocate_candidate(mac, net, server_ip)
                .expect("Must allocate candidate IP for re-requested lease");
            assert!(ip >= Ipv4Addr::new(192, 168, 1, 2) && ip <= Ipv4Addr::new(192, 168, 1, 254));
        }
    }

    #[test]
    fn test_lease_table_static_reservations() {
        let net: ipnet::Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);

        let reserved_mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let reserved_ip = Ipv4Addr::new(192, 168, 1, 2);

        let static_leases = vec![StaticLease {
            mac: reserved_mac,
            ip: reserved_ip,
            hostname: Some("printer".to_string()),
        }];

        let mut table = LeaseTable::with_static_leases(static_leases);

        // 1. Dynamic client allocating should skip the reserved IP (192.168.1.2)
        let dynamic_mac = MacAddr::new(0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee);
        let dyn_ip = table
            .allocate_candidate(dynamic_mac, net, server_ip)
            .expect("dynamic IP");
        assert_eq!(dyn_ip, Ipv4Addr::new(192, 168, 1, 3));

        // 2. Reserved client allocating should receive its reserved IP
        let res_ip = table
            .allocate_candidate(reserved_mac, net, server_ip)
            .expect("reserved IP");
        assert_eq!(res_ip, reserved_ip);

        // 3. Dynamic client requesting the reserved IP should be rejected
        let invalid_confirm = table.validate_and_confirm(
            dynamic_mac,
            Some(reserved_ip),
            server_ip,
            net,
            Duration::from_secs(3600),
            None,
        );
        assert_eq!(invalid_confirm, None);

        // 4. Reserved client requesting wrong IP should be rejected
        let wrong_ip_confirm = table.validate_and_confirm(
            reserved_mac,
            Some(Ipv4Addr::new(192, 168, 1, 50)),
            server_ip,
            net,
            Duration::from_secs(3600),
            None,
        );
        assert_eq!(wrong_ip_confirm, None);

        // 5. Reserved client confirming its reserved IP succeeds with configured hostname
        let valid_confirm = table.validate_and_confirm(
            reserved_mac,
            Some(reserved_ip),
            server_ip,
            net,
            Duration::from_secs(3600),
            Some("client-custom".to_string()),
        );
        assert!(valid_confirm.is_some());
        let conf = valid_confirm.unwrap();
        assert_eq!(conf.ip, reserved_ip);
        assert_eq!(conf.hostname, Some("printer".to_string()));

        // Active leases list reflects static reservation
        let active = table.get_active_leases();
        let static_entry = active.iter().find(|e| e.mac == reserved_mac);
        assert!(static_entry.is_some());
        let entry = static_entry.unwrap();
        assert_eq!(entry.ip, reserved_ip);
        assert_eq!(entry.hostname.as_deref(), Some("printer"));
        assert!(entry.is_static);
    }

    #[test]
    fn test_dynamic_lease_cannot_hijack_router_or_static_reservation_hostname() {
        let net: ipnet::Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);
        let static_mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let rogue_mac = MacAddr::new(0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee);

        let mut table = LeaseTable::with_static_leases(vec![StaticLease {
            mac: static_mac,
            ip: Ipv4Addr::new(192, 168, 1, 50),
            hostname: Some("nas".to_string()),
        }]);

        // 1. Rogue client cannot claim "router" (any case)
        assert!(table.is_hostname_taken_by_other("router", rogue_mac));
        assert!(table.is_hostname_taken_by_other("ROUTER", rogue_mac));
        let conf_router = table
            .validate_and_confirm(
                rogue_mac,
                Some(Ipv4Addr::new(192, 168, 1, 10)),
                server_ip,
                net,
                Duration::from_secs(3600),
                Some("router".to_string()),
            )
            .expect("Lease itself still succeeds without hijacked hostname");
        assert_eq!(conf_router.hostname, None);

        // 2. Rogue client cannot claim a static reservation's hostname even while offline
        assert!(table.is_hostname_taken_by_other("nas", rogue_mac));
        assert!(table.is_hostname_taken_by_other("NAS", rogue_mac));
        let conf_static = table
            .validate_and_confirm(
                rogue_mac,
                Some(Ipv4Addr::new(192, 168, 1, 10)),
                server_ip,
                net,
                Duration::from_secs(3600),
                Some("nas".to_string()),
            )
            .expect("Lease succeeds without hijacked static hostname");
        assert_eq!(conf_static.hostname, None);

        // 3. Static client itself can still claim its own reserved hostname
        assert!(!table.is_hostname_taken_by_other("nas", static_mac));
    }

    #[tokio::test]
    async fn test_check_conflict_deterministic_and_allocated_ips_preserved_on_remove() {
        let leases = spawn_lease_actor();
        let net: ipnet::Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);

        // Run across many MAC pairs to rule out HashMap iteration order luck
        for i in 1..=32u8 {
            let client_mac = MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x01, i);
            let conflict_mac = MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x02, i);
            let ip = Ipv4Addr::new(192, 168, 1, 100 + i);

            leases
                .confirm_lease(client_mac, ip, Duration::from_secs(60), None)
                .await;
            leases.add_neighbor(conflict_mac, ip).await;

            assert!(
                leases.check_conflict(ip, client_mac).await,
                "Conflict must always be detected regardless of HashMap order (iter {})",
                i
            );
        }

        // Direct LeaseTable test: removing client_mac must keep IP in allocated_ips while conflict_mac holds it
        let mut table = LeaseTable::new();
        let client_mac = MacAddr::new(0x02, 0xaa, 0x00, 0x00, 0x00, 0x01);
        let conflict_mac = MacAddr::new(0x02, 0xbb, 0x00, 0x00, 0x00, 0x02);
        let shared_ip = Ipv4Addr::new(192, 168, 1, 2);

        table.insert(
            client_mac,
            ClientLease {
                ip: shared_ip,
                expiry: Instant::now() + Duration::from_secs(60),
                hostname: None,
            },
        );
        table.update_from_neighbor(conflict_mac, shared_ip);
        table.remove(&client_mac);

        assert!(
            !table.is_ip_available(shared_ip),
            "IP still held by conflict_mac must remain marked allocated after removing client_mac"
        );
        let next_ip = table.next_available_ip(net, server_ip).unwrap();
        assert_ne!(next_ip, shared_ip);
    }

    #[test]
    fn test_validate_request_ip_rejects_active_conflict_hold() {
        let mut table = LeaseTable::new();
        let net: ipnet::Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);
        let mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let conflicted_ip = Ipv4Addr::new(192, 168, 1, 42);

        table.record_conflict(conflicted_ip, Duration::from_secs(60));
        assert_eq!(
            table.validate_request_ip(mac, Some(conflicted_ip), server_ip, net),
            None
        );
        assert_eq!(
            table.validate_and_confirm(
                mac,
                Some(conflicted_ip),
                server_ip,
                net,
                Duration::from_secs(3600),
                None,
            ),
            None
        );
    }

    #[test]
    fn test_update_from_neighbor_does_not_overwrite_live_dynamic_lease() {
        let mut table = LeaseTable::new();
        let mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let leased_ip = Ipv4Addr::new(192, 168, 1, 50);
        let alt_ip = Ipv4Addr::new(192, 168, 1, 99);

        table.insert(
            mac,
            ClientLease {
                ip: leased_ip,
                expiry: Instant::now() + Duration::from_secs(3600),
                hostname: Some("laptop".to_string()),
            },
        );

        // Neighbor blip for the same MAC at a different IP must NOT clobber the active lease
        table.update_from_neighbor(mac, alt_ip);
        let lease = table.get(&mac).unwrap();
        assert_eq!(lease.ip, leased_ip);
        assert_eq!(lease.hostname.as_deref(), Some("laptop"));
        assert!(!table.is_ip_available(leased_ip));

        // Multicast MACs are also ignored
        let mcast_mac = MacAddr::new(0x01, 0x00, 0x5e, 0x00, 0x00, 0x01);
        table.update_from_neighbor(mcast_mac, alt_ip);
        assert!(table.get(&mcast_mac).is_none());
    }

    #[test]
    fn test_static_lease_respects_conflict_hold_and_eviction_omits_static_hostname() {
        let net: ipnet::Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let server_ip = Ipv4Addr::new(192, 168, 1, 1);
        let mac = MacAddr::new(0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee);
        let reserved_ip = Ipv4Addr::new(192, 168, 1, 50);

        let mut table = LeaseTable::with_static_leases(vec![StaticLease {
            mac,
            ip: reserved_ip,
            hostname: Some("nas".to_string()),
        }]);

        // Active conflict hold blocks allocate_candidate even for a static lease
        table.record_conflict(reserved_ip, Duration::from_secs(60));
        assert_eq!(table.allocate_candidate(mac, net, server_ip), None);

        // Evicting an expired static lease must not emit a DeregisterLocalHost name
        table.insert(
            mac,
            ClientLease {
                ip: reserved_ip,
                expiry: Instant::now() - Duration::from_secs(1),
                hostname: Some("nas".to_string()),
            },
        );
        assert!(table.evict_expired().is_empty());
    }

    #[tokio::test]
    async fn test_get_existing_ip_ignores_expired_and_conflicted_leases() {
        let leases = spawn_lease_actor();
        let mac = MacAddr::new(0x02, 0x01, 0x02, 0x03, 0x04, 0x05);
        let ip = Ipv4Addr::new(192, 168, 1, 50);

        // Zero-duration lease expires immediately
        leases
            .confirm_lease(mac, ip, Duration::from_secs(0), None)
            .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(leases.get_existing_ip(mac).await, None);

        // Active lease placed under conflict hold must not be returned
        leases
            .confirm_lease(mac, ip, Duration::from_secs(60), None)
            .await;
        assert_eq!(leases.get_existing_ip(mac).await, Some(ip));
        leases.record_conflict(ip, Duration::from_secs(60)).await;
        assert_eq!(leases.get_existing_ip(mac).await, None);
    }
}
