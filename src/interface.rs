//! Dynamic interface lifecycle management and service dependency coordination.
//!
//! This module monitors interface state events from the Linux kernel using Netlink multicast,
//! handles interface renaming based on MAC address mapping to avoid conflicts, configures IP addresses,
//! and orchestrates starting/stopping dependent network services when links appear or disappear.

use crate::error::RouterError;
use crate::init::watchdog::{
    HeartbeatSender, MonitoredService, register_monitored_service, send_service_heartbeat,
    unregister_monitored_service,
};
use crate::network;
use crate::services::{self, Service};
use futures_util::{StreamExt, TryStreamExt};
use log::{debug, error, info, warn};
use pnet::util::MacAddr;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::{LinkUnspec, MulticastGroup};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::time::sleep;

const INTERFACE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);

/// Dynamic Router Service wrapper for execution management.
pub enum RouterService {
    /// WAN DHCP Client service.
    DhcpClient(services::DhcpClient),
    /// SNTP Client time synchronization service.
    SntpClient(services::SntpClient),
    /// LAN Manager service.
    LanManager(services::LanManager),
    /// Observability HTTP and Web Dashboard service.
    Observability(services::ObservabilityService),
}

impl RouterService {
    /// Returns the watchdog service identity associated with this interface service, if any.
    pub const fn monitored_service(&self) -> Option<MonitoredService> {
        match self {
            RouterService::DhcpClient(_) => Some(MonitoredService::DhcpClient),
            RouterService::LanManager(_) => Some(MonitoredService::LanManager),
            RouterService::SntpClient(_) | RouterService::Observability(_) => None,
        }
    }
}

impl Service for RouterService {
    /// Starts the encapsulated router service.
    async fn start(&mut self) -> Result<(), services::ServiceError> {
        match self {
            RouterService::DhcpClient(s) => s.start().await,
            RouterService::SntpClient(s) => s.start().await,
            RouterService::LanManager(s) => s.start().await,
            RouterService::Observability(s) => s.start().await,
        }
    }

    /// Stops the encapsulated router service.
    async fn stop(&mut self) -> Result<(), services::ServiceError> {
        match self {
            RouterService::DhcpClient(s) => s.stop().await,
            RouterService::SntpClient(s) => s.stop().await,
            RouterService::LanManager(s) => s.stop().await,
            RouterService::Observability(s) => s.stop().await,
        }
    }
}

/// Representation of a managed network interface.
pub struct ManagedInterface {
    /// The target name of the interface (e.g., "wan", "lan").
    pub name: String,
    /// The target MAC address mapping to detect and identify the hardware interface.
    pub mac: MacAddr,
    /// Collection of active services bound to this interface.
    pub active_services: Vec<RouterService>,
    /// The resolved Linux kernel interface index, if currently detected and active.
    pub active_index: Option<u32>,
}

impl ManagedInterface {
    /// Creates a new managed interface description with its dependent services.
    pub fn new(name: String, mac: MacAddr, active_services: Vec<RouterService>) -> Self {
        Self {
            name,
            mac,
            active_services,
            active_index: None,
        }
    }

    /// Starts all instantiated services bound to this interface.
    pub async fn start_services(&mut self, heartbeat_tx: Option<&HeartbeatSender>) {
        for service in &mut self.active_services {
            if let Some(monitored) = service.monitored_service() {
                register_monitored_service(heartbeat_tx, monitored).await;
            }
            if let Err(e) = service.start().await {
                error!(
                    "[interface] Failed to start service on interface {}: {}",
                    self.name, e
                );
            }
        }
    }

    /// Stops and terminates all running services bound to this interface.
    pub async fn stop_services(&mut self, heartbeat_tx: Option<&HeartbeatSender>) {
        for service in &mut self.active_services {
            if let Some(monitored) = service.monitored_service() {
                unregister_monitored_service(heartbeat_tx, monitored).await;
            }
            if let Err(e) = service.stop().await {
                error!(
                    "[interface] Failed to stop service on interface {}: {}",
                    self.name, e
                );
            }
        }
    }
}

fn read_sysfs_net_attr(iface_name: &str, attr: &str) -> Option<String> {
    let path = format!("/sys/class/net/{}/{}", iface_name, attr);
    std::fs::read_to_string(path).ok()
}

fn parse_link_speed_str(content: &str) -> String {
    content
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&mbps| mbps > 0)
        .map(|mbps| format!("{} Mbps", mbps))
        .unwrap_or_else(|| "unknown".to_string())
}

fn get_link_speed(iface_name: &str) -> String {
    read_sysfs_net_attr(iface_name, "speed")
        .map(|s| parse_link_speed_str(&s))
        .unwrap_or_else(|| "unknown".to_string())
}

fn parse_carrier_file_content(content: &str) -> Option<bool> {
    match content.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn parse_operstate_str(content: &str) -> Option<bool> {
    match content.trim() {
        "up" => Some(true),
        "down" | "lowerlayerdown" | "dormant" => Some(false),
        _ => None,
    }
}

fn get_interface_carrier(iface_name: &str) -> Option<bool> {
    if let Some(content) = read_sysfs_net_attr(iface_name, "carrier")
        && let Some(carrier) = parse_carrier_file_content(&content)
    {
        return Some(carrier);
    }
    read_sysfs_net_attr(iface_name, "operstate").and_then(|s| parse_operstate_str(&s))
}

async fn poll_interface_carrier_states_async(
    interfaces: &[ManagedInterface],
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
) {
    let targets: Vec<(u32, String, MacAddr)> = interfaces
        .iter()
        .filter_map(|iface| Some((iface.active_index?, iface.name.clone(), iface.mac)))
        .collect();
    if targets.is_empty() {
        return;
    }
    let Ok(samples) = tokio::task::spawn_blocking(move || {
        targets
            .into_iter()
            .filter_map(|(idx, name, mac)| {
                let carrier = get_interface_carrier(&name)?;
                Some((idx, name, mac, carrier))
            })
            .collect::<Vec<_>>()
    })
    .await
    else {
        return;
    };
    for (index, name, mac, carrier) in samples {
        update_carrier_state(index, &name, mac, carrier, link_states);
    }
}

#[cfg(test)]
fn poll_interface_carrier_states_with_reader<F>(
    interfaces: &[ManagedInterface],
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    carrier_reader: F,
) where
    F: Fn(&str) -> Option<bool>,
{
    for iface in interfaces {
        let Some(index) = iface.active_index else {
            continue;
        };
        let Some(carrier) = carrier_reader(&iface.name) else {
            continue;
        };
        update_carrier_state(index, &iface.name, iface.mac, carrier, link_states);
    }
}

fn log_carrier_transition(name: &str, mac: MacAddr, carrier: bool) {
    if carrier {
        let speed = get_link_speed(name);
        info!(
            "[interface] Interface {} (MAC: {}) got link (speed: {})",
            name, mac, speed
        );
    } else {
        warn!("[interface] Interface {} (MAC: {}) lost link", name, mac);
    }
}

fn update_carrier_state(
    index: u32,
    name: &str,
    mac: MacAddr,
    carrier: bool,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
) {
    match link_states.get_mut(&index) {
        Some(state) => {
            // Keep cached name and MAC fresh even when carrier state did not change.
            state.0 = name.to_string();
            state.1 = mac;
            if state.2 == carrier {
                return;
            }
            state.2 = carrier;
            log_carrier_transition(name, mac, carrier);
        }
        None => {
            link_states.insert(index, (name.to_string(), mac, carrier));
            if carrier {
                log_carrier_transition(name, mac, carrier);
            }
        }
    }
}

fn if_indextoname(index: u32) -> Option<String> {
    std::fs::read_dir("/sys/class/net").ok()?.find_map(|entry| {
        let entry = entry.ok()?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let ifindex = read_sysfs_net_attr(&name, "ifindex")?
            .trim()
            .parse::<u32>()
            .ok()?;
        (ifindex == index).then_some(name)
    })
}

/// Subscribes to Netlink link multicast groups and monitors the lifecycle of all managed interfaces.
///
/// Deduplicates dynamic hardware detection logs, handles interface renaming on match,
/// and manages dynamic service transitions.
async fn initial_link_scan(handle: &rtnetlink::Handle) -> HashMap<u32, (String, MacAddr, bool)> {
    let mut link_states = HashMap::new();
    let mut links = handle.link().get().execute();

    while let Some(link_msg) = links.try_next().await.unwrap_or(None) {
        let index = link_msg.header.index;
        let (name, address) = parse_link_attributes(link_msg.attributes);
        if let (Some(n), Some(addr)) = (name, address)
            && n != "lo"
        {
            if let Err(e) = network::ensure_interface_up(&n).await {
                debug!("[interface] Failed to bring interface {} up: {}", n, e);
            }

            let has_link = link_msg.header.flags.contains(LinkFlags::LowerUp);
            update_carrier_state(index, &n, addr, has_link, &mut link_states);
        }
    }
    link_states
}

async fn activate_startup_interfaces(
    interfaces: &mut [ManagedInterface],
    detected_indices: &mut HashSet<u32>,
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    for iface in interfaces {
        if let Some((index, name)) = find_interface_by_mac(iface.mac).await {
            info!(
                "[interface] Interface {} (MAC: {}) detected at startup. Renaming and starting services...",
                iface.name, iface.mac
            );
            if let Err(e) = activate_interface(iface, index, &name, heartbeat_tx).await {
                error!(
                    "[interface] Failed to activate interface {} on startup: {}",
                    iface.name, e
                );
            } else {
                detected_indices.insert(index);
            }
        }
    }
}

async fn handle_netlink_payload(
    payload: NetlinkPayload<RouteNetlinkMessage>,
    interfaces: &mut [ManagedInterface],
    detected_indices: &mut HashSet<u32>,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    let NetlinkPayload::InnerMessage(rtnl_msg) = payload else {
        return;
    };
    if let Err(e) = process_netlink_message(
        rtnl_msg,
        interfaces,
        detected_indices,
        link_states,
        heartbeat_tx,
    )
    .await
    {
        error!(
            "[interface] Interface monitoring or configuration error: {}",
            e
        );
    }
}

async fn stop_all_managed_interfaces(
    interfaces: &mut [ManagedInterface],
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    for iface in interfaces {
        if iface.active_index.is_some() {
            iface.stop_services(heartbeat_tx).await;
            iface.active_index = None;
        }
    }
}

pub async fn monitor_interfaces(
    mut interfaces: Vec<ManagedInterface>,
    heartbeat_tx: Option<HeartbeatSender>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    send_service_heartbeat(heartbeat_tx.as_ref(), MonitoredService::InterfaceMonitor);

    let (connection, handle, mut messages) =
        match rtnetlink::new_multicast_connection(&[MulticastGroup::Link]) {
            Ok(res) => res,
            Err(e) => {
                error!(
                    "[interface] Failed to create Netlink multicast socket: {}",
                    e
                );
                return;
            }
        };
    let conn_handle = tokio::spawn(connection);

    let mut link_states = initial_link_scan(&handle).await;
    let mut detected_indices = HashSet::new();
    activate_startup_interfaces(
        &mut interfaces,
        &mut detected_indices,
        heartbeat_tx.as_ref(),
    )
    .await;

    while !*shutdown_rx.borrow() {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = sleep(INTERFACE_HEARTBEAT_INTERVAL) => {
                send_service_heartbeat(heartbeat_tx.as_ref(), MonitoredService::InterfaceMonitor);
                poll_interface_carrier_states_async(&interfaces, &mut link_states).await;
            }
            msg = messages.next() => {
                let Some((message, _addr)) = msg else { break; };
                send_service_heartbeat(heartbeat_tx.as_ref(), MonitoredService::InterfaceMonitor);
                handle_netlink_payload(
                    message.payload,
                    &mut interfaces,
                    &mut detected_indices,
                    &mut link_states,
                    heartbeat_tx.as_ref(),
                )
                .await;
            }
        }
    }

    conn_handle.abort();
    stop_all_managed_interfaces(&mut interfaces, heartbeat_tx.as_ref()).await;
}

/// Helper function to parse link attributes from a LinkMessage.
fn parse_link_attributes(attributes: Vec<LinkAttribute>) -> (Option<String>, Option<MacAddr>) {
    let mut name = None;
    let mut address = None;
    for nla in attributes {
        match nla {
            LinkAttribute::IfName(n) => name = Some(n),
            LinkAttribute::Address(addr) => {
                address = services::utils::mac_from_slice(&addr).ok();
            }
            _ => {}
        }
    }
    (name, address)
}

/// Formats and logs the newly detected network device's MAC address.
fn log_detected_device(name: &str, mac: MacAddr) {
    info!(
        "[interface] Detected network device: {} (MAC: {})",
        name, mac
    );
}

/// Helper function to route incoming Netlink route messages to their handlers.
async fn process_netlink_message(
    rtnl_msg: RouteNetlinkMessage,
    interfaces: &mut [ManagedInterface],
    detected_indices: &mut HashSet<u32>,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    heartbeat_tx: Option<&HeartbeatSender>,
) -> Result<(), RouterError> {
    match rtnl_msg {
        RouteNetlinkMessage::NewLink(link_msg) => {
            handle_new_link_event(
                link_msg,
                interfaces,
                detected_indices,
                link_states,
                heartbeat_tx,
            )
            .await?;
        }
        RouteNetlinkMessage::DelLink(link_msg) => {
            handle_del_link_event(
                link_msg,
                interfaces,
                detected_indices,
                link_states,
                heartbeat_tx,
            )
            .await;
        }
        _ => {}
    }
    Ok(())
}

/// Handles incoming NewLink netlink events by parsing attributes and routing to managed interfaces.
async fn handle_new_link_event(
    link_msg: LinkMessage,
    interfaces: &mut [ManagedInterface],
    detected_indices: &mut HashSet<u32>,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    heartbeat_tx: Option<&HeartbeatSender>,
) -> Result<(), RouterError> {
    let index = link_msg.header.index;
    let (name, address) = parse_link_attributes(link_msg.attributes);

    let (n, addr) = if let (Some(name_val), Some(addr_val)) = (name.clone(), address) {
        (name_val, addr_val)
    } else if let Some(cached) = link_states.get(&index) {
        let name_resolved = name.unwrap_or_else(|| cached.0.clone());
        let addr_resolved = address.unwrap_or(cached.1);
        (name_resolved, addr_resolved)
    } else {
        let Some(name_resolved) = name.or_else(|| if_indextoname(index)) else {
            return Ok(());
        };
        let addr_resolved = address.unwrap_or(MacAddr::new(0, 0, 0, 0, 0, 0));
        (name_resolved, addr_resolved)
    };

    if n == "lo" {
        return Ok(());
    }

    let has_link = link_msg.header.flags.contains(LinkFlags::LowerUp);
    update_carrier_state(index, &n, addr, has_link, link_states);

    // 1. Dedup and log detection of any new physical/USB interface
    if detected_indices.insert(index) {
        log_detected_device(&n, addr);
        // Ensure the newly detected interface is administratively UP to enable link negotiation
        if let Err(e) = network::ensure_interface_up(&n).await {
            debug!("[interface] Failed to ensure interface {} up: {}", n, e);
        }
    }

    // 2. Route hotplug matching to the respective managed interface without stale-name collision
    execute_new_link_action(
        classify_new_link_action(interfaces, index, &n, addr),
        interfaces,
        index,
        &n,
        addr,
        link_states,
        heartbeat_tx,
    )
    .await;
    Ok(())
}

async fn execute_new_link_action(
    action: NewLinkAction,
    interfaces: &mut [ManagedInterface],
    index: u32,
    current_name: &str,
    addr: MacAddr,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    match action {
        NewLinkAction::MatchManaged(iface_idx) => {
            let iface = &mut interfaces[iface_idx];
            if let Err(e) =
                handle_matched_managed_link(iface, index, current_name, heartbeat_tx).await
            {
                error!(
                    "[interface] Failed to handle matched interface {}: {}",
                    iface.name, e
                );
            } else if let Some(entry) = link_states.get_mut(&index) {
                entry.0 = iface.name.clone();
                entry.1 = addr;
            }
        }
        NewLinkAction::RenameCollision {
            target_name,
            temp_name,
        } => {
            warn!(
                "[interface] Interface name collision: renaming existing interface {} (index {}) to {} to free up the name",
                target_name, index, temp_name
            );
            if let Err(e) = rename_interface_by_index(index, &temp_name).await {
                error!(
                    "[interface] Failed to rename colliding interface {} (index {}): {}",
                    target_name, index, e
                );
            } else if let Some(entry) = link_states.get_mut(&index) {
                entry.0 = temp_name;
            }
        }
        NewLinkAction::Ignore => {}
    }
}

#[derive(Debug, PartialEq, Eq)]
enum NewLinkAction {
    MatchManaged(usize),
    RenameCollision {
        target_name: String,
        temp_name: String,
    },
    Ignore,
}

fn classify_new_link_action(
    interfaces: &[ManagedInterface],
    index: u32,
    name: &str,
    mac: MacAddr,
) -> NewLinkAction {
    if let Some(pos) = interfaces.iter().position(|iface| iface.mac == mac) {
        return NewLinkAction::MatchManaged(pos);
    }
    if let Some(colliding) = interfaces.iter().find(|iface| iface.name == name) {
        return NewLinkAction::RenameCollision {
            target_name: colliding.name.clone(),
            temp_name: format!("{}_old_{}", colliding.name, index),
        };
    }
    NewLinkAction::Ignore
}

async fn handle_matched_managed_link(
    iface: &mut ManagedInterface,
    index: u32,
    current_name: &str,
    heartbeat_tx: Option<&HeartbeatSender>,
) -> Result<(), RouterError> {
    if iface.active_index.is_none() {
        info!(
            "[interface] Interface {} (MAC: {}) appeared. Renaming and starting services...",
            iface.name, iface.mac
        );
        activate_interface(iface, index, current_name, heartbeat_tx).await?;
    } else if iface.active_index == Some(index) {
        network::ensure_interface_up(&iface.name).await?;
    }
    Ok(())
}

/// Handles incoming DelLink netlink events by removing from detected index and stopping active services.
async fn handle_del_link_event(
    link_msg: LinkMessage,
    interfaces: &mut [ManagedInterface],
    detected_indices: &mut HashSet<u32>,
    link_states: &mut HashMap<u32, (String, MacAddr, bool)>,
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    let index = link_msg.header.index;
    detected_indices.remove(&index);
    if let Some((n, addr, has_link)) = link_states.remove(&index)
        && has_link
    {
        warn!("[interface] Interface {} (MAC: {}) lost link", n, addr);
    }
    for iface in interfaces {
        handle_del_link(iface, index, heartbeat_tx).await;
    }
}

/// Helper function to perform renaming, IP configuration, and start dependent services.
async fn activate_interface(
    iface: &mut ManagedInterface,
    index: u32,
    current_name: &str,
    heartbeat_tx: Option<&HeartbeatSender>,
) -> Result<(), RouterError> {
    rename_and_up_interface(&iface.name, iface.mac, index, current_name).await?;
    network::ensure_interface_up(&iface.name).await?;
    iface.start_services(heartbeat_tx).await;
    iface.active_index = Some(index);
    Ok(())
}

/// Handles dynamic cleanup of services when an active interface disappears.
async fn handle_del_link(
    iface: &mut ManagedInterface,
    index: u32,
    heartbeat_tx: Option<&HeartbeatSender>,
) {
    if iface.active_index == Some(index) {
        warn!(
            "[interface] Interface {} (MAC: {}) disappeared. Stopping and deleting services...",
            iface.name, iface.mac
        );
        iface.stop_services(heartbeat_tx).await;
        iface.active_index = None;
    }
}

async fn acquire_rtnetlink_handle()
-> Result<tokio::sync::OwnedMutexGuard<rtnetlink::Handle>, RouterError> {
    Ok(network::shared_rtnetlink_handle().await?)
}

/// Finds the kernel interface index and current name matching the target MAC address.
pub async fn find_interface_by_mac(target_mac: MacAddr) -> Option<(u32, String)> {
    let handle = acquire_rtnetlink_handle().await.ok()?;

    let mut links = handle.link().get().execute();
    while let Ok(Some(link)) = links.try_next().await {
        let index = link.header.index;
        let (name, address) = parse_link_attributes(link.attributes);
        if let (Some(n), Some(addr)) = (name, address)
            && addr == target_mac
        {
            return Some((index, n));
        }
    }
    None
}

async fn free_colliding_interface_name(
    target_name: &str,
    target_index: u32,
) -> Result<(), RouterError> {
    let handle = acquire_rtnetlink_handle().await?;
    let mut colliding = Vec::new();
    {
        let mut links = handle.link().get().execute();
        while let Ok(Some(link)) = links.try_next().await {
            let index = link.header.index;
            let (name, _) = parse_link_attributes(link.attributes);
            if index != target_index && name.as_deref() == Some(target_name) {
                let temp_name = format!("{}_old_{}", target_name, index);
                colliding.push((index, temp_name));
            }
        }
    }

    for (index, temp_name) in colliding {
        warn!(
            "[interface] Interface name collision: renaming existing interface {} (index {}) to {} to free up the name",
            target_name, index, temp_name
        );
        rename_interface_with_handle(&handle, index, &temp_name).await?;
    }
    Ok(())
}

/// Renames the interface to its configured target name and brings it up.
pub async fn rename_and_up_interface(
    target_name: &str,
    mac: MacAddr,
    index: u32,
    current_name: &str,
) -> Result<(), RouterError> {
    if current_name == target_name {
        return Ok(());
    }

    free_colliding_interface_name(target_name, index).await?;

    info!(
        "[interface] Renaming interface {} (index {}) to {} based on MAC {}",
        current_name, index, target_name, mac
    );

    rename_interface_by_index(index, target_name).await?;
    info!(
        "[interface] Renamed interface from {} to {} (index {})",
        current_name, target_name, index
    );
    Ok(())
}

/// Utility function to rename an interface by kernel index via netlink.
async fn rename_interface_by_index(index: u32, new_name: &str) -> Result<(), RouterError> {
    let handle = acquire_rtnetlink_handle().await?;
    rename_interface_with_handle(&handle, index, new_name).await
}

async fn rename_interface_with_handle(
    handle: &rtnetlink::Handle,
    index: u32,
    new_name: &str,
) -> Result<(), RouterError> {
    let msg_down = LinkUnspec::new_with_index(index).down().build();
    handle.link().change(msg_down).execute().await?;

    let msg_name = LinkUnspec::new_with_index(index)
        .name(new_name.to_string())
        .build();
    if let Err(e) = handle.link().change(msg_name).execute().await {
        // Restore interface to UP so a failed rename does not leave the NIC down.
        let msg_restore_up = LinkUnspec::new_with_index(index).up().build();
        let _ = handle.link().change(msg_restore_up).execute().await;
        return Err(e.into());
    }

    let msg_up = LinkUnspec::new_with_index(index).up().build();
    handle.link().change(msg_up).execute().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_carrier_file_content() {
        assert_eq!(parse_carrier_file_content("1\n"), Some(true));
        assert_eq!(parse_carrier_file_content("1"), Some(true));
        assert_eq!(parse_carrier_file_content("0\n"), Some(false));
        assert_eq!(parse_carrier_file_content("0"), Some(false));
        assert_eq!(parse_carrier_file_content("invalid"), None);
        assert_eq!(parse_carrier_file_content(""), None);
    }

    #[test]
    fn test_parse_link_speed_str() {
        assert_eq!(parse_link_speed_str("1000\n"), "1000 Mbps");
        assert_eq!(parse_link_speed_str("100"), "100 Mbps");
        assert_eq!(parse_link_speed_str("0"), "unknown");
        assert_eq!(parse_link_speed_str("-1"), "unknown");
        assert_eq!(parse_link_speed_str("invalid"), "unknown");
    }

    #[test]
    fn test_update_carrier_state_transitions() {
        let mut link_states = HashMap::new();
        let mac = MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);

        // Initial insertion with carrier = true
        update_carrier_state(10, "eth0", mac, true, &mut link_states);
        assert_eq!(link_states.get(&10), Some(&("eth0".to_string(), mac, true)));

        // No transition (carrier = true again) -> remains true
        update_carrier_state(10, "eth0", mac, true, &mut link_states);
        assert_eq!(link_states.get(&10), Some(&("eth0".to_string(), mac, true)));

        // Transition to carrier = false
        update_carrier_state(10, "eth0", mac, false, &mut link_states);
        assert_eq!(
            link_states.get(&10),
            Some(&("eth0".to_string(), mac, false))
        );

        // Transition back to carrier = true
        update_carrier_state(10, "eth0", mac, true, &mut link_states);
        assert_eq!(link_states.get(&10), Some(&("eth0".to_string(), mac, true)));
    }

    #[test]
    fn test_parse_operstate_str() {
        assert_eq!(parse_operstate_str("up\n"), Some(true));
        assert_eq!(parse_operstate_str("up"), Some(true));
        assert_eq!(parse_operstate_str("down\n"), Some(false));
        assert_eq!(parse_operstate_str("lowerlayerdown"), Some(false));
        assert_eq!(parse_operstate_str("dormant"), Some(false));
        assert_eq!(parse_operstate_str("unknown"), None);
        assert_eq!(parse_operstate_str(""), None);
    }

    #[test]
    fn test_poll_interface_carrier_states_mock_reader() {
        let mac = MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
        let mut iface = ManagedInterface::new("wan".to_string(), mac, vec![]);
        iface.active_index = Some(5);
        let interfaces = vec![iface];

        let mut link_states = HashMap::new();
        link_states.insert(5, ("wan".to_string(), mac, true));

        // Poll with reader reporting carrier down (false)
        poll_interface_carrier_states_with_reader(&interfaces, &mut link_states, |_| Some(false));
        assert_eq!(link_states.get(&5), Some(&("wan".to_string(), mac, false)));

        // Poll with reader reporting carrier restored (true)
        poll_interface_carrier_states_with_reader(&interfaces, &mut link_states, |_| Some(true));
        assert_eq!(link_states.get(&5), Some(&("wan".to_string(), mac, true)));

        // Poll with reader reporting None (driver error/missing) -> state unchanged
        poll_interface_carrier_states_with_reader(&interfaces, &mut link_states, |_| None);
        assert_eq!(link_states.get(&5), Some(&("wan".to_string(), mac, true)));
    }

    #[test]
    fn test_parse_link_attributes() {
        let attributes = vec![
            LinkAttribute::IfName("wan".to_string()),
            LinkAttribute::Address(vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        ];
        let (name, mac) = parse_link_attributes(attributes);
        assert_eq!(name, Some("wan".to_string()));
        assert_eq!(mac, Some(MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)));
    }

    #[test]
    fn test_read_sysfs_net_attr_nonexistent() {
        assert_eq!(
            read_sysfs_net_attr("non_existent_device_12345", "speed"),
            None
        );
    }

    #[tokio::test]
    async fn test_managed_interface_creation_and_lifecycle() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let mut iface = ManagedInterface::new("wan".to_string(), mac, Vec::new());
        assert_eq!(iface.name, "wan");
        assert_eq!(iface.mac, mac);
        assert_eq!(iface.active_index, None);
        assert!(iface.active_services.is_empty());

        iface.start_services(None).await;
        iface.stop_services(None).await;
    }

    #[tokio::test]
    async fn test_handle_del_link_resets_active_index() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let mut iface = ManagedInterface::new("wan".to_string(), mac, Vec::new());
        iface.active_index = Some(42);

        // Deleting non-matching index does nothing
        handle_del_link(&mut iface, 99, None).await;
        assert_eq!(iface.active_index, Some(42));

        // Deleting matching index stops services and resets active_index
        handle_del_link(&mut iface, 42, None).await;
        assert_eq!(iface.active_index, None);
    }

    #[test]
    fn test_router_service_monitored_service_mapping() {
        let (lease_tx, lease_rx) = tokio::sync::watch::channel(services::WanLease::default());
        let (sntp_tx, _) =
            tokio::sync::watch::channel(services::observability::SntpStatus::default());

        let dhcp =
            RouterService::DhcpClient(services::DhcpClient::new("wan".to_string(), lease_tx));
        assert_eq!(dhcp.monitored_service(), Some(MonitoredService::DhcpClient));

        let sntp = RouterService::SntpClient(services::SntpClient::new(lease_rx, sntp_tx));
        assert_eq!(sntp.monitored_service(), None);
    }

    #[test]
    fn test_if_indextoname_nonexistent() {
        assert_eq!(if_indextoname(999999), None);
    }

    #[test]
    fn test_log_carrier_transition() {
        let mac = MacAddr::new(0x52, 0x54, 0x00, 0x12, 0x34, 0x56);
        log_carrier_transition("eth0", mac, true);
        log_carrier_transition("eth0", mac, false);
    }

    #[test]
    fn test_classify_new_link_prevents_stale_name_collision_when_mac_matches() {
        let wan_mac = MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x01);
        let lan_mac = MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x02);
        let other_mac = MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x99);
        let interfaces = vec![
            ManagedInterface::new("wan".to_string(), wan_mac, Vec::new()),
            ManagedInterface::new("lan".to_string(), lan_mac, Vec::new()),
        ];

        // WAN NIC arriving with kernel name "lan" must match WAN (index 0) and NEVER trigger
        // a collision rename against LAN.
        assert_eq!(
            classify_new_link_action(&interfaces, 3, "lan", wan_mac),
            NewLinkAction::MatchManaged(0)
        );
        // Unmanaged NIC arriving with kernel name "lan" triggers collision rename.
        assert_eq!(
            classify_new_link_action(&interfaces, 4, "lan", other_mac),
            NewLinkAction::RenameCollision {
                target_name: "lan".to_string(),
                temp_name: "lan_old_4".to_string(),
            }
        );
        // Unmanaged NIC with non-colliding name is ignored.
        assert_eq!(
            classify_new_link_action(&interfaces, 5, "eth9", other_mac),
            NewLinkAction::Ignore
        );
    }

    #[test]
    fn test_update_carrier_state_refreshes_cached_name_and_mac_when_carrier_unchanged() {
        let old_mac = MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x01);
        let new_mac = MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x02);
        let mut states = HashMap::new();
        update_carrier_state(3, "eth0", old_mac, true, &mut states);
        update_carrier_state(3, "wan", new_mac, true, &mut states);
        assert_eq!(states.get(&3), Some(&("wan".to_string(), new_mac, true)));
    }
}
