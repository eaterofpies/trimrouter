use crate::services::DHCP_CLIENT_SERVICE_NAME;
use crate::services::ipc::{DhcpClientParentToWorkerMsg, DhcpClientToParentMsg, IpcEndpoint};
use crate::services::utils::{
    CleanOption, DHCP_CLIENT_GID, DHCP_CLIENT_UID, mask_to_prefix_len as utils_mask_to_prefix_len,
    parse_dhcp_payload, read_interface_mac_sync, run_sandboxed_worker,
};
use dhcproto::v4::{DhcpOption, Flags, Message, MessageType, Opcode, OptionCode};
use log::{debug, error, info, warn};
use pnet::util::MacAddr;
use std::net::Ipv4Addr;
use std::os::unix::io::OwnedFd;
use std::time::{Duration, Instant};
use tokio::time::{Instant as TokioInstant, Interval, interval_at, sleep};

const DEFAULT_LEASE_SECS: u32 = 3600;
const MAX_RETRY_DELAY_SECS: u32 = 64;
const INITIAL_RETRY_DELAY_SECS: u32 = 4;
const MAX_REQUEST_RETRIES: u32 = 4;
const DEFAULT_SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const SOCKET_RESTART_DELAY_SECS: u64 = 5;
const BOUND_HEARTBEAT_INTERVAL_SECS: u64 = 3;
const WORKER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(BOUND_HEARTBEAT_INTERVAL_SECS);

fn create_heartbeat_interval(period: Duration) -> Interval {
    interval_at(TokioInstant::now() + period, period)
}

#[derive(Debug)]
pub enum DhcpError {
    Io(std::io::Error),
    Protocol(String),
    Nak,
    InterfaceNotFound(String),
    RtNetlink(rtnetlink::Error),
}

impl From<std::io::Error> for DhcpError {
    fn from(e: std::io::Error) -> Self {
        DhcpError::Io(e)
    }
}

impl From<rtnetlink::Error> for DhcpError {
    fn from(e: rtnetlink::Error) -> Self {
        DhcpError::RtNetlink(e)
    }
}

impl std::fmt::Display for DhcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DhcpError::Io(e) => write!(f, "IO error: {}", e),
            DhcpError::Protocol(s) => write!(f, "DHCP protocol error: {}", s),
            DhcpError::Nak => write!(f, "DHCPNAK received"),
            DhcpError::InterfaceNotFound(iface) => write!(f, "Interface not found: {}", iface),
            DhcpError::RtNetlink(e) => write!(f, "Netlink error: {}", e),
        }
    }
}

impl std::error::Error for DhcpError {}

#[derive(Clone, Debug)]
struct DhcpOffer {
    offered_ip: Ipv4Addr,
    server_ip: Option<Ipv4Addr>,
}

#[derive(Clone, Debug)]
struct DhcpAck {
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    server_ip: Option<Ipv4Addr>,
    lease_secs: u32,
    renewal_secs: Option<u32>,
    rebinding_secs: Option<u32>,
    dns_servers: Vec<Ipv4Addr>,
}

struct LeaseOptions {
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
    lease_secs: u32,
    renewal_secs: Option<u32>,
    rebinding_secs: Option<u32>,
}

enum ParseAckResult {
    Ack(DhcpAck),
    Nak,
    None,
}

pub(crate) struct DhcpClientInternal {
    mac: MacAddr,
    ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg>,
}

impl DhcpClientInternal {
    async fn run(&self) {
        loop {
            let phase_res = self.execute_phases().await;
            if let Err(e) = phase_res {
                if matches!(e, DhcpError::Protocol(ref s) if s == "IPC closed by parent") {
                    info!("[dhcp-client-worker] Parent closed IPC. Shutting down.");
                    break;
                }
                if !self.handle_phase_failure(e).await {
                    break;
                }
            }
        }
    }

    async fn execute_phases(&self) -> Result<(), DhcpError> {
        let (xid, offer) = self.discover_phase().await?;
        let ack = self.request_phase(xid, offer).await?;
        self.bound_phase(ack).await?;
        Ok(())
    }

    async fn handle_phase_failure(&self, e: DhcpError) -> bool {
        warn!(
            "[dhcp-client] Phase failed: {}. Retrying in {}s...",
            e, SOCKET_RESTART_DELAY_SECS
        );
        self.send_heartbeat().await;
        self.deconfigure().await;
        self.wait_restart_delay(Duration::from_secs(SOCKET_RESTART_DELAY_SECS))
            .await
    }

    async fn wait_restart_delay(&self, delay: Duration) -> bool {
        let deadline = TokioInstant::now() + delay;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return true,
                msg = self.ipc.recv() => match msg {
                    Ok(Some(
                        DhcpClientParentToWorkerMsg::RawPacket { .. }
                        | DhcpClientParentToWorkerMsg::LeaseRejected { .. },
                    )) => continue,
                    Ok(None) | Err(_) => {
                        info!("[dhcp-client-worker] Parent closed IPC. Shutting down.");
                        return false;
                    }
                },
            }
        }
    }

    async fn send_heartbeat(&self) {
        if let Err(e) = self.ipc.send(&DhcpClientToParentMsg::Heartbeat).await {
            debug!("[dhcp-client] Failed to send heartbeat to parent: {}", e);
        }
    }

    async fn discover_phase(&self) -> Result<(u32, DhcpOffer), DhcpError> {
        let xid = rand::random::<u32>();
        let mut retry_delay_secs = INITIAL_RETRY_DELAY_SECS;

        loop {
            self.send_heartbeat().await;
            self.send_discover(xid).await;
            let timeout = get_jittered_duration(retry_delay_secs);

            if let Some(offer) = self.wait_for_offer(xid, timeout).await? {
                info!(
                    "[dhcp-client] Received DHCPOFFER for IP: {}, server: {:?}",
                    offer.offered_ip,
                    CleanOption(&offer.server_ip)
                );
                return Ok((xid, offer));
            }

            retry_delay_secs = calculate_next_delay(retry_delay_secs);
        }
    }
}

fn handle_ack_result(ack_res: ParseAckResult) -> Option<Result<DhcpAck, DhcpError>> {
    match ack_res {
        ParseAckResult::Ack(ack) => {
            info!("[dhcp-client] Received DHCPACK for IP: {}", ack.ip);
            Some(Ok(ack))
        }
        ParseAckResult::Nak => {
            warn!("[dhcp-client] Received DHCPNAK!");
            Some(Err(DhcpError::Nak))
        }
        ParseAckResult::None => None,
    }
}

impl DhcpClientInternal {
    async fn request_phase(&self, xid: u32, offer: DhcpOffer) -> Result<DhcpAck, DhcpError> {
        let mut retry_delay_secs = INITIAL_RETRY_DELAY_SECS;

        for attempt in 0..MAX_REQUEST_RETRIES {
            self.send_heartbeat().await;
            self.send_request(
                xid,
                offer.offered_ip,
                offer.server_ip,
                Ipv4Addr::UNSPECIFIED,
            )
            .await;
            let timeout = get_jittered_duration(retry_delay_secs);

            if let Some(result) = self
                .wait_for_ack(xid, timeout)
                .await?
                .and_then(handle_ack_result)
            {
                return result;
            }

            if attempt + 1 < MAX_REQUEST_RETRIES {
                retry_delay_secs = calculate_next_delay(retry_delay_secs);
            }
        }

        Err(DhcpError::Protocol(
            "DHCPREQUEST timed out waiting for DHCPACK; restarting discovery".to_string(),
        ))
    }

    async fn wait_bound_interval(&self, duration: Duration) -> Result<(), DhcpError> {
        let deadline = TokioInstant::now() + duration;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return Ok(()),
                msg = self.ipc.recv() => match msg {
                    Ok(Some(DhcpClientParentToWorkerMsg::RawPacket { .. })) => continue,
                    Ok(Some(DhcpClientParentToWorkerMsg::LeaseRejected { reason })) => {
                        warn!(
                            "[dhcp-client-worker] Parent rejected WAN lease ({}); restarting discovery",
                            reason
                        );
                        return Err(DhcpError::Protocol(format!(
                            "Parent rejected WAN lease: {}",
                            reason
                        )));
                    }
                    Ok(None) | Err(_) => {
                        info!("[dhcp-client-worker] Parent closed IPC. Shutting down.");
                        self.deconfigure().await;
                        return Err(DhcpError::Protocol("IPC closed by parent".to_string()));
                    }
                },
            }
        }
    }

    async fn bound_phase(&self, mut ack: DhcpAck) -> Result<(), DhcpError> {
        self.apply_lease_config(ack.ip, ack.mask, ack.gateway, &ack.dns_servers)
            .await?;
        let mut bound_at = Instant::now();

        loop {
            let elapsed = bound_at.elapsed().as_secs() as u32;
            if elapsed >= ack.lease_secs {
                warn!("[dhcp-client] Lease expired!");
                self.deconfigure().await;
                return Err(DhcpError::Protocol("Lease expired".to_string()));
            }

            let (t1_secs, t2_secs) =
                resolve_lease_timers(ack.lease_secs, ack.renewal_secs, ack.rebinding_secs);
            if elapsed < t1_secs {
                self.send_heartbeat().await;
                let sleep_duration = Duration::from_secs(std::cmp::min(
                    BOUND_HEARTBEAT_INTERVAL_SECS,
                    (t1_secs - elapsed) as u64,
                ));
                self.wait_bound_interval(sleep_duration).await?;
                continue;
            }

            match self
                .renew_lease(ack.ip, t2_secs, ack.lease_secs, ack.server_ip, bound_at)
                .await
            {
                Ok(new_ack) => {
                    ack = new_ack;
                    self.apply_lease_config(ack.ip, ack.mask, ack.gateway, &ack.dns_servers)
                        .await?;
                    bound_at = Instant::now();
                }
                Err(e) => {
                    self.deconfigure().await;
                    return Err(e);
                }
            }
        }
    }

    async fn renew_lease(
        &self,
        ip: Ipv4Addr,
        t2_secs: u32,
        lease_secs: u32,
        server_ip: Option<Ipv4Addr>,
        bound_at: Instant,
    ) -> Result<DhcpAck, DhcpError> {
        let renew_xid = rand::random::<u32>();
        let mut renew_sent: Option<Instant> = None;
        let mut was_rebinding = false;

        loop {
            self.send_heartbeat().await;
            let current_elapsed = bound_at.elapsed().as_secs() as u32;
            if current_elapsed >= lease_secs {
                return Err(DhcpError::Protocol(
                    "Lease expired during renewal".to_string(),
                ));
            }

            let (retry_interval, _dest_ip, in_rebinding) =
                calculate_renewal_params(current_elapsed, t2_secs, lease_secs, server_ip);

            if should_send_renewal(renew_sent, retry_interval, was_rebinding, in_rebinding) {
                was_rebinding = in_rebinding;
                let target_server_ip = if in_rebinding {
                    debug!("[dhcp-client] REBINDING: broadcasting DHCPREQUEST...");
                    None
                } else {
                    debug!("[dhcp-client] RENEWING: unicasting DHCPREQUEST to server...");
                    server_ip
                };
                self.send_request(renew_xid, ip, target_server_ip, ip).await;
                renew_sent = Some(Instant::now());
            }

            let remaining_lease_secs = lease_secs.saturating_sub(current_elapsed);
            let listen_timeout =
                Duration::from_secs(std::cmp::min(retry_interval, remaining_lease_secs) as u64);
            if let Some(ack_res) = self.wait_for_ack(renew_xid, listen_timeout).await? {
                match ack_res {
                    ParseAckResult::Ack(new_ack) => {
                        info!("[dhcp-client] Renewal successful!");
                        return Ok(new_ack);
                    }
                    ParseAckResult::Nak => {
                        warn!("[dhcp-client] Renewal NAK'd!");
                        return Err(DhcpError::Nak);
                    }
                    ParseAckResult::None => {}
                }
            }
        }
    }

    async fn recv_dhcp_packet(
        &self,
        timeout: Duration,
        heartbeat_tick: &mut Interval,
    ) -> Result<Option<Message>, DhcpError> {
        let start = Instant::now();

        while start.elapsed() < timeout {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }

            tokio::select! {
                _ = sleep(remaining) => break,
                _ = heartbeat_tick.tick() => self.send_heartbeat().await,
                ipc_res = self.ipc.recv() => {
                    match ipc_res {
                        Ok(Some(DhcpClientParentToWorkerMsg::RawPacket { frame })) => {
                            if let Some(dhcp) = parse_dhcp_payload(&frame, dhcproto::v4::CLIENT_PORT)
                                .filter(|d| d.chaddr().starts_with(&self.mac.octets()))
                            {
                                return Ok(Some(dhcp));
                            }
                        }
                        Ok(Some(DhcpClientParentToWorkerMsg::LeaseRejected { reason })) => {
                            warn!(
                                "[dhcp-client-worker] Parent rejected WAN lease ({}); restarting discovery",
                                reason
                            );
                            return Err(DhcpError::Protocol(format!(
                                "Parent rejected WAN lease: {}",
                                reason
                            )));
                        }
                        Ok(None) => {
                            return Err(DhcpError::Protocol("IPC closed by parent".to_string()));
                        }
                        Err(e) => return Err(DhcpError::Io(e)),
                    }
                }
            }
        }
        Ok(None)
    }

    async fn wait_for_offer(
        &self,
        xid: u32,
        timeout: std::time::Duration,
    ) -> Result<Option<DhcpOffer>, DhcpError> {
        let start = Instant::now();
        let mut heartbeat_tick = create_heartbeat_interval(WORKER_HEARTBEAT_INTERVAL);

        while start.elapsed() < timeout {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }

            let Some(dhcp) = self
                .recv_dhcp_packet(remaining, &mut heartbeat_tick)
                .await?
            else {
                break;
            };

            if let Some(offer) = parse_offer(&dhcp, xid) {
                return Ok(Some(offer));
            }
        }
        Ok(None)
    }

    async fn wait_for_ack(
        &self,
        xid: u32,
        timeout: std::time::Duration,
    ) -> Result<Option<ParseAckResult>, DhcpError> {
        let start = Instant::now();
        let mut heartbeat_tick = create_heartbeat_interval(WORKER_HEARTBEAT_INTERVAL);

        while start.elapsed() < timeout {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }

            let Some(dhcp) = self
                .recv_dhcp_packet(remaining, &mut heartbeat_tick)
                .await?
            else {
                break;
            };

            let res = parse_ack_nak(&dhcp, xid);
            if !matches!(res, ParseAckResult::None) {
                return Ok(Some(res));
            }
        }
        Ok(None)
    }

    async fn apply_lease_config(
        &self,
        ip: Ipv4Addr,
        mask: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        dns_servers: &[Ipv4Addr],
    ) -> Result<(), DhcpError> {
        let prefix_len = utils_mask_to_prefix_len(mask).map_err(|e| {
            DhcpError::Protocol(format!("Invalid subnet mask {} in DHCPACK: {}", mask, e))
        })?;
        let msg = DhcpClientToParentMsg::ApplyWanLease {
            ip_address: ip,
            prefix_len,
            gateway,
            dns_servers: dns_servers.to_vec(),
        };
        self.ipc.send(&msg).await.map_err(DhcpError::Io)?;
        Ok(())
    }

    async fn deconfigure(&self) {
        let msg = DhcpClientToParentMsg::ClearWanLease;
        if let Err(e) = self.ipc.send(&msg).await {
            debug!(
                "[dhcp-client] Failed to send ClearWanLease to parent: {}",
                e
            );
        }
    }

    async fn send_discover(&self, xid: u32) {
        let msg = DhcpClientToParentMsg::SendDiscover { xid };
        if let Err(e) = self.ipc.send(&msg).await {
            error!("[dhcp-client] Failed to send DHCPDISCOVER: {}", e);
        } else {
            debug!("[dhcp-client] Sent DHCPDISCOVER (xid: {}).", xid);
        }
    }

    async fn send_request(
        &self,
        xid: u32,
        requested_ip: Ipv4Addr,
        server_ip: Option<Ipv4Addr>,
        ciaddr: Ipv4Addr,
    ) {
        let msg = DhcpClientToParentMsg::SendRequest {
            xid,
            requested_ip,
            server_ip,
            ciaddr,
        };
        if let Err(e) = self.ipc.send(&msg).await {
            error!("[dhcp-client] Failed to send DHCPREQUEST: {}", e);
        } else {
            debug!(
                "[dhcp-client] Sent DHCPREQUEST (ciaddr: {}, requested_ip: {}).",
                ciaddr, requested_ip
            );
        }
    }
}

fn default_parameter_request_list() -> DhcpOption {
    DhcpOption::ParameterRequestList(vec![
        OptionCode::SubnetMask,
        OptionCode::Router,
        OptionCode::DomainNameServer,
        OptionCode::Renewal,
        OptionCode::Rebinding,
    ])
}

pub(crate) fn build_discover_message(mac: MacAddr, xid: u32) -> Message {
    let mut discover = Message::default();
    discover.set_opcode(Opcode::BootRequest);
    discover.set_xid(xid);
    discover.set_flags(Flags::default().set_broadcast());
    discover.set_chaddr(&mac.octets());

    discover
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Discover));
    discover.opts_mut().insert(default_parameter_request_list());

    discover
}

pub(crate) fn build_request_message(
    mac: MacAddr,
    xid: u32,
    requested_ip: Ipv4Addr,
    server_ip: Option<Ipv4Addr>,
    ciaddr: Ipv4Addr,
) -> Message {
    let mut request = Message::default();
    request.set_opcode(Opcode::BootRequest);
    request.set_xid(xid);
    request.set_ciaddr(ciaddr);
    request.set_chaddr(&mac.octets());

    if ciaddr.is_unspecified() {
        request.set_flags(Flags::default().set_broadcast());
        request
            .opts_mut()
            .insert(DhcpOption::RequestedIpAddress(requested_ip));
        if let Some(srv) = server_ip {
            request.opts_mut().insert(DhcpOption::ServerIdentifier(srv));
        }
    }

    request
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Request));
    request.opts_mut().insert(default_parameter_request_list());

    request
}

pub fn run_dhcp_client_worker(
    ipc_fd: OwnedFd,
    wan_interface: String,
) -> Result<(), std::io::Error> {
    let mac = read_interface_mac_sync(&wan_interface)?;

    run_sandboxed_worker(
        DHCP_CLIENT_SERVICE_NAME,
        DHCP_CLIENT_UID,
        DHCP_CLIENT_GID,
        ipc_fd,
        |ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg>| async move {
            let client = DhcpClientInternal { mac, ipc };
            client.run().await;
            Ok(())
        },
    )
}

fn calculate_next_delay(current_delay: u32) -> u32 {
    let doubled = current_delay * 2;
    if doubled > MAX_RETRY_DELAY_SECS {
        MAX_RETRY_DELAY_SECS
    } else {
        doubled
    }
}

fn get_jittered_duration(base_secs: u32) -> std::time::Duration {
    let jitter = (rand::random::<f64>() * 2.0) - 1.0;
    let secs = (base_secs as f64 + jitter).max(1.0);
    std::time::Duration::from_secs_f64(secs)
}

fn should_send_renewal(
    renew_sent: Option<Instant>,
    retry_interval: u32,
    was_rebinding: bool,
    in_rebinding: bool,
) -> bool {
    if in_rebinding && !was_rebinding {
        return true;
    }
    match renew_sent {
        None => true,
        Some(t) => t.elapsed().as_secs() as u32 >= retry_interval,
    }
}

fn calculate_renewal_params(
    current_elapsed: u32,
    t2_secs: u32,
    lease_secs: u32,
    server_ip: Option<Ipv4Addr>,
) -> (u32, Ipv4Addr, bool) {
    let in_rebinding = current_elapsed >= t2_secs;
    let (retry_interval, dest_ip) = if in_rebinding {
        let remaining = lease_secs.saturating_sub(current_elapsed);
        let interval = if remaining > 60 {
            (remaining / 2).max(60)
        } else {
            (remaining / 2).max(1)
        };
        (interval, Ipv4Addr::BROADCAST)
    } else {
        let remaining = t2_secs.saturating_sub(current_elapsed);
        let interval = if remaining > 60 {
            (remaining / 2).max(60)
        } else {
            (remaining / 2).max(1)
        };
        (interval, server_ip.unwrap_or(Ipv4Addr::BROADCAST))
    };
    (retry_interval, dest_ip, in_rebinding)
}

fn is_valid_assigned_yiaddr(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_loopback()
}

fn resolve_lease_timers(
    lease_secs: u32,
    renewal_opt: Option<u32>,
    rebinding_opt: Option<u32>,
) -> (u32, u32) {
    let default_t1 = lease_secs / 2;
    let default_t2 = ((lease_secs as u64 * 7) / 8) as u32;
    let t2 = rebinding_opt
        .filter(|&v| v > 0 && v < lease_secs)
        .unwrap_or(default_t2);
    let t1 = renewal_opt
        .filter(|&v| v > 0 && v < t2)
        .unwrap_or_else(|| default_t1.min(t2));
    (t1, t2)
}

fn parse_offer(dhcp: &dhcproto::v4::Message, xid: u32) -> Option<DhcpOffer> {
    if dhcp.opcode() != Opcode::BootReply || dhcp.xid() != xid {
        return None;
    }
    let msg_type = dhcp.opts().get(OptionCode::MessageType)?;
    if let DhcpOption::MessageType(MessageType::Offer) = msg_type {
        let offered_ip = dhcp.yiaddr();
        if !is_valid_assigned_yiaddr(offered_ip) {
            return None;
        }
        let server_ip = get_server_identifier(dhcp);
        Some(DhcpOffer {
            offered_ip,
            server_ip,
        })
    } else {
        None
    }
}

fn parse_ack_nak(dhcp: &dhcproto::v4::Message, xid: u32) -> ParseAckResult {
    if dhcp.opcode() != Opcode::BootReply || dhcp.xid() != xid {
        return ParseAckResult::None;
    }
    match dhcp.opts().get(OptionCode::MessageType) {
        Some(DhcpOption::MessageType(MessageType::Ack)) => {
            let assigned_ip = dhcp.yiaddr();
            if !is_valid_assigned_yiaddr(assigned_ip) {
                return ParseAckResult::None;
            }
            let opts = parse_lease_options(dhcp);
            ParseAckResult::Ack(DhcpAck {
                ip: assigned_ip,
                mask: opts.mask,
                gateway: opts.gateway,
                server_ip: get_server_identifier(dhcp),
                lease_secs: opts.lease_secs,
                renewal_secs: opts.renewal_secs,
                rebinding_secs: opts.rebinding_secs,
                dns_servers: opts.dns_servers,
            })
        }
        Some(DhcpOption::MessageType(MessageType::Nak)) => ParseAckResult::Nak,
        _ => ParseAckResult::None,
    }
}

fn get_server_identifier(dhcp: &dhcproto::v4::Message) -> Option<Ipv4Addr> {
    match dhcp.opts().get(dhcproto::v4::OptionCode::ServerIdentifier) {
        Some(dhcproto::v4::DhcpOption::ServerIdentifier(ip)) => Some(*ip),
        _ => None,
    }
}

fn parse_lease_options(dhcp: &dhcproto::v4::Message) -> LeaseOptions {
    let mask = match dhcp.opts().get(OptionCode::SubnetMask) {
        Some(DhcpOption::SubnetMask(m)) => *m,
        _ => DEFAULT_SUBNET_MASK,
    };

    let gateway = match dhcp.opts().get(OptionCode::Router) {
        Some(DhcpOption::Router(routers)) if !routers.is_empty() => Some(routers[0]),
        _ => None,
    };

    let dns = match dhcp.opts().get(OptionCode::DomainNameServer) {
        Some(DhcpOption::DomainNameServer(list)) => list.clone(),
        _ => Vec::new(),
    };

    let lease_secs = match dhcp.opts().get(OptionCode::AddressLeaseTime) {
        Some(DhcpOption::AddressLeaseTime(t)) if *t > 0 => *t,
        _ => DEFAULT_LEASE_SECS,
    };

    let renewal_secs = match dhcp.opts().get(OptionCode::Renewal) {
        Some(DhcpOption::Renewal(t)) if *t > 0 => Some(*t),
        _ => None,
    };

    let rebinding_secs = match dhcp.opts().get(OptionCode::Rebinding) {
        Some(DhcpOption::Rebinding(t)) if *t > 0 => Some(*t),
        _ => None,
    };

    LeaseOptions {
        mask,
        gateway,
        dns_servers: dns,
        lease_secs,
        renewal_secs,
        rebinding_secs,
    }
}

// =========================================================================
// Tests
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use dhcproto::v4::{DhcpOption, Message, MessageType};

    const MOCK_SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const MOCK_CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const DEFAULT_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const DNS_IP_1: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const DNS_IP_2: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);

    #[test]
    fn test_parse_offer_valid() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0x12345678);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Offer));
        msg.opts_mut()
            .insert(DhcpOption::ServerIdentifier(MOCK_SERVER_IP));
        msg.set_yiaddr(MOCK_CLIENT_IP);

        let res = parse_offer(&msg, 0x12345678).unwrap();
        assert_eq!(res.offered_ip, MOCK_CLIENT_IP);
        assert_eq!(res.server_ip, Some(MOCK_SERVER_IP));
    }

    #[test]
    fn test_parse_offer_mismatched_xid() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0x11111111);
        msg.set_yiaddr(MOCK_CLIENT_IP);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Offer));

        let res = parse_offer(&msg, 0x22222222);
        assert!(res.is_none());
    }

    #[test]
    fn test_parse_offer_missing_server_id() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0x12345678);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Offer));
        msg.set_yiaddr(MOCK_CLIENT_IP);

        let res = parse_offer(&msg, 0x12345678).unwrap();
        assert_eq!(res.offered_ip, MOCK_CLIENT_IP);
        assert_eq!(res.server_ip, None);
    }

    #[test]
    fn test_parse_ack_valid() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0xabcdef);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        msg.opts_mut().insert(DhcpOption::SubnetMask(DEFAULT_MASK));
        msg.opts_mut()
            .insert(DhcpOption::Router(vec![MOCK_SERVER_IP]));
        msg.opts_mut()
            .insert(DhcpOption::DomainNameServer(vec![DNS_IP_1, DNS_IP_2]));
        msg.opts_mut().insert(DhcpOption::AddressLeaseTime(1800));
        msg.opts_mut()
            .insert(DhcpOption::ServerIdentifier(MOCK_SERVER_IP));
        msg.set_yiaddr(MOCK_CLIENT_IP);

        let res = parse_ack_nak(&msg, 0xabcdef);
        if let ParseAckResult::Ack(ack) = res {
            assert_eq!(ack.ip, MOCK_CLIENT_IP);
            assert_eq!(ack.mask, DEFAULT_MASK);
            assert_eq!(ack.gateway, Some(MOCK_SERVER_IP));
            assert_eq!(ack.dns_servers, vec![DNS_IP_1, DNS_IP_2]);
            assert_eq!(ack.lease_secs, 1800);
            assert_eq!(ack.server_ip, Some(MOCK_SERVER_IP));
        } else {
            panic!("Expected Ack");
        }
    }

    #[test]
    fn test_parse_nak() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0x9999);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Nak));

        let res = parse_ack_nak(&msg, 0x9999);
        assert!(matches!(res, ParseAckResult::Nak));
    }

    #[test]
    fn test_parse_lease_options_missing_fields() {
        let mut msg = Message::default();
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));

        let opts = parse_lease_options(&msg);
        assert_eq!(opts.mask, DEFAULT_MASK);
        assert_eq!(opts.gateway, None);
        assert!(opts.dns_servers.is_empty());
        assert_eq!(opts.lease_secs, DEFAULT_LEASE_SECS);
    }

    #[test]
    fn test_parse_offer_wrong_msg_type_returns_none() {
        let mut msg = Message::default();
        msg.set_xid(0x12345678);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Discover));
        msg.set_yiaddr(MOCK_CLIENT_IP);

        let res = parse_offer(&msg, 0x12345678);
        assert!(res.is_none());
    }

    #[test]
    fn test_parse_ack_nak_mismatched_xid_returns_none() {
        let mut msg = Message::default();
        msg.set_xid(0x1111);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));

        let res = parse_ack_nak(&msg, 0x2222);
        assert!(matches!(res, ParseAckResult::None));
    }

    #[test]
    fn test_parse_ack_nak_wrong_message_type_returns_none() {
        let mut msg = Message::default();
        msg.set_xid(0x3333);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Discover));

        let res = parse_ack_nak(&msg, 0x3333);
        assert!(matches!(res, ParseAckResult::None));
    }

    #[test]
    fn test_parse_ack_nak_missing_message_type_returns_none() {
        let mut msg = Message::default();
        msg.set_xid(0x4444);

        let res = parse_ack_nak(&msg, 0x4444);
        assert!(matches!(res, ParseAckResult::None));
    }

    #[test]
    fn test_build_discover_message() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let xid = 0xabcdef01;
        let msg = build_discover_message(mac, xid);

        assert_eq!(msg.opcode(), Opcode::BootRequest);
        assert_eq!(msg.xid(), xid);
        assert_eq!(msg.chaddr(), &mac.octets());
        assert!(msg.flags().broadcast());

        let msg_type = msg.opts().get(OptionCode::MessageType);
        assert_eq!(
            msg_type,
            Some(&DhcpOption::MessageType(MessageType::Discover))
        );

        let params = msg.opts().get(OptionCode::ParameterRequestList);
        assert_eq!(
            params,
            Some(&DhcpOption::ParameterRequestList(vec![
                OptionCode::SubnetMask,
                OptionCode::Router,
                OptionCode::DomainNameServer,
                OptionCode::Renewal,
                OptionCode::Rebinding,
            ]))
        );
    }

    #[test]
    fn test_build_request_message_selecting() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let xid = 0x12345678;
        let requested_ip = Ipv4Addr::new(10, 0, 2, 15);
        let server_ip = Ipv4Addr::new(10, 0, 2, 2);

        let msg = build_request_message(
            mac,
            xid,
            requested_ip,
            Some(server_ip),
            Ipv4Addr::UNSPECIFIED,
        );

        assert_eq!(msg.opcode(), Opcode::BootRequest);
        assert_eq!(msg.xid(), xid);
        assert_eq!(msg.ciaddr(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(msg.chaddr(), &mac.octets());
        assert!(msg.flags().broadcast());

        assert_eq!(
            msg.opts().get(OptionCode::MessageType),
            Some(&DhcpOption::MessageType(MessageType::Request))
        );
        assert_eq!(
            msg.opts().get(OptionCode::RequestedIpAddress),
            Some(&DhcpOption::RequestedIpAddress(requested_ip))
        );
        assert_eq!(
            msg.opts().get(OptionCode::ServerIdentifier),
            Some(&DhcpOption::ServerIdentifier(server_ip))
        );
    }

    #[test]
    fn test_build_request_message_renewing() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let xid = 0x87654321;
        let client_ip = Ipv4Addr::new(10, 0, 2, 15);

        let msg = build_request_message(mac, xid, client_ip, None, client_ip);

        assert_eq!(msg.opcode(), Opcode::BootRequest);
        assert_eq!(msg.xid(), xid);
        assert_eq!(msg.ciaddr(), client_ip);
        assert_eq!(msg.chaddr(), &mac.octets());
        assert!(!msg.flags().broadcast());

        assert_eq!(
            msg.opts().get(OptionCode::MessageType),
            Some(&DhcpOption::MessageType(MessageType::Request))
        );
        // In RENEWING, Requested IP Address and Server ID should not be set in options
        assert_eq!(msg.opts().get(OptionCode::RequestedIpAddress), None);
        assert_eq!(msg.opts().get(OptionCode::ServerIdentifier), None);
    }

    #[test]
    fn test_calculate_next_delay() {
        assert_eq!(calculate_next_delay(2), 4);
        assert_eq!(calculate_next_delay(32), 64);
        assert_eq!(calculate_next_delay(40), MAX_RETRY_DELAY_SECS);
        assert_eq!(
            calculate_next_delay(MAX_RETRY_DELAY_SECS),
            MAX_RETRY_DELAY_SECS
        );
    }

    #[test]
    fn test_calculate_renewal_params() {
        let server_ip = Ipv4Addr::new(10, 0, 2, 2);
        let lease_secs = 3600;
        let t2_secs = 3150;

        // T1 renewal phase (unicast to server): remaining to T2 = 1350s -> 1350 / 2 = 675s
        let (interval, dest_ip, rebinding) =
            calculate_renewal_params(1800, t2_secs, lease_secs, Some(server_ip));
        assert!(!rebinding);
        assert_eq!(dest_ip, server_ip);
        assert_eq!(interval, 675);

        // T2 rebinding phase (broadcast): remaining to expiry = 400s -> 400 / 2 = 200s
        let (interval, dest_ip, rebinding) =
            calculate_renewal_params(3200, t2_secs, lease_secs, Some(server_ip));
        assert!(rebinding);
        assert_eq!(dest_ip, Ipv4Addr::BROADCAST);
        assert_eq!(interval, 200);

        // Sub-minute remaining in T1: remaining = 50s -> 50 / 2 = 25s
        let (interval, _, _) = calculate_renewal_params(3100, t2_secs, lease_secs, Some(server_ip));
        assert_eq!(interval, 25);
    }

    #[test]
    fn test_handle_ack_result() {
        let ack_data = DhcpAck {
            ip: MOCK_CLIENT_IP,
            mask: DEFAULT_MASK,
            gateway: Some(MOCK_SERVER_IP),
            dns_servers: vec![],
            lease_secs: 1800,
            renewal_secs: None,
            rebinding_secs: None,
            server_ip: Some(MOCK_SERVER_IP),
        };

        let ok_res = handle_ack_result(ParseAckResult::Ack(ack_data.clone()));
        assert!(matches!(ok_res, Some(Ok(_))));

        let nak_res = handle_ack_result(ParseAckResult::Nak);
        assert!(matches!(nak_res, Some(Err(DhcpError::Nak))));

        let none_res = handle_ack_result(ParseAckResult::None);
        assert!(none_res.is_none());
    }

    #[test]
    fn test_parse_ack_empty_router_option_returns_none_gateway() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_yiaddr(MOCK_CLIENT_IP);
        msg.set_xid(0x1234);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        msg.opts_mut().insert(DhcpOption::Router(vec![]));

        if let ParseAckResult::Ack(ack) = parse_ack_nak(&msg, 0x1234) {
            assert_eq!(ack.gateway, None);
        } else {
            panic!("Expected Ack");
        }
    }

    #[test]
    fn test_parse_ack_multiple_routers_takes_first() {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_yiaddr(MOCK_CLIENT_IP);
        msg.set_xid(0x1234);
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        let router1 = Ipv4Addr::new(10, 0, 2, 1);
        let router2 = Ipv4Addr::new(10, 0, 2, 254);
        msg.opts_mut()
            .insert(DhcpOption::Router(vec![router1, router2]));

        if let ParseAckResult::Ack(ack) = parse_ack_nak(&msg, 0x1234) {
            assert_eq!(ack.gateway, Some(router1));
        } else {
            panic!("Expected Ack");
        }
    }

    #[test]
    fn test_parse_ack_extreme_lease_times() {
        // Zero lease time falls back to DEFAULT_LEASE_SECS
        let mut msg_zero = Message::default();
        msg_zero.set_opcode(Opcode::BootReply);
        msg_zero.set_yiaddr(MOCK_CLIENT_IP);
        msg_zero.set_xid(0x1000);
        msg_zero
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        msg_zero.opts_mut().insert(DhcpOption::AddressLeaseTime(0));

        if let ParseAckResult::Ack(ack) = parse_ack_nak(&msg_zero, 0x1000) {
            assert_eq!(ack.lease_secs, DEFAULT_LEASE_SECS);
        } else {
            panic!("Expected Ack");
        }

        // Max lease time (u32::MAX)
        let mut msg_max = Message::default();
        msg_max.set_opcode(Opcode::BootReply);
        msg_max.set_yiaddr(MOCK_CLIENT_IP);
        msg_max.set_xid(0x2000);
        msg_max
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        msg_max
            .opts_mut()
            .insert(DhcpOption::AddressLeaseTime(u32::MAX));

        if let ParseAckResult::Ack(ack) = parse_ack_nak(&msg_max, 0x2000) {
            assert_eq!(ack.lease_secs, u32::MAX);
        } else {
            panic!("Expected Ack");
        }
    }

    #[test]
    fn test_parse_offer_and_ack_reject_invalid_yiaddr_and_boot_request() {
        // BootRequest opcode must be rejected
        let mut req_op = Message::default();
        req_op.set_opcode(Opcode::BootRequest);
        req_op.set_xid(0x5555);
        req_op.set_yiaddr(MOCK_CLIENT_IP);
        req_op
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Offer));
        assert!(parse_offer(&req_op, 0x5555).is_none());

        // Special/invalid yiaddr values must be rejected in both OFFER and ACK
        for bad_ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            let mut offer_msg = Message::default();
            offer_msg.set_opcode(Opcode::BootReply);
            offer_msg.set_xid(0x5555);
            offer_msg.set_yiaddr(bad_ip);
            offer_msg
                .opts_mut()
                .insert(DhcpOption::MessageType(MessageType::Offer));
            assert!(parse_offer(&offer_msg, 0x5555).is_none());

            let mut ack_msg = Message::default();
            ack_msg.set_opcode(Opcode::BootReply);
            ack_msg.set_xid(0x6666);
            ack_msg.set_yiaddr(bad_ip);
            ack_msg
                .opts_mut()
                .insert(DhcpOption::MessageType(MessageType::Ack));
            assert!(matches!(
                parse_ack_nak(&ack_msg, 0x6666),
                ParseAckResult::None
            ));
        }
    }

    #[test]
    fn test_parse_ack_nak_unexpected_message_types_returns_none() {
        for unexpected_type in [
            MessageType::Decline,
            MessageType::Release,
            MessageType::Inform,
        ] {
            let mut msg = Message::default();
            msg.set_xid(0x7777);
            msg.opts_mut()
                .insert(DhcpOption::MessageType(unexpected_type));

            let res = parse_ack_nak(&msg, 0x7777);
            assert!(matches!(res, ParseAckResult::None));
        }
    }

    #[test]
    fn test_calculate_renewal_params_edge_cases() {
        // Zero lease time: should not panic, returns minimum 1s interval
        let (interval, _dest, rebinding) = calculate_renewal_params(0, 0, 0, None);
        assert!(rebinding);
        assert_eq!(interval, 1);

        // Very short lease time (e.g. lease=10s, t2=8s, elapsed=2s):
        // Remaining time to T2 is 6s; interval must scale down to remaining / 2 = 3s (strictly < 6s)
        let (interval, _dest, rebinding) = calculate_renewal_params(2, 8, 10, None);
        assert!(!rebinding);
        assert_eq!(interval, 3);
        assert!(
            interval < 6,
            "Retry interval must be strictly less than remaining time"
        );

        // In rebinding for short lease (elapsed=9s, lease=10s): remaining=1s -> interval=1s
        let (interval, dest, rebinding) = calculate_renewal_params(9, 8, 10, None);
        assert!(rebinding);
        assert_eq!(dest, Ipv4Addr::BROADCAST);
        assert_eq!(interval, 1);

        // Max lease time: should handle large bounds without arithmetic overflow
        let t2_max = (u32::MAX as f64 * 0.875) as u32;
        let remaining_to_t2 = t2_max - 100;
        let (interval, dest, rebinding) =
            calculate_renewal_params(100, t2_max, u32::MAX, Some(MOCK_SERVER_IP));
        assert!(!rebinding);
        assert_eq!(dest, MOCK_SERVER_IP);
        assert_eq!(interval, remaining_to_t2 / 2);
    }

    #[test]
    fn test_calculate_next_delay_bounds() {
        assert_eq!(calculate_next_delay(4), 8);
        assert_eq!(calculate_next_delay(8), 16);
        assert_eq!(calculate_next_delay(16), 32);
        assert_eq!(calculate_next_delay(32), 64);
        assert_eq!(calculate_next_delay(64), 64);
        assert_eq!(calculate_next_delay(100), 64);
    }

    #[test]
    fn test_get_jittered_duration_bounds() {
        for _ in 0..100 {
            let dur = get_jittered_duration(4);
            assert!(dur.as_secs_f64() >= 3.0);
            assert!(dur.as_secs_f64() <= 5.0);
        }

        for _ in 0..50 {
            let dur = get_jittered_duration(0);
            assert_eq!(dur, Duration::from_secs(1));
        }
    }

    #[test]
    fn test_build_discover_message_structure() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let msg = build_discover_message(mac, 0x12345678);

        assert_eq!(msg.opcode(), Opcode::BootRequest);
        assert_eq!(msg.xid(), 0x12345678);
        assert!(msg.flags().broadcast());
        assert_eq!(
            msg.opts().get(OptionCode::MessageType),
            Some(&DhcpOption::MessageType(MessageType::Discover))
        );
    }

    #[test]
    fn test_build_request_message_selecting_and_renewing() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let req_ip = Ipv4Addr::new(192, 168, 1, 100);
        let srv_ip = Ipv4Addr::new(192, 168, 1, 1);

        // Selecting request (ciaddr = 0.0.0.0)
        let msg_sel =
            build_request_message(mac, 0x1111, req_ip, Some(srv_ip), Ipv4Addr::UNSPECIFIED);
        assert_eq!(msg_sel.ciaddr(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(
            msg_sel.opts().get(OptionCode::RequestedIpAddress),
            Some(&DhcpOption::RequestedIpAddress(req_ip))
        );
        assert_eq!(
            msg_sel.opts().get(OptionCode::ServerIdentifier),
            Some(&DhcpOption::ServerIdentifier(srv_ip))
        );
        assert!(msg_sel.flags().broadcast());

        // Renewing request (ciaddr = req_ip)
        let msg_ren = build_request_message(mac, 0x2222, req_ip, Some(srv_ip), req_ip);
        assert_eq!(msg_ren.ciaddr(), req_ip);
        assert_eq!(msg_ren.opts().get(OptionCode::RequestedIpAddress), None);
        assert_eq!(msg_ren.opts().get(OptionCode::ServerIdentifier), None);
        assert!(!msg_ren.flags().broadcast());
    }

    #[test]
    fn test_parse_offer_and_ack_edge_cases() {
        let mut msg = dhcproto::v4::Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(0x5555);
        msg.set_yiaddr(Ipv4Addr::new(10, 0, 2, 15));

        // Wrong xid returns None
        assert!(parse_offer(&msg, 0x9999).is_none());

        // Message without OptionCode::MessageType returns None
        assert!(parse_offer(&msg, 0x5555).is_none());

        // DHCPOFFER without server identifier
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Offer));
        let offer = parse_offer(&msg, 0x5555).expect("Valid offer");
        assert_eq!(offer.offered_ip, Ipv4Addr::new(10, 0, 2, 15));
        assert_eq!(offer.server_ip, None);

        // DHCPNAK
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Nak));
        assert!(matches!(parse_ack_nak(&msg, 0x5555), ParseAckResult::Nak));
    }

    #[test]
    fn test_request_includes_option_55_and_t1_t2_options_are_honored() {
        let mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let req = build_request_message(
            mac,
            0x1234,
            MOCK_CLIENT_IP,
            Some(MOCK_SERVER_IP),
            Ipv4Addr::UNSPECIFIED,
        );
        assert!(
            req.opts().get(OptionCode::ParameterRequestList).is_some(),
            "DHCPREQUEST must include Option 55 Parameter Request List"
        );

        let mut ack_msg = Message::default();
        ack_msg.set_opcode(Opcode::BootReply);
        ack_msg.set_xid(0x1234);
        ack_msg.set_yiaddr(MOCK_CLIENT_IP);
        ack_msg
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        ack_msg
            .opts_mut()
            .insert(DhcpOption::AddressLeaseTime(1000));
        ack_msg.opts_mut().insert(DhcpOption::Renewal(300));
        ack_msg.opts_mut().insert(DhcpOption::Rebinding(700));

        let ParseAckResult::Ack(ack) = parse_ack_nak(&ack_msg, 0x1234) else {
            panic!("expected Ack");
        };
        assert_eq!(
            resolve_lease_timers(ack.lease_secs, ack.renewal_secs, ack.rebinding_secs),
            (300, 700)
        );
        // Out-of-order T1 >= T2 falls back cleanly
        assert_eq!(resolve_lease_timers(1000, Some(900), Some(700)), (500, 700));
    }

    #[tokio::test]
    async fn test_recv_dhcp_packet_emits_periodic_heartbeats_during_long_wait() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        let client = DhcpClientInternal {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ipc: child_ipc,
        };

        let mut heartbeat_tick = create_heartbeat_interval(Duration::from_millis(25));
        let res = client
            .recv_dhcp_packet(Duration::from_millis(110), &mut heartbeat_tick)
            .await
            .unwrap();
        assert!(res.is_none());

        let mut heartbeats = 0usize;
        while let Ok(Ok(Some(msg))) =
            tokio::time::timeout(Duration::from_millis(20), parent_ipc.recv()).await
        {
            assert_eq!(msg, DhcpClientToParentMsg::Heartbeat);
            heartbeats += 1;
        }
        assert!(
            heartbeats >= 3,
            "Expected at least 3 periodic heartbeats during wait, got {}",
            heartbeats
        );
    }

    #[tokio::test]
    async fn test_apply_lease_config_rejects_bad_mask_and_preserves_routerless_gateway() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let client = DhcpClientInternal {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ipc: child_ipc,
        };

        // Non-contiguous subnet mask must be rejected instead of coerced to /24
        let bad_mask_res = client
            .apply_lease_config(
                MOCK_CLIENT_IP,
                Ipv4Addr::new(255, 0, 255, 0),
                Some(MOCK_SERVER_IP),
                &[DNS_IP_1],
            )
            .await;
        assert!(matches!(bad_mask_res, Err(DhcpError::Protocol(_))));

        // Routerless lease preserves gateway: None
        client
            .apply_lease_config(MOCK_CLIENT_IP, DEFAULT_MASK, None, &[DNS_IP_1])
            .await
            .unwrap();
        let msg = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(
            msg,
            DhcpClientToParentMsg::ApplyWanLease {
                ip_address: MOCK_CLIENT_IP,
                prefix_len: 24,
                gateway: None,
                dns_servers: vec![DNS_IP_1],
            }
        );

        // /32 lease with on-link gateway preserves prefix_len=32
        client
            .apply_lease_config(
                MOCK_CLIENT_IP,
                Ipv4Addr::new(255, 255, 255, 255),
                Some(MOCK_SERVER_IP),
                &[],
            )
            .await
            .unwrap();
        let msg = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(
            msg,
            DhcpClientToParentMsg::ApplyWanLease {
                ip_address: MOCK_CLIENT_IP,
                prefix_len: 32,
                gateway: Some(MOCK_SERVER_IP),
                dns_servers: vec![],
            }
        );
    }

    #[tokio::test]
    async fn test_wait_bound_interval_aborts_on_parent_lease_rejected() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let client = DhcpClientInternal {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ipc: child_ipc,
        };

        parent_ipc
            .send(&DhcpClientParentToWorkerMsg::LeaseRejected {
                reason: "invalid gateway".to_string(),
            })
            .await
            .unwrap();

        let err = client
            .wait_bound_interval(Duration::from_secs(30))
            .await
            .expect_err("LeaseRejected must break bound wait immediately");
        assert!(
            matches!(err, DhcpError::Protocol(ref msg) if msg.contains("invalid gateway")),
            "unexpected error: {:?}",
            err
        );
    }

    #[test]
    fn test_should_send_renewal_fires_immediately_on_t2_rebinding_transition() {
        let just_sent = Some(Instant::now());
        // Still in RENEWING shortly after sending: do not resend yet
        assert!(!should_send_renewal(just_sent, 60, false, false));
        // Transition from RENEWING -> REBINDING at T2: MUST broadcast immediately
        assert!(should_send_renewal(just_sent, 60, false, true));
        // Already in REBINDING shortly after sending: wait for retry_interval
        assert!(!should_send_renewal(just_sent, 60, true, true));
    }

    #[tokio::test]
    async fn test_wait_bound_interval_ignores_stray_packets_until_deadline() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let client = DhcpClientInternal {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ipc: child_ipc,
        };

        // Flood stray RawPacket frames; wait_bound_interval must NOT return early
        for _ in 0..5 {
            parent_ipc
                .send(&DhcpClientParentToWorkerMsg::RawPacket {
                    frame: vec![0u8; 64],
                })
                .await
                .unwrap();
        }
        let start = Instant::now();
        client
            .wait_bound_interval(Duration::from_millis(80))
            .await
            .unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(70),
            "wait_bound_interval returned early on stray RawPacket ({:?})",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn test_wait_restart_delay_bounded_under_raw_packets() {
        let (parent_ipc, child_fd) = crate::services::ipc::create_ipc_channel::<
            DhcpClientToParentMsg,
            DhcpClientParentToWorkerMsg,
        >()
        .unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();
        let client = DhcpClientInternal {
            mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            ipc: child_ipc,
        };

        parent_ipc
            .send(&DhcpClientParentToWorkerMsg::RawPacket {
                frame: vec![0u8; 64],
            })
            .await
            .unwrap();
        let start = Instant::now();
        assert!(client.wait_restart_delay(Duration::from_millis(80)).await);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "wait_restart_delay must not double-sleep on RawPacket ({:?})",
            start.elapsed()
        );
    }
}
