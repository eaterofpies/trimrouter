use crate::config::StaticLease;
use crate::services::observability::StatusResponse;
use pnet::util::MacAddr;
use serde::{Deserialize, Serialize};
use std::io::{Error as IoError, ErrorKind};
use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::os::unix::io::{FromRawFd, OwnedFd};
use tokio::sync::Mutex;
use tokio_seqpacket::UnixSeqpacket;

/// Represents a strongly-typed bidirectional Unix domain SEQPACKET IPC channel.
///
/// Features native datagram message boundaries with connection lifecycle & EOF detection
/// and compile-time enforcement of both inbound (`InMsg`) and outbound (`OutMsg`) message types.
pub struct IpcEndpoint<InMsg, OutMsg> {
    socket: UnixSeqpacket,
    recv_buf: Mutex<Vec<u8>>,
    _phantom: PhantomData<fn(OutMsg) -> InMsg>,
}

impl<InMsg: for<'a> Deserialize<'a>, OutMsg: Serialize> IpcEndpoint<InMsg, OutMsg> {
    pub fn new(socket: UnixSeqpacket) -> Self {
        Self {
            socket,
            recv_buf: Mutex::new(vec![0u8; MAX_IPC_MSG_LEN]),
            _phantom: PhantomData,
        }
    }

    pub fn from_owned_fd(fd: OwnedFd) -> Result<Self, IoError> {
        let socket = UnixSeqpacket::try_from(fd)?;
        Ok(Self::new(socket))
    }

    pub async fn recv(&self) -> Result<Option<InMsg>, IoError> {
        let mut buf = self.recv_buf.lock().await;
        let info = self.socket.recv(&mut buf).await?;
        if info.truncated() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                "IPC SEQPACKET message truncated (exceeded MAX_IPC_MSG_LEN)",
            ));
        }
        let bytes_read = info.bytes_read();
        if bytes_read == 0 {
            return Ok(None);
        }
        let (msg, remainder) = postcard::take_from_bytes::<InMsg>(&buf[..bytes_read])
            .map_err(|e| IoError::new(ErrorKind::InvalidData, e))?;
        if !remainder.is_empty() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "IPC message contains {} unexpected trailing byte(s)",
                    remainder.len()
                ),
            ));
        }
        Ok(Some(msg))
    }

    pub async fn send(&self, msg: &OutMsg) -> Result<(), IoError> {
        let serialized =
            postcard::to_stdvec(msg).map_err(|e| IoError::new(ErrorKind::InvalidData, e))?;
        if serialized.len() > MAX_IPC_MSG_LEN {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "Serialized IPC message length {} exceeds maximum limit of {}",
                    serialized.len(),
                    MAX_IPC_MSG_LEN
                ),
            ));
        }
        self.socket.send(&serialized).await?;
        Ok(())
    }
}

pub fn create_ipc_channel<InMsg: for<'a> Deserialize<'a>, OutMsg: Serialize>()
-> Result<(IpcEndpoint<InMsg, OutMsg>, OwnedFd), IoError> {
    let (s1, s2) = UnixSeqpacket::pair()?;
    // SAFETY: `into_raw_fd()` consumes `s2` and transfers sole ownership of the valid,
    // open Unix SEQPACKET file descriptor to `OwnedFd` without closing it.
    let child_fd = unsafe { OwnedFd::from_raw_fd(s2.into_raw_fd()) };
    Ok((IpcEndpoint::new(s1), child_fd))
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum LocalHostEvent {
    Register { name: String, ip: Ipv4Addr },
    Deregister { name: String },
}

pub type LocalHostSender = tokio::sync::mpsc::Sender<LocalHostEvent>;
pub type LocalHostReceiver = tokio::sync::mpsc::Receiver<LocalHostEvent>;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsStatsInfo {
    pub queries_total: u64,
    pub cache_hits_total: u64,
    pub cached_entries_count: usize,
    pub rate_limited_drops_total: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DnsParentToWorkerMsg {
    SetUpstreamResolvers {
        servers: Vec<Ipv4Addr>,
    },
    RegisterLocalHost {
        name: String,
        ip: Ipv4Addr,
    },
    DeregisterLocalHost {
        name: String,
    },
    InitComplete,
    UpstreamUdpReply {
        request_id: u64,
        from_server: Ipv4Addr,
        reply: Vec<u8>,
    },
    UpstreamTcpReply {
        request_id: u64,
        reply: Result<Vec<u8>, String>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DnsWorkerToParentMsg {
    Heartbeat {
        stats: DnsStatsInfo,
    },
    UpstreamUdpQuery {
        request_id: u64,
        server: Ipv4Addr,
        query: Vec<u8>,
    },
    UpstreamTcpQuery {
        request_id: u64,
        server: Ipv4Addr,
        query: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum ObservabilityParentToWorkerMsg {
    StatusSnapshot(Box<StatusResponse>),
    LogBatch { lines: Vec<String> },
    LogLine { line: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum ObservabilityWorkerToParentMsg {}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DhcpLeaseInfo {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_in_seconds: u64,
    pub is_static: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DhcpClientParentToWorkerMsg {
    RawPacket { frame: Vec<u8> },
    LeaseRejected { reason: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DhcpServerParentToWorkerMsg {
    RawPacket {
        frame: Vec<u8>,
    },
    AddNeighbor {
        ip_address: Ipv4Addr,
        mac_address: MacAddr,
    },
    SetStaticLeases {
        leases: Vec<StaticLease>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DhcpServerWorkerToParentMsg {
    SendOffer {
        client_mac: MacAddr,
        xid: u32,
        offered_ip: Ipv4Addr,
        broadcast: bool,
    },
    SendAck {
        client_mac: MacAddr,
        xid: u32,
        ciaddr: Ipv4Addr,
        leased_ip: Ipv4Addr,
        broadcast: bool,
    },
    SendNak {
        client_mac: MacAddr,
        xid: u32,
    },
    ProbeArpConflict {
        target_ip: Ipv4Addr,
    },
    Heartbeat {
        leases: Vec<DhcpLeaseInfo>,
    },
    RegisterLocalHost {
        name: String,
        ip: Ipv4Addr,
    },
    DeregisterLocalHost {
        name: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DhcpClientToParentMsg {
    SendDiscover {
        xid: u32,
    },
    SendRequest {
        xid: u32,
        requested_ip: Ipv4Addr,
        server_ip: Option<Ipv4Addr>,
        ciaddr: Ipv4Addr,
    },
    ApplyWanLease {
        ip_address: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
        dns_servers: Vec<Ipv4Addr>,
    },
    ClearWanLease,
    Heartbeat,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum SntpClientToParentMsg {
    SetSystemTime {
        seconds: i64,
        nanoseconds: i64,
        stratum: u8,
    },
    ResolveTimeServer,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum SntpParentToClientMsg {
    TimeServerResolved { result: Result<Ipv4Addr, String> },
}

// Accommodates maximum 65,535-byte TCP DNS messages plus postcard framing overhead
pub const MAX_IPC_MSG_LEN: usize = 65536 + 1024;

#[cfg(test)]
#[allow(unused_imports)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ipc_roundtrip_all_message_types() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        // 1. DhcpClientToParentMsg::ApplyWanLease (with gateway and routerless)
        for gateway in [Some(Ipv4Addr::new(10, 0, 2, 2)), None] {
            let client_msg = DhcpClientToParentMsg::ApplyWanLease {
                ip_address: Ipv4Addr::new(10, 0, 2, 15),
                prefix_len: 24,
                gateway,
                dns_servers: vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)],
            };
            child_ipc.send(&client_msg).await.unwrap();
            let received = parent_ipc.recv().await.unwrap().unwrap();
            assert_eq!(received, client_msg);
        }

        // 1b. DhcpClientParentToWorkerMsg::LeaseRejected
        let rejected_msg = DhcpClientParentToWorkerMsg::LeaseRejected {
            reason: "invalid gateway".to_string(),
        };
        parent_ipc.send(&rejected_msg).await.unwrap();
        let received = child_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, rejected_msg);

        // 2. DhcpClientToParentMsg::ClearWanLease
        let clear_msg = DhcpClientToParentMsg::ClearWanLease;
        child_ipc.send(&clear_msg).await.unwrap();
        let received = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, clear_msg);

        // 3. DhcpServerParentToWorkerMsg
        let (parent_server_ipc, child_server_fd) =
            create_ipc_channel::<DhcpServerWorkerToParentMsg, DhcpServerParentToWorkerMsg>()
                .unwrap();
        let child_server_ipc: IpcEndpoint<
            DhcpServerParentToWorkerMsg,
            DhcpServerWorkerToParentMsg,
        > = IpcEndpoint::from_owned_fd(child_server_fd).unwrap();

        let server_msg = DhcpServerParentToWorkerMsg::AddNeighbor {
            ip_address: Ipv4Addr::new(192, 168, 1, 10),
            mac_address: MacAddr::new(0x52, 0x54, 0x00, 0x12, 0x34, 0x56),
        };
        parent_server_ipc.send(&server_msg).await.unwrap();
        let received: DhcpServerParentToWorkerMsg = child_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, server_msg);

        // 3b. DhcpServerParentToWorkerMsg::SetStaticLeases
        let static_leases_msg = DhcpServerParentToWorkerMsg::SetStaticLeases {
            leases: vec![StaticLease {
                mac: MacAddr::new(0x52, 0x54, 0x00, 0x12, 0x34, 0x56),
                ip: Ipv4Addr::new(192, 168, 1, 50),
                hostname: Some("nas".to_string()),
            }],
        };
        parent_server_ipc.send(&static_leases_msg).await.unwrap();
        let received: DhcpServerParentToWorkerMsg = child_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, static_leases_msg);

        // 4. DnsParentToWorkerMsg::SetUpstreamResolvers
        let (parent_dns_ipc, child_dns_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>().unwrap();
        let child_dns_ipc: IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_dns_fd).unwrap();

        let dns_msg = DnsParentToWorkerMsg::SetUpstreamResolvers {
            servers: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)],
        };
        parent_dns_ipc.send(&dns_msg).await.unwrap();
        let received: DnsParentToWorkerMsg = child_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, dns_msg);

        // 4b. Upstream TCP DNS fallback IPC roundtrip (including max 65,535-byte TCP DNS reply)
        let tcp_query_msg = DnsWorkerToParentMsg::UpstreamTcpQuery {
            request_id: 42,
            server: Ipv4Addr::new(1, 1, 1, 1),
            query: vec![0xAA; 48],
        };
        child_dns_ipc.send(&tcp_query_msg).await.unwrap();
        let received_query = parent_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received_query, tcp_query_msg);

        let tcp_reply_msg = DnsParentToWorkerMsg::UpstreamTcpReply {
            request_id: 42,
            reply: Ok(vec![0x55; 65535]),
        };
        parent_dns_ipc.send(&tcp_reply_msg).await.unwrap();
        let received_reply = child_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received_reply, tcp_reply_msg);

        // 4c. Upstream UDP DNS relay IPC roundtrip
        let udp_query_msg = DnsWorkerToParentMsg::UpstreamUdpQuery {
            request_id: 43,
            server: Ipv4Addr::new(1, 1, 1, 1),
            query: vec![0xBB; 36],
        };
        child_dns_ipc.send(&udp_query_msg).await.unwrap();
        let received_udp_query = parent_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received_udp_query, udp_query_msg);

        let udp_reply_msg = DnsParentToWorkerMsg::UpstreamUdpReply {
            request_id: 43,
            from_server: Ipv4Addr::new(1, 1, 1, 1),
            reply: vec![0xCC; 64],
        };
        parent_dns_ipc.send(&udp_reply_msg).await.unwrap();
        let received_udp_reply = child_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received_udp_reply, udp_reply_msg);

        // 5. SntpClientToParentMsg::SetSystemTime
        let (parent_sntp_ipc, child_sntp_fd) =
            create_ipc_channel::<SntpClientToParentMsg, SntpParentToClientMsg>().unwrap();
        let child_sntp_ipc: IpcEndpoint<SntpParentToClientMsg, SntpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_sntp_fd).unwrap();

        let sntp_msg = SntpClientToParentMsg::SetSystemTime {
            seconds: 1724515200,
            nanoseconds: 500_000,
            stratum: 1,
        };
        child_sntp_ipc.send(&sntp_msg).await.unwrap();
        let received: SntpClientToParentMsg = parent_sntp_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, sntp_msg);

        // 6. ObservabilityParentToWorkerMsg::LogBatch & LogLine
        let (parent_obs_ipc, child_obs_fd) =
            create_ipc_channel::<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>()
                .unwrap();
        let child_obs_ipc: IpcEndpoint<
            ObservabilityParentToWorkerMsg,
            ObservabilityWorkerToParentMsg,
        > = IpcEndpoint::from_owned_fd(child_obs_fd).unwrap();

        let batch_msg = ObservabilityParentToWorkerMsg::LogBatch {
            lines: vec![
                "[2026-12-13T19:00:00Z] [INFO] [init] boot ok\n".to_string(),
                "[2026-12-13T19:00:01Z] [WARN] [net] test warn\n".to_string(),
            ],
        };
        parent_obs_ipc.send(&batch_msg).await.unwrap();
        assert_eq!(child_obs_ipc.recv().await.unwrap(), Some(batch_msg));

        let line_msg = ObservabilityParentToWorkerMsg::LogLine {
            line: "[2026-12-13T19:00:02Z] [ERROR] [test] err\n".to_string(),
        };
        parent_obs_ipc.send(&line_msg).await.unwrap();
        assert_eq!(child_obs_ipc.recv().await.unwrap(), Some(line_msg));

        // 6. SntpClientToParentMsg::ResolveTimeServer
        let resolve_msg = SntpClientToParentMsg::ResolveTimeServer;
        child_sntp_ipc.send(&resolve_msg).await.unwrap();
        let received: SntpClientToParentMsg = parent_sntp_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, resolve_msg);

        // 7. SntpParentToClientMsg::TimeServerResolved
        let resolved_msg = SntpParentToClientMsg::TimeServerResolved {
            result: Ok(Ipv4Addr::new(216, 239, 35, 0)),
        };
        parent_sntp_ipc.send(&resolved_msg).await.unwrap();
        let received: SntpParentToClientMsg = child_sntp_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, resolved_msg);

        // 8. Heartbeat messages
        let dns_heartbeat = DnsWorkerToParentMsg::Heartbeat {
            stats: DnsStatsInfo {
                queries_total: 10,
                cache_hits_total: 5,
                cached_entries_count: 2,
                rate_limited_drops_total: 0,
            },
        };
        child_dns_ipc.send(&dns_heartbeat).await.unwrap();
        let received: DnsWorkerToParentMsg = parent_dns_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, dns_heartbeat);

        let dhcp_heartbeat = DhcpServerWorkerToParentMsg::Heartbeat {
            leases: vec![DhcpLeaseInfo {
                mac: MacAddr::new(0x52, 0x54, 0x00, 0x12, 0x34, 0x56),
                ip: Ipv4Addr::new(192, 168, 1, 100),
                hostname: Some("test-client".to_string()),
                expires_in_seconds: 3600,
                is_static: false,
            }],
        };
        child_server_ipc.send(&dhcp_heartbeat).await.unwrap();
        let received: DhcpServerWorkerToParentMsg =
            parent_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, dhcp_heartbeat);

        child_ipc
            .send(&DhcpClientToParentMsg::Heartbeat)
            .await
            .unwrap();
        let received: DhcpClientToParentMsg = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, DhcpClientToParentMsg::Heartbeat);

        // 9. New DHCP Client IPC messages
        let discover_msg = DhcpClientToParentMsg::SendDiscover { xid: 0x12345678 };
        child_ipc.send(&discover_msg).await.unwrap();
        let received = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, discover_msg);

        let req_msg = DhcpClientToParentMsg::SendRequest {
            xid: 0x12345678,
            requested_ip: Ipv4Addr::new(10, 0, 2, 15),
            server_ip: Some(Ipv4Addr::new(10, 0, 2, 2)),
            ciaddr: Ipv4Addr::UNSPECIFIED,
        };
        child_ipc.send(&req_msg).await.unwrap();
        let received = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, req_msg);

        let (parent_wan_ipc, child_wan_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        let child_wan_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_wan_fd).unwrap();
        let raw_pkt_msg = DhcpClientParentToWorkerMsg::RawPacket {
            frame: vec![1, 2, 3, 4, 5],
        };
        parent_wan_ipc.send(&raw_pkt_msg).await.unwrap();
        let received = child_wan_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, raw_pkt_msg);

        // 10. New DHCP Server IPC messages
        let offer_msg = DhcpServerWorkerToParentMsg::SendOffer {
            client_mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            xid: 0x87654321,
            offered_ip: Ipv4Addr::new(192, 168, 1, 150),
            broadcast: false,
        };
        child_server_ipc.send(&offer_msg).await.unwrap();
        let received = parent_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, offer_msg);

        let ack_msg = DhcpServerWorkerToParentMsg::SendAck {
            client_mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            xid: 0x87654321,
            ciaddr: Ipv4Addr::new(192, 168, 1, 150),
            leased_ip: Ipv4Addr::new(192, 168, 1, 150),
            broadcast: false,
        };
        child_server_ipc.send(&ack_msg).await.unwrap();
        let received = parent_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, ack_msg);

        let nak_msg = DhcpServerWorkerToParentMsg::SendNak {
            client_mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            xid: 0x87654321,
        };
        child_server_ipc.send(&nak_msg).await.unwrap();
        let received = parent_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, nak_msg);

        let probe_msg = DhcpServerWorkerToParentMsg::ProbeArpConflict {
            target_ip: Ipv4Addr::new(192, 168, 1, 150),
        };
        child_server_ipc.send(&probe_msg).await.unwrap();
        let received = parent_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, probe_msg);

        let srv_raw_pkt = DhcpServerParentToWorkerMsg::RawPacket {
            frame: vec![6, 7, 8, 9],
        };
        parent_server_ipc.send(&srv_raw_pkt).await.unwrap();
        let received = child_server_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, srv_raw_pkt);
    }

    #[tokio::test]
    async fn test_ipc_endpoint_cancellation_safety() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        let child_ipc: IpcEndpoint<DhcpClientParentToWorkerMsg, DhcpClientToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        // 1. Poll recv() inside select with immediate timeout: must cancel cleanly without hanging
        tokio::select! {
            _ = parent_ipc.recv() => panic!("Should not complete before message sent"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
        }

        // 2. Send message
        let msg = DhcpClientToParentMsg::ApplyWanLease {
            ip_address: Ipv4Addr::new(192, 168, 1, 100),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
        };
        child_ipc.send(&msg).await.unwrap();

        // 3. Next recv() must successfully receive the datagram
        let received = parent_ipc.recv().await.unwrap().unwrap();
        assert_eq!(received, msg);
    }

    #[tokio::test]
    async fn test_ipc_recv_eof_returns_none() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        drop(child_fd); // Close child socket immediately

        let res: Option<DhcpClientToParentMsg> = parent_ipc.recv().await.unwrap();
        assert!(res.is_none());
    }

    #[tokio::test]
    async fn test_ipc_recv_corrupted_payload_returns_err() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        let child_socket = UnixSeqpacket::try_from(child_fd).unwrap();

        // Send invalid postcard payload
        child_socket.send(&[0xff, 0xff, 0xff]).await.unwrap();

        let res: Result<Option<DhcpClientToParentMsg>, std::io::Error> = parent_ipc.recv().await;
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_ipc_send_oversized_payload_rejected() {
        let (parent_ipc, _child_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>().unwrap();

        // Create an oversized message with > 64KB of DNS servers
        let oversized_servers: Vec<Ipv4Addr> =
            (0..20_000).map(|i| Ipv4Addr::from(i as u32)).collect();
        let msg = DnsParentToWorkerMsg::SetUpstreamResolvers {
            servers: oversized_servers,
        };

        let res = parent_ipc.send(&msg).await;
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum limit"));
    }

    #[tokio::test]
    async fn test_ipc_recv_rejects_trailing_bytes_and_reuses_buffer() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<DhcpClientToParentMsg, DhcpClientParentToWorkerMsg>().unwrap();
        let child_socket = UnixSeqpacket::try_from(child_fd).unwrap();

        let initial_ptr = parent_ipc.recv_buf.lock().await.as_ptr();

        // Append unexpected trailing byte to a valid serialized message
        let mut payload = postcard::to_stdvec(&DhcpClientToParentMsg::Heartbeat).unwrap();
        payload.push(0x99);
        child_socket.send(&payload).await.unwrap();

        let err = parent_ipc
            .recv()
            .await
            .expect_err("trailing bytes must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("trailing"));

        // Send a valid message and verify the exact same recv_buf allocation is reused
        let valid = postcard::to_stdvec(&DhcpClientToParentMsg::Heartbeat).unwrap();
        child_socket.send(&valid).await.unwrap();
        assert_eq!(
            parent_ipc.recv().await.unwrap(),
            Some(DhcpClientToParentMsg::Heartbeat)
        );
        assert_eq!(
            parent_ipc.recv_buf.lock().await.as_ptr(),
            initial_ptr,
            "recv_buf allocation must be reused without reallocating"
        );
    }
}
