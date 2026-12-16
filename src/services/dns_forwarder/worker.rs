use crate::services::DNS_FORWARDER_SERVICE_NAME;
use crate::services::dns_forwarder::rate_limiter::DnsRateLimiter;
use crate::services::dns_forwarder::{
    DNS_HEADER_SIZE, TCP_MAX_CLIENT_QUERY_SIZE, UPSTREAM_TCP_TIMEOUT, get_upstream_resolvers,
    read_tcp_dns_message, write_tcp_dns_message,
};
use crate::services::ipc::{DnsParentToWorkerMsg, DnsStatsInfo, DnsWorkerToParentMsg, IpcEndpoint};
use crate::services::utils::{
    DNS_FORWARDER_GID, DNS_FORWARDER_UID, LOCAL_DOMAIN, MDNS_DOMAIN, SeccompProfile,
    async_tcp_listener, async_udp_socket, run_sandboxed_worker_with_profile,
};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, rdata::A, rdata::PTR};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};

use log::{debug, info, warn};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::Error as IoError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::io::OwnedFd;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender, channel as mpsc_channel};
use tokio::sync::oneshot::{Sender as OneshotSender, channel as oneshot_channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

// =========================================================================
// DNS Constants & Config for DNS Forwarder Service (benchmarked)
// =========================================================================
const RFC1035_MAX_UDP_PAYLOAD: usize = 512;
const MAX_EDNS_PAYLOAD_SIZE: usize = 4096;
const DEFAULT_TTL_SECS: u32 = 30;
const MAX_TTL_SECS: u32 = 3600; // 1 hour max cache duration
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const RECV_BUF_SIZE: usize = 4096;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PENDING_QUERIES: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 4096;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const MAX_CONCURRENT_TCP_CLIENTS: usize = 64;
const MAX_TCP_CLIENTS_PER_IP: usize = 4;
const TCP_QUERY_CHANNEL_CAPACITY: usize = 128;
const UPSTREAM_IPC_CHANNEL_CAPACITY: usize = 256;
const MAX_PENDING_TCP_FALLBACKS: usize = 64;
const TCP_FALLBACK_DEADLINE_GRACE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct QuestionKey {
    name: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    inserted_at: Instant,
    expiry: Instant,
    generation: u64,
}

#[derive(Default)]
struct DnsCache {
    entries: HashMap<QuestionKey, CacheEntry>,
    expiry_heap: BinaryHeap<Reverse<(Instant, u64, QuestionKey)>>,
    next_generation: u64,
}

impl DnsCache {
    fn new() -> Self {
        Self::default()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    fn contains_key(&self, key: &QuestionKey) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(test)]
    fn get(&self, key: &QuestionKey) -> Option<&CacheEntry> {
        self.entries.get(key)
    }

    fn insert_entry(
        &mut self,
        key: QuestionKey,
        response: Vec<u8>,
        inserted_at: Instant,
        expiry: Instant,
    ) {
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.entries.insert(
            key.clone(),
            CacheEntry {
                response,
                inserted_at,
                expiry,
                generation,
            },
        );
        self.expiry_heap.push(Reverse((expiry, generation, key)));
        self.compact_heap_if_needed();
    }

    fn compact_heap_if_needed(&mut self) {
        if self.expiry_heap.len() <= MAX_CACHE_ENTRIES * 2 {
            return;
        }
        self.expiry_heap = self
            .entries
            .iter()
            .map(|(k, v)| Reverse((v.expiry, v.generation, k.clone())))
            .collect();
    }

    fn pop_live_earliest(&mut self) -> Option<QuestionKey> {
        while let Some(Reverse((_, generation, key))) = self.expiry_heap.pop() {
            if self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.entries.remove(&key);
                return Some(key);
            }
        }
        None
    }

    fn evict_expired(&mut self) {
        let now = Instant::now();
        while let Some(Reverse((expiry, generation, _))) = self.expiry_heap.peek() {
            if *expiry > now {
                break;
            }
            let expected_gen = *generation;
            if let Some(Reverse((_, _, key))) = self.expiry_heap.pop()
                && self
                    .entries
                    .get(&key)
                    .is_some_and(|entry| entry.generation == expected_gen)
            {
                self.entries.remove(&key);
            }
        }
    }

    fn evict_for_capacity(&mut self, incoming_key: &QuestionKey) {
        if self.entries.len() < MAX_CACHE_ENTRIES || self.entries.contains_key(incoming_key) {
            return;
        }
        self.evict_expired();
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            let _ = self.pop_live_earliest();
        }
    }

    fn lookup(&mut self, cache_key: &QuestionKey) -> Option<Vec<u8>> {
        let now = Instant::now();
        match self.entries.get(cache_key) {
            Some(entry) if entry.expiry > now => {
                let elapsed = now
                    .saturating_duration_since(entry.inserted_at)
                    .as_secs()
                    .min(u32::MAX as u64) as u32;
                Some(decrement_cached_ttls(&entry.response, elapsed))
            }
            Some(_) => {
                self.entries.remove(cache_key);
                None
            }
            None => None,
        }
    }
}

#[derive(Default)]
struct PendingTable {
    by_xid: HashMap<u16, PendingQuery>,
}

impl PendingTable {
    fn new() -> Self {
        Self::default()
    }

    fn len(&self) -> usize {
        self.by_xid.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.by_xid.is_empty()
    }

    fn contains_xid(&self, xid: u16) -> bool {
        self.by_xid.contains_key(&xid)
    }

    fn get(&self, xid: &u16) -> Option<&PendingQuery> {
        self.by_xid.get(xid)
    }

    fn get_mut(&mut self, xid: &u16) -> Option<&mut PendingQuery> {
        self.by_xid.get_mut(xid)
    }

    #[cfg(test)]
    fn iter(&self) -> std::collections::hash_map::Iter<'_, u16, PendingQuery> {
        self.by_xid.iter()
    }

    fn insert(&mut self, xid: u16, query: PendingQuery) {
        self.by_xid.insert(xid, query);
    }

    fn remove(&mut self, xid: &u16) -> Option<PendingQuery> {
        self.by_xid.remove(xid)
    }

    fn collect_and_prune_expired(&mut self, now: Instant) -> Vec<u16> {
        let mut retry_list = Vec::new();
        self.by_xid.retain(|&xid, query| {
            if query.deadline > now {
                return true;
            }
            if query.current_server_idx + 1 < query.upstream_servers.len() {
                retry_list.push(xid);
                return true;
            }
            false
        });
        retry_list
    }
}

struct PendingTcpFallback {
    upstream_xid: u16,
    question: QuestionKey,
    cacheable: bool,
    fallback_reply: Vec<u8>,
    client: PendingClient,
    deadline: Instant,
}

struct UpstreamRelayState {
    pending_tcp: HashMap<u64, PendingTcpFallback>,
    next_request_id: u64,
    tx: MpscSender<DnsWorkerToParentMsg>,
}

impl UpstreamRelayState {
    fn new(tx: MpscSender<DnsWorkerToParentMsg>) -> Self {
        Self {
            pending_tcp: HashMap::new(),
            next_request_id: 1,
            tx,
        }
    }

    fn allocate_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        id
    }

    fn send_udp_query(&mut self, server: Ipv4Addr, query: Vec<u8>) -> Option<u64> {
        let request_id = self.allocate_request_id();
        let msg = DnsWorkerToParentMsg::UpstreamUdpQuery {
            request_id,
            server,
            query,
        };
        self.tx.try_send(msg).ok().map(|()| request_id)
    }
}

#[derive(Debug)]
enum ClientOrigin {
    Udp(SocketAddr),
    Tcp {
        peer_addr: SocketAddr,
        reply_tx: OneshotSender<Vec<u8>>,
    },
}

impl ClientOrigin {
    fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(addr) => *addr,
            Self::Tcp { peer_addr, .. } => *peer_addr,
        }
    }

    async fn send_reply(
        self,
        response: Vec<u8>,
        dns_socket: &UdpSocket,
        max_payload: Option<usize>,
    ) {
        match self {
            Self::Udp(src) => {
                let final_response = match max_payload {
                    Some(cap) => prepare_client_response(response, cap),
                    None => response,
                };
                if let Err(e) = dns_socket.send_to(&final_response, src).await {
                    debug!(
                        "[dns-forwarder-worker] Failed to send UDP reply to {}: {}",
                        src, e
                    );
                }
            }
            Self::Tcp { reply_tx, .. } => {
                let _ = reply_tx.send(response);
            }
        }
    }
}

struct TcpQueryRequest {
    query: Vec<u8>,
    peer_addr: SocketAddr,
    reply_tx: OneshotSender<Vec<u8>>,
}

#[derive(Debug)]
struct PendingClient {
    origin: ClientOrigin,
    client_xid: u16,
    client_max_payload: usize,
}

struct PendingQuery {
    client: PendingClient,
    question: QuestionKey,
    cacheable: bool,
    query_payload: Vec<u8>,
    upstream_servers: Vec<Ipv4Addr>,
    current_server_idx: usize,
    active_request_id: u64,
    deadline: Instant,
}

pub fn run_dns_forwarder_worker(
    ipc_fd: OwnedFd,
    dns_socket_fd: OwnedFd,
    dns_tcp_listener_fd: OwnedFd,
) -> Result<(), IoError> {
    run_sandboxed_worker_with_profile(
        DNS_FORWARDER_SERVICE_NAME,
        DNS_FORWARDER_UID,
        DNS_FORWARDER_GID,
        SeccompProfile::TcpServer,
        ipc_fd,
        |ipc: IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg>| async move {
            let dns_socket = async_udp_socket(dns_socket_fd)?;
            let dns_tcp_listener = async_tcp_listener(dns_tcp_listener_fd)?;
            run_forwarder_loop(dns_socket, dns_tcp_listener, ipc).await;
            Ok(())
        },
    )
}

async fn wait_for_initial_dns_config(
    ipc: &IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg>,
    upstream_servers: &mut Vec<Ipv4Addr>,
    local_hosts: &mut HashMap<String, Ipv4Addr>,
    local_ips: &mut HashMap<Ipv4Addr, String>,
) -> bool {
    loop {
        match ipc.recv().await {
            Ok(Some(DnsParentToWorkerMsg::SetUpstreamResolvers { servers })) => {
                *upstream_servers = servers;
            }
            Ok(Some(DnsParentToWorkerMsg::RegisterLocalHost { name, ip })) => {
                register_local_host(local_hosts, local_ips, name, ip);
            }
            Ok(Some(DnsParentToWorkerMsg::DeregisterLocalHost { name })) => {
                deregister_local_host(local_hosts, local_ips, &name);
            }
            Ok(Some(DnsParentToWorkerMsg::InitComplete)) => return true,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                info!("[dns-forwarder-worker] Parent IPC closed during initial sync.");
                return false;
            }
        }
    }
}

struct ForwarderState {
    cache: DnsCache,
    pending_queries: PendingTable,
    upstream_servers: Vec<Ipv4Addr>,
    local_hosts: HashMap<String, Ipv4Addr>,
    local_ips: HashMap<Ipv4Addr, String>,
    rate_limiter: DnsRateLimiter,
    upstream_relay: UpstreamRelayState,
    dns_stats: DnsStatsInfo,
}

impl ForwarderState {
    fn new(upstream_req_tx: MpscSender<DnsWorkerToParentMsg>) -> Self {
        Self {
            cache: DnsCache::new(),
            pending_queries: PendingTable::new(),
            upstream_servers: Vec::new(),
            local_hosts: HashMap::new(),
            local_ips: HashMap::new(),
            rate_limiter: DnsRateLimiter::default(),
            upstream_relay: UpstreamRelayState::new(upstream_req_tx),
            dns_stats: DnsStatsInfo::default(),
        }
    }

    async fn run_cleanup_tick(&mut self, dns_socket: &UdpSocket) {
        self.dns_stats.cached_entries_count = self.cache.len();
        if let Err(e) = self
            .upstream_relay
            .tx
            .try_send(DnsWorkerToParentMsg::Heartbeat {
                stats: self.dns_stats.clone(),
            })
        {
            debug!(
                "[dns-forwarder-worker] Failed to enqueue heartbeat to parent: {}",
                e
            );
        }
        self.cache.evict_expired();
        self.rate_limiter.retain_recent();
        check_pending_timeouts(&mut self.pending_queries, &mut self.upstream_relay);
        expire_pending_tcp_fallbacks(&mut self.upstream_relay.pending_tcp, dns_socket).await;
    }

    async fn handle_parent_ipc(
        &mut self,
        ipc_msg: Result<Option<DnsParentToWorkerMsg>, IoError>,
        dns_socket: &UdpSocket,
    ) -> bool {
        match ipc_msg {
            Ok(Some(DnsParentToWorkerMsg::SetUpstreamResolvers { servers })) => {
                self.upstream_servers = servers;
            }
            Ok(Some(DnsParentToWorkerMsg::RegisterLocalHost { name, ip })) => {
                register_local_host(&mut self.local_hosts, &mut self.local_ips, name, ip);
            }
            Ok(Some(DnsParentToWorkerMsg::DeregisterLocalHost { name })) => {
                deregister_local_host(&mut self.local_hosts, &mut self.local_ips, &name);
            }
            Ok(Some(DnsParentToWorkerMsg::InitComplete)) => {}
            Ok(Some(DnsParentToWorkerMsg::UpstreamUdpReply {
                request_id,
                from_server,
                reply,
            })) => {
                handle_upstream_reply(
                    request_id,
                    from_server,
                    &reply,
                    dns_socket,
                    &mut self.cache,
                    &mut self.pending_queries,
                    &mut self.upstream_relay,
                )
                .await;
            }
            Ok(Some(DnsParentToWorkerMsg::UpstreamTcpReply { request_id, reply })) => {
                handle_upstream_tcp_reply(
                    request_id,
                    reply,
                    &mut self.upstream_relay.pending_tcp,
                    dns_socket,
                    &mut self.cache,
                )
                .await;
            }
            Ok(None) | Err(_) => {
                info!("[dns-forwarder-worker] Parent IPC closed. Shutting down.");
                return false;
            }
        }
        true
    }

    async fn dispatch_client_query(
        &mut self,
        query: &[u8],
        origin: ClientOrigin,
        dns_socket: &UdpSocket,
    ) {
        let ctx = ForwarderContext {
            dns_socket,
            local_table: LocalDnsTable {
                hosts: &self.local_hosts,
                ips: &self.local_ips,
            },
            configured_servers: &self.upstream_servers,
        };
        handle_incoming_query(
            query,
            origin,
            &ctx,
            &mut self.cache,
            &mut self.pending_queries,
            &mut self.upstream_relay,
            &mut self.rate_limiter,
            &mut self.dns_stats,
        )
        .await;
    }
}

type TcpIpTracker = Arc<StdMutex<HashMap<IpAddr, usize>>>;

struct TcpClientGuard {
    _permit: OwnedSemaphorePermit,
    ip_tracker: TcpIpTracker,
    client_ip: IpAddr,
}

impl Drop for TcpClientGuard {
    fn drop(&mut self) {
        release_tcp_ip_slot(&self.ip_tracker, self.client_ip);
    }
}

fn try_reserve_tcp_ip_slot(tracker: &TcpIpTracker, client_ip: IpAddr, limit: usize) -> bool {
    let mut map = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let count = map.entry(client_ip).or_insert(0);
    if *count >= limit {
        return false;
    }
    *count += 1;
    true
}

fn release_tcp_ip_slot(tracker: &TcpIpTracker, client_ip: IpAddr) {
    let mut map = tracker.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(count) = map.get_mut(&client_ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(&client_ip);
        }
    }
}

fn handle_tcp_accept_result(
    tcp_accept: Result<(TcpStream, SocketAddr), IoError>,
    tcp_client_semaphore: &Arc<Semaphore>,
    tcp_ip_tracker: &TcpIpTracker,
    tcp_query_tx: &MpscSender<TcpQueryRequest>,
    tcp_accept_backoff_until: &mut Option<Instant>,
) {
    match tcp_accept {
        Ok((stream, peer_addr)) => {
            let client_ip = peer_addr.ip();
            if !try_reserve_tcp_ip_slot(tcp_ip_tracker, client_ip, MAX_TCP_CLIENTS_PER_IP) {
                debug!(
                    "[dns-forwarder-worker] Per-IP TCP limit ({}) reached for {}; dropping connection",
                    MAX_TCP_CLIENTS_PER_IP, client_ip
                );
                return;
            }
            let Ok(permit) = tcp_client_semaphore.clone().try_acquire_owned() else {
                release_tcp_ip_slot(tcp_ip_tracker, client_ip);
                debug!(
                    "[dns-forwarder-worker] Max concurrent TCP clients ({}) reached; dropping connection from {}",
                    MAX_CONCURRENT_TCP_CLIENTS, peer_addr
                );
                return;
            };
            let guard = TcpClientGuard {
                _permit: permit,
                ip_tracker: tcp_ip_tracker.clone(),
                client_ip,
            };
            tokio::spawn(handle_tcp_client_connection(
                stream,
                peer_addr,
                tcp_query_tx.clone(),
                guard,
            ));
        }
        Err(e) => {
            warn!(
                "[dns-forwarder-worker] TCP accept failed ({}); backing off for {:?}",
                e, TCP_ACCEPT_ERROR_BACKOFF
            );
            *tcp_accept_backoff_until = Some(Instant::now() + TCP_ACCEPT_ERROR_BACKOFF);
        }
    }
}

async fn sleep_tcp_accept_backoff(until: Option<Instant>) {
    if let Some(deadline) = until {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn spawn_worker_ipc_writer(
    ipc: Arc<IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg>>,
    mut upstream_req_rx: MpscReceiver<DnsWorkerToParentMsg>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(req) = upstream_req_rx.recv().await {
            if let Err(e) = ipc.send(&req).await {
                debug!(
                    "[dns-forwarder-worker] Failed to send IPC message to parent: {}",
                    e
                );
                break;
            }
        }
    })
}

async fn handle_udp_recv_result(
    recv_res: std::io::Result<(usize, SocketAddr)>,
    client_buf: &[u8],
    state: &mut ForwarderState,
    dns_socket: &UdpSocket,
) {
    match recv_res {
        Ok((len, src)) => {
            state
                .dispatch_client_query(&client_buf[..len], ClientOrigin::Udp(src), dns_socket)
                .await;
        }
        Err(e) => {
            warn!("[dns-forwarder-worker] UDP recv_from error: {}", e);
        }
    }
}

async fn run_forwarder_loop(
    dns_socket: UdpSocket,
    dns_tcp_listener: TcpListener,
    ipc: IpcEndpoint<DnsParentToWorkerMsg, DnsWorkerToParentMsg>,
) {
    let (upstream_req_tx, upstream_req_rx) =
        mpsc_channel::<DnsWorkerToParentMsg>(UPSTREAM_IPC_CHANNEL_CAPACITY);
    let mut state = ForwarderState::new(upstream_req_tx);
    if !wait_for_initial_dns_config(
        &ipc,
        &mut state.upstream_servers,
        &mut state.local_hosts,
        &mut state.local_ips,
    )
    .await
    {
        return;
    }

    let ipc = Arc::new(ipc);
    let writer_handle = spawn_worker_ipc_writer(ipc.clone(), upstream_req_rx);

    let mut client_buf = [0u8; RECV_BUF_SIZE];
    let mut cleanup_timer = tokio::time::interval(CLEANUP_INTERVAL);
    let (tcp_query_tx, mut tcp_query_rx) =
        mpsc_channel::<TcpQueryRequest>(TCP_QUERY_CHANNEL_CAPACITY);
    let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CLIENTS));
    let tcp_ip_tracker: TcpIpTracker = Arc::new(StdMutex::new(HashMap::new()));
    let mut accept_backoff: Option<Instant> = None;

    loop {
        let tcp_enabled = accept_backoff.is_none_or(|until| Instant::now() >= until);
        if tcp_enabled {
            accept_backoff = None;
        }
        tokio::select! {
            _ = sleep_tcp_accept_backoff(accept_backoff), if accept_backoff.is_some() => accept_backoff = None,
            _ = cleanup_timer.tick() => state.run_cleanup_tick(&dns_socket).await,
            ipc_msg = ipc.recv() => {
                if !state.handle_parent_ipc(ipc_msg, &dns_socket).await { break; }
            }
            recv_res = dns_socket.recv_from(&mut client_buf) => {
                handle_udp_recv_result(recv_res, &client_buf, &mut state, &dns_socket).await;
            }
            accept_res = dns_tcp_listener.accept(), if tcp_enabled => {
                handle_tcp_accept_result(accept_res, &tcp_sem, &tcp_ip_tracker, &tcp_query_tx, &mut accept_backoff);
            }
            Some(req) = tcp_query_rx.recv() => {
                let origin = ClientOrigin::Tcp { peer_addr: req.peer_addr, reply_tx: req.reply_tx };
                state.dispatch_client_query(&req.query, origin, &dns_socket).await;
            }
        }
    }

    writer_handle.abort();
}

struct LocalDnsTable<'a> {
    hosts: &'a HashMap<String, Ipv4Addr>,
    ips: &'a HashMap<Ipv4Addr, String>,
}

struct ForwarderContext<'a> {
    dns_socket: &'a UdpSocket,
    local_table: LocalDnsTable<'a>,
    configured_servers: &'a [Ipv4Addr],
}

async fn handle_tcp_client_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    tcp_query_tx: MpscSender<TcpQueryRequest>,
    _guard: TcpClientGuard,
) {
    let (mut reader, mut writer) = stream.into_split();
    loop {
        let Some(query) = read_tcp_dns_query(&mut reader).await else {
            break;
        };

        let (reply_tx, reply_rx) = oneshot_channel();
        let req = TcpQueryRequest {
            query,
            peer_addr,
            reply_tx,
        };

        if tcp_query_tx.send(req).await.is_err() {
            break;
        }

        let Ok(reply) = reply_rx.await else {
            break;
        };
        let write_res =
            tokio::time::timeout(TCP_WRITE_TIMEOUT, write_tcp_dns_reply(&mut writer, &reply)).await;
        if !matches!(write_res, Ok(Ok(()))) {
            break;
        }
    }
}

async fn read_tcp_dns_query<R: AsyncReadExt + Unpin>(reader: &mut R) -> Option<Vec<u8>> {
    read_tcp_dns_message(reader, TCP_IDLE_TIMEOUT, TCP_MAX_CLIENT_QUERY_SIZE).await
}

async fn write_tcp_dns_reply<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    reply: &[u8],
) -> Result<(), std::io::Error> {
    write_tcp_dns_message(writer, reply).await
}

fn check_client_rate_limit(
    origin: &ClientOrigin,
    rate_limiter: &mut DnsRateLimiter,
    stats: &mut DnsStatsInfo,
) -> bool {
    let IpAddr::V4(client_ip) = origin.peer_addr().ip() else {
        return false;
    };
    if !rate_limiter.check(&client_ip) {
        stats.rate_limited_drops_total = stats.rate_limited_drops_total.saturating_add(1);
        debug!(
            "[dns-forwarder-worker] Rate limit exceeded for client {}. Dropping query.",
            client_ip
        );
        return false;
    }
    true
}

struct ForwardableQuery {
    question: QuestionKey,
    cacheable: bool,
    client_max_payload: usize,
    client_has_edns: bool,
}

fn strip_edns_opt_record(response: Vec<u8>) -> Vec<u8> {
    let Ok(mut msg) = Message::from_bytes(&response) else {
        return response;
    };
    if msg.edns.is_none()
        && !msg
            .additionals
            .iter()
            .any(|r| r.record_type() == RecordType::OPT)
    {
        return response;
    }
    msg.edns = None;
    msg.additionals
        .retain(|r| r.record_type() != RecordType::OPT);
    let mut buf = Vec::with_capacity(response.len());
    let mut encoder = BinEncoder::new(&mut buf);
    if msg.emit(&mut encoder).is_ok() {
        buf
    } else {
        response
    }
}

async fn try_serve_cached_query(
    query: &[u8],
    fwd: &ForwardableQuery,
    origin_opt: &mut Option<ClientOrigin>,
    ctx: &ForwarderContext<'_>,
    cache: &mut DnsCache,
    stats: &mut DnsStatsInfo,
) -> bool {
    let Some(mut response) = cache.lookup(&fwd.question) else {
        return false;
    };
    if !fwd.client_has_edns {
        response = strip_edns_opt_record(response);
    }
    stats.cache_hits_total = stats.cache_hits_total.saturating_add(1);
    response[0] = query[0];
    response[1] = query[1];
    let Some(origin) = origin_opt.take() else {
        return true;
    };
    origin
        .send_reply(response, ctx.dns_socket, Some(fwd.client_max_payload))
        .await;
    true
}

async fn prepare_forwardable_query(
    query: &[u8],
    origin_opt: &mut Option<ClientOrigin>,
    ctx: &ForwarderContext<'_>,
    rate_limiter: &mut DnsRateLimiter,
    stats: &mut DnsStatsInfo,
) -> Option<ForwardableQuery> {
    if query.len() < DNS_HEADER_SIZE {
        return None;
    }
    stats.queries_total = stats.queries_total.saturating_add(1);
    let origin = origin_opt.as_ref()?;
    if !check_client_rate_limit(origin, rate_limiter, stats) {
        return None;
    }

    let query_msg = Message::from_bytes(query).ok()?;
    if query_msg.message_type != MessageType::Query
        || query_msg.op_code != OpCode::Query
        || query_msg.queries.len() != 1
    {
        return None;
    }
    let client_max_payload = client_max_payload_from_msg(&query_msg);

    if let Some(local_resp) =
        try_resolve_local_query_msg(&query_msg, ctx.local_table.hosts, ctx.local_table.ips)
    {
        if let Some(origin) = origin_opt.take() {
            origin
                .send_reply(local_resp, ctx.dns_socket, Some(client_max_payload))
                .await;
        }
        return None;
    }

    let question = question_key(&query_msg)?;
    Some(ForwardableQuery {
        question,
        cacheable: is_cacheable_query(&query_msg),
        client_max_payload,
        client_has_edns: query_msg.edns.is_some(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_query(
    query: &[u8],
    origin: ClientOrigin,
    ctx: &ForwarderContext<'_>,
    cache: &mut DnsCache,
    pending: &mut PendingTable,
    upstream_relay: &mut UpstreamRelayState,
    rate_limiter: &mut DnsRateLimiter,
    stats: &mut DnsStatsInfo,
) {
    let mut origin_opt = Some(origin);
    let Some(fwd) =
        prepare_forwardable_query(query, &mut origin_opt, ctx, rate_limiter, stats).await
    else {
        return;
    };

    if fwd.cacheable
        && try_serve_cached_query(query, &fwd, &mut origin_opt, ctx, cache, stats).await
    {
        return;
    }

    let Some(origin) = origin_opt.take() else {
        return;
    };
    forward_new_client_query(
        query,
        origin,
        fwd,
        upstream_relay,
        pending,
        ctx.configured_servers,
    );
}

fn forward_new_client_query(
    query: &[u8],
    client_origin: ClientOrigin,
    fwd: ForwardableQuery,
    upstream_relay: &mut UpstreamRelayState,
    pending: &mut PendingTable,
    configured_servers: &[Ipv4Addr],
) {
    if pending.len() >= MAX_PENDING_QUERIES {
        return;
    }
    let Some(upstream_xid) = allocate_unique_xid(pending) else {
        return;
    };

    let client_xid = u16::from_be_bytes([query[0], query[1]]);
    let upstream_servers = get_upstream_resolvers(configured_servers);
    let target_server = upstream_servers[0];

    let mut forwarded = query.to_vec();
    let xid_bytes = upstream_xid.to_be_bytes();
    forwarded[0] = xid_bytes[0];
    forwarded[1] = xid_bytes[1];

    if let Some(active_request_id) = upstream_relay.send_udp_query(target_server, forwarded) {
        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: client_origin,
                    client_xid,
                    client_max_payload: fwd.client_max_payload,
                },
                question: fwd.question,
                cacheable: fwd.cacheable,
                query_payload: query.to_vec(),
                upstream_servers,
                current_server_idx: 0,
                active_request_id,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );
    }
}

fn validate_matching_upstream_reply(
    pending: &PendingTable,
    upstream_xid: u16,
    request_id: u64,
    from_server: Ipv4Addr,
    reply: &[u8],
) -> Option<(Ipv4Addr, Message)> {
    let query_meta = pending.get(&upstream_xid)?;
    let expected_ip = query_meta.upstream_servers[query_meta.current_server_idx];
    if query_meta.active_request_id != request_id || from_server != expected_ip {
        warn!(
            "[dns-forwarder] WARNING: Rejecting mismatched upstream reply (server {} req {} vs expected {} req {}) for xid {}",
            from_server, request_id, expected_ip, query_meta.active_request_id, upstream_xid
        );
        return None;
    }
    let Some(msg) = validate_upstream_reply(reply, upstream_xid, &query_meta.question) else {
        warn!(
            "[dns-forwarder] WARNING: Rejecting invalid or mismatched DNS reply from {} for xid {}",
            from_server, upstream_xid
        );
        return None;
    };
    Some((expected_ip, msg))
}

async fn handle_upstream_reply(
    request_id: u64,
    from_server: Ipv4Addr,
    reply: &[u8],
    dns_socket: &UdpSocket,
    cache: &mut DnsCache,
    pending: &mut PendingTable,
    upstream_relay: &mut UpstreamRelayState,
) {
    if reply.len() < DNS_HEADER_SIZE {
        return;
    }
    let upstream_xid = u16::from_be_bytes([reply[0], reply[1]]);
    let Some((expected_ip, msg)) =
        validate_matching_upstream_reply(pending, upstream_xid, request_id, from_server, reply)
    else {
        return;
    };

    if msg.truncation {
        let Some(query_meta) = pending.remove(&upstream_xid) else {
            return;
        };
        request_upstream_tcp_fallback(
            query_meta,
            upstream_xid,
            reply.to_vec(),
            upstream_relay,
            dns_socket,
        )
        .await;
        return;
    }

    if (msg.response_code == ResponseCode::ServFail || msg.response_code == ResponseCode::Refused)
        && let Some(query) = pending.get_mut(&upstream_xid)
        && try_failover_upstream_query(query, upstream_xid, upstream_relay)
    {
        debug!(
            "[dns-forwarder] Upstream {} returned {:?}, failing over to next resolver",
            expected_ip, msg.response_code
        );
        return;
    }

    let Some(query_meta) = pending.remove(&upstream_xid) else {
        return;
    };
    if query_meta.cacheable {
        insert_cache_parsed(query_meta.question, reply.to_vec(), &msg, cache);
    }
    deliver_client_reply(query_meta.client, reply, dns_socket).await;
}

fn try_failover_upstream_query(
    query: &mut PendingQuery,
    upstream_xid: u16,
    upstream_relay: &mut UpstreamRelayState,
) -> bool {
    let next_idx = query.current_server_idx + 1;
    if next_idx >= query.upstream_servers.len() {
        return false;
    }
    let target_server = query.upstream_servers[next_idx];

    let mut forwarded = query.query_payload.clone();
    let xid_bytes = upstream_xid.to_be_bytes();
    if forwarded.len() >= 2 {
        forwarded[0] = xid_bytes[0];
        forwarded[1] = xid_bytes[1];
    }

    let Some(request_id) = upstream_relay.send_udp_query(target_server, forwarded) else {
        return false;
    };
    query.current_server_idx = next_idx;
    query.deadline = Instant::now() + UPSTREAM_TIMEOUT;
    query.active_request_id = request_id;
    true
}

async fn deliver_client_reply(client: PendingClient, reply: &[u8], dns_socket: &UdpSocket) {
    let mut client_response = reply.to_vec();
    let client_xid_bytes = client.client_xid.to_be_bytes();
    client_response[0] = client_xid_bytes[0];
    client_response[1] = client_xid_bytes[1];

    client
        .origin
        .send_reply(client_response, dns_socket, Some(client.client_max_payload))
        .await;
}

async fn request_upstream_tcp_fallback(
    query_meta: PendingQuery,
    upstream_xid: u16,
    fallback_reply: Vec<u8>,
    upstream_relay: &mut UpstreamRelayState,
    dns_socket: &UdpSocket,
) {
    if upstream_relay.pending_tcp.len() >= MAX_PENDING_TCP_FALLBACKS {
        deliver_client_reply(query_meta.client, &fallback_reply, dns_socket).await;
        return;
    }

    let target = query_meta.upstream_servers[query_meta.current_server_idx];
    let mut forwarded = query_meta.query_payload;
    let xid_bytes = upstream_xid.to_be_bytes();
    if forwarded.len() >= 2 {
        forwarded[0] = xid_bytes[0];
        forwarded[1] = xid_bytes[1];
    }

    let request_id = upstream_relay.allocate_request_id();
    let msg = DnsWorkerToParentMsg::UpstreamTcpQuery {
        request_id,
        server: target,
        query: forwarded,
    };
    if upstream_relay.tx.try_send(msg).is_err() {
        deliver_client_reply(query_meta.client, &fallback_reply, dns_socket).await;
        return;
    }

    upstream_relay.pending_tcp.insert(
        request_id,
        PendingTcpFallback {
            upstream_xid,
            question: query_meta.question,
            cacheable: query_meta.cacheable,
            fallback_reply,
            client: query_meta.client,
            deadline: Instant::now() + UPSTREAM_TCP_TIMEOUT + TCP_FALLBACK_DEADLINE_GRACE,
        },
    );
}

async fn handle_upstream_tcp_reply(
    request_id: u64,
    reply: Result<Vec<u8>, String>,
    pending_tcp_fallbacks: &mut HashMap<u64, PendingTcpFallback>,
    dns_socket: &UdpSocket,
    cache: &mut DnsCache,
) {
    let Some(pending) = pending_tcp_fallbacks.remove(&request_id) else {
        return;
    };

    match reply {
        Ok(bytes) => {
            let Some(msg) =
                validate_upstream_reply(&bytes, pending.upstream_xid, &pending.question)
            else {
                warn!(
                    "[dns-forwarder] WARNING: Rejecting invalid or mismatched upstream TCP reply for xid {}",
                    pending.upstream_xid
                );
                deliver_client_reply(pending.client, &pending.fallback_reply, dns_socket).await;
                return;
            };
            if pending.cacheable {
                insert_cache_parsed(pending.question, bytes.clone(), &msg, cache);
            }
            deliver_client_reply(pending.client, &bytes, dns_socket).await;
        }
        Err(e) => {
            debug!(
                "[dns-forwarder] Upstream TCP fallback (req {}) failed: {}. Returning truncated reply.",
                request_id, e
            );
            deliver_client_reply(pending.client, &pending.fallback_reply, dns_socket).await;
        }
    }
}

async fn expire_pending_tcp_fallbacks(
    pending_tcp_fallbacks: &mut HashMap<u64, PendingTcpFallback>,
    dns_socket: &UdpSocket,
) {
    let now = Instant::now();
    let expired_ids: Vec<u64> = pending_tcp_fallbacks
        .iter()
        .filter(|(_, entry)| entry.deadline <= now)
        .map(|(&id, _)| id)
        .collect();

    for id in expired_ids {
        if let Some(entry) = pending_tcp_fallbacks.remove(&id) {
            deliver_client_reply(entry.client, &entry.fallback_reply, dns_socket).await;
        }
    }
}

fn check_pending_timeouts(pending: &mut PendingTable, upstream_relay: &mut UpstreamRelayState) {
    let retry_list = pending.collect_and_prune_expired(Instant::now());
    for xid in retry_list {
        if let Some(query) = pending.get_mut(&xid) {
            try_failover_upstream_query(query, xid, upstream_relay);
        }
    }
}

fn client_max_payload_from_msg(msg: &Message) -> usize {
    if let Some(edns) = &msg.edns {
        return (edns.max_payload() as usize).clamp(RFC1035_MAX_UDP_PAYLOAD, MAX_EDNS_PAYLOAD_SIZE);
    }
    RFC1035_MAX_UDP_PAYLOAD
}

#[cfg(test)]
fn extract_client_max_payload(query_bytes: &[u8]) -> usize {
    Message::from_bytes(query_bytes)
        .map(|msg| client_max_payload_from_msg(&msg))
        .unwrap_or(RFC1035_MAX_UDP_PAYLOAD)
}

fn prepare_client_response(mut response: Vec<u8>, max_payload: usize) -> Vec<u8> {
    if response.len() <= max_payload {
        return response;
    }
    if let Ok(msg) = Message::from_bytes(&response) {
        let truncated_msg = msg.truncate();
        let mut buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut buf);
        if truncated_msg.emit(&mut encoder).is_ok() && buf.len() <= max_payload {
            return buf;
        }
    }
    if response.len() >= DNS_HEADER_SIZE {
        response[2] |= 0x02; // Set TC flag (byte 2, bit 1)
        response.truncate(DNS_HEADER_SIZE);
    }
    response
}

fn question_key(packet: &Message) -> Option<QuestionKey> {
    if packet.op_code != OpCode::Query || packet.queries.len() != 1 {
        return None;
    }
    let q = &packet.queries[0];
    Some(QuestionKey {
        name: q.name().to_ascii().to_ascii_lowercase(),
        qtype: u16::from(q.query_type()),
        qclass: u16::from(q.query_class()),
    })
}

fn is_cacheable_query(packet: &Message) -> bool {
    if packet.message_type != MessageType::Query
        || packet.op_code != OpCode::Query
        || packet.queries.len() != 1
    {
        return false;
    }
    let dnssec_ok = packet.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    packet.recursion_desired
        && !packet.checking_disabled
        && !dnssec_ok
        && packet.queries[0].query_class() == DNSClass::IN
}

fn validate_upstream_reply(
    reply: &[u8],
    expected_xid: u16,
    expected_question: &QuestionKey,
) -> Option<Message> {
    let msg = Message::from_bytes(reply).ok()?;
    if msg.id != expected_xid
        || msg.message_type != MessageType::Response
        || msg.op_code != OpCode::Query
    {
        return None;
    }
    if question_key(&msg).as_ref() != Some(expected_question) {
        return None;
    }
    Some(msg)
}

#[cfg(test)]
fn get_cache_key(query_bytes: &[u8]) -> Option<QuestionKey> {
    let packet = Message::from_bytes(query_bytes).ok()?;
    if !is_cacheable_query(&packet) {
        return None;
    }
    question_key(&packet)
}

fn decrement_cached_ttls(response: &[u8], elapsed_secs: u32) -> Vec<u8> {
    if elapsed_secs == 0 {
        return response.to_vec();
    }
    let Ok(mut msg) = Message::from_bytes(response) else {
        return response.to_vec();
    };
    let decrement = |record: &mut Record| {
        if record.record_type() != RecordType::OPT {
            record.ttl = record.ttl.saturating_sub(elapsed_secs).max(1);
        }
    };
    for record in &mut msg.answers {
        decrement(record);
    }
    for record in &mut msg.authorities {
        decrement(record);
    }
    for record in &mut msg.additionals {
        decrement(record);
    }
    let mut buf = Vec::with_capacity(response.len());
    let mut encoder = BinEncoder::new(&mut buf);
    if msg.emit(&mut encoder).is_ok() {
        buf
    } else {
        response.to_vec()
    }
}

#[cfg(test)]
fn lookup_cache(cache_key: &QuestionKey, cache: &mut DnsCache) -> Option<Vec<u8>> {
    cache.lookup(cache_key)
}

fn calculate_cache_ttl(packet: &Message) -> Option<Duration> {
    if packet.truncation
        || packet.message_type != MessageType::Response
        || packet.response_code != ResponseCode::NoError
        || packet.answers.is_empty()
    {
        return None;
    }
    let raw_ttl = packet
        .answers
        .iter()
        .map(|ans| ans.ttl)
        .min()
        .unwrap_or(DEFAULT_TTL_SECS);
    if raw_ttl == 0 {
        return None;
    }
    let cache_ttl = std::cmp::min(MAX_TTL_SECS, raw_ttl);
    Some(Duration::from_secs(cache_ttl as u64))
}

fn insert_cache_parsed(
    cache_key: QuestionKey,
    response: Vec<u8>,
    packet: &Message,
    cache: &mut DnsCache,
) {
    if response.len() < DNS_HEADER_SIZE {
        return;
    }
    let Some(ttl_duration) = calculate_cache_ttl(packet) else {
        return;
    };
    let now = Instant::now();
    let expiry = now + ttl_duration;

    cache.evict_for_capacity(&cache_key);
    cache.insert_entry(cache_key, response, now, expiry);
}

#[cfg(test)]
fn insert_cache(cache_key: QuestionKey, response: Vec<u8>, cache: &mut DnsCache) {
    if response.len() < DNS_HEADER_SIZE {
        return;
    }
    let Ok(packet) = Message::from_bytes(&response) else {
        return;
    };
    insert_cache_parsed(cache_key, response, &packet, cache);
}

fn allocate_unique_xid(pending: &PendingTable) -> Option<u16> {
    if pending.len() >= MAX_PENDING_QUERIES {
        return None;
    }
    let mut rng_xid = rand::random::<u16>();
    while rng_xid == 0 || pending.contains_xid(rng_xid) {
        rng_xid = rand::random::<u16>();
    }
    Some(rng_xid)
}

fn register_local_host(
    local_hosts: &mut HashMap<String, Ipv4Addr>,
    local_ips: &mut HashMap<Ipv4Addr, String>,
    name: String,
    ip: Ipv4Addr,
) {
    let normalized = name.to_ascii_lowercase();
    if let Some(old_ip) = local_hosts.insert(normalized.clone(), ip)
        && old_ip != ip
        && local_ips.get(&old_ip).is_some_and(|n| n == &normalized)
    {
        local_ips.remove(&old_ip);
    }
    if let Some(old_name) = local_ips.insert(ip, normalized.clone())
        && old_name != normalized
        && local_hosts.get(&old_name) == Some(&ip)
    {
        local_hosts.remove(&old_name);
    }
}

fn deregister_local_host(
    local_hosts: &mut HashMap<String, Ipv4Addr>,
    local_ips: &mut HashMap<Ipv4Addr, String>,
    name: &str,
) {
    let normalized = name.to_ascii_lowercase();
    if let Some(ip) = local_hosts.remove(&normalized)
        && local_ips.get(&ip).is_some_and(|n| n == &normalized)
    {
        local_ips.remove(&ip);
    }
}

fn is_lan_domain(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let dot_suffix = format!(".{}", LOCAL_DOMAIN);
    lower == LOCAL_DOMAIN || lower.ends_with(&dot_suffix)
}

fn is_locally_served_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn extract_local_forward_name(name: &str) -> Option<(String, bool)> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    if lower == LOCAL_DOMAIN || lower.is_empty() {
        return None;
    }
    let dot_suffix = format!(".{}", LOCAL_DOMAIN);
    if let Some(prefix) = lower.strip_suffix(&dot_suffix) {
        if !prefix.contains('.') {
            return Some((prefix.to_string(), true));
        }
        return None;
    }
    if !lower.contains('.') {
        return Some((lower, false));
    }
    None
}

fn is_mdns_local_domain(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let dot_suffix = format!(".{}", MDNS_DOMAIN);
    lower == MDNS_DOMAIN || lower.ends_with(&dot_suffix)
}

#[cfg(test)]
fn try_resolve_local_query(
    query_bytes: &[u8],
    local_hosts: &HashMap<String, Ipv4Addr>,
    local_ips: &HashMap<Ipv4Addr, String>,
) -> Option<Vec<u8>> {
    let query_msg = Message::from_bytes(query_bytes).ok()?;
    try_resolve_local_query_msg(&query_msg, local_hosts, local_ips)
}

fn try_resolve_local_ptr_query(
    query_msg: &Message,
    qname: &Name,
    local_ips: &HashMap<Ipv4Addr, String>,
) -> Option<Vec<u8>> {
    let Ok(ipnet::IpNet::V4(v4)) = qname.parse_arpa_name() else {
        return None;
    };
    if v4.prefix_len() != 32 {
        return None;
    }
    if let Some(hostname) = local_ips.get(&v4.addr()) {
        let ptr_target = format!("{}.{}.", hostname, LOCAL_DOMAIN);
        if let Ok(target_name) = Name::from_ascii(&ptr_target) {
            return build_authoritative_ptr_response(query_msg, qname, target_name);
        }
    }
    if is_locally_served_ipv4(v4.addr()) {
        return build_authoritative_nxdomain_response(query_msg);
    }
    None
}

fn try_resolve_local_query_msg(
    query_msg: &Message,
    local_hosts: &HashMap<String, Ipv4Addr>,
    local_ips: &HashMap<Ipv4Addr, String>,
) -> Option<Vec<u8>> {
    if query_msg.message_type != MessageType::Query
        || query_msg.op_code != OpCode::Query
        || query_msg.queries.len() != 1
    {
        return None;
    }
    let question = &query_msg.queries[0];
    if question.query_class() != DNSClass::IN {
        return None;
    }
    let qname = question.name();
    let qname_str = qname.to_utf8();
    let qtype = question.query_type();

    if let Some((label, is_lan_qualified)) = extract_local_forward_name(&qname_str) {
        if let Some(&ip) = local_hosts.get(&label) {
            return match qtype {
                RecordType::A => build_authoritative_a_response(query_msg, qname, ip),
                _ => build_authoritative_nodata_response(query_msg),
            };
        } else if is_lan_qualified {
            return build_authoritative_nxdomain_response(query_msg);
        }
    } else if is_lan_domain(&qname_str) {
        return build_authoritative_nxdomain_response(query_msg);
    }

    if qtype == RecordType::PTR {
        return try_resolve_local_ptr_query(query_msg, qname, local_ips);
    }
    if is_mdns_local_domain(&qname_str) {
        return build_authoritative_nxdomain_response(query_msg);
    }
    None
}

fn build_authoritative_response(
    query_msg: &Message,
    rcode: ResponseCode,
    answer: Option<Record>,
) -> Option<Vec<u8>> {
    let mut response = Message::response(query_msg.id, OpCode::Query);
    response.metadata.response_code = rcode;
    response.metadata.authoritative = true;
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = query_msg.recursion_desired;
    response.queries = query_msg.queries.clone();
    if let Some(rec) = answer {
        response.add_answer(rec);
    }

    let mut buf = Vec::new();
    let mut encoder = BinEncoder::new(&mut buf);
    response.emit(&mut encoder).ok().map(|()| buf)
}

fn build_authoritative_nodata_response(query_msg: &Message) -> Option<Vec<u8>> {
    build_authoritative_response(query_msg, ResponseCode::NoError, None)
}

fn build_authoritative_a_response(
    query_msg: &Message,
    qname: &Name,
    ip: Ipv4Addr,
) -> Option<Vec<u8>> {
    let record = Record::from_rdata(qname.clone(), DEFAULT_TTL_SECS, RData::A(A(ip)));
    build_authoritative_response(query_msg, ResponseCode::NoError, Some(record))
}

fn build_authoritative_ptr_response(
    query_msg: &Message,
    qname: &Name,
    target_name: Name,
) -> Option<Vec<u8>> {
    let record = Record::from_rdata(
        qname.clone(),
        DEFAULT_TTL_SECS,
        RData::PTR(PTR(target_name)),
    );
    build_authoritative_response(query_msg, ResponseCode::NoError, Some(record))
}

fn build_authoritative_nxdomain_response(query_msg: &Message) -> Option<Vec<u8>> {
    build_authoritative_response(query_msg, ResponseCode::NXDomain, None)
}

// =========================================================================
// Tests
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::dns_forwarder::FALLBACK_DNS_SERVER;
    use crate::services::ipc::create_ipc_channel;
    use crate::services::utils::is_valid_upstream_resolver;
    use hickory_proto::rr::rdata::SOA;

    fn test_qkey(name: &str) -> QuestionKey {
        QuestionKey {
            name: name.to_ascii_lowercase(),
            qtype: u16::from(RecordType::A),
            qclass: u16::from(DNSClass::IN),
        }
    }

    #[test]
    fn test_get_cache_key_valid() {
        let mut query = vec![0u8; DNS_HEADER_SIZE];
        query[2] = 0x01; // RD = 1
        query[5] = 1; // QDCount = 1
        query.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        query.extend_from_slice(&[0, 1]); // Type A
        query.extend_from_slice(&[0, 1]); // Class IN

        let key = get_cache_key(&query);
        assert_eq!(key, Some(test_qkey("google.com.")));
    }

    #[test]
    fn test_get_cache_key_invalid() {
        let query = vec![0u8; 10];
        assert_eq!(get_cache_key(&query), None);
    }

    #[test]
    fn test_insert_cache_ttl() {
        let mut resp = vec![0u8; DNS_HEADER_SIZE];
        resp[2] = 0x81; // QR = 1, RD = 1
        resp.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        resp.extend_from_slice(&[0, 1]); // Type A
        resp.extend_from_slice(&[0, 1]); // Class IN

        resp[5] = 1; // QDCount = 1
        resp[7] = 2; // ANCount = 2

        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 8, 8, 8, 8]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0x96, 0, 4, 8, 8, 4, 4]);

        let mut cache = DnsCache::new();
        let key = test_qkey("google.com.");
        insert_cache(key.clone(), resp, &mut cache);

        let entry = cache.get(&key).unwrap();
        let cache_ttl = entry.expiry.duration_since(Instant::now()).as_secs();
        assert!((148..=150).contains(&cache_ttl));
    }

    #[test]
    fn test_get_upstream_resolvers_empty_fallback() {
        let resolvers = get_upstream_resolvers(&[]);
        assert_eq!(resolvers, vec![FALLBACK_DNS_SERVER]);
    }

    #[test]
    fn test_get_upstream_resolvers_configured() {
        let primary = Ipv4Addr::new(1, 1, 1, 1);
        let secondary = Ipv4Addr::new(1, 0, 0, 1);
        let resolvers = get_upstream_resolvers(&[primary, secondary]);
        assert_eq!(resolvers, vec![primary, secondary]);
    }

    #[test]
    fn test_get_cache_key_empty_bytes_returns_none() {
        assert_eq!(get_cache_key(&[]), None);
    }

    #[test]
    fn test_get_cache_key_zero_qdcount_returns_none() {
        let query = vec![0u8; DNS_HEADER_SIZE]; // QDCount is 0 by default
        assert_eq!(get_cache_key(&query), None);
    }

    #[test]
    fn test_get_cache_key_corrupted_label_length_returns_none() {
        let mut query = vec![0u8; DNS_HEADER_SIZE];
        query[5] = 1; // QDCount = 1
        query.extend_from_slice(&[255, b'a', b'b']); // Corrupted label length pointing way beyond buffer

        assert_eq!(get_cache_key(&query), None);
    }

    #[test]
    fn test_insert_cache_corrupted_response_not_cached() {
        let mut corrupted_resp = vec![0u8; DNS_HEADER_SIZE];
        corrupted_resp[5] = 1; // QDCount = 1
        corrupted_resp[7] = 1; // ANCount = 1
        corrupted_resp.extend_from_slice(&[0xff, 0xff, 0xff]); // Garbage payload

        let mut cache = DnsCache::new();
        let key = test_qkey("corrupted.test.");
        insert_cache(key.clone(), corrupted_resp, &mut cache);

        assert!(!cache.contains_key(&key));
    }

    #[test]
    fn test_is_valid_upstream_resolver_filters_loopback_and_special() {
        assert!(is_valid_upstream_resolver(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(is_valid_upstream_resolver(Ipv4Addr::new(1, 1, 1, 1)));

        // Unspecified, broadcast, and loopback are rejected (CVE-2014-0472 protection)
        assert!(!is_valid_upstream_resolver(Ipv4Addr::UNSPECIFIED));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::BROADCAST));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(127, 0, 0, 53)));
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(224, 0, 0, 1))); // Multicast
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(169, 254, 1, 1))); // Link local
        assert!(!is_valid_upstream_resolver(Ipv4Addr::new(192, 0, 2, 1))); // Documentation
    }

    #[test]
    fn test_get_upstream_resolvers_filters_invalid_and_falls_back() {
        let invalid_servers = vec![
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
        ];
        let resolvers = get_upstream_resolvers(&invalid_servers);
        assert_eq!(resolvers, vec![FALLBACK_DNS_SERVER]);

        let mixed_servers = vec![
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::UNSPECIFIED,
        ];
        let resolvers = get_upstream_resolvers(&mixed_servers);
        assert_eq!(resolvers, vec![Ipv4Addr::new(9, 9, 9, 9)]);
    }

    #[test]
    fn test_insert_cache_ttl_rfc2181_behavior() {
        let mut resp = vec![0u8; DNS_HEADER_SIZE];
        resp[2] = 0x81; // QR = 1, RD = 1
        resp.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        resp.extend_from_slice(&[0, 1, 0, 1]); // Type A, Class IN
        resp[5] = 1; // QDCount = 1
        resp[7] = 1; // ANCount = 1

        // TTL == 0: RFC 2181 behavior - must NOT be cached
        let mut resp_zero = resp.clone();
        resp_zero.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 8, 8, 8, 8]);
        let mut cache = DnsCache::new();
        let zero_key = test_qkey("zero.test.");
        insert_cache(zero_key.clone(), resp_zero, &mut cache);
        assert!(!cache.contains_key(&zero_key));

        // Low TTL (e.g. 10s): RFC 2181 honors exact low TTL without artificial minimum floor
        let mut resp_low = resp.clone();
        resp_low.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 8, 8, 8, 8]);
        let low_key = test_qkey("low.test.");
        insert_cache(low_key.clone(), resp_low, &mut cache);
        let entry_low = cache.get(&low_key).unwrap();
        let cache_ttl_low = entry_low.expiry.duration_since(Instant::now()).as_secs();
        assert!((9..=10).contains(&cache_ttl_low));

        // High TTL (e.g. 1,000,000s): caps at max_ttl (3600s / 1 hour)
        let mut resp_max = resp.clone();
        resp_max.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 8, 8, 8, 8]);
        let offset = resp_max.len() - 16;
        resp_max[offset + 6..offset + 10].copy_from_slice(&1_000_000u32.to_be_bytes());
        let max_key = test_qkey("max.test.");
        insert_cache(max_key.clone(), resp_max, &mut cache);

        let entry_max = cache.get(&max_key).unwrap();
        let cache_ttl_max = entry_max.expiry.duration_since(Instant::now()).as_secs();
        assert!((3598..=3600).contains(&cache_ttl_max));
    }

    #[test]
    fn test_get_cache_key_rejects_non_standard_opcode() {
        let mut query = vec![0u8; DNS_HEADER_SIZE];
        query[2] = 0x28; // Opcode 5 (Status/Update) instead of StandardQuery (0)
        query[5] = 1; // QDCount = 1
        query.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        query.extend_from_slice(&[0, 1, 0, 1]); // Type A, Class IN

        assert_eq!(get_cache_key(&query), None);
    }

    #[test]
    fn test_allocate_unique_xid_never_zero() {
        let pending = PendingTable::new();
        for _ in 0..100 {
            let xid = allocate_unique_xid(&pending);
            assert!(xid.is_some());
            assert_ne!(xid.unwrap(), 0);
        }
    }

    #[test]
    fn test_lookup_cache_expired_entry_evicted_on_lookup() {
        let mut cache = DnsCache::new();
        let key = test_qkey("expired.test.");
        cache.insert_entry(
            key.clone(),
            vec![1, 2, 3],
            Instant::now() - Duration::from_secs(10),
            Instant::now() - Duration::from_secs(1), // Already expired
        );

        assert_eq!(lookup_cache(&key, &mut cache), None);
        assert!(!cache.contains_key(&key)); // Purged
    }

    #[test]
    fn test_insert_cache_negative_responses_not_cached() {
        // NXDomain without SOA
        let mut resp_nx = vec![0u8; DNS_HEADER_SIZE];
        resp_nx[2] = 0x81;
        resp_nx[3] = 0x83; // RCODE = 3 (NXDomain)
        resp_nx[5] = 1;
        resp_nx.extend_from_slice(&[7, b'i', b'n', b'v', b'a', b'l', b'i', b'd', 0, 0, 1, 0, 1]);

        // Empty NoError (NODATA / SOA-less referral)
        let mut resp_nodata = vec![0u8; DNS_HEADER_SIZE];
        resp_nodata[2] = 0x81;
        resp_nodata[3] = 0x80; // RCODE = 0, ANCount = 0
        resp_nodata[5] = 1;
        resp_nodata
            .extend_from_slice(&[7, b'i', b'n', b'v', b'a', b'l', b'i', b'd', 0, 0, 1, 0, 1]);

        // NXDomain with SOA
        let mut msg_soa = Message::new(1234, MessageType::Response, OpCode::Query);
        msg_soa.metadata.response_code = ResponseCode::NXDomain;
        let soa = SOA::new(
            Name::from_ascii("ns1.example.com.").unwrap(),
            Name::from_ascii("hostmaster.example.com.").unwrap(),
            1,
            7200,
            3600,
            1209600,
            45,
        );
        msg_soa.add_authority(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            120,
            RData::SOA(soa),
        ));
        let mut buf_soa = Vec::new();
        msg_soa.emit(&mut BinEncoder::new(&mut buf_soa)).unwrap();

        let mut cache = DnsCache::new();
        let nx_key = test_qkey("nxdomain.test.");
        let nodata_key = test_qkey("nodata.test.");
        let soa_key = test_qkey("nxdomain-soa.test.");
        insert_cache(nx_key.clone(), resp_nx, &mut cache);
        insert_cache(nodata_key.clone(), resp_nodata, &mut cache);
        insert_cache(soa_key.clone(), buf_soa, &mut cache);

        assert!(!cache.contains_key(&nx_key));
        assert!(!cache.contains_key(&nodata_key));
        assert!(!cache.contains_key(&soa_key));
    }

    #[test]
    fn test_insert_cache_servfail_refused_not_cached() {
        let mut resp_servfail = vec![0u8; DNS_HEADER_SIZE];
        resp_servfail[2] = 0x81;
        resp_servfail[3] = 0x82; // RCODE = 2
        resp_servfail[5] = 1;
        resp_servfail
            .extend_from_slice(&[7, b'i', b'n', b'v', b'a', b'l', b'i', b'd', 0, 0, 1, 0, 1]);

        let mut resp_refused = vec![0u8; DNS_HEADER_SIZE];
        resp_refused[2] = 0x81;
        resp_refused[3] = 0x85; // RCODE = 5
        resp_refused[5] = 1;
        resp_refused
            .extend_from_slice(&[7, b'i', b'n', b'v', b'a', b'l', b'i', b'd', 0, 0, 1, 0, 1]);

        let mut cache = DnsCache::new();
        let sf_key = test_qkey("servfail.test.");
        let ref_key = test_qkey("refused.test.");
        insert_cache(sf_key.clone(), resp_servfail, &mut cache);
        assert!(!cache.contains_key(&sf_key));

        insert_cache(ref_key.clone(), resp_refused, &mut cache);
        assert!(!cache.contains_key(&ref_key));
    }

    #[test]
    fn test_get_cache_key_case_insensitive() {
        let mut query1 = vec![0u8; DNS_HEADER_SIZE];
        query1[2] = 0x01; // RD = 1
        query1[5] = 1; // QDCount = 1
        query1.extend_from_slice(&[
            6, b'G', b'o', b'O', b'g', b'L', b'e', 3, b'C', b'o', b'M', 0,
        ]);
        query1.extend_from_slice(&[0, 1, 0, 1]); // Type A, Class IN

        let mut query2 = vec![0u8; DNS_HEADER_SIZE];
        query2[2] = 0x01; // RD = 1
        query2[5] = 1; // QDCount = 1
        query2.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        query2.extend_from_slice(&[0, 1, 0, 1]); // Type A, Class IN

        assert_eq!(get_cache_key(&query1), get_cache_key(&query2));
        assert!(get_cache_key(&query1).is_some());
    }

    #[test]
    fn test_insert_cache_truncated_response_not_cached() {
        let mut resp_tc = vec![0u8; DNS_HEADER_SIZE];
        resp_tc[2] = 0x83; // QR = 1, TC = 1 (Truncated)
        resp_tc[3] = 0x80;
        resp_tc[5] = 1; // QDCount = 1
        resp_tc[7] = 1; // ANCount = 1
        resp_tc.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        resp_tc.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8]);

        let mut cache = DnsCache::new();
        let tc_key = test_qkey("tc.test.");
        insert_cache(tc_key.clone(), resp_tc, &mut cache);
        assert!(!cache.contains_key(&tc_key));
    }

    #[test]
    fn test_insert_cache_non_response_query_packet_not_cached() {
        let mut query = vec![0u8; DNS_HEADER_SIZE];
        query[2] = 0x01; // QR = 0 (Query, not response), RD = 1
        query[5] = 1; // QDCount = 1
        query.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);

        let mut cache = DnsCache::new();
        let query_key = test_qkey("query.test.");
        insert_cache(query_key.clone(), query, &mut cache);
        assert!(!cache.contains_key(&query_key));
    }

    #[test]
    fn test_extract_local_forward_name_and_mdns() {
        assert_eq!(
            extract_local_forward_name("printer"),
            Some(("printer".to_string(), false))
        );
        assert_eq!(
            extract_local_forward_name("printer.lan"),
            Some(("printer".to_string(), true))
        );
        assert_eq!(
            extract_local_forward_name("printer.lan."),
            Some(("printer".to_string(), true))
        );
        assert_eq!(
            extract_local_forward_name("PRINTER.LAN"),
            Some(("printer".to_string(), true))
        );
        assert_eq!(extract_local_forward_name("google.com"), None);
        assert_eq!(extract_local_forward_name("foo.bar.lan"), None);
        assert_eq!(extract_local_forward_name("lan"), None);

        assert!(is_mdns_local_domain("printer.local"));
        assert!(is_mdns_local_domain("device.local."));
        assert!(is_mdns_local_domain("local"));
        assert!(!is_mdns_local_domain("printer.lan"));
        assert!(!is_mdns_local_domain("example.com"));
    }

    #[test]
    fn test_try_resolve_local_query_a_record_hit() {
        let mut local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        local_hosts.insert("printer".to_string(), Ipv4Addr::new(192, 168, 1, 50));

        let mut query = Message::new(1234, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("printer.lan.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::A);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must resolve printer.lan");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();

        assert_eq!(resp_msg.id, 1234);
        assert!(resp_msg.authoritative);
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(resp_msg.answers.len(), 1);
        if let RData::A(A(ip)) = &resp_msg.answers[0].data {
            assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 50));
        } else {
            panic!("expected A record");
        }
    }

    #[test]
    fn test_try_resolve_local_query_aaaa_nodata_hit() {
        let mut local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        local_hosts.insert("printer".to_string(), Ipv4Addr::new(192, 168, 1, 50));

        let mut query = Message::new(1235, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("printer.lan.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::AAAA);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must resolve printer.lan with NODATA");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();

        assert_eq!(resp_msg.id, 1235);
        assert!(resp_msg.authoritative);
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(resp_msg.answers.len(), 0);
    }

    #[test]
    fn test_try_resolve_local_query_lan_nxdomain() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();

        let mut query = Message::new(5678, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("unknown.lan.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::A);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must return authoritative NXDOMAIN for unknown .lan");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();

        assert_eq!(resp_msg.id, 5678);
        assert!(resp_msg.authoritative);
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
        assert_eq!(resp_msg.answers.len(), 0);
    }

    #[test]
    fn test_try_resolve_local_query_local_mdns_nxdomain() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();

        let mut query = Message::new(9999, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("printer.local.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::A);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must return authoritative NXDOMAIN for .local query on port 53");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();

        assert_eq!(resp_msg.id, 9999);
        assert!(resp_msg.authoritative);
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
        assert_eq!(resp_msg.answers.len(), 0);
    }

    #[test]
    fn test_try_resolve_local_query_ptr_reverse_lookup() {
        let local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        local_ips.insert(Ipv4Addr::new(192, 168, 1, 50), "printer".to_string());

        let mut query = Message::new(4321, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("50.1.168.192.in-addr.arpa.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::PTR);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must resolve reverse PTR query");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();

        assert_eq!(resp_msg.id, 4321);
        assert!(resp_msg.authoritative);
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(resp_msg.answers.len(), 1);
        if let RData::PTR(name) = &resp_msg.answers[0].data {
            assert_eq!(name.to_utf8(), "printer.lan.");
        } else {
            panic!("expected PTR record");
        }
    }

    #[test]
    fn test_try_resolve_local_query_external_domain_returns_none() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();

        let mut query = Message::new(1111, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("google.com.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::A);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        assert_eq!(
            try_resolve_local_query(&query_bytes, &local_hosts, &local_ips),
            None
        );
    }

    #[test]
    fn test_try_resolve_local_query_case_insensitive() {
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        local_hosts.insert("printer".to_string(), Ipv4Addr::new(192, 168, 1, 50));
        local_ips.insert(Ipv4Addr::new(192, 168, 1, 50), "printer".to_string());

        // Forward uppercase query
        let mut query = Message::new(2222, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("PRINTER.LAN.").unwrap();
        let query_item = hickory_proto::op::Query::query(qname, RecordType::A);
        query.add_query(query_item);

        let mut query_bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut query_bytes);
        query.emit(&mut encoder).unwrap();

        let resp_bytes = try_resolve_local_query(&query_bytes, &local_hosts, &local_ips)
            .expect("must resolve uppercase PRINTER.LAN");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(resp_msg.answers.len(), 1);

        // Reverse uppercase query
        let mut ptr_query =
            Message::new(3333, hickory_proto::op::MessageType::Query, OpCode::Query);
        let ptr_qname = Name::from_ascii("50.1.168.192.IN-ADDR.ARPA.").unwrap();
        let ptr_item = hickory_proto::op::Query::query(ptr_qname, RecordType::PTR);
        ptr_query.add_query(ptr_item);

        let mut ptr_bytes = Vec::new();
        let mut ptr_encoder = BinEncoder::new(&mut ptr_bytes);
        ptr_query.emit(&mut ptr_encoder).unwrap();

        let ptr_resp_bytes = try_resolve_local_query(&ptr_bytes, &local_hosts, &local_ips)
            .expect("must resolve uppercase IN-ADDR.ARPA");
        let ptr_resp_msg = Message::from_bytes(&ptr_resp_bytes).unwrap();
        assert_eq!(
            ptr_resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
    }

    #[test]
    fn test_try_resolve_local_query_single_label_hit_and_miss() {
        let mut local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        local_hosts.insert("printer".to_string(), Ipv4Addr::new(192, 168, 1, 50));

        // Single label hit: "printer"
        let mut query_hit =
            Message::new(4444, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname_hit = Name::from_ascii("printer.").unwrap();
        let item_hit = hickory_proto::op::Query::query(qname_hit, RecordType::A);
        query_hit.add_query(item_hit);

        let mut bytes_hit = Vec::new();
        let mut enc_hit = BinEncoder::new(&mut bytes_hit);
        query_hit.emit(&mut enc_hit).unwrap();

        let resp_bytes = try_resolve_local_query(&bytes_hit, &local_hosts, &local_ips)
            .expect("must resolve single-label printer");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(resp_msg.answers.len(), 1);

        // Single label miss: "unregistered" -> returns None to fall through to search list / upstream
        let mut query_miss =
            Message::new(5555, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname_miss = Name::from_ascii("unregistered.").unwrap();
        let item_miss = hickory_proto::op::Query::query(qname_miss, RecordType::A);
        query_miss.add_query(item_miss);

        let mut bytes_miss = Vec::new();
        let mut enc_miss = BinEncoder::new(&mut bytes_miss);
        query_miss.emit(&mut enc_miss).unwrap();

        assert_eq!(
            try_resolve_local_query(&bytes_miss, &local_hosts, &local_ips),
            None
        );
    }

    #[test]
    fn test_try_resolve_local_query_unknown_lan_all_types_return_nxdomain() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();

        // AAAA query on unknown .lan -> NXDOMAIN
        let mut query = Message::new(6666, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("unknown.lan.").unwrap();
        let item = hickory_proto::op::Query::query(qname, RecordType::AAAA);
        query.add_query(item);

        let mut bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut bytes);
        query.emit(&mut enc).unwrap();

        let resp_bytes = try_resolve_local_query(&bytes, &local_hosts, &local_ips)
            .expect("must return NXDOMAIN for unknown.lan AAAA");
        let resp_msg = Message::from_bytes(&resp_bytes).unwrap();
        assert_eq!(
            resp_msg.response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
    }

    #[test]
    fn test_try_resolve_local_query_ptr_unknown_public_vs_private_ip() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();

        // Unknown RFC 1918 private PTR must return authoritative NXDOMAIN (no upstream leak)
        let mut private_query =
            Message::new(7777, hickory_proto::op::MessageType::Query, OpCode::Query);
        private_query.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("99.1.168.192.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        ));
        let mut private_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut private_bytes);
        private_query.emit(&mut enc).unwrap();
        let resp = try_resolve_local_query(&private_bytes, &local_hosts, &local_ips)
            .expect("private PTR must return NXDOMAIN");
        assert_eq!(
            Message::from_bytes(&resp).unwrap().response_code,
            ResponseCode::NXDomain
        );

        // Unknown public PTR must return None (forwarded upstream)
        let mut public_query =
            Message::new(7778, hickory_proto::op::MessageType::Query, OpCode::Query);
        public_query.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("8.8.8.8.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        ));
        let mut public_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut public_bytes);
        public_query.emit(&mut enc).unwrap();
        assert_eq!(
            try_resolve_local_query(&public_bytes, &local_hosts, &local_ips),
            None
        );
    }

    #[test]
    fn test_calculate_cache_ttl_only_caches_positive_answers() {
        let mut msg_tc = Message::new(100, MessageType::Response, OpCode::Query);
        msg_tc.metadata.truncation = true;
        assert_eq!(calculate_cache_ttl(&msg_tc), None);

        let msg_query = Message::new(101, MessageType::Query, OpCode::Query);
        assert_eq!(calculate_cache_ttl(&msg_query), None);

        let mut msg_nx = Message::new(102, MessageType::Response, OpCode::Query);
        msg_nx.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(calculate_cache_ttl(&msg_nx), None);

        let mut msg_nodata = Message::new(103, MessageType::Response, OpCode::Query);
        msg_nodata.metadata.response_code = ResponseCode::NoError;
        assert_eq!(calculate_cache_ttl(&msg_nodata), None);
    }

    #[test]
    fn test_try_resolve_local_query_case_insensitivity_matrix() {
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();

        let my_ip = Ipv4Addr::new(192, 168, 1, 100);
        local_hosts.insert("my-laptop".to_string(), my_ip);
        local_ips.insert(my_ip, "my-laptop".to_string());

        // Both .lan and single label resolve to A record with case insensitivity
        for domain in ["MY-LAPTOP.LAN.", "My-Laptop.lan.", "mY-lApToP."] {
            let mut query =
                Message::new(1234, hickory_proto::op::MessageType::Query, OpCode::Query);
            let qname = Name::from_ascii(domain).unwrap();
            let item = hickory_proto::op::Query::query(qname, RecordType::A);
            query.add_query(item);

            let mut bytes = Vec::new();
            let mut enc = BinEncoder::new(&mut bytes);
            query.emit(&mut enc).unwrap();

            let resp_bytes = try_resolve_local_query(&bytes, &local_hosts, &local_ips)
                .unwrap_or_else(|| panic!("Domain {} should resolve", domain));
            let resp_msg = Message::from_bytes(&resp_bytes).unwrap();
            assert_eq!(
                resp_msg.response_code,
                hickory_proto::op::ResponseCode::NoError
            );
            assert_eq!(resp_msg.answers.len(), 1);
        }

        // Case-insensitive .local mDNS query returns authoritative NXDomain
        for domain in ["MY-LAPTOP.LOCAL.", "My-Laptop.Local."] {
            let mut query =
                Message::new(5678, hickory_proto::op::MessageType::Query, OpCode::Query);
            let qname = Name::from_ascii(domain).unwrap();
            let item = hickory_proto::op::Query::query(qname, RecordType::A);
            query.add_query(item);

            let mut bytes = Vec::new();
            let mut enc = BinEncoder::new(&mut bytes);
            query.emit(&mut enc).unwrap();

            let resp_bytes = try_resolve_local_query(&bytes, &local_hosts, &local_ips)
                .unwrap_or_else(|| panic!("Domain {} should return mDNS NXDomain", domain));
            let resp_msg = Message::from_bytes(&resp_bytes).unwrap();
            assert_eq!(
                resp_msg.response_code,
                hickory_proto::op::ResponseCode::NXDomain
            );
        }
    }

    #[test]
    fn test_get_cache_key_pointer_loop_rejected() {
        // Construct DNS query with a compression pointer loop (0xC0 0x0C pointing to itself)
        let mut query = vec![0u8; DNS_HEADER_SIZE];
        query[5] = 1; // QDCount = 1
        query.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);

        assert_eq!(get_cache_key(&query), None);
    }

    #[test]
    fn test_extract_client_max_payload_standard_and_edns() {
        // Standard query without EDNS
        let mut query = Message::new(1234, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("example.com.").unwrap();
        query.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut query_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut query_bytes);
        query.emit(&mut enc).unwrap();

        assert_eq!(extract_client_max_payload(&query_bytes), 512);

        // Query with EDNS0 OPT specifying 2048 buffer size
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(2048);
        query.set_edns(edns);

        let mut edns_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut edns_bytes);
        query.emit(&mut enc).unwrap();

        assert_eq!(extract_client_max_payload(&edns_bytes), 2048);
    }

    #[test]
    fn test_prepare_client_response_truncation() {
        // Build a large response with many A records (>512 bytes)
        let mut response = Message::new(
            1234,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        let qname = Name::from_ascii("example.com.").unwrap();
        response.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        for i in 0..50 {
            let record = Record::from_rdata(
                qname.clone(),
                300,
                RData::A(A(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8))),
            );
            response.add_answer(record);
        }
        let mut large_resp = Vec::new();
        let mut enc = BinEncoder::new(&mut large_resp);
        response.emit(&mut enc).unwrap();
        assert!(large_resp.len() > 512);

        // For a client with 512-byte max payload, prepare_client_response must set TC=1 and truncate
        let truncated = prepare_client_response(large_resp.clone(), 512);
        assert!(truncated.len() <= 512);
        let decoded = Message::from_bytes(&truncated).unwrap();
        assert!(
            decoded.truncation,
            "TC flag must be set on truncated response"
        );

        // For a client with 4096-byte max payload, large_resp should fit untouched
        let untouched = prepare_client_response(large_resp.clone(), 4096);
        assert_eq!(untouched.len(), large_resp.len());
        let decoded = Message::from_bytes(&untouched).unwrap();
        assert!(
            !decoded.truncation,
            "TC flag must not be set when response fits"
        );
    }

    #[tokio::test]
    async fn test_tcp_dns_framing_read_and_write() {
        let (client_sock, server_sock) = tokio::net::UnixStream::pair().unwrap();
        let (mut client_r, mut client_w) = client_sock.into_split();
        let (mut server_r, mut server_w) = server_sock.into_split();

        // Write a 16-byte dummy DNS query with 2-byte big-endian length prefix
        let payload = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x61,
            0x00, 0x01,
        ];
        let len_bytes = (payload.len() as u16).to_be_bytes();
        client_w.write_all(&len_bytes).await.unwrap();
        client_w.write_all(&payload).await.unwrap();

        let read_query = read_tcp_dns_query(&mut server_r)
            .await
            .expect("query read successfully");
        assert_eq!(read_query, payload);

        // Write response back to client
        let response_payload = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        write_tcp_dns_reply(&mut server_w, &response_payload)
            .await
            .unwrap();

        let mut resp_len_buf = [0u8; 2];
        client_r.read_exact(&mut resp_len_buf).await.unwrap();
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        assert_eq!(resp_len, response_payload.len());

        let mut resp_buf = vec![0u8; resp_len];
        client_r.read_exact(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf, response_payload);
    }

    #[tokio::test]
    async fn test_handle_tcp_query_local_resolution() {
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        let router_ip = Ipv4Addr::new(192, 168, 1, 1);
        local_hosts.insert("router".to_string(), router_ip);
        local_ips.insert(router_ip, "router".to_string());

        let mut query = Message::new(0x4321, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("router.lan.").unwrap();
        query.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut query_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut query_bytes);
        query.emit(&mut enc).unwrap();

        let (reply_tx, reply_rx) = oneshot_channel();
        let req = TcpQueryRequest {
            query: query_bytes,
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 54321),
            reply_tx,
        };

        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        let ctx = ForwarderContext {
            dns_socket: &dummy_dns,
            local_table: LocalDnsTable {
                hosts: &local_hosts,
                ips: &local_ips,
            },
            configured_servers: &upstream_servers,
        };
        let mut cache = DnsCache::new();
        let mut pending = PendingTable::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut rate_limiter = DnsRateLimiter::default();

        handle_incoming_query(
            &req.query,
            ClientOrigin::Tcp {
                peer_addr: req.peer_addr,
                reply_tx: req.reply_tx,
            },
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut DnsStatsInfo::default(),
        )
        .await;

        let reply = reply_rx.await.expect("received reply on oneshot channel");
        let decoded = Message::from_bytes(&reply).expect("valid DNS message");
        assert_eq!(decoded.id, 0x4321);
        assert_eq!(
            decoded.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(decoded.answers.len(), 1);
        if let RData::A(A(ip)) = &decoded.answers[0].data {
            assert_eq!(*ip, router_ip);
        } else {
            panic!("expected A record");
        }
    }

    #[tokio::test]
    async fn test_handle_tcp_query_cache_hit() {
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        let ctx = ForwarderContext {
            dns_socket: &dummy_dns,
            local_table: LocalDnsTable {
                hosts: &local_hosts,
                ips: &local_ips,
            },
            configured_servers: &upstream_servers,
        };

        // Populate cache for example.com
        let mut cached_msg = Message::new(
            0x1111,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        let qname = Name::from_ascii("example.com.").unwrap();
        cached_msg.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        cached_msg.add_answer(Record::from_rdata(
            qname.clone(),
            300,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let mut cached_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut cached_bytes);
        cached_msg.emit(&mut enc).unwrap();

        // Client query with a different XID (0x9999) and RD = 1
        let mut client_query = Message::new(0x9999, MessageType::Query, OpCode::Query);
        client_query.metadata.recursion_desired = true;
        client_query.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut query_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut query_bytes);
        client_query.emit(&mut enc).unwrap();

        let mut cache = DnsCache::new();
        let cache_key = get_cache_key(&query_bytes).unwrap();
        insert_cache(cache_key, cached_bytes, &mut cache);

        let (reply_tx, reply_rx) = oneshot_channel();
        let req = TcpQueryRequest {
            query: query_bytes,
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 54321),
            reply_tx,
        };
        let mut pending = PendingTable::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut rate_limiter = DnsRateLimiter::default();

        handle_incoming_query(
            &req.query,
            ClientOrigin::Tcp {
                peer_addr: req.peer_addr,
                reply_tx: req.reply_tx,
            },
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut DnsStatsInfo::default(),
        )
        .await;

        let reply = reply_rx.await.expect("received reply on oneshot channel");
        let decoded = Message::from_bytes(&reply).expect("valid DNS message");
        assert_eq!(decoded.id, 0x9999, "Response ID must match query ID");
        assert_eq!(decoded.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_handle_tcp_query_upstream_reply_routing() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_server = Ipv4Addr::new(8, 8, 8, 8);
        let client_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 54321);

        let (reply_tx, reply_rx) = oneshot_channel();
        let mut pending = PendingTable::new();
        let upstream_xid = 0xbeef;
        let client_xid = 0x1234;
        let active_request_id = 77;

        let qname = Name::from_ascii("example.com.").unwrap();
        let question = test_qkey("example.com.");

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: client_peer,
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: MAX_EDNS_PAYLOAD_SIZE,
                },
                question: question.clone(),
                cacheable: true,
                query_payload: vec![],
                upstream_servers: vec![upstream_server],
                current_server_idx: 0,
                active_request_id,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );

        let mut upstream_resp = Message::new(
            upstream_xid,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        upstream_resp.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        upstream_resp.add_answer(Record::from_rdata(
            qname,
            300,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let mut resp_bytes = Vec::new();
        let mut resp_enc = BinEncoder::new(&mut resp_bytes);
        upstream_resp.emit(&mut resp_enc).unwrap();

        let mut cache = DnsCache::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &resp_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        let reply = reply_rx
            .await
            .expect("received reply on TCP oneshot channel");
        let decoded = Message::from_bytes(&reply).expect("valid DNS message");
        assert_eq!(decoded.id, client_xid, "Response ID must match client XID");
        assert_eq!(decoded.answers.len(), 1);
        assert!(cache.contains_key(&question));
        assert!(pending.is_empty());
    }

    fn build_test_query(id: u16, qname: Name) -> Vec<u8> {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut bytes);
        query.emit(&mut enc).unwrap();
        bytes
    }

    fn build_test_response(id: u16, qname: Name, ip: Ipv4Addr) -> Vec<u8> {
        let mut resp = Message::new(id, hickory_proto::op::MessageType::Response, OpCode::Query);
        resp.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        resp.add_answer(Record::from_rdata(qname, 300, RData::A(A(ip))));
        let mut bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut bytes);
        resp.emit(&mut enc).unwrap();
        bytes
    }

    #[tokio::test]
    async fn test_multiple_concurrent_tcp_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let (tcp_query_tx, mut tcp_query_rx) = mpsc_channel::<TcpQueryRequest>(64);
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        let router_ip = Ipv4Addr::new(192, 168, 1, 1);
        local_hosts.insert("router".to_string(), router_ip);
        local_ips.insert(router_ip, "router".to_string());

        let tx_accept = tcp_query_tx.clone();
        let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CLIENTS));
        let tcp_ip_tracker: TcpIpTracker = Arc::new(StdMutex::new(HashMap::new()));
        tokio::spawn(async move {
            while let Ok((stream, peer_addr)) = listener.accept().await {
                let tx = tx_accept.clone();
                let permit = tcp_sem.clone().acquire_owned().await.unwrap();
                let client_ip = peer_addr.ip();
                try_reserve_tcp_ip_slot(&tcp_ip_tracker, client_ip, MAX_CONCURRENT_TCP_CLIENTS);
                let guard = TcpClientGuard {
                    _permit: permit,
                    ip_tracker: tcp_ip_tracker.clone(),
                    client_ip,
                };
                tokio::spawn(handle_tcp_client_connection(stream, peer_addr, tx, guard));
            }
        });

        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        tokio::spawn(async move {
            let ctx = ForwarderContext {
                dns_socket: &dummy_dns,
                local_table: LocalDnsTable {
                    hosts: &local_hosts,
                    ips: &local_ips,
                },
                configured_servers: &upstream_servers,
            };
            let mut cache = DnsCache::new();
            let mut pending = PendingTable::new();
            let (upstream_tx, _upstream_rx) = mpsc_channel(32);
            let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
            let mut rate_limiter = DnsRateLimiter::default();
            while let Some(req) = tcp_query_rx.recv().await {
                handle_incoming_query(
                    &req.query,
                    ClientOrigin::Tcp {
                        peer_addr: req.peer_addr,
                        reply_tx: req.reply_tx,
                    },
                    &ctx,
                    &mut cache,
                    &mut pending,
                    &mut upstream_relay,
                    &mut rate_limiter,
                    &mut DnsStatsInfo::default(),
                )
                .await;
            }
        });

        let mut handles = Vec::new();
        for client_idx in 0..8u16 {
            handles.push(tokio::spawn(perform_client_tcp_query(
                server_addr,
                client_idx,
            )));
        }

        for h in handles {
            h.await.unwrap();
        }
    }

    async fn perform_client_tcp_query(server_addr: SocketAddr, client_idx: u16) {
        let mut stream = TcpStream::connect(server_addr).await.unwrap();
        let xid = 0x1000 + client_idx;
        let mut query = Message::new(xid, hickory_proto::op::MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("router.lan.").unwrap();
        query.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut query_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut query_bytes);
        query.emit(&mut enc).unwrap();

        let len_prefix = (query_bytes.len() as u16).to_be_bytes();
        stream.write_all(&len_prefix).await.unwrap();
        stream.write_all(&query_bytes).await.unwrap();

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await.unwrap();
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;

        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).await.unwrap();

        let resp_msg = Message::from_bytes(&resp_buf).unwrap();
        assert_eq!(resp_msg.id, xid);
        assert_eq!(resp_msg.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_tcp_client_receives_untruncated_large_upstream_reply() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        let ctx = ForwarderContext {
            dns_socket: &dummy_dns,
            local_table: LocalDnsTable {
                hosts: &local_hosts,
                ips: &local_ips,
            },
            configured_servers: &upstream_servers,
        };

        let mut cache = DnsCache::new();
        let mut pending = PendingTable::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut rate_limiter = DnsRateLimiter::default();
        let qname = Name::from_ascii("large.example.com.").unwrap();

        let (reply_tx_tcp, reply_rx_tcp) = oneshot_channel();
        let q2 = build_test_query(0x2002, qname.clone());

        handle_incoming_query(
            &q2,
            ClientOrigin::Tcp {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 20002),
                reply_tx: reply_tx_tcp,
            },
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut DnsStatsInfo::default(),
        )
        .await;

        let (&upstream_xid, in_flight) = pending.iter().next().unwrap();
        let active_request_id = in_flight.active_request_id;

        let mut large_resp = Message::new(upstream_xid, MessageType::Response, OpCode::Query);
        large_resp.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        for i in 0..40 {
            large_resp.add_answer(Record::from_rdata(
                qname.clone(),
                300,
                RData::A(A(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8))),
            ));
        }
        let mut large_resp_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut large_resp_bytes);
        large_resp.emit(&mut enc).unwrap();
        assert!(large_resp_bytes.len() > 512);

        handle_upstream_reply(
            active_request_id,
            upstream_servers[0],
            &large_resp_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        let tcp_reply = reply_rx_tcp.await.unwrap();
        assert_eq!(
            tcp_reply.len(),
            large_resp_bytes.len(),
            "TCP client receives full untruncated payload"
        );
    }

    #[tokio::test]
    async fn test_handle_upstream_reply_spoofed_source_ip_and_request_id_rejected() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_server = Ipv4Addr::new(8, 8, 8, 8);
        let active_request_id = 42;

        let (reply_tx, mut reply_rx) = oneshot_channel();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut pending = PendingTable::new();
        let upstream_xid = 0xbeef;
        let client_xid = 0x1234;
        let qname = Name::from_ascii("secure.test.").unwrap();
        let question = test_qkey("secure.test.");

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 512,
                },
                question,
                cacheable: true,
                query_payload: vec![],
                upstream_servers: vec![upstream_server],
                current_server_idx: 0,
                active_request_id,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );

        let resp_bytes =
            build_test_response(upstream_xid, qname.clone(), Ipv4Addr::new(6, 6, 6, 6));
        let mut cache = DnsCache::new();

        // 1. Spoofed server IP (1.1.1.1) rejected
        handle_upstream_reply(
            active_request_id,
            Ipv4Addr::new(1, 1, 1, 1),
            &resp_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert!(cache.is_empty(), "Spoofed IP packet must not be cached");
        assert_eq!(
            pending.len(),
            1,
            "Query must remain pending after spoofed IP"
        );
        assert!(
            reply_rx.try_recv().is_err(),
            "Client must not receive spoofed reply"
        );

        // 2. Stale/mismatched request_id rejected
        handle_upstream_reply(
            active_request_id + 1,
            upstream_server,
            &resp_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert!(
            cache.is_empty(),
            "Mismatched request_id reply must not be cached"
        );
        assert_eq!(
            pending.len(),
            1,
            "Query must remain pending after mismatched request_id"
        );

        // 3. Legitimate response accepted
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &resp_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert_eq!(cache.len(), 1, "Legitimate packet is cached");
        assert!(pending.is_empty(), "Pending query cleared");
        let delivered = reply_rx
            .try_recv()
            .expect("Client receives legitimate reply");
        assert_eq!(delivered.len(), resp_bytes.len());
    }

    #[tokio::test]
    async fn test_in_flight_dedup_cross_type_isolation() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        let local_hosts = HashMap::new();
        let local_ips = HashMap::new();
        let ctx = ForwarderContext {
            dns_socket: &dummy_dns,
            local_table: LocalDnsTable {
                hosts: &local_hosts,
                ips: &local_ips,
            },
            configured_servers: &upstream_servers,
        };

        let mut cache = DnsCache::new();
        let mut pending = PendingTable::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut rate_limiter = DnsRateLimiter::default();
        let qname = Name::from_ascii("isolation.test.").unwrap();

        let mut q_a_msg =
            Message::new(0x1000, hickory_proto::op::MessageType::Query, OpCode::Query);
        q_a_msg.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut q_a = Vec::new();
        let mut enc = BinEncoder::new(&mut q_a);
        q_a_msg.emit(&mut enc).unwrap();

        let mut q_aaaa_msg =
            Message::new(0x2000, hickory_proto::op::MessageType::Query, OpCode::Query);
        q_aaaa_msg.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::AAAA,
        ));
        let mut q_aaaa = Vec::new();
        let mut enc = BinEncoder::new(&mut q_aaaa);
        q_aaaa_msg.emit(&mut enc).unwrap();

        handle_incoming_query(
            &q_a,
            ClientOrigin::Udp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                10000,
            )),
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut DnsStatsInfo::default(),
        )
        .await;

        handle_incoming_query(
            &q_aaaa,
            ClientOrigin::Udp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                20000,
            )),
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut DnsStatsInfo::default(),
        )
        .await;

        assert_eq!(
            pending.len(),
            2,
            "A and AAAA queries must NOT coalesce into one request"
        );
    }

    #[tokio::test]
    async fn test_tcp_dns_framing_invalid_lengths_and_eof() {
        let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
        client.write_all(&5u16.to_be_bytes()).await.unwrap();
        client.write_all(&[1, 2, 3, 4, 5]).await.unwrap();
        assert_eq!(read_tcp_dns_query(&mut server).await, None);

        let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
        client.write_all(&0u16.to_be_bytes()).await.unwrap();
        assert_eq!(read_tcp_dns_query(&mut server).await, None);

        let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
        client.write_all(&20u16.to_be_bytes()).await.unwrap();
        client.write_all(&[1, 2, 3]).await.unwrap();
        drop(client);
        assert_eq!(read_tcp_dns_query(&mut server).await, None);
    }

    #[test]
    fn test_extract_client_max_payload_bounds_clamping() {
        let qname = Name::from_ascii("bounds.test.").unwrap();

        let mut q_small = Message::new(0x100, hickory_proto::op::MessageType::Query, OpCode::Query);
        q_small.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut edns_small = hickory_proto::op::Edns::new();
        edns_small.set_max_payload(100);
        q_small.set_edns(edns_small);
        let mut bytes_small = Vec::new();
        let mut enc = BinEncoder::new(&mut bytes_small);
        q_small.emit(&mut enc).unwrap();
        assert_eq!(extract_client_max_payload(&bytes_small), 512);

        let mut q_large = Message::new(0x200, hickory_proto::op::MessageType::Query, OpCode::Query);
        q_large.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut edns_large = hickory_proto::op::Edns::new();
        edns_large.set_max_payload(65535);
        q_large.set_edns(edns_large);
        let mut bytes_large = Vec::new();
        let mut enc = BinEncoder::new(&mut bytes_large);
        q_large.emit(&mut enc).unwrap();
        assert_eq!(extract_client_max_payload(&bytes_large), 4096);
    }

    #[tokio::test]
    async fn test_upstream_failover_on_servfail_advances_to_secondary() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server1 = Ipv4Addr::new(8, 8, 8, 8);
        let server2 = Ipv4Addr::new(8, 8, 4, 4);
        let upstream_servers = vec![server1, server2];

        let (reply_tx, mut reply_rx) = oneshot_channel();
        let (upstream_tx, mut upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut pending = PendingTable::new();
        let upstream_xid = 0x5555;
        let client_xid = 0x1111;
        let qname = Name::from_ascii("failover.test.").unwrap();
        let question = test_qkey("failover.test.");

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 512,
                },
                question,
                cacheable: true,
                query_payload: build_test_query(client_xid, qname.clone()),
                upstream_servers: upstream_servers.clone(),
                current_server_idx: 0,
                active_request_id: 10,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );

        let mut cache = DnsCache::new();

        // 1. Server 1 returns SERVFAIL
        let mut servfail_msg = Message::new(
            upstream_xid,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        servfail_msg.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
        servfail_msg.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut servfail_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut servfail_bytes);
        servfail_msg.emit(&mut enc).unwrap();

        handle_upstream_reply(
            10,
            server1,
            &servfail_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        // Query must still be pending, advanced to server 2, and dispatched a new UDP query
        assert_eq!(pending.len(), 1);
        let query = pending.get(&upstream_xid).unwrap();
        assert_eq!(query.current_server_idx, 1);
        let second_req_id = query.active_request_id;
        assert_ne!(second_req_id, 10);
        assert!(matches!(
            upstream_rx.try_recv().unwrap(),
            DnsWorkerToParentMsg::UpstreamUdpQuery { request_id, server, .. }
                if request_id == second_req_id && server == server2
        ));
        assert!(reply_rx.try_recv().is_err(), "No reply sent to client yet");

        // 2. Server 2 returns valid NoError response
        let success_bytes =
            build_test_response(upstream_xid, qname.clone(), Ipv4Addr::new(9, 9, 9, 9));
        handle_upstream_reply(
            second_req_id,
            server2,
            &success_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        assert!(pending.is_empty(), "Pending query cleared after success");
        assert_eq!(cache.len(), 1, "Successful response is cached");
        let delivered = reply_rx.try_recv().expect("Client receives reply");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert_eq!(
            decoded.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
    }

    #[tokio::test]
    async fn test_upstream_failover_all_servers_servfail_delivers_error() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server1 = Ipv4Addr::new(8, 8, 8, 8);
        let server2 = Ipv4Addr::new(8, 8, 4, 4);
        let upstream_servers = vec![server1, server2];

        let (reply_tx, mut reply_rx) = oneshot_channel();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut pending = PendingTable::new();
        let upstream_xid = 0x6666;
        let client_xid = 0x2222;
        let qname = Name::from_ascii("allfail.test.").unwrap();
        let question = test_qkey("allfail.test.");

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 512,
                },
                question,
                cacheable: true,
                query_payload: build_test_query(client_xid, qname.clone()),
                upstream_servers: upstream_servers.clone(),
                current_server_idx: 1, // Already on last server
                active_request_id: 20,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );

        let mut cache = DnsCache::new();
        let mut servfail_msg = Message::new(
            upstream_xid,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        servfail_msg.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
        servfail_msg.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut servfail_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut servfail_bytes);
        servfail_msg.emit(&mut enc).unwrap();

        handle_upstream_reply(
            20,
            server2,
            &servfail_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        assert!(pending.is_empty(), "Pending query cleared");
        assert!(cache.is_empty(), "ServFail must NOT be cached");
        let delivered = reply_rx.try_recv().expect("Client receives error response");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert_eq!(
            decoded.response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
    }

    #[tokio::test]
    async fn test_upstream_tcp_fallback_reply_handling() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cache = DnsCache::new();
        let (reply_tx, reply_rx) = oneshot_channel();
        let client_xid = 0x7777;
        let upstream_xid = 0x9999;
        let qname = Name::from_ascii("tcpfallback.test.").unwrap();
        let question = test_qkey("tcpfallback.test.");

        let full_resp = build_test_response(upstream_xid, qname, Ipv4Addr::new(1, 2, 3, 4));
        let mut pending_fallbacks = HashMap::new();
        pending_fallbacks.insert(
            1,
            PendingTcpFallback {
                upstream_xid,
                question: question.clone(),
                cacheable: true,
                fallback_reply: full_resp.clone(),
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 4096,
                },
                deadline: Instant::now() + UPSTREAM_TCP_TIMEOUT,
            },
        );

        handle_upstream_tcp_reply(
            1,
            Ok(full_resp.clone()),
            &mut pending_fallbacks,
            &dummy_dns,
            &mut cache,
        )
        .await;

        assert!(pending_fallbacks.is_empty());
        assert!(cache.contains_key(&question));
        let delivered = reply_rx
            .await
            .expect("Client receives reply via TCP fallback IPC reply");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert_eq!(decoded.id, client_xid);
        assert_eq!(decoded.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_upstream_tcp_fallback_failed_reply_delivers_truncated() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cache = DnsCache::new();
        let (reply_tx, reply_rx) = oneshot_channel();
        let client_xid = 0x8888;
        let upstream_xid = 0x9999;
        let qname = Name::from_ascii("tcptrunc.test.").unwrap();

        let mut trunc_msg = Message::new(
            upstream_xid,
            hickory_proto::op::MessageType::Response,
            OpCode::Query,
        );
        trunc_msg.metadata.truncation = true;
        trunc_msg.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut trunc_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut trunc_bytes);
        trunc_msg.emit(&mut enc).unwrap();

        let mut pending_fallbacks = HashMap::new();
        pending_fallbacks.insert(
            2,
            PendingTcpFallback {
                upstream_xid,
                question: test_qkey("tcptrunc.test."),
                cacheable: true,
                fallback_reply: trunc_bytes.clone(),
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 512,
                },
                deadline: Instant::now() + UPSTREAM_TCP_TIMEOUT,
            },
        );

        handle_upstream_tcp_reply(
            2,
            Err("connect failed".to_string()),
            &mut pending_fallbacks,
            &dummy_dns,
            &mut cache,
        )
        .await;

        assert!(pending_fallbacks.is_empty());
        assert!(cache.is_empty(), "Failed TCP response not cached");
        let delivered = reply_rx
            .await
            .expect("Client receives fallback truncated reply");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert!(decoded.truncation);
        assert_eq!(decoded.id, client_xid);
    }

    #[tokio::test]
    async fn test_handle_upstream_reply_rejects_mismatched_question_and_query_type() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_server = Ipv4Addr::new(8, 8, 8, 8);
        let active_request_id = 30;

        let (reply_tx, mut reply_rx) = oneshot_channel();
        let (upstream_tx, mut upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut pending = PendingTable::new();
        let upstream_xid = 0x4242;
        let client_xid = 0x1337;
        let qname = Name::from_ascii("expected.example.").unwrap();
        let question = test_qkey("expected.example.");

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 512,
                },
                question,
                cacheable: true,
                query_payload: build_test_query(client_xid, qname.clone()),
                upstream_servers: vec![upstream_server],
                current_server_idx: 0,
                active_request_id,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );
        let mut cache = DnsCache::new();

        // 1. Wrong QNAME (cache poisoning attempt) must be rejected
        let wrong_qname = build_test_response(
            upstream_xid,
            Name::from_ascii("evil.example.").unwrap(),
            Ipv4Addr::new(6, 6, 6, 6),
        );
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &wrong_qname,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert!(cache.is_empty());
        assert_eq!(pending.len(), 1);
        assert!(reply_rx.try_recv().is_err());

        // 2. MessageType::Query (QR=0) with matching XID & question must be rejected
        let qr_zero = build_test_query(upstream_xid, qname.clone());
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &qr_zero,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert!(cache.is_empty());
        assert_eq!(pending.len(), 1);
        assert!(reply_rx.try_recv().is_err());

        // 3. Truncated (TC=1) reply with wrong QNAME must NOT trigger TCP fallback or clear pending
        let mut bad_tc = Message::new(upstream_xid, MessageType::Response, OpCode::Query);
        bad_tc.metadata.truncation = true;
        bad_tc.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("other.example.").unwrap(),
            RecordType::A,
        ));
        let mut bad_tc_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut bad_tc_bytes);
        bad_tc.emit(&mut enc).unwrap();
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &bad_tc_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert_eq!(pending.len(), 1);
        assert!(upstream_rx.try_recv().is_err());

        // 4. Legitimate matching response still succeeds
        let valid_resp = build_test_response(upstream_xid, qname, Ipv4Addr::new(1, 2, 3, 4));
        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &valid_resp,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;
        assert!(pending.is_empty());
        assert_eq!(cache.len(), 1);
        let delivered = reply_rx.try_recv().expect("Client receives valid reply");
        assert_eq!(Message::from_bytes(&delivered).unwrap().id, client_xid);
    }

    #[tokio::test]
    async fn test_upstream_tcp_reply_rejects_mismatched_reply_and_falls_back() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cache = DnsCache::new();
        let (reply_tx, reply_rx) = oneshot_channel();
        let client_xid = 0x5555;
        let upstream_xid = 0x9999;
        let qname = Name::from_ascii("expected-tcp.test.").unwrap();
        let question = test_qkey("expected-tcp.test.");

        let mut trunc_msg = Message::new(upstream_xid, MessageType::Response, OpCode::Query);
        trunc_msg.metadata.truncation = true;
        trunc_msg.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut trunc_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut trunc_bytes);
        trunc_msg.emit(&mut enc).unwrap();

        let poisoned_tcp_reply = build_test_response(
            upstream_xid,
            Name::from_ascii("spoofed-tcp.test.").unwrap(),
            Ipv4Addr::new(6, 6, 6, 6),
        );

        let mut pending_fallbacks = HashMap::new();
        pending_fallbacks.insert(
            3,
            PendingTcpFallback {
                upstream_xid,
                question,
                cacheable: true,
                fallback_reply: trunc_bytes,
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 4096,
                },
                deadline: Instant::now() + UPSTREAM_TCP_TIMEOUT,
            },
        );

        handle_upstream_tcp_reply(
            3,
            Ok(poisoned_tcp_reply),
            &mut pending_fallbacks,
            &dummy_dns,
            &mut cache,
        )
        .await;

        assert!(cache.is_empty(), "Mismatched TCP reply must not be cached");
        let delivered = reply_rx.await.expect("Client receives fallback reply");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert!(decoded.truncation);
        assert_eq!(decoded.id, client_xid);
    }

    #[tokio::test]
    async fn test_truncated_udp_reply_dispatches_parent_ipc_tcp_query_and_expires() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_server = Ipv4Addr::new(1, 1, 1, 1);
        let active_request_id = 40;

        let (reply_tx, reply_rx) = oneshot_channel();
        let (upstream_tx, mut upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut pending = PendingTable::new();
        let mut cache = DnsCache::new();

        let upstream_xid = 0xabcd;
        let client_xid = 0x2222;
        let qname = Name::from_ascii("large-dnssec.example.").unwrap();
        let query_payload = build_test_query(client_xid, qname.clone());

        pending.insert(
            upstream_xid,
            PendingQuery {
                client: PendingClient {
                    origin: ClientOrigin::Tcp {
                        peer_addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                            50000,
                        ),
                        reply_tx,
                    },
                    client_xid,
                    client_max_payload: 4096,
                },
                question: test_qkey("large-dnssec.example."),
                cacheable: true,
                query_payload,
                upstream_servers: vec![upstream_server],
                current_server_idx: 0,
                active_request_id,
                deadline: Instant::now() + UPSTREAM_TIMEOUT,
            },
        );

        let mut trunc_msg = Message::new(upstream_xid, MessageType::Response, OpCode::Query);
        trunc_msg.metadata.truncation = true;
        trunc_msg.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut trunc_bytes = Vec::new();
        let mut enc = BinEncoder::new(&mut trunc_bytes);
        trunc_msg.emit(&mut enc).unwrap();

        handle_upstream_reply(
            active_request_id,
            upstream_server,
            &trunc_bytes,
            &dummy_dns,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
        )
        .await;

        assert!(
            pending.is_empty(),
            "UDP pending entry moved to TCP fallback"
        );
        assert_eq!(upstream_relay.pending_tcp.len(), 1);

        let ipc_req = upstream_rx.try_recv().expect("Dispatched IPC TCP query");
        match ipc_req {
            DnsWorkerToParentMsg::UpstreamTcpQuery {
                request_id,
                server,
                query,
            } => {
                assert_eq!(request_id, 1);
                assert_eq!(server, upstream_server);
                assert_eq!(u16::from_be_bytes([query[0], query[1]]), upstream_xid);
            }
            other => panic!("Unexpected IPC message: {:?}", other),
        }

        // Simulate deadline expiry without parent reply: client must receive truncated fallback
        upstream_relay.pending_tcp.get_mut(&1).unwrap().deadline =
            Instant::now() - Duration::from_secs(1);
        expire_pending_tcp_fallbacks(&mut upstream_relay.pending_tcp, &dummy_dns).await;

        assert!(upstream_relay.pending_tcp.is_empty());
        let delivered = reply_rx
            .await
            .expect("Expired fallback delivers truncated reply");
        let decoded = Message::from_bytes(&delivered).unwrap();
        assert!(decoded.truncation);
        assert_eq!(decoded.id, client_xid);
    }

    #[test]
    fn test_cache_eligibility_excludes_rd0_cd_do_and_response_packets() {
        let qname = Name::from_ascii("dnssec.example.").unwrap();

        let mut q_plain = Message::new(1, MessageType::Query, OpCode::Query);
        q_plain.metadata.recursion_desired = true;
        q_plain.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut bytes_plain = Vec::new();
        q_plain
            .emit(&mut BinEncoder::new(&mut bytes_plain))
            .unwrap();

        // RD = 0 must bypass caching
        let mut q_rd0 = Message::new(2, MessageType::Query, OpCode::Query);
        q_rd0.metadata.recursion_desired = false;
        q_rd0.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut bytes_rd0 = Vec::new();
        q_rd0.emit(&mut BinEncoder::new(&mut bytes_rd0)).unwrap();

        // CD = 1 must bypass caching
        let mut q_cd = Message::new(3, MessageType::Query, OpCode::Query);
        q_cd.metadata.recursion_desired = true;
        q_cd.metadata.checking_disabled = true;
        q_cd.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut bytes_cd = Vec::new();
        q_cd.emit(&mut BinEncoder::new(&mut bytes_cd)).unwrap();

        // DO = 1 must bypass caching
        let mut q_do = Message::new(4, MessageType::Query, OpCode::Query);
        q_do.metadata.recursion_desired = true;
        q_do.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_dnssec_ok(true);
        q_do.set_edns(edns);
        let mut bytes_do = Vec::new();
        q_do.emit(&mut BinEncoder::new(&mut bytes_do)).unwrap();

        let mut resp = Message::new(5, MessageType::Response, OpCode::Query);
        resp.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let mut bytes_resp = Vec::new();
        resp.emit(&mut BinEncoder::new(&mut bytes_resp)).unwrap();

        assert_eq!(
            get_cache_key(&bytes_plain),
            Some(test_qkey("dnssec.example."))
        );
        assert_eq!(get_cache_key(&bytes_rd0), None);
        assert_eq!(get_cache_key(&bytes_cd), None);
        assert_eq!(get_cache_key(&bytes_do), None);
        assert_eq!(get_cache_key(&bytes_resp), None);
    }

    #[test]
    fn test_lookup_cache_decrements_ttl_without_corrupting_edns_opt() {
        let qname = Name::from_ascii("ttl.example.").unwrap();
        let mut resp = Message::new(0x1234, MessageType::Response, OpCode::Query);
        resp.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        resp.add_answer(Record::from_rdata(
            qname,
            120,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(true);
        resp.set_edns(edns);

        let mut raw = Vec::new();
        resp.emit(&mut BinEncoder::new(&mut raw)).unwrap();

        let mut cache = DnsCache::new();
        let key = test_qkey("ttl.example.");
        let now = Instant::now();
        cache.insert_entry(
            key.clone(),
            raw,
            now - Duration::from_secs(45),
            now + Duration::from_secs(75),
        );

        let hit = lookup_cache(&key, &mut cache).expect("cache hit");
        let parsed = Message::from_bytes(&hit).expect("valid dns");
        assert!(parsed.answers[0].ttl <= 75 && parsed.answers[0].ttl >= 73);
        let parsed_edns = parsed.edns.expect("EDNS preserved");
        assert!(parsed_edns.flags().dnssec_ok);
    }

    #[test]
    fn test_local_lan_multilabel_and_bare_lan_return_nxdomain_and_bimap_stays_consistent() {
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        let ip = Ipv4Addr::new(192, 168, 1, 50);

        register_local_host(&mut local_hosts, &mut local_ips, "HostA".to_string(), ip);
        register_local_host(&mut local_hosts, &mut local_ips, "HostB".to_string(), ip);
        assert!(!local_hosts.contains_key("hosta"));
        assert_eq!(local_hosts.get("hostb"), Some(&ip));
        assert_eq!(local_ips.get(&ip).map(String::as_str), Some("hostb"));

        // Deregistering stale HostA must not remove HostB's reverse entry
        deregister_local_host(&mut local_hosts, &mut local_ips, "hosta");
        assert_eq!(local_ips.get(&ip).map(String::as_str), Some("hostb"));

        for domain in ["sub.hostb.lan.", "lan."] {
            let mut q = Message::new(0x3333, MessageType::Query, OpCode::Query);
            q.add_query(hickory_proto::op::Query::query(
                Name::from_ascii(domain).unwrap(),
                RecordType::A,
            ));
            let mut bytes = Vec::new();
            q.emit(&mut BinEncoder::new(&mut bytes)).unwrap();
            let resp = try_resolve_local_query(&bytes, &local_hosts, &local_ips)
                .expect("lan domain must be answered authoritatively");
            assert_eq!(
                Message::from_bytes(&resp).unwrap().response_code,
                ResponseCode::NXDomain
            );
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_runs_before_cache_and_local_lookup() {
        let dummy_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        register_local_host(
            &mut local_hosts,
            &mut local_ips,
            "router".to_string(),
            Ipv4Addr::new(192, 168, 1, 1),
        );
        let upstream_servers = vec![Ipv4Addr::new(8, 8, 8, 8)];
        let ctx = ForwarderContext {
            dns_socket: &dummy_dns,
            local_table: LocalDnsTable {
                hosts: &local_hosts,
                ips: &local_ips,
            },
            configured_servers: &upstream_servers,
        };

        let mut q = Message::new(0x1111, MessageType::Query, OpCode::Query);
        q.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("router.lan.").unwrap(),
            RecordType::A,
        ));
        let mut query_bytes = Vec::new();
        q.emit(&mut BinEncoder::new(&mut query_bytes)).unwrap();

        let mut cache = DnsCache::new();
        let mut pending = PendingTable::new();
        let (upstream_tx, _upstream_rx) = mpsc_channel(32);
        let mut upstream_relay = UpstreamRelayState::new(upstream_tx);
        let mut rate_limiter = DnsRateLimiter::new(1.0, 1.0);
        let mut stats = DnsStatsInfo::default();
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)), 50000);

        let (tx1, rx1) = oneshot_channel();
        handle_incoming_query(
            &query_bytes,
            ClientOrigin::Tcp {
                peer_addr: peer,
                reply_tx: tx1,
            },
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut stats,
        )
        .await;
        assert!(rx1.await.is_ok(), "first query within burst succeeds");

        let (tx2, rx2) = oneshot_channel();
        handle_incoming_query(
            &query_bytes,
            ClientOrigin::Tcp {
                peer_addr: peer,
                reply_tx: tx2,
            },
            &ctx,
            &mut cache,
            &mut pending,
            &mut upstream_relay,
            &mut rate_limiter,
            &mut stats,
        )
        .await;
        assert!(
            rx2.await.is_err(),
            "second immediate query must be rate-limited even for local/cached names"
        );
        assert_eq!(stats.rate_limited_drops_total, 1);
    }

    #[tokio::test]
    async fn test_read_tcp_dns_query_rejects_oversized_prefix_and_truncated_stream() {
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((TCP_MAX_CLIENT_QUERY_SIZE as u16) + 1).to_be_bytes());
        oversized.extend_from_slice(&[0u8; 64]);
        let mut cursor = std::io::Cursor::new(oversized);
        assert!(read_tcp_dns_query(&mut cursor).await.is_none());

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&2000u16.to_be_bytes());
        truncated.extend_from_slice(&[0u8; 16]);
        let mut cursor2 = std::io::Cursor::new(truncated);
        assert!(read_tcp_dns_query(&mut cursor2).await.is_none());
    }

    #[tokio::test]
    async fn test_wait_for_initial_dns_config_applies_resolvers_and_hosts_before_ready() {
        let (parent_ipc, worker_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>()
                .expect("create_ipc_channel");
        let worker_ipc =
            IpcEndpoint::<DnsParentToWorkerMsg, DnsWorkerToParentMsg>::from_owned_fd(worker_fd)
                .expect("worker ipc");

        let resolver = Ipv4Addr::new(1, 1, 1, 1);
        let host_ip = Ipv4Addr::new(192, 168, 1, 42);
        let sender = tokio::spawn(async move {
            parent_ipc
                .send(&DnsParentToWorkerMsg::SetUpstreamResolvers {
                    servers: vec![resolver],
                })
                .await
                .unwrap();
            parent_ipc
                .send(&DnsParentToWorkerMsg::RegisterLocalHost {
                    name: "nas".to_string(),
                    ip: host_ip,
                })
                .await
                .unwrap();
            parent_ipc
                .send(&DnsParentToWorkerMsg::InitComplete)
                .await
                .unwrap();
        });

        let mut resolvers = Vec::new();
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        let ready = wait_for_initial_dns_config(
            &worker_ipc,
            &mut resolvers,
            &mut local_hosts,
            &mut local_ips,
        )
        .await;
        sender.await.unwrap();

        assert!(ready, "handshake must succeed on InitComplete");
        assert_eq!(resolvers, vec![resolver]);
        assert_eq!(local_hosts.get("nas"), Some(&host_ip));
        assert_eq!(local_ips.get(&host_ip).map(String::as_str), Some("nas"));
    }

    #[tokio::test]
    async fn test_wait_for_initial_dns_config_returns_false_on_early_eof() {
        let (parent_ipc, worker_fd) =
            create_ipc_channel::<DnsWorkerToParentMsg, DnsParentToWorkerMsg>()
                .expect("create_ipc_channel");
        let worker_ipc =
            IpcEndpoint::<DnsParentToWorkerMsg, DnsWorkerToParentMsg>::from_owned_fd(worker_fd)
                .expect("worker ipc");
        drop(parent_ipc);

        let mut resolvers = Vec::new();
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        let ready = wait_for_initial_dns_config(
            &worker_ipc,
            &mut resolvers,
            &mut local_hosts,
            &mut local_ips,
        )
        .await;
        assert!(!ready, "EOF before InitComplete must abort startup");
    }

    #[test]
    fn test_dns_cache_evicts_expired_and_earliest_live_entry_with_stale_generations() {
        let mut cache = DnsCache::new();
        let now = Instant::now();
        let updated_key = test_qkey("updated.test.");
        let expired_key = test_qkey("expired.test.");
        let earliest_key = test_qkey("earliest.test.");

        // Overwrite "updated" with a much later expiry so the first heap entry is stale.
        cache.insert_entry(
            updated_key.clone(),
            vec![1],
            now,
            now + Duration::from_secs(5),
        );
        cache.insert_entry(
            updated_key.clone(),
            vec![2],
            now,
            now + Duration::from_secs(500),
        );
        cache.insert_entry(
            expired_key.clone(),
            vec![3],
            now - Duration::from_secs(20),
            now - Duration::from_secs(1),
        );
        cache.insert_entry(
            earliest_key.clone(),
            vec![4],
            now,
            now + Duration::from_secs(10),
        );

        cache.evict_expired();
        assert!(!cache.contains_key(&expired_key));
        assert!(cache.contains_key(&updated_key));
        assert!(cache.contains_key(&earliest_key));

        // pop_live_earliest must skip the stale generation for "updated" and evict "earliest_live".
        let evicted = cache.pop_live_earliest();
        assert_eq!(evicted.as_ref(), Some(&earliest_key));
        assert!(!cache.contains_key(&earliest_key));
        assert_eq!(cache.get(&updated_key).unwrap().response, vec![2]);
    }

    #[test]
    fn test_pending_table_pruning_and_removal() {
        let mut pending = PendingTable::new();
        let now = Instant::now();

        let make_pending = |name: &str, deadline: Instant| PendingQuery {
            client: PendingClient {
                origin: ClientOrigin::Udp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                    12345,
                )),
                client_xid: 1,
                client_max_payload: RFC1035_MAX_UDP_PAYLOAD,
            },
            query_payload: vec![0u8; DNS_HEADER_SIZE],
            question: test_qkey(name),
            cacheable: true,
            upstream_servers: vec![Ipv4Addr::new(8, 8, 8, 8)],
            current_server_idx: 0,
            active_request_id: 1,
            deadline,
        };

        pending.insert(10, make_pending("a.example.", now + Duration::from_secs(5)));
        pending.insert(11, make_pending("b.example.", now - Duration::from_secs(1)));

        let retries = pending.collect_and_prune_expired(now);
        assert!(retries.is_empty());
        assert!(pending.get(&11).is_none());
        assert!(pending.get(&10).is_some());

        assert!(pending.remove(&10).is_some());
        assert!(pending.is_empty());
    }

    #[test]
    fn test_local_resolution_rejects_response_packets_multi_question_and_non_in_class() {
        let mut local_hosts = HashMap::new();
        let mut local_ips = HashMap::new();
        register_local_host(
            &mut local_hosts,
            &mut local_ips,
            "router".to_string(),
            Ipv4Addr::new(192, 168, 1, 1),
        );

        let qname = Name::from_ascii("router.lan.").unwrap();

        // 1. QR=1 (Response) packet must NEVER be answered locally (prevents reflection loops)
        let mut resp_pkt = Message::new(0x1111, MessageType::Response, OpCode::Query);
        resp_pkt.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        assert!(try_resolve_local_query_msg(&resp_pkt, &local_hosts, &local_ips).is_none());

        // 2. Multi-question query must be rejected
        let mut multi_q = Message::new(0x2222, MessageType::Query, OpCode::Query);
        multi_q.add_query(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        multi_q.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        assert!(try_resolve_local_query_msg(&multi_q, &local_hosts, &local_ips).is_none());

        // 3. Non-IN class (CHAOS) must be rejected
        let mut ch_q = Message::new(0x3333, MessageType::Query, OpCode::Query);
        let mut q_item = hickory_proto::op::Query::query(qname, RecordType::A);
        q_item.set_query_class(DNSClass::CH);
        ch_q.add_query(q_item);
        assert!(try_resolve_local_query_msg(&ch_q, &local_hosts, &local_ips).is_none());
    }

    #[test]
    fn test_question_key_matches_labels_containing_cd_marker() {
        let mut qname = Name::from_labels([b"foo:cd=1".as_slice(), b"example".as_slice()]).unwrap();
        qname.set_fqdn(true);
        let query_bytes = build_test_query(0x4321, qname.clone());
        let query_msg = Message::from_bytes(&query_bytes).unwrap();
        let expected_q = question_key(&query_msg).unwrap();

        let reply_bytes = build_test_response(0x4321, qname, Ipv4Addr::new(1, 2, 3, 4));
        assert!(
            validate_upstream_reply(&reply_bytes, 0x4321, &expected_q).is_some(),
            "Structured QuestionKey must validate labels containing ':cd='"
        );
    }

    #[test]
    fn test_tcp_ip_tracker_enforces_per_ip_limit_and_releases_slots() {
        let tracker: TcpIpTracker = Arc::new(StdMutex::new(HashMap::new()));
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11));

        for _ in 0..MAX_TCP_CLIENTS_PER_IP {
            assert!(try_reserve_tcp_ip_slot(
                &tracker,
                ip_a,
                MAX_TCP_CLIENTS_PER_IP
            ));
        }
        assert!(!try_reserve_tcp_ip_slot(
            &tracker,
            ip_a,
            MAX_TCP_CLIENTS_PER_IP
        ));
        assert!(try_reserve_tcp_ip_slot(
            &tracker,
            ip_b,
            MAX_TCP_CLIENTS_PER_IP
        ));

        release_tcp_ip_slot(&tracker, ip_a);
        assert!(try_reserve_tcp_ip_slot(
            &tracker,
            ip_a,
            MAX_TCP_CLIENTS_PER_IP
        ));
    }

    #[test]
    fn test_strip_edns_opt_record_removes_opt_for_non_edns_client() {
        let mut msg = Message::response(0x1234, OpCode::Query);
        let name = Name::from_ascii("example.com.").unwrap();
        msg.add_query(hickory_proto::op::Query::query(name.clone(), RecordType::A));
        msg.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(1232);
        msg.set_edns(edns);

        let raw = msg.to_bytes().unwrap();
        let parsed_before = Message::from_bytes(&raw).unwrap();
        assert!(parsed_before.edns.is_some());

        let stripped = strip_edns_opt_record(raw);
        let parsed_after = Message::from_bytes(&stripped).unwrap();
        assert!(parsed_after.edns.is_none());
        assert!(
            !parsed_after
                .additionals
                .iter()
                .any(|r| r.record_type() == RecordType::OPT)
        );
        assert_eq!(parsed_after.answers.len(), 1);
    }
}
