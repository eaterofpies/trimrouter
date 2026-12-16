use crate::logging::{
    LevelFilter, MAX_RING_BUFFER_LINES, get_recent_logs, get_ring_buffer_len, parse_line_level,
    subscribe_logs,
};
use crate::services::observability::html::{DASHBOARD_HTML, DASHBOARD_JS};
use crate::services::observability::status::{
    LogsResponse, ObservabilityReceivers, StatusResponse, collect_status_response,
};
use axum::Router;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderValue};
use axum::http::uri::Authority;
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt};
use log::{debug, warn};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::{self, Receiver as BroadcastReceiver, Sender as BroadcastSender};
use tokio::sync::watch::{self, Receiver as WatchReceiver};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tokio_stream::wrappers::BroadcastStream;
use tower::limit::ConcurrencyLimitLayer;

pub const HTTP_PORT: u16 = 80;
pub const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 16;
pub const MAX_CONCURRENT_TCP_CONNECTIONS: usize = 32;
pub const MAX_TCP_CONNECTIONS_PER_IP: usize = 8;
pub const MAX_CONCURRENT_SSE_STREAMS: usize = 4;
pub const MAX_SSE_STREAMS_PER_IP: usize = 2;
pub const DEFAULT_LOG_LINES_COUNT: usize = 100;
pub const MAX_LOG_LINES_COUNT: usize = 500;
pub const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const WORKER_LOG_BROADCAST_CAPACITY: usize = 128;

pub struct WorkerLogStore {
    ring: Mutex<VecDeque<String>>,
    broadcaster: BroadcastSender<String>,
}

impl WorkerLogStore {
    pub fn new() -> Self {
        let (broadcaster, _) = broadcast::channel(WORKER_LOG_BROADCAST_CAPACITY);
        Self {
            ring: Mutex::new(VecDeque::with_capacity(MAX_RING_BUFFER_LINES)),
            broadcaster,
        }
    }

    pub fn push(&self, line: String) {
        if let Ok(mut buf) = self.ring.lock() {
            if buf.len() >= MAX_RING_BUFFER_LINES {
                buf.pop_front();
            }
            buf.push_back(line.clone());
        }
        let _ = self.broadcaster.send(line);
    }

    pub fn recent(&self, max_lines: usize, min_level: Option<LevelFilter>) -> (usize, Vec<String>) {
        let Ok(buf) = self.ring.lock() else {
            return (0, Vec::new());
        };
        let total = buf.len();
        let count = max_lines.min(MAX_RING_BUFFER_LINES);
        let mut result: Vec<String> = buf
            .iter()
            .filter(|line| min_level.is_none_or(|filter| parse_line_level(line) <= filter))
            .cloned()
            .collect();
        if result.len() > count {
            result = result.split_off(result.len() - count);
        }
        (total, result)
    }

    pub fn subscribe(&self) -> BroadcastReceiver<String> {
        self.broadcaster.subscribe()
    }
}

impl Default for WorkerLogStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug)]
struct HttpTimeouts {
    header_read: Duration,
    idle: Duration,
    write: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            header_read: HTTP_HEADER_READ_TIMEOUT,
            idle: HTTP_IDLE_TIMEOUT,
            write: HTTP_WRITE_TIMEOUT,
        }
    }
}

type TcpIpTracker = Arc<Mutex<HashMap<IpAddr, usize>>>;

struct TcpIpPermit {
    tracker: TcpIpTracker,
    client_ip: IpAddr,
}

impl Drop for TcpIpPermit {
    fn drop(&mut self) {
        release_ip_slot(&self.tracker, self.client_ip);
    }
}

fn try_reserve_ip_slot(tracker: &TcpIpTracker, client_ip: IpAddr, limit: usize) -> bool {
    let mut map = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let count = map.entry(client_ip).or_insert(0);
    if *count >= limit {
        return false;
    }
    *count += 1;
    true
}

fn release_ip_slot(tracker: &TcpIpTracker, client_ip: IpAddr) {
    let mut map = tracker.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(count) = map.get_mut(&client_ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(&client_ip);
        }
    }
}

struct TimeoutTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    _ip_permit: TcpIpPermit,
    header_deadline: Pin<Box<Sleep>>,
    idle_deadline: Pin<Box<Sleep>>,
    write_deadline: Option<Pin<Box<Sleep>>>,
    awaiting_response_write: bool,
    timeouts: HttpTimeouts,
}

impl TimeoutTcpStream {
    fn new(
        inner: TcpStream,
        permit: OwnedSemaphorePermit,
        ip_permit: TcpIpPermit,
        timeouts: HttpTimeouts,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            _permit: permit,
            _ip_permit: ip_permit,
            header_deadline: Box::pin(tokio::time::sleep_until(now + timeouts.header_read)),
            idle_deadline: Box::pin(tokio::time::sleep_until(now + timeouts.idle)),
            write_deadline: None,
            awaiting_response_write: true,
            timeouts,
        }
    }
}

impl AsyncRead for TimeoutTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pre_len = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let now = Instant::now();
                let idle_deadline = now + self.timeouts.idle;
                self.idle_deadline.as_mut().reset(idle_deadline);
                if buf.filled().len() > pre_len && !self.awaiting_response_write {
                    self.awaiting_response_write = true;
                    let header_deadline = now + self.timeouts.header_read;
                    self.header_deadline.as_mut().reset(header_deadline);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.awaiting_response_write && self.header_deadline.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP header read timeout",
                    )));
                }
                if self.idle_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP connection idle timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for TimeoutTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                // Only clear the cumulative write deadline once an entire buffer write completes
                // without stalling; partial writes (slow-reader TCP window) keep the timer running.
                if n == buf.len() {
                    self.write_deadline = None;
                } else if let Some(deadline) = self.write_deadline.as_mut()
                    && deadline.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP response write timeout",
                    )));
                } else if self.write_deadline.is_none() {
                    let write_timeout = self.timeouts.write;
                    self.write_deadline = Some(Box::pin(tokio::time::sleep(write_timeout)));
                }
                self.awaiting_response_write = false;
                let idle_deadline = Instant::now() + self.timeouts.idle;
                self.idle_deadline.as_mut().reset(idle_deadline);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.write_deadline = None;
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                let write_timeout = self.timeouts.write;
                let deadline = self
                    .write_deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(write_timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP response write timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct LimitedTimeoutListener {
    listener: TcpListener,
    conn_semaphore: Arc<Semaphore>,
    ip_tracker: TcpIpTracker,
    max_per_ip: usize,
    timeouts: HttpTimeouts,
}

#[derive(Clone, Copy, Debug)]
struct PeerAddr(SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, LimitedTimeoutListener>>
    for PeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, LimitedTimeoutListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl LimitedTimeoutListener {
    fn new(listener: TcpListener, max_connections: usize, timeouts: HttpTimeouts) -> Self {
        Self {
            listener,
            conn_semaphore: Arc::new(Semaphore::new(max_connections)),
            ip_tracker: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: MAX_TCP_CONNECTIONS_PER_IP,
            timeouts,
        }
    }
}

impl axum::serve::Listener for LimitedTimeoutListener {
    type Io = TimeoutTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = self.conn_semaphore.clone().acquire_owned().await else {
                std::future::pending::<()>().await;
                unreachable!()
            };
            match self.listener.accept().await {
                Ok((stream, addr)) => {
                    let client_ip = addr.ip();
                    if !try_reserve_ip_slot(&self.ip_tracker, client_ip, self.max_per_ip) {
                        debug!(
                            "[observability] Per-IP TCP limit ({}) reached for {}; dropping connection",
                            self.max_per_ip, client_ip
                        );
                        drop(stream);
                        drop(permit);
                        continue;
                    }
                    let ip_permit = TcpIpPermit {
                        tracker: self.ip_tracker.clone(),
                        client_ip,
                    };
                    return (
                        TimeoutTcpStream::new(stream, permit, ip_permit, self.timeouts),
                        addr,
                    );
                }
                Err(e) => {
                    drop(permit);
                    warn!(
                        "[observability] TCP accept failed ({}); backing off for {:?}",
                        e, ACCEPT_ERROR_BACKOFF
                    );
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

#[derive(Clone)]
enum ObservabilityBackend {
    InProcess {
        lan_interface: String,
        receivers: ObservabilityReceivers,
    },
    Worker {
        status_rx: WatchReceiver<StatusResponse>,
        log_store: Arc<WorkerLogStore>,
    },
}

#[derive(Clone)]
pub struct AppState {
    pub lan_ip: String,
    backend: ObservabilityBackend,
    pub sse_semaphore: Arc<Semaphore>,
    pub sse_ip_tracker: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub shutdown_rx: WatchReceiver<bool>,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFilterParam {
    Off,
    Error,
    #[serde(alias = "warning")]
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<LogFilterParam> for LevelFilter {
    fn from(param: LogFilterParam) -> Self {
        match param {
            LogFilterParam::Off => LevelFilter::Off,
            LogFilterParam::Error => LevelFilter::Error,
            LogFilterParam::Warn => LevelFilter::Warn,
            LogFilterParam::Info => LevelFilter::Info,
            LogFilterParam::Debug => LevelFilter::Debug,
            LogFilterParam::Trace => LevelFilter::Trace,
        }
    }
}

impl std::str::FromStr for LogFilterParam {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(()),
        }
    }
}

#[derive(Deserialize, Default)]
pub struct LogsQueryParams {
    pub lines: Option<usize>,
    pub level: Option<LogFilterParam>,
}

pub struct IpStreamPermit {
    client_ip: IpAddr,
    ip_tracker: Arc<Mutex<HashMap<IpAddr, usize>>>,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for IpStreamPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.ip_tracker.lock()
            && let Some(count) = map.get_mut(&self.client_ip)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.client_ip);
            }
        }
    }
}

pub struct StreamPermitGuard<S> {
    inner: S,
    _permit: IpStreamPermit,
}

impl<S> StreamPermitGuard<S> {
    pub fn new(inner: S, permit: IpStreamPermit) -> Self {
        Self {
            inner,
            _permit: permit,
        }
    }
}

impl<S: Stream + Unpin> Stream for StreamPermitGuard<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub fn extract_host_name(host_header: &str) -> Option<String> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let authority = trimmed.parse::<Authority>().ok()?;
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    let expected = match authority.port() {
        Some(port) => format!("{}:{}", host, port.as_str()),
        None => host.to_string(),
    };
    if trimmed != expected {
        return None;
    }
    Some(host.to_string())
}

pub fn is_allowed_host(host_header: &str, lan_ip: &str) -> bool {
    let Some(host) = extract_host_name(host_header) else {
        return false;
    };

    if host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host.eq_ignore_ascii_case("router.lan")
        || host.eq_ignore_ascii_case("router")
        || host.eq_ignore_ascii_case("router.local")
    {
        return true;
    }

    let ip_only = lan_ip.split('/').next().unwrap_or("");
    !ip_only.is_empty() && host.eq_ignore_ascii_case(ip_only)
}

const MAX_LOGGED_HOST_HEADER_LEN: usize = 128;

fn sanitize_header_for_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOGGED_HOST_HEADER_LEN));
    for ch in raw.chars() {
        if out.len() >= MAX_LOGGED_HOST_HEADER_LEN {
            out.push_str("...");
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        }
    }
    out
}

pub async fn validate_host_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();

    if !is_allowed_host(host_header, &state.lan_ip) {
        let safe_host = sanitize_header_for_log(host_header);
        warn!("[observability] Rejected request with invalid Host header: '{safe_host}'");
        return Err(StatusCode::BAD_REQUEST);
    }

    Ok(next.run(req).await)
}

pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self';",
        ),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

pub struct HttpServer {
    listener: TcpListener,
    state: AppState,
    timeouts: HttpTimeouts,
}

impl HttpServer {
    pub fn new(
        listener: TcpListener,
        lan_interface: String,
        lan_ip: String,
        receivers: ObservabilityReceivers,
    ) -> Self {
        Self::with_timeouts(
            listener,
            lan_interface,
            lan_ip,
            receivers,
            HttpTimeouts::default(),
        )
    }

    pub fn from_worker_state(
        listener: TcpListener,
        lan_ip: String,
        status_rx: WatchReceiver<StatusResponse>,
        log_store: Arc<WorkerLogStore>,
    ) -> Self {
        let (_dummy_tx, dummy_shutdown_rx) = watch::channel(false);
        let state = AppState {
            lan_ip,
            backend: ObservabilityBackend::Worker {
                status_rx,
                log_store,
            },
            sse_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_STREAMS)),
            sse_ip_tracker: Arc::new(Mutex::new(HashMap::new())),
            shutdown_rx: dummy_shutdown_rx,
        };
        Self {
            listener,
            state,
            timeouts: HttpTimeouts::default(),
        }
    }

    fn with_timeouts(
        listener: TcpListener,
        lan_interface: String,
        lan_ip: String,
        receivers: ObservabilityReceivers,
        timeouts: HttpTimeouts,
    ) -> Self {
        let (_dummy_tx, dummy_shutdown_rx) = watch::channel(false);
        let state = AppState {
            lan_ip,
            backend: ObservabilityBackend::InProcess {
                lan_interface,
                receivers,
            },
            sse_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_STREAMS)),
            sse_ip_tracker: Arc::new(Mutex::new(HashMap::new())),
            shutdown_rx: dummy_shutdown_rx,
        };
        Self {
            listener,
            state,
            timeouts,
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(mut self, mut shutdown_rx: WatchReceiver<bool>) {
        self.state.shutdown_rx = shutdown_rx.clone();
        let app = create_router(self.state);
        let limited_listener = LimitedTimeoutListener::new(
            self.listener,
            MAX_CONCURRENT_TCP_CONNECTIONS,
            self.timeouts,
        );
        let serve = axum::serve(
            limited_listener,
            app.into_make_service_with_connect_info::<PeerAddr>(),
        );
        let graceful = serve.with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow_and_update() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        if let Err(e) = graceful.await {
            warn!("[observability] HTTP server encountered an error: {e}");
        }
    }
}

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(handle_dashboard))
        .route("/dashboard.js", get(handle_dashboard_js))
        .route("/api/status", get(handle_status))
        .route("/api/logs", get(handle_logs))
        .route("/api/logs/stream", get(handle_logs_stream))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_HTTP_CONNECTIONS))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            validate_host_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn handle_dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn handle_dashboard_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        DASHBOARD_JS,
    )
}

async fn handle_status(State(state): State<AppState>) -> Json<StatusResponse> {
    let status = match &state.backend {
        ObservabilityBackend::InProcess {
            lan_interface,
            receivers,
        } => collect_status_response(receivers, lan_interface, &state.lan_ip),
        ObservabilityBackend::Worker { status_rx, .. } => status_rx.borrow().clone(),
    };
    Json(status)
}

async fn handle_logs(
    State(state): State<AppState>,
    Query(params): Query<LogsQueryParams>,
) -> Json<LogsResponse> {
    let lines_count = params
        .lines
        .unwrap_or(DEFAULT_LOG_LINES_COUNT)
        .min(MAX_LOG_LINES_COUNT);
    let level_filter = params.level.map(LevelFilter::from);
    let (total_lines_available, lines) = match &state.backend {
        ObservabilityBackend::InProcess { .. } => (
            get_ring_buffer_len(),
            get_recent_logs(lines_count, level_filter),
        ),
        ObservabilityBackend::Worker { log_store, .. } => {
            log_store.recent(lines_count, level_filter)
        }
    };

    Json(LogsResponse {
        total_lines_available,
        lines,
    })
}

fn reserve_ip_sse_slot(
    ip_tracker: &Arc<Mutex<HashMap<IpAddr, usize>>>,
    client_ip: IpAddr,
) -> Result<(), StatusCode> {
    let mut map = ip_tracker
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let count = map.entry(client_ip).or_insert(0);
    if *count >= MAX_SSE_STREAMS_PER_IP {
        warn!(
            "[observability] Client {} reached per-IP SSE stream limit ({})",
            client_ip, MAX_SSE_STREAMS_PER_IP
        );
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    *count += 1;
    Ok(())
}

fn release_ip_sse_slot(ip_tracker: &Arc<Mutex<HashMap<IpAddr, usize>>>, client_ip: &IpAddr) {
    if let Ok(mut map) = ip_tracker.lock()
        && let Some(count) = map.get_mut(client_ip)
    {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(client_ip);
        }
    }
}

fn build_sse_log_stream(
    log_rx: BroadcastReceiver<String>,
    mut shutdown_rx: WatchReceiver<bool>,
) -> BoxStream<'static, Result<Event, Infallible>> {
    let shutdown_signal = async move {
        while !*shutdown_rx.borrow_and_update() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    };
    Box::pin(
        BroadcastStream::new(log_rx)
            .filter_map(|res| async move {
                res.ok()
                    .map(|line| Ok(Event::default().data(line.trim_end())))
            })
            .take_until(shutdown_signal),
    )
}

async fn handle_logs_stream(
    ConnectInfo(PeerAddr(addr)): ConnectInfo<PeerAddr>,
    State(state): State<AppState>,
) -> Response {
    let client_ip = addr.ip();
    if let Err(status) = reserve_ip_sse_slot(&state.sse_ip_tracker, client_ip) {
        return status.into_response();
    }

    let permit = match state.sse_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            warn!(
                "[observability] Max concurrent SSE streams ({}) reached. Rejecting stream request.",
                MAX_CONCURRENT_SSE_STREAMS
            );
            release_ip_sse_slot(&state.sse_ip_tracker, &client_ip);
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
    };

    let ip_permit = IpStreamPermit {
        client_ip,
        ip_tracker: state.sse_ip_tracker.clone(),
        _global_permit: permit,
    };

    debug!("[observability] Client {client_ip} connected to SSE log stream");
    let log_rx = match &state.backend {
        ObservabilityBackend::InProcess { .. } => subscribe_logs(),
        ObservabilityBackend::Worker { log_store, .. } => log_store.subscribe(),
    };
    let stream = build_sse_log_stream(log_rx, state.shutdown_rx.clone());
    let guarded_stream = StreamPermitGuard::new(stream, ip_permit);
    Sse::new(guarded_stream)
        .keep_alive(KeepAlive::new().interval(SSE_KEEPALIVE_INTERVAL))
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::push_to_ring_buffer_and_broadcast;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use tokio::sync::watch;

    #[test]
    fn test_log_filter_param_from_str_and_conversion() {
        assert_eq!("error".parse::<LogFilterParam>(), Ok(LogFilterParam::Error));
        assert_eq!("WARN".parse::<LogFilterParam>(), Ok(LogFilterParam::Warn));
        assert_eq!(
            "warning".parse::<LogFilterParam>(),
            Ok(LogFilterParam::Warn)
        );
        assert_eq!("info".parse::<LogFilterParam>(), Ok(LogFilterParam::Info));
        assert_eq!("debug".parse::<LogFilterParam>(), Ok(LogFilterParam::Debug));
        assert_eq!("trace".parse::<LogFilterParam>(), Ok(LogFilterParam::Trace));
        assert_eq!("off".parse::<LogFilterParam>(), Ok(LogFilterParam::Off));
        assert!("invalid".parse::<LogFilterParam>().is_err());

        assert_eq!(LevelFilter::from(LogFilterParam::Error), LevelFilter::Error);
        assert_eq!(LevelFilter::from(LogFilterParam::Warn), LevelFilter::Warn);
        assert_eq!(LevelFilter::from(LogFilterParam::Info), LevelFilter::Info);
        assert_eq!(LevelFilter::from(LogFilterParam::Debug), LevelFilter::Debug);
        assert_eq!(LevelFilter::from(LogFilterParam::Trace), LevelFilter::Trace);
        assert_eq!(LevelFilter::from(LogFilterParam::Off), LevelFilter::Off);
    }

    #[tokio::test]
    async fn test_http_server_endpoints() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (_lease_tx, lease_rx) = watch::channel(crate::services::WanLease::default());
        let (_dhcp_tx, dhcp_rx) = watch::channel(Vec::new());
        let (_dns_tx, dns_rx) = watch::channel(crate::services::ipc::DnsStatsInfo::default());
        let (_sntp_tx, sntp_rx) =
            watch::channel(crate::services::observability::status::SntpStatus::default());
        let (_watchdog_tx, watchdog_rx) = watch::channel(false);
        let receivers =
            ObservabilityReceivers::new(lease_rx, dhcp_rx, dns_rx, sntp_rx, watchdog_rx);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server = HttpServer::new(
            listener,
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            receivers,
        );
        tokio::spawn(async move {
            server.run(shutdown_rx).await;
        });

        // 1. Test GET / (HTML Dashboard)
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let mut first_line = String::new();
        reader.read_line(&mut first_line).await.unwrap();
        assert!(first_line.contains("200 OK"));

        // 2. Test GET /api/status (JSON)
        let mut client2 = TcpStream::connect(addr).await.unwrap();
        client2
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader2 = BufReader::new(client2);
        let mut status_line = String::new();
        reader2.read_line(&mut status_line).await.unwrap();
        assert!(status_line.contains("200 OK"));

        // 3. Test GET /api/logs (JSON)
        push_to_ring_buffer_and_broadcast("[2026-09-27T18:30:00Z] [INFO] [test] Test log entry\n");
        let mut client3 = TcpStream::connect(addr).await.unwrap();
        client3
            .write_all(b"GET /api/logs?lines=10&level=info HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader3 = BufReader::new(client3);
        let mut logs_line = String::new();
        reader3.read_line(&mut logs_line).await.unwrap();
        assert!(logs_line.contains("200 OK"));

        // 4. Test Method Not Allowed (POST /api/status)
        let mut client4 = TcpStream::connect(addr).await.unwrap();
        client4
            .write_all(b"POST /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader4 = BufReader::new(client4);
        let mut not_allowed_line = String::new();
        reader4.read_line(&mut not_allowed_line).await.unwrap();
        assert!(not_allowed_line.contains("405 Method Not Allowed"));

        // 5. Test Not Found (GET /nonexistent)
        let mut client5 = TcpStream::connect(addr).await.unwrap();
        client5
            .write_all(b"GET /nonexistent HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader5 = BufReader::new(client5);
        let mut not_found_line = String::new();
        reader5.read_line(&mut not_found_line).await.unwrap();
        assert!(not_found_line.contains("404 Not Found"));

        // 6. Test Security Headers Present
        let mut client6 = TcpStream::connect(addr).await.unwrap();
        client6
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader6 = BufReader::new(client6);
        let mut headers_buf = String::new();
        loop {
            let mut line = String::new();
            if reader6.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
            headers_buf.push_str(&line);
        }
        assert!(headers_buf.contains("x-frame-options: DENY"));
        assert!(headers_buf.contains("x-content-type-options: nosniff"));
        assert!(headers_buf.contains("content-security-policy"));
        assert!(headers_buf.contains("script-src 'self';"));
        assert!(!headers_buf.contains("script-src 'self' 'unsafe-inline'"));
        assert!(headers_buf.contains("referrer-policy: no-referrer"));

        // 6b. Test /dashboard.js serves external script cleanly
        let mut client_js = TcpStream::connect(addr).await.unwrap();
        client_js
            .write_all(b"GET /dashboard.js HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader_js = BufReader::new(client_js);
        let mut js_headers = String::new();
        loop {
            let mut line = String::new();
            if reader_js.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
            js_headers.push_str(&line);
        }
        assert!(js_headers.contains("200 OK"));
        assert!(js_headers.contains("content-type: application/javascript; charset=utf-8"));
        assert!(!DASHBOARD_HTML.contains("onclick="));
        assert!(!DASHBOARD_JS.contains("innerHTML"));

        // 7. Test Invalid Host Header Rejected (DNS Rebinding Mitigation)
        let mut client7 = TcpStream::connect(addr).await.unwrap();
        client7
            .write_all(b"GET / HTTP/1.1\r\nHost: evil.attacker.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader7 = BufReader::new(client7);
        let mut rebind_line = String::new();
        reader7.read_line(&mut rebind_line).await.unwrap();
        assert!(rebind_line.contains("400 Bad Request"));

        // Clean shutdown
        let _ = shutdown_tx.send(true);
    }

    #[test]
    fn test_host_header_validation() {
        let lan_ip = "192.168.1.1/24";
        assert!(is_allowed_host("localhost", lan_ip));
        assert!(is_allowed_host("localhost:80", lan_ip));
        assert!(is_allowed_host("127.0.0.1", lan_ip));
        assert!(is_allowed_host("127.0.0.1:8080", lan_ip));
        assert!(is_allowed_host("[::1]", lan_ip));
        assert!(is_allowed_host("[::1]:80", lan_ip));
        assert!(is_allowed_host("router.lan", lan_ip));
        assert!(is_allowed_host("ROUTER.LAN:80", lan_ip));
        assert!(is_allowed_host("router", lan_ip));
        assert!(is_allowed_host("router.local", lan_ip));
        assert!(is_allowed_host("192.168.1.1", lan_ip));
        assert!(is_allowed_host("192.168.1.1:80", lan_ip));

        assert!(!is_allowed_host("", lan_ip));
        assert!(!is_allowed_host("attacker.com", lan_ip));
        assert!(!is_allowed_host("evil.router.lan", lan_ip));
        assert!(!is_allowed_host("192.168.1.2", lan_ip));
        // Malformed Host headers that must be rejected (RFC 9110 §7.2)
        assert!(!is_allowed_host("::1", lan_ip));
        assert!(!is_allowed_host("[::1].evil.com", lan_ip));
        assert!(!is_allowed_host("[::1]:junk", lan_ip));
        assert!(!is_allowed_host("192.168.1.1:junk", lan_ip));
        assert!(!is_allowed_host("router.lan:", lan_ip));
        assert!(!is_allowed_host("router.lan:99999", lan_ip));
        assert!(!is_allowed_host("evil@localhost", lan_ip));
    }

    #[tokio::test]
    async fn test_per_ip_sse_rate_limiting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (_lease_tx, lease_rx) = watch::channel(crate::services::WanLease::default());
        let (_dhcp_tx, dhcp_rx) = watch::channel(Vec::new());
        let (_dns_tx, dns_rx) = watch::channel(crate::services::ipc::DnsStatsInfo::default());
        let (_sntp_tx, sntp_rx) =
            watch::channel(crate::services::observability::status::SntpStatus::default());
        let (_watchdog_tx, watchdog_rx) = watch::channel(false);
        let receivers =
            ObservabilityReceivers::new(lease_rx, dhcp_rx, dns_rx, sntp_rx, watchdog_rx);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server = HttpServer::new(
            listener,
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            receivers,
        );
        tokio::spawn(async move {
            server.run(shutdown_rx).await;
        });

        // 1st SSE stream from 127.0.0.1
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = BufReader::new(&mut c1);
        let mut l1 = String::new();
        r1.read_line(&mut l1).await.unwrap();
        assert!(l1.contains("200 OK"));

        // 2nd SSE stream from 127.0.0.1
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(b"GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = BufReader::new(&mut c2);
        let mut l2 = String::new();
        r2.read_line(&mut l2).await.unwrap();
        assert!(l2.contains("200 OK"));

        // 3rd SSE stream from 127.0.0.1 -> Exceeds MAX_SSE_STREAMS_PER_IP (2) -> 429
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        c3.write_all(b"GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r3 = BufReader::new(&mut c3);
        let mut l3 = String::new();
        r3.read_line(&mut l3).await.unwrap();
        assert!(l3.contains("429 Too Many Requests"));

        // Drop 1st client connection
        drop(c1);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 4th SSE stream -> Now succeeds because 1st was closed
        let mut c4 = TcpStream::connect(addr).await.unwrap();
        c4.write_all(b"GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r4 = BufReader::new(&mut c4);
        let mut l4 = String::new();
        r4.read_line(&mut l4).await.unwrap();
        assert!(l4.contains("200 OK"));

        let _ = shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn test_sse_stream_terminates_promptly_on_graceful_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = HttpServer::new(
            listener,
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            ObservabilityReceivers::default(),
        );
        let server_handle = tokio::spawn(async move {
            server.run(shutdown_rx).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(&mut client);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(status_line.contains("200 OK"));

        // Signal shutdown while SSE client is still connected: server must not hang.
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), server_handle)
            .await
            .expect("HTTP server must finish graceful shutdown despite open SSE stream")
            .expect("server task panicked");
    }

    #[tokio::test]
    async fn test_slowloris_header_timeout_closes_stalled_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = HttpServer::with_timeouts(
            listener,
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            ObservabilityReceivers::default(),
            HttpTimeouts {
                header_read: Duration::from_millis(150),
                idle: Duration::from_secs(5),
                write: Duration::from_secs(5),
            },
        );
        let server_handle = tokio::spawn(async move {
            server.run(shutdown_rx).await;
        });

        // Connect and send incomplete HTTP headers without `\r\n\r\n`
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: lo")
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let read_res = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut client, &mut buf),
        )
        .await
        .expect("slowloris connection must be closed promptly on header timeout");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "server must close stalled Slowloris connection, got {:?}",
            read_res
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
    }

    #[tokio::test]
    async fn test_per_ip_tcp_connection_limit_enforced_and_released() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server = HttpServer::new(
            listener,
            "lan".to_string(),
            "192.168.1.1/24".to_string(),
            ObservabilityReceivers::default(),
        );
        let server_handle = tokio::spawn(async move {
            server.run(shutdown_rx).await;
        });

        // Open MAX_TCP_CONNECTIONS_PER_IP keep-alive connections from 127.0.0.1
        let mut held = Vec::new();
        for _ in 0..MAX_TCP_CONNECTIONS_PER_IP {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut reader = BufReader::new(&mut s);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.contains("200 OK"));
            held.push(s);
        }

        // Next connection from the same IP exceeds MAX_TCP_CONNECTIONS_PER_IP and is dropped on accept
        let mut extra = TcpStream::connect(addr).await.unwrap();
        let _ = extra
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = [0u8; 64];
        let read_res = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(&mut extra, &mut buf),
        )
        .await
        .expect("excess per-IP TCP connection must be dropped promptly");
        assert!(matches!(read_res, Ok(0) | Err(_)));

        // Closing one held connection frees a slot for the next request
        held.pop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut recovered = TcpStream::connect(addr).await.unwrap();
        recovered
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(&mut recovered);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.contains("200 OK"));

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
    }

    #[test]
    fn test_sanitize_header_for_log_escapes_controls_and_truncates() {
        let forged = "evil.com\r\n[INFO] forged\x1b[31m";
        let sanitized = sanitize_header_for_log(forged);
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("\\r\\n"));

        let overlong = "a".repeat(MAX_LOGGED_HOST_HEADER_LEN + 50);
        let truncated = sanitize_header_for_log(&overlong);
        assert!(truncated.ends_with("..."));
        assert!(truncated.len() <= MAX_LOGGED_HOST_HEADER_LEN + 3);
    }
}
