use crate::services::observability::WatchdogActiveSender;
use log::{debug, error, info, warn};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const DEFAULT_WATCHDOG_PATH: &str = "/dev/watchdog";
pub const DEFAULT_WATCHDOG_INTERVAL_SECS: u64 = 5;
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 30;
pub const HEARTBEAT_CHANNEL_CAPACITY: usize = 64;
pub const KEEPALIVE_BYTE: u8 = b'\0';
pub const MAGIC_CLOSE_BYTE: u8 = b'V';
pub const MONITORED_SERVICE_COUNT: usize = 5;
const WDIOC_GETTIMEOUT: u32 = 0x8004_5707;
const DISARM_MAX_RETRIES: u32 = 10;
const DISARM_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MonitoredService {
    DnsForwarder = 0,
    InterfaceMonitor = 1,
    DhcpClient = 2,
    LanManager = 3,
    DhcpServer = 4,
}

impl MonitoredService {
    pub const ALL: [MonitoredService; MONITORED_SERVICE_COUNT] = [
        MonitoredService::DnsForwarder,
        MonitoredService::InterfaceMonitor,
        MonitoredService::DhcpClient,
        MonitoredService::LanManager,
        MonitoredService::DhcpServer,
    ];

    /// Services always active regardless of physical NIC presence.
    pub const CORE: [MonitoredService; 2] = [
        MonitoredService::DnsForwarder,
        MonitoredService::InterfaceMonitor,
    ];

    pub const fn index(&self) -> usize {
        *self as usize
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            MonitoredService::DnsForwarder => "dns-forwarder",
            MonitoredService::InterfaceMonitor => "interface-monitor",
            MonitoredService::DhcpClient => "dhcp-client",
            MonitoredService::LanManager => "lan-manager",
            MonitoredService::DhcpServer => "dhcp-server",
        }
    }
}

impl std::fmt::Display for MonitoredService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogMessage {
    Heartbeat(MonitoredService),
    Activate(MonitoredService),
    Deactivate(MonitoredService),
}

pub type HeartbeatSender = Sender<WatchdogMessage>;
pub type HeartbeatReceiver = Receiver<WatchdogMessage>;
pub type ServiceLivenessMap = [Option<Instant>; MONITORED_SERVICE_COUNT];
pub type MonitoredServiceMask = [bool; MONITORED_SERVICE_COUNT];

pub fn send_service_heartbeat(tx: Option<&HeartbeatSender>, service: MonitoredService) {
    if let Some(sender) = tx
        && let Err(e) = sender.try_send(WatchdogMessage::Heartbeat(service))
    {
        debug!(
            "[watchdog] Failed to send heartbeat for '{}': {}",
            service, e
        );
    }
}

pub async fn register_monitored_service(tx: Option<&HeartbeatSender>, service: MonitoredService) {
    if let Some(sender) = tx
        && let Err(e) = sender.send(WatchdogMessage::Activate(service)).await
    {
        debug!(
            "[watchdog] Failed to activate watchdog monitoring for '{}': {}",
            service, e
        );
    }
}

pub async fn unregister_monitored_service(tx: Option<&HeartbeatSender>, service: MonitoredService) {
    if let Some(sender) = tx
        && let Err(e) = sender.send(WatchdogMessage::Deactivate(service)).await
    {
        debug!(
            "[watchdog] Failed to deactivate watchdog monitoring for '{}': {}",
            service, e
        );
    }
}

pub trait WatchdogDevice: Send + Sync + 'static {
    fn keepalive(&mut self) -> io::Result<()>;
    fn disarm(&mut self) -> io::Result<()>;
    fn driver_timeout(&self) -> Option<Duration> {
        None
    }
}

pub struct LinuxWatchdog {
    file: Option<File>,
    path: PathBuf,
    driver_timeout: Option<Duration>,
}

impl LinuxWatchdog {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(false)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&p)?;

        let mut hw_timeout: libc::c_int = 0;
        let fd = file.as_raw_fd();
        let ret = unsafe { libc::ioctl(fd, WDIOC_GETTIMEOUT as _, &mut hw_timeout) };
        let driver_timeout = if ret == 0 && hw_timeout > 0 {
            info!(
                "[watchdog] Hardware watchdog active at {} (driver timeout: {}s)",
                p.display(),
                hw_timeout
            );
            Some(Duration::from_secs(hw_timeout as u64))
        } else {
            info!("[watchdog] Hardware watchdog active at {}", p.display());
            None
        };

        Ok(Self {
            file: Some(file),
            path: p,
            driver_timeout,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn write_byte_with_retry<W: Write>(writer: &mut W, byte: u8) -> io::Result<()> {
    let mut last_err = None;
    for attempt in 0..DISARM_MAX_RETRIES {
        match writer.write_all(&[byte]).and_then(|()| writer.flush()) {
            Ok(()) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                last_err = Some(e);
                if attempt + 1 < DISARM_MAX_RETRIES {
                    std::thread::sleep(DISARM_RETRY_DELAY);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("watchdog write retry exhausted")))
}

impl WatchdogDevice for LinuxWatchdog {
    fn keepalive(&mut self) -> io::Result<()> {
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Watchdog device is closed",
            ));
        };
        write_byte_with_retry(file, KEEPALIVE_BYTE)
    }

    fn disarm(&mut self) -> io::Result<()> {
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        write_byte_with_retry(file, MAGIC_CLOSE_BYTE)?;
        self.file = None;
        Ok(())
    }

    fn driver_timeout(&self) -> Option<Duration> {
        self.driver_timeout
    }
}

impl Drop for LinuxWatchdog {
    fn drop(&mut self) {
        if self.file.is_some() {
            debug!("[watchdog] Watchdog handle dropped while active.");
        }
    }
}

fn apply_watchdog_message(
    msg: WatchdogMessage,
    now: Instant,
    monitored: &mut MonitoredServiceMask,
    liveness: &mut ServiceLivenessMap,
) {
    match msg {
        WatchdogMessage::Heartbeat(service) => {
            liveness[service.index()] = Some(now);
        }
        WatchdogMessage::Activate(service) => {
            info!(
                "[watchdog] Enabling watchdog supervision for '{}'.",
                service
            );
            monitored[service.index()] = true;
            liveness[service.index()] = Some(now);
        }
        WatchdogMessage::Deactivate(service) => {
            info!(
                "[watchdog] Disabling watchdog supervision for '{}' (interface removed).",
                service
            );
            monitored[service.index()] = false;
            liveness[service.index()] = None;
        }
    }
}

fn drain_watchdog_messages(
    rx: &mut HeartbeatReceiver,
    monitored: &mut MonitoredServiceMask,
    liveness: &mut ServiceLivenessMap,
) {
    let now = Instant::now();
    while let Ok(msg) = rx.try_recv() {
        apply_watchdog_message(msg, now, monitored, liveness);
    }
}

fn active_expected_services(monitored: &MonitoredServiceMask) -> Vec<MonitoredService> {
    MonitoredService::ALL
        .into_iter()
        .filter(|svc| monitored[svc.index()])
        .collect()
}

fn evaluate_health(
    expected_services: &[MonitoredService],
    liveness: &ServiceLivenessMap,
    timeout: Duration,
) -> bool {
    let now = Instant::now();
    for &service in expected_services {
        match liveness[service.index()] {
            Some(last) if now.duration_since(last) <= timeout => {}
            Some(last) => {
                let elapsed = now.duration_since(last).as_secs();
                warn!(
                    "[watchdog] Health check failed: service '{}' heartbeat timed out ({}s elapsed > {}s limit)",
                    service,
                    elapsed,
                    timeout.as_secs()
                );
                log_health_diagnostics(expected_services, liveness, now);
                return false;
            }
            None => {
                warn!(
                    "[watchdog] Health check failed: service '{}' has never sent a heartbeat!",
                    service
                );
                log_health_diagnostics(expected_services, liveness, now);
                return false;
            }
        }
    }
    true
}

fn log_health_diagnostics(
    expected_services: &[MonitoredService],
    liveness: &ServiceLivenessMap,
    now: Instant,
) {
    for &svc in expected_services {
        if let Some(t) = liveness[svc.index()] {
            debug!(
                "[watchdog] Diagnostic status: service '{}' last seen {}s ago",
                svc,
                now.duration_since(t).as_secs()
            );
        } else {
            debug!("[watchdog] Diagnostic status: service '{}' never seen", svc);
        }
    }
}

fn resolve_keepalive_interval<W: WatchdogDevice>(watchdog: &W) -> Duration {
    let base_interval = Duration::from_secs(DEFAULT_WATCHDOG_INTERVAL_SECS);
    match watchdog.driver_timeout() {
        Some(hw) if hw / 2 < base_interval && hw / 2 > Duration::from_secs(0) => {
            let clamped = hw / 2;
            info!(
                "[watchdog] Clamping keepalive interval to {}s (half of {}s driver timeout)",
                clamped.as_secs(),
                hw.as_secs()
            );
            clamped
        }
        _ => base_interval,
    }
}

fn disarm_on_shutdown<W: WatchdogDevice>(watchdog: &mut W) {
    info!("[watchdog] Clean shutdown detected. Disarming watchdog...");
    if let Err(e) = watchdog.disarm() {
        warn!(
            "[watchdog] Warning: failed to disarm watchdog on shutdown: {}",
            e
        );
    }
}

fn pet_if_healthy<W: WatchdogDevice>(
    watchdog: &mut W,
    monitored: &MonitoredServiceMask,
    liveness: &ServiceLivenessMap,
    timeout: Duration,
) {
    let expected = active_expected_services(monitored);
    if !evaluate_health(&expected, liveness, timeout) {
        warn!("[watchdog] System health check failed! Skipping keepalive heartbeat.");
        return;
    }
    if let Err(e) = watchdog.keepalive() {
        error!("[watchdog] Failed to pet hardware watchdog: {}", e);
    } else {
        debug!("[watchdog] Petted hardware watchdog.");
    }
}

pub async fn start_watchdog_monitor<W>(
    mut watchdog: W,
    mut rx: HeartbeatReceiver,
    expected_services: Vec<MonitoredService>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    W: WatchdogDevice,
{
    let interval = resolve_keepalive_interval(&watchdog);
    let timeout = Duration::from_secs(DEFAULT_HEARTBEAT_TIMEOUT_SECS);
    let mut monitored: MonitoredServiceMask = [false; MONITORED_SERVICE_COUNT];
    let mut liveness: ServiceLivenessMap = [None; MONITORED_SERVICE_COUNT];

    let start_time = Instant::now();
    for service in expected_services {
        monitored[service.index()] = true;
        liveness[service.index()] = Some(start_time);
    }

    info!(
        "[watchdog] Starting async watchdog keepalive monitor (interval: {}s, timeout: {}s)...",
        interval.as_secs(),
        DEFAULT_HEARTBEAT_TIMEOUT_SECS
    );

    let mut ticker = tokio::time::interval(interval);
    let mut rx_open = true;

    loop {
        if *shutdown_rx.borrow_and_update() {
            disarm_on_shutdown(&mut watchdog);
            break;
        }

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow_and_update() {
                    disarm_on_shutdown(&mut watchdog);
                    break;
                }
            }
            msg = rx.recv(), if rx_open => {
                match msg {
                    Some(m) => {
                        apply_watchdog_message(m, Instant::now(), &mut monitored, &mut liveness);
                        drain_watchdog_messages(&mut rx, &mut monitored, &mut liveness);
                    }
                    None => rx_open = false,
                }
            }
            _ = ticker.tick() => {
                drain_watchdog_messages(&mut rx, &mut monitored, &mut liveness);
                pet_if_healthy(&mut watchdog, &monitored, &liveness, timeout);
            }
        }
    }
}

pub fn spawn_dummy_heartbeat_consumer(mut rx: HeartbeatReceiver) {
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
}

pub fn init_and_spawn_watchdog(
    enabled: bool,
    rx: HeartbeatReceiver,
    expected_services: Vec<MonitoredService>,
    shutdown_rx: watch::Receiver<bool>,
    watchdog_active_tx: WatchdogActiveSender,
) -> Option<JoinHandle<()>> {
    if !enabled {
        info!(
            "[watchdog] Hardware watchdog is disabled by configuration. Spawning dummy heartbeat consumer."
        );
        let _ = watchdog_active_tx.send(false);
        spawn_dummy_heartbeat_consumer(rx);
        return None;
    }

    match LinuxWatchdog::open(DEFAULT_WATCHDOG_PATH) {
        Ok(watchdog) => {
            let _ = watchdog_active_tx.send(true);
            Some(tokio::spawn(start_watchdog_monitor(
                watchdog,
                rx,
                expected_services,
                shutdown_rx,
            )))
        }
        Err(e) => {
            info!(
                "[watchdog] Hardware watchdog device {} unavailable ({}). Spawning dummy heartbeat consumer.",
                DEFAULT_WATCHDOG_PATH, e
            );
            let _ = watchdog_active_tx.send(false);
            spawn_dummy_heartbeat_consumer(rx);
            None
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;

    pub struct MockWatchdog {
        pub pings: Arc<Mutex<usize>>,
        pub disarmed: Arc<Mutex<bool>>,
    }

    impl Default for MockWatchdog {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MockWatchdog {
        pub fn new() -> Self {
            Self {
                pings: Arc::new(Mutex::new(0)),
                disarmed: Arc::new(Mutex::new(false)),
            }
        }
    }

    impl WatchdogDevice for MockWatchdog {
        fn keepalive(&mut self) -> io::Result<()> {
            if *self.disarmed.lock().unwrap() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "Watchdog disarmed",
                ));
            }
            *self.pings.lock().unwrap() += 1;
            Ok(())
        }

        fn disarm(&mut self) -> io::Result<()> {
            *self.disarmed.lock().unwrap() = true;
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_watchdog_monitor_pings_and_disarms_immediately_on_shutdown() {
        let mock = MockWatchdog::new();
        let pings = mock.pings.clone();
        let disarmed = mock.disarmed.clone();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (tx, rx) = mpsc::channel(HEARTBEAT_CHANNEL_CAPACITY);

        let monitor_handle = tokio::spawn(async move {
            start_watchdog_monitor(mock, rx, vec![MonitoredService::DnsForwarder], shutdown_rx)
                .await;
        });

        // Send a heartbeat
        let _ = tx
            .send(WatchdogMessage::Heartbeat(MonitoredService::DnsForwarder))
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(*pings.lock().unwrap() >= 1);

        // Trigger clean shutdown and verify watchdog disarms promptly (well under 5s tick)
        let shutdown_start = Instant::now();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), monitor_handle)
            .await
            .expect("watchdog monitor must exit promptly on shutdown")
            .expect("watchdog monitor task panicked");

        assert!(shutdown_start.elapsed() < Duration::from_secs(1));
        assert!(*disarmed.lock().unwrap());
    }

    #[tokio::test]
    async fn test_watchdog_monitor_skips_when_heartbeat_stale() {
        let mock = MockWatchdog::new();
        let pings = mock.pings.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_tx, rx) = mpsc::channel(HEARTBEAT_CHANNEL_CAPACITY);

        let monitor_handle = tokio::spawn(async move {
            let mut liveness: ServiceLivenessMap = [None; MONITORED_SERVICE_COUNT];
            // Stale timestamp (35s ago)
            liveness[MonitoredService::DhcpClient.index()] =
                Some(Instant::now() - Duration::from_secs(35));
            let timeout = Duration::from_secs(30);

            assert!(!evaluate_health(
                &[MonitoredService::DhcpClient],
                &liveness,
                timeout
            ));

            start_watchdog_monitor(mock, rx, vec![MonitoredService::DhcpClient], shutdown_rx).await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = shutdown_tx.send(true);
        let _ = monitor_handle.await;
        assert!(*pings.lock().unwrap() >= 1); // Startup initialized to now, so 1 initial ping
    }

    #[tokio::test]
    async fn test_dummy_heartbeat_consumer_drains() {
        let (tx, rx) = mpsc::channel(2);
        spawn_dummy_heartbeat_consumer(rx);

        assert!(
            tx.send(WatchdogMessage::Heartbeat(MonitoredService::DnsForwarder))
                .await
                .is_ok()
        );
        assert!(
            tx.send(WatchdogMessage::Activate(MonitoredService::DhcpClient))
                .await
                .is_ok()
        );
        assert!(
            tx.send(WatchdogMessage::Deactivate(MonitoredService::LanManager))
                .await
                .is_ok()
        );
    }

    #[test]
    fn test_write_byte_with_retry_handles_transient_wouldblock_and_interrupted() {
        struct FlakyWriter {
            failures_remaining: usize,
            written: Vec<u8>,
        }

        impl Write for FlakyWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.failures_remaining == 2 {
                    self.failures_remaining -= 1;
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "EAGAIN"));
                }
                if self.failures_remaining == 1 {
                    self.failures_remaining -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
                }
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut writer = FlakyWriter {
            failures_remaining: 2,
            written: Vec::new(),
        };
        write_byte_with_retry(&mut writer, MAGIC_CLOSE_BYTE).expect("retry should succeed");
        assert_eq!(writer.written, vec![MAGIC_CLOSE_BYTE]);
    }

    #[tokio::test]
    async fn test_drain_watchdog_messages_activates_and_deactivates_dynamic_services() {
        let (tx, mut rx) = mpsc::channel(HEARTBEAT_CHANNEL_CAPACITY);
        let mut monitored: MonitoredServiceMask = [false; MONITORED_SERVICE_COUNT];
        let mut liveness: ServiceLivenessMap = [None; MONITORED_SERVICE_COUNT];
        monitored[MonitoredService::DnsForwarder.index()] = true;
        liveness[MonitoredService::DnsForwarder.index()] = Some(Instant::now());

        // Without NIC activation, DhcpClient is not required.
        let expected = active_expected_services(&monitored);
        assert_eq!(expected, vec![MonitoredService::DnsForwarder]);
        assert!(evaluate_health(
            &expected,
            &liveness,
            Duration::from_secs(30)
        ));

        // Activate DhcpClient when WAN NIC appears.
        register_monitored_service(Some(&tx), MonitoredService::DhcpClient).await;
        drain_watchdog_messages(&mut rx, &mut monitored, &mut liveness);
        let expected = active_expected_services(&monitored);
        assert!(expected.contains(&MonitoredService::DhcpClient));
        assert!(liveness[MonitoredService::DhcpClient.index()].is_some());

        // Deactivate DhcpClient when WAN NIC disappears.
        unregister_monitored_service(Some(&tx), MonitoredService::DhcpClient).await;
        drain_watchdog_messages(&mut rx, &mut monitored, &mut liveness);
        let expected = active_expected_services(&monitored);
        assert!(!expected.contains(&MonitoredService::DhcpClient));
        assert!(liveness[MonitoredService::DhcpClient.index()].is_none());
    }

    #[test]
    fn test_monitored_service_indices_and_all() {
        assert_eq!(MonitoredService::ALL.len(), MONITORED_SERVICE_COUNT);
        for (i, svc) in MonitoredService::ALL.iter().enumerate() {
            assert_eq!(svc.index(), i);
        }
    }

    #[test]
    fn test_monitored_service_display_and_as_str() {
        assert_eq!(MonitoredService::DnsForwarder.as_str(), "dns-forwarder");
        assert_eq!(
            MonitoredService::InterfaceMonitor.as_str(),
            "interface-monitor"
        );
        assert_eq!(MonitoredService::DhcpClient.as_str(), "dhcp-client");
        assert_eq!(MonitoredService::LanManager.as_str(), "lan-manager");
        assert_eq!(MonitoredService::DhcpServer.as_str(), "dhcp-server");

        assert_eq!(
            format!("{}", MonitoredService::DnsForwarder),
            "dns-forwarder"
        );
        assert_eq!(
            format!("{}", MonitoredService::InterfaceMonitor),
            "interface-monitor"
        );
        assert_eq!(format!("{}", MonitoredService::DhcpClient), "dhcp-client");
        assert_eq!(format!("{}", MonitoredService::LanManager), "lan-manager");
        assert_eq!(format!("{}", MonitoredService::DhcpServer), "dhcp-server");
    }

    #[test]
    fn test_send_service_heartbeat_none_and_closed() {
        // None sender should not panic
        send_service_heartbeat(None, MonitoredService::DnsForwarder);

        // Sender with dropped receiver should not panic
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        send_service_heartbeat(Some(&tx), MonitoredService::DnsForwarder);
    }

    #[test]
    fn test_evaluate_health_unseen_service_fails() {
        let liveness: ServiceLivenessMap = [None; MONITORED_SERVICE_COUNT];
        let timeout = Duration::from_secs(30);

        // A service with None liveness fails health evaluation
        assert!(!evaluate_health(
            &[MonitoredService::DnsForwarder],
            &liveness,
            timeout
        ));
    }

    #[test]
    fn test_evaluate_health_partial_failure_one_stale_service() {
        let mut liveness: ServiceLivenessMap = [None; MONITORED_SERVICE_COUNT];
        let now = Instant::now();
        let timeout = Duration::from_secs(30);

        // DNS forwarder, Interface monitor, and LAN manager are active
        liveness[MonitoredService::DnsForwarder.index()] = Some(now);
        liveness[MonitoredService::InterfaceMonitor.index()] = Some(now);
        liveness[MonitoredService::LanManager.index()] = Some(now);

        // DHCP client has timed out (45s elapsed > 30s timeout)
        liveness[MonitoredService::DhcpClient.index()] = Some(now - Duration::from_secs(45));

        let expected = vec![
            MonitoredService::DnsForwarder,
            MonitoredService::InterfaceMonitor,
            MonitoredService::DhcpClient,
            MonitoredService::LanManager,
        ];

        assert!(!evaluate_health(&expected, &liveness, timeout));
    }

    #[tokio::test]
    async fn test_watchdog_drains_heartbeat_burst_immediately_without_blocking() {
        let mock = MockWatchdog::new();
        let (tx, rx) = mpsc::channel(HEARTBEAT_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let monitor_handle = tokio::spawn(start_watchdog_monitor(
            mock,
            rx,
            vec![MonitoredService::InterfaceMonitor],
            shutdown_rx,
        ));

        // Send >3x channel capacity immediately (well before the 5s ticker interval):
        // monitor must drain continuously so async registrations never stall.
        tokio::time::timeout(Duration::from_millis(500), async {
            for _ in 0..(HEARTBEAT_CHANNEL_CAPACITY * 3) {
                tx.send(WatchdogMessage::Heartbeat(
                    MonitoredService::InterfaceMonitor,
                ))
                .await
                .unwrap();
            }
            register_monitored_service(Some(&tx), MonitoredService::DhcpClient).await;
        })
        .await
        .expect("watchdog monitor must drain messages continuously without stalling");

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), monitor_handle)
            .await
            .expect("watchdog monitor must shut down cleanly")
            .unwrap();
    }
}
