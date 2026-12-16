pub mod firewall;
pub mod kmod;
pub mod kmsg;
pub mod power;
pub mod reaper;
pub mod storage;
pub mod system;
pub mod watchdog;

use crate::config::RouterConfig;
use crate::interface;
use crate::network;
use crate::services::ipc::DnsStatsInfo;
use crate::services::observability::{
    DhcpLeasesSender, ObservabilityReceivers, SntpStatus, SntpStatusSender, WatchdogActiveReceiver,
    WatchdogActiveSender,
};
use crate::services::utils::ROUTER_HOSTNAME;
use crate::services::{self, CHROOT_JAIL_PATH, Service};
use log::{error, info, warn};
use nix::unistd::Pid;
use std::fs::{self, OpenOptions, metadata, set_permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, IntoRawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use storage::{
    ensure_log_partition_in_mbr, mount_boot_partition, setup_log_partition, wait_for_boot_partition,
};
use system::{
    ProcessOps, RealSystem, mount_virtual_filesystems, register_panic_handler, setup_resolv_conf,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use watchdog::{
    HEARTBEAT_CHANNEL_CAPACITY, HeartbeatReceiver, HeartbeatSender, MonitoredService,
    init_and_spawn_watchdog,
};

const SERVICE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const WATCHDOG_DISARM_TIMEOUT: Duration = Duration::from_secs(2);
const LOCAL_HOSTS_CHANNEL_CAPACITY: usize = 512;

pub async fn run_as_init(sys: Arc<RealSystem>) {
    let config = early_boot(sys.clone());

    let (heartbeat_tx, heartbeat_rx) = tokio::sync::mpsc::channel(HEARTBEAT_CHANNEL_CAPACITY);
    let (watchdog_active_tx, watchdog_active_rx) = watch::channel(false);
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (shutdown_source_tx, mut shutdown_source_rx) = watch::channel::<Option<&'static str>>(None);
    let watchdog_handle = start_system_services(
        sys.clone(),
        shutdown_flag.clone(),
        shutdown_rx.clone(),
        shutdown_source_tx,
        config.watchdog,
        heartbeat_rx,
        watchdog_active_tx,
    );

    let (mut dns_forwarder, iface_monitor_handle) = configure_networking_and_services(
        sys.clone(),
        config,
        heartbeat_tx,
        watchdog_active_rx,
        shutdown_rx,
    )
    .await;

    let shutdown_source = power::wait_for_shutdown_source(&mut shutdown_source_rx).await;
    shutdown_flag.store(true, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);

    info!("[init] Stopping services...");
    match tokio::time::timeout(SERVICE_SHUTDOWN_TIMEOUT, iface_monitor_handle).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!(
            "[init] Interface monitor task failed during shutdown: {}",
            e
        ),
        Err(_) => warn!("[init] Timed out waiting for interface services to stop"),
    }
    match tokio::time::timeout(SERVICE_SHUTDOWN_TIMEOUT, dns_forwarder.stop()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("[init] Failed to stop DNS forwarder: {}", e),
        Err(_) => warn!("[init] Timed out waiting for DNS forwarder to stop"),
    }

    if let Some(handle) = watchdog_handle {
        match tokio::time::timeout(WATCHDOG_DISARM_TIMEOUT, handle).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!("[init] Watchdog monitor task failed during shutdown: {}", e),
            Err(_) => warn!("[init] Timed out waiting for watchdog disarm on shutdown"),
        }
    }

    power::execute_clean_poweroff(sys.as_ref(), shutdown_source);
}

fn early_boot(sys: Arc<RealSystem>) -> RouterConfig {
    setup_console_io(sys.as_ref());
    crate::logging::init_early_logging();

    info!("====================================================");
    info!("Starting trimrouter (PID 1 Init Daemon)");
    info!("====================================================");

    register_panic_handler(sys.clone());
    kmod::start_uevent_listener();

    mount_storage_and_modules(sys.as_ref());
    load_and_apply_config(sys.as_ref())
}

fn setup_console_io(sys: &RealSystem) {
    if sys.getpid() == Pid::from_raw(1)
        && let Ok(console) = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/console")
    {
        let fd = console.as_raw_fd();
        for target_fd in [0, 1, 2] {
            if fd != target_fd {
                // SAFETY: `fd` is a valid open file descriptor for `/dev/console`.
                let _ = unsafe { libc::dup2(fd, target_fd) };
            }
        }
        // If `/dev/console` itself landed on stdin/stdout/stderr, leak ownership so
        // dropping `console` does not close the stdio descriptor we just configured.
        if fd <= 2 {
            let _ = console.into_raw_fd();
        }
    }
}

fn setup_chroot_jail() {
    if let Err(e) = fs::create_dir_all(CHROOT_JAIL_PATH) {
        warn!(
            "[init] Warning: Failed to create chroot jail directory: {}",
            e
        );
        return;
    }
    if let Ok(meta) = metadata(CHROOT_JAIL_PATH) {
        let mut perms = meta.permissions();
        perms.set_mode(0o555); // rx-rx-rx
        if let Err(e) = set_permissions(CHROOT_JAIL_PATH, perms) {
            warn!(
                "[init] Warning: Failed to set chroot jail permissions: {}",
                e
            );
        }
    }
}

fn mount_storage_and_modules(sys: &RealSystem) {
    if sys.getpid() != Pid::from_raw(1) {
        info!(
            "[init] Running in standard user environment (PID {}). Skipping VFS mounts.",
            sys.getpid()
        );
        setup_chroot_jail();
        return;
    }

    if let Err(e) = mount_virtual_filesystems(sys) {
        panic!("FATAL: Failed to mount virtual filesystems: {}", e);
    }
    if let Err(e) = setup_resolv_conf(sys) {
        panic!("FATAL: Failed to setup /etc/resolv.conf: {}", e);
    }
    kmod::trigger_uevents();
    kmod::load_required_modules();

    let (boot_dev, parent_disk) = match wait_for_boot_partition() {
        Ok(res) => res,
        Err(e) => panic!("FATAL: Failed to find boot partition: {}", e),
    };

    if let Err(e) = ensure_log_partition_in_mbr(&boot_dev, &parent_disk) {
        warn!("[init] Warning: failed to ensure partition 2: {}", e);
    }

    if let Err(e) = mount_boot_partition(sys, &boot_dev) {
        panic!("FATAL: Failed to mount boot partition: {}", e);
    }

    // Make full module tree available via EROFS mount
    kmod::activate_boot_modules();

    if let Err(e) = setup_log_partition(sys, &boot_dev, &parent_disk) {
        warn!("[init] Warning: Failed to setup log partition: {}", e);
    }

    setup_chroot_jail();
}

fn load_and_apply_config(sys: &RealSystem) -> RouterConfig {
    let config = match RouterConfig::parse(sys) {
        Ok(c) => c,
        Err(e) => {
            panic!("FATAL: Failed to parse configuration: {}", e);
        }
    };
    crate::logging::init_logging(config.logging.max_log_size_mb, config.logging.level);
    let version = match option_env!("VERGEN_GIT_DESCRIBE") {
        Some(desc)
            if desc.starts_with('v') || desc.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
        {
            desc.strip_prefix('v').unwrap_or(desc)
        }
        _ => env!("CARGO_PKG_VERSION"),
    };
    info!(
        "[init] trimrouter v{} (git: {}, built: {})",
        version,
        env!("VERGEN_GIT_SHA"),
        env!("VERGEN_BUILD_TIMESTAMP")
    );
    info!("[init] Configuration loaded: {:?}", config);

    config
}

fn start_system_services(
    sys: Arc<RealSystem>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_rx: watch::Receiver<bool>,
    shutdown_source_tx: power::ShutdownSourceSender,
    watchdog_enabled: bool,
    heartbeat_rx: HeartbeatReceiver,
    watchdog_active_tx: WatchdogActiveSender,
) -> Option<JoinHandle<()>> {
    // Spawn orphan process reaper
    let reaper_sys = sys;
    let reaper_shutdown = shutdown_flag.clone();
    tokio::spawn(async move {
        reaper::start_orphan_reaper(reaper_sys, reaper_shutdown).await;
    });

    // Spawn ACPI Power Button Monitor
    let power_shutdown = shutdown_flag.clone();
    let power_source_tx = shutdown_source_tx.clone();
    tokio::spawn(async move {
        power::start_power_button_monitor(power_shutdown, power_source_tx).await;
    });

    // Spawn hardware watchdog supervisor (core services always required; NIC-bound
    // services are dynamically activated/deactivated by `interface::monitor_interfaces`)
    let expected_services = MonitoredService::CORE.to_vec();
    let watchdog_handle = init_and_spawn_watchdog(
        watchdog_enabled,
        heartbeat_rx,
        expected_services,
        shutdown_rx,
        watchdog_active_tx,
    );

    // Spawn system signal monitor
    let sig_shutdown = shutdown_flag.clone();
    tokio::spawn(async move {
        power::start_signal_monitor(sig_shutdown, shutdown_source_tx).await;
    });

    // Spawn kernel message stream reader
    kmsg::start_kmsg_logger(shutdown_flag);

    watchdog_handle
}

fn seed_initial_local_hosts(
    config: &RouterConfig,
    local_hosts_tx: &tokio::sync::mpsc::Sender<services::LocalHostEvent>,
) {
    if let Ok(lan_net) = config.lan_ip.parse::<ipnet::Ipv4Net>() {
        let _ = local_hosts_tx.try_send(services::LocalHostEvent::Register {
            name: ROUTER_HOSTNAME.to_string(),
            ip: lan_net.addr(),
        });
    }
    for lease in &config.static_leases {
        if let Some(ref name) = lease.hostname {
            let _ = local_hosts_tx.try_send(services::LocalHostEvent::Register {
                name: name.clone(),
                ip: lease.ip,
            });
        }
    }
}

async fn configure_networking_and_services(
    sys: Arc<RealSystem>,
    config: RouterConfig,
    heartbeat_tx: HeartbeatSender,
    watchdog_active_rx: WatchdogActiveReceiver,
    shutdown_rx: watch::Receiver<bool>,
) -> (services::DnsForwarder, tokio::task::JoinHandle<()>) {
    setup_loopback_and_firewall(sys.as_ref(), &config).await;

    let (lease_tx, lease_rx) = tokio::sync::watch::channel(services::WanLease::default());
    let (dhcp_leases_tx, dhcp_leases_rx) = tokio::sync::watch::channel(Vec::new());
    let (dns_stats_tx, dns_stats_rx) = tokio::sync::watch::channel(DnsStatsInfo::default());
    let (sntp_status_tx, sntp_status_rx) = tokio::sync::watch::channel(SntpStatus::default());
    let observability_receivers = ObservabilityReceivers::new(
        lease_rx.clone(),
        dhcp_leases_rx,
        dns_stats_rx,
        sntp_status_rx,
        watchdog_active_rx,
    );
    let (local_hosts_tx, local_hosts_rx) =
        tokio::sync::mpsc::channel::<services::LocalHostEvent>(LOCAL_HOSTS_CHANNEL_CAPACITY);
    seed_initial_local_hosts(&config, &local_hosts_tx);

    let mut dns_forwarder = services::DnsForwarder::new(
        lease_rx.clone(),
        config.dns_servers.clone(),
        Some(heartbeat_tx.clone()),
        Some(local_hosts_rx),
        dns_stats_tx,
    );
    if let Err(e) = dns_forwarder.start().await {
        error!("[init] Failed to start DNS forwarder: {}", e);
    }

    let managed_ifaces = build_managed_interfaces(
        &config,
        lease_tx,
        lease_rx,
        heartbeat_tx.clone(),
        local_hosts_tx,
        observability_receivers,
        dhcp_leases_tx,
        sntp_status_tx,
    );
    let iface_monitor_handle = tokio::spawn(interface::monitor_interfaces(
        managed_ifaces,
        Some(heartbeat_tx),
        shutdown_rx,
    ));

    info!("[init] System startup completed successfully. Entering main event loop.");
    (dns_forwarder, iface_monitor_handle)
}

async fn setup_loopback_and_firewall(sys: &RealSystem, config: &RouterConfig) {
    if sys.getpid() == Pid::from_raw(1) {
        if let Err(e) = network::configure_network_init().await {
            panic!("FATAL: Failed to initialize network: {}", e);
        }

        if let Err(e) = firewall::configure_firewall(
            network::WAN_INTERFACE,
            network::LAN_INTERFACE,
            &config.port_forwards,
        ) {
            panic!("FATAL: Failed to configure firewall: {}", e);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_managed_interfaces(
    config: &RouterConfig,
    lease_tx: services::WanLeaseSender,
    lease_rx: services::WanLeaseReceiver,
    heartbeat_tx: HeartbeatSender,
    local_hosts_tx: services::LocalHostSender,
    observability_receivers: ObservabilityReceivers,
    dhcp_leases_tx: DhcpLeasesSender,
    sntp_status_tx: SntpStatusSender,
) -> Vec<interface::ManagedInterface> {
    let wan_services = vec![
        interface::RouterService::DhcpClient(services::DhcpClient::with_heartbeat(
            network::WAN_INTERFACE.to_string(),
            lease_tx,
            heartbeat_tx.clone(),
        )),
        interface::RouterService::SntpClient(services::SntpClient::new(
            lease_rx.clone(),
            sntp_status_tx,
        )),
    ];
    let wan_iface = interface::ManagedInterface::new(
        network::WAN_INTERFACE.to_string(),
        config.wan_mac,
        wan_services,
    );

    let lan_services = vec![interface::RouterService::LanManager(
        services::LanManager::new(
            network::LAN_INTERFACE.to_string(),
            network::WAN_INTERFACE.to_string(),
            config.lan_ip.clone(),
            config.backup_lan_ip.clone(),
            observability_receivers,
            Some(heartbeat_tx),
            Some(local_hosts_tx),
            dhcp_leases_tx,
            config.static_leases.clone(),
            config.port_forwards.clone(),
        ),
    )];
    let lan_iface = interface::ManagedInterface::new(
        network::LAN_INTERFACE.to_string(),
        config.lan_mac,
        lan_services,
    );

    vec![wan_iface, lan_iface]
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::util::MacAddr;

    #[test]
    fn test_build_managed_interfaces_structure() {
        let (lease_tx, lease_rx) = tokio::sync::watch::channel(services::WanLease::default());
        let (hb_tx, _hb_rx) = tokio::sync::mpsc::channel(1);
        let (lh_tx, _lh_rx) = tokio::sync::mpsc::channel(1);
        let receivers = ObservabilityReceivers::from_wan_lease(lease_rx.clone());

        let config = RouterConfig {
            lan_ip: "192.168.1.1/24".to_string(),
            backup_lan_ip: "10.0.0.1/24".to_string(),
            wan_mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
            lan_mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x66),
            logging: Default::default(),
            watchdog: true,
            dns_servers: Vec::new(),
            static_leases: Vec::new(),
            port_forwards: Vec::new(),
        };

        let ifaces = build_managed_interfaces(
            &config,
            lease_tx,
            lease_rx,
            hb_tx,
            lh_tx,
            receivers,
            services::observability::null_dhcp_leases_sender(),
            services::observability::null_sntp_status_sender(),
        );
        assert_eq!(ifaces.len(), 2);

        // WAN interface assertions
        assert_eq!(ifaces[0].name, "wan");
        assert_eq!(ifaces[0].mac, config.wan_mac);
        assert_eq!(ifaces[0].active_services.len(), 2);

        // LAN interface assertions
        assert_eq!(ifaces[1].name, "lan");
        assert_eq!(ifaces[1].mac, config.lan_mac);
        assert_eq!(ifaces[1].active_services.len(), 1);
    }
}
