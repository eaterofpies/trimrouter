use nix::unistd::Pid;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use trimrouter::config::{ForwardProtocol, PortForwardRule, RouterConfig};
use trimrouter::init::firewall as netfilter;
use trimrouter::init::kmod;
use trimrouter::init::storage::{
    ensure_log_partition_in_mbr, mount_boot_partition, setup_log_partition, wait_for_boot_partition,
};
use trimrouter::init::system::{
    PowerOps, ProcessOps, RealSystem, mount_virtual_filesystems, setup_resolv_conf,
};
use trimrouter::network;
use trimrouter::services::utils::WanLeaseReceiver;
use trimrouter::services::{Service, WanLease};

mod dhcp_client;
mod dns_forwarder;
mod firewall;
mod lan_manager;
mod logging;
mod observability;
mod sntp;
mod supervisor;

#[derive(Default)]
struct SuiteCounts {
    passed: usize,
    failed: usize,
}

impl SuiteCounts {
    fn record<T>(&mut self, name: &str, res: Result<T, String>) -> Option<T> {
        match res {
            Ok(val) => {
                std::println!("[test-control] TEST_PASSED {}", name);
                self.passed += 1;
                Some(val)
            }
            Err(e) => {
                std::println!("[test-control] TEST_FAILED {} {}", name, e);
                self.failed += 1;
                None
            }
        }
    }

    fn record_stop(&mut self, name: &str, res: Result<(), trimrouter::services::ServiceError>) {
        if let Err(e) = res {
            std::println!("[test-control] TEST_FAILED {} {}", name, e);
            self.failed += 1;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let is_modprobe = args.first().is_some_and(|arg0| arg0.contains("modprobe"))
        || args.get(1).is_some_and(|arg1| arg1 == "modprobe");
    let is_worker = args.get(1).is_some_and(|arg1| arg1 == "worker");

    if is_modprobe || is_worker {
        trimrouter::modes::run(args);
        std::process::exit(0);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime for integration test");
    rt.block_on(run_integration_suite());
}

fn redirect_pid1_console(sys: &RealSystem) {
    if sys.getpid() == Pid::from_raw(1)
        && let Ok(console) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/console")
    {
        let fd = console.as_raw_fd();
        // SAFETY: `fd` is a valid open `/dev/console` descriptor; duplicating onto stdio
        // in PID 1 before spawning tasks wires guest console output cleanly.
        unsafe {
            libc::dup2(fd, 0);
            libc::dup2(fd, 1);
            libc::dup2(fd, 2);
        }
    }
}

fn fatal(msg: impl std::fmt::Display) -> ! {
    std::eprintln!("[test] FATAL: {}", msg);
    std::process::exit(1);
}

fn bootstrap_guest_storage_and_config(sys: &RealSystem) -> RouterConfig {
    if let Err(e) = mount_virtual_filesystems(sys) {
        fatal(format!("Failed to mount VFS: {}", e));
    }
    if let Err(e) = setup_resolv_conf(sys) {
        fatal(format!("Failed to setup /etc/resolv.conf: {}", e));
    }
    kmod::start_uevent_listener();
    kmod::trigger_uevents();
    kmod::load_required_modules();
    let (boot_dev, parent_disk) =
        wait_for_boot_partition().unwrap_or_else(|e| fatal(format!("Boot partition: {}", e)));
    if let Err(e) = ensure_log_partition_in_mbr(&boot_dev, &parent_disk) {
        fatal(format!("Failed to ensure partition 2: {}", e));
    }
    if let Err(e) = mount_boot_partition(sys, &boot_dev) {
        fatal(format!("Failed to mount boot partition: {}", e));
    }
    kmod::activate_boot_modules();
    if let Err(e) = setup_log_partition(sys, &boot_dev, &parent_disk) {
        fatal(format!("Failed to setup log partition: {}", e));
    }
    let config = RouterConfig::parse(sys)
        .unwrap_or_else(|e| fatal(format!("Failed to parse configuration: {}", e)));
    trimrouter::logging::init_logging(config.logging.max_log_size_mb, config.logging.level);
    config
}

fn verify_boot_invariants(counts: &mut SuiteCounts) {
    std::println!("[test] Starting /etc/resolv.conf verification test...");
    let resolv_res = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("Failed to read /etc/resolv.conf: {}", e))
        .and_then(|c| {
            if c.contains("nameserver 127.0.0.1") {
                Ok(())
            } else {
                Err(format!("Invalid /etc/resolv.conf content: {}", c))
            }
        });
    counts.record("resolv_conf", resolv_res);

    std::println!("[test] Starting kernel IPv6 disabled verification test...");
    let ipv6_sys_exists = std::path::Path::new("/proc/sys/net/ipv6").exists();
    let ipv6_res = std::fs::read_to_string("/proc/cmdline")
        .map_err(|e| format!("Failed to read /proc/cmdline: {}", e))
        .and_then(|cmdline| {
            if cmdline.contains("ipv6.disable=1") && !ipv6_sys_exists {
                Ok(())
            } else {
                Err(format!(
                    "Expected ipv6.disable=1 and absent /proc/sys/net/ipv6 (exists={}, cmdline={})",
                    ipv6_sys_exists,
                    cmdline.trim()
                ))
            }
        });
    counts.record("ipv6_disabled", ipv6_res);
}

async fn discover_and_configure_network(config: &RouterConfig, counts: &mut SuiteCounts) {
    std::println!("[test] Starting Network Device Discovery test...");
    let mut wan_info = None;
    let mut lan_info = None;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if wan_info.is_none() {
            wan_info = trimrouter::interface::find_interface_by_mac(config.wan_mac).await;
        }
        if lan_info.is_none() {
            lan_info = trimrouter::interface::find_interface_by_mac(config.lan_mac).await;
        }
        if wan_info.is_some() && lan_info.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut devices_ready = false;
    if let (Some((wan_idx, wan_name)), Some((lan_idx, lan_name))) = (wan_info, lan_info) {
        let wan_rename = trimrouter::interface::rename_and_up_interface(
            "wan",
            config.wan_mac,
            wan_idx,
            &wan_name,
        )
        .await;
        let lan_rename = trimrouter::interface::rename_and_up_interface(
            "lan",
            config.lan_mac,
            lan_idx,
            &lan_name,
        )
        .await;
        if wan_rename.is_ok() && lan_rename.is_ok() {
            devices_ready = true;
        } else {
            std::eprintln!(
                "[test] Failed to rename network devices: wan={:?}, lan={:?}",
                wan_rename,
                lan_rename
            );
        }
    }

    if devices_ready {
        counts.record("network_discovery", Ok(()));
    } else {
        std::println!(
            "[test-control] TEST_FAILED network_discovery Network devices failed to appear or be renamed"
        );
        std::process::exit(1);
    }

    if let Err(e) = network::configure_network_init().await {
        fatal(format!("Failed to init loopback: {}", e));
    }
    let test_port_forwards = if config.port_forwards.is_empty() {
        vec![PortForwardRule {
            protocol: ForwardProtocol::Both,
            external_port: 28080,
            internal_ip: std::net::Ipv4Addr::new(192, 168, 1, 2),
            internal_port: 8080,
            description: Some("Integration test port forwarding rule".to_string()),
        }]
    } else {
        config.port_forwards.clone()
    };
    if let Err(e) = netfilter::configure_firewall(
        network::WAN_INTERFACE,
        network::LAN_INTERFACE,
        &test_port_forwards,
    ) {
        fatal(format!("Failed to configure firewall: {}", e));
    }
}

async fn run_core_service_tests(
    lease_tx: trimrouter::services::utils::WanLeaseSender,
    lease_rx: WanLeaseReceiver,
    counts: &mut SuiteCounts,
) {
    let mut dhcp_client = counts.record(
        "dhcp_client_binding",
        dhcp_client::test_dhcp_client_binding(lease_tx, lease_rx.clone()).await,
    );
    let mut lan_manager = counts.record(
        "lan_dhcp_handshake",
        lan_manager::test_lan_dhcp_handshake(lease_rx.clone()).await,
    );

    let mut dns_forwarder = None;
    if dhcp_client.is_some() {
        if let Some(forwarder) = counts.record(
            "dns_forwarding",
            dns_forwarder::test_dns_forwarding(lease_rx.clone()).await,
        ) {
            dns_forwarder = counts.record(
                "dns_supervisor_recovery",
                supervisor::test_dns_supervisor_recovery(forwarder).await,
            );
            counts.record(
                "seccomp_sandbox_enforcement",
                supervisor::test_seccomp_sandbox_enforcement(),
            );
        }
    } else {
        std::println!("[test] Skipping DNS/Supervisor/Seccomp tests (DHCP Client binding failed).");
    }

    let mut sntp_client = if dns_forwarder.is_some() {
        counts.record("sntp_sync", sntp::test_sntp_sync(lease_rx.clone()).await)
    } else {
        std::println!("[test] Skipping SNTP Client test (DNS Forwarding not available).");
        None
    };

    if dhcp_client.is_some() {
        counts.record("nat_routing", firewall::test_nat_routing().await);
        counts.record(
            "dnat_port_forwarding",
            firewall::test_dnat_port_forwarding().await,
        );
        counts.record(
            "firewall_wan_forward_drop",
            firewall::test_firewall_wan_forward_drop().await,
        );
        counts.record(
            "firewall_wan_drop",
            firewall::test_firewall_wan_drop().await,
        );
        counts.record(
            "conntrack_invalid_drop",
            firewall::test_conntrack_invalid_drop().await,
        );
        counts.record(
            "anti_spoofing_wan_drop",
            firewall::test_anti_spoofing_wan_drop().await,
        );
        counts.record(
            "dhcp_renewal",
            dhcp_client::test_dhcp_renewal(lease_rx.clone()).await,
        );
    } else {
        std::println!("[test] Skipping NAT/Firewall/Renewal tests (DHCP Client binding failed).");
    }

    if let Some(mut client) = dhcp_client.take() {
        counts.record_stop("stop_dhcp_client", client.stop().await);
    }
    counts.record(
        "kernel_route_teardown",
        dhcp_client::test_kernel_route_teardown().await,
    );

    if let Some(mut forwarder) = dns_forwarder.take() {
        counts.record_stop("stop_dns_forwarder", forwarder.stop().await);
    }
    if let Some(mut sntp) = sntp_client.take() {
        counts.record_stop("stop_sntp_client", sntp.stop().await);
    }
    if let Some(mut lan) = lan_manager.take() {
        counts.record_stop("stop_lan_manager", lan.stop().await);
    }
}

async fn run_post_service_tests(counts: &mut SuiteCounts) {
    let (_post_lease_tx, post_lease_rx) = tokio::sync::watch::channel(WanLease::default());
    counts.record(
        "lan_static_lease",
        lan_manager::test_lan_static_lease(post_lease_rx.clone()).await,
    );

    if let Some(index) = network::get_interface_index("wan").await
        && let Err(e) = network::flush_ipv4_addresses("wan", index).await
    {
        std::eprintln!(
            "[test] Warning: Failed to flush WAN IP addresses during cleanup: {}",
            e
        );
    }

    let (conflict_lease_tx, conflict_lease_rx) = tokio::sync::watch::channel(WanLease::default());
    counts.record(
        "lan_wan_conflict",
        lan_manager::test_lan_wan_conflict(conflict_lease_tx, conflict_lease_rx).await,
    );
    counts.record("logging_subsystem", logging::test_logging_subsystem().await);
    counts.record(
        "observability_subsystem",
        observability::test_observability_subsystem(post_lease_rx).await,
    );
}

async fn run_integration_suite() {
    let sys = Arc::new(RealSystem);
    redirect_pid1_console(sys.as_ref());

    std::println!("====================================================");
    std::println!("Starting trimrouter Integration Test Suite (PID 1)");
    std::println!("====================================================");

    let mut counts = SuiteCounts::default();

    if sys.getpid() == Pid::from_raw(1) {
        let config = bootstrap_guest_storage_and_config(sys.as_ref());
        verify_boot_invariants(&mut counts);
        discover_and_configure_network(&config, &mut counts).await;
    }

    if let Err(e) = network::configure_interface_ip("lan", "192.168.1.1/24").await {
        fatal(format!("Failed to pre-configure lan interface IP: {}", e));
    }
    if let Err(e) = network::ensure_interface_up("lan").await {
        fatal(format!("Failed to bring lan interface UP: {}", e));
    }

    std::println!("[test] Running integration tests...");
    let (lease_tx, lease_rx) = tokio::sync::watch::channel(WanLease::default());
    run_core_service_tests(lease_tx, lease_rx, &mut counts).await;
    run_post_service_tests(&mut counts).await;

    std::println!(
        "[test] Finished. Passed: {}, Failed: {}",
        counts.passed,
        counts.failed
    );
    if counts.failed > 0 {
        std::println!("[test-control] SUITE_FAILED");
    } else {
        std::println!("[test-control] SUITE_PASSED");
    }

    tokio::time::sleep(Duration::from_secs(1)).await;
    if sys.getpid() == Pid::from_raw(1) {
        std::println!("[test] Powering off guest VM...");
        if let Err(e) = sys.reboot(nix::sys::reboot::RebootMode::RB_POWER_OFF) {
            std::eprintln!("[test] Warning: Failed to power off guest VM: {}", e);
        }
    }
}
