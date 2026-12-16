use super::system::PowerOps;
use futures_util::StreamExt;
use log::{debug, error, info, warn};
use nix::sys::reboot::RebootMode;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::{Duration, sleep};

const MAX_INPUT_EVENT_DEVICES: usize = 32;
const ACPI_DEVICE_SCAN_INTERVAL: Duration = Duration::from_secs(2);

pub type ShutdownSourceSender = watch::Sender<Option<&'static str>>;
pub type ShutdownSourceReceiver = watch::Receiver<Option<&'static str>>;

pub fn is_power_event(event_type: evdev::EventType, code: u16, value: i32) -> bool {
    event_type == evdev::EventType::KEY
        && (code == evdev::KeyCode::KEY_POWER.code()
            || code == evdev::KeyCode::KEY_POWER2.code()
            || code == evdev::KeyCode::KEY_SLEEP.code())
        && value == 1
}

fn supports_power_keys(device: &evdev::Device) -> bool {
    device.supported_keys().is_some_and(|keys| {
        keys.contains(evdev::KeyCode::KEY_POWER)
            || keys.contains(evdev::KeyCode::KEY_POWER2)
            || keys.contains(evdev::KeyCode::KEY_SLEEP)
    })
}

pub async fn start_power_button_monitor(
    shutdown_flag: Arc<AtomicBool>,
    shutdown_source_tx: ShutdownSourceSender,
) {
    debug!("[init] Starting ACPI power button monitor loop...");
    let opened_devices = Arc::new(Mutex::new(HashSet::new()));
    let mut shutdown_rx = shutdown_source_tx.subscribe();

    loop {
        if shutdown_flag.load(Ordering::Relaxed) || shutdown_rx.borrow().is_some() {
            break;
        }

        for i in 0..MAX_INPUT_EVENT_DEVICES {
            let path = format!("/dev/input/event{}", i);
            let already_open = opened_devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&path);
            if !already_open
                && let Ok(device) = evdev::Device::open(&path)
                && supports_power_keys(&device)
            {
                info!(
                    "[init] Monitoring power button input device: {} ({})",
                    path,
                    device.name().unwrap_or("Unknown")
                );
                opened_devices
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(path.clone());
                tokio::spawn(monitor_single_power_device(
                    path,
                    device,
                    Arc::clone(&opened_devices),
                    shutdown_flag.clone(),
                    shutdown_source_tx.clone(),
                ));
            }
        }

        tokio::select! {
            _ = sleep(ACPI_DEVICE_SCAN_INTERVAL) => {}
            _ = shutdown_rx.changed() => {}
        }
    }
}

pub fn execute_clean_poweroff<S: PowerOps>(sys: &S, source: &'static str) {
    info!("[{}] Syncing filesystems to persistent storage...", source);
    crate::logging::flush();
    sys.sync();

    info!("[{}] Executing system poweroff...", source);
    crate::logging::flush();
    if let Err(e) = sys.reboot(RebootMode::RB_POWER_OFF) {
        warn!(
            "[{}] Poweroff failed: {}. Falling back to default reboot.",
            source, e
        );
        let _ = sys.reboot(RebootMode::RB_AUTOBOOT);
    }
}

async fn monitor_single_power_device(
    path: String,
    device: evdev::Device,
    opened_devices: Arc<Mutex<HashSet<String>>>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_source_tx: ShutdownSourceSender,
) {
    let Ok(mut stream) = device.into_event_stream() else {
        opened_devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&path);
        return;
    };
    while let Some(Ok(event)) = stream.next().await {
        if is_power_event(event.event_type(), event.code(), event.value()) {
            info!(
                "[acpi] Power button pressed (event code: {}). Triggering system shutdown...",
                event.code()
            );
            shutdown_flag.store(true, Ordering::SeqCst);
            let _ = shutdown_source_tx.send(Some("acpi"));
            break;
        }
    }
    opened_devices
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&path);
}

pub async fn start_signal_monitor(
    shutdown_flag: Arc<AtomicBool>,
    shutdown_source_tx: ShutdownSourceSender,
) {
    debug!("[init] Starting system signal monitor...");

    let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
        error!("[init] Failed to bind SIGINT");
        return;
    };
    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        error!("[init] Failed to bind SIGTERM");
        return;
    };
    let Ok(mut sigpwr) = signal(SignalKind::from_raw(libc::SIGPWR)) else {
        error!("[init] Failed to bind SIGPWR");
        return;
    };

    let received_signal = tokio::select! {
        _ = sigint.recv() => "SIGINT (Interrupt)",
        _ = sigterm.recv() => "SIGTERM (Termination)",
        _ = sigpwr.recv() => "SIGPWR (Power Down)",
    };

    info!("[init] Received system signal: {}", received_signal);
    info!("[init] Performing clean shutdown...");

    shutdown_flag.store(true, Ordering::SeqCst);
    let _ = shutdown_source_tx.send(Some("init"));
}

pub async fn wait_for_shutdown_source(rx: &mut ShutdownSourceReceiver) -> &'static str {
    loop {
        if let Some(source) = *rx.borrow_and_update() {
            return source;
        }
        if rx.changed().await.is_err() {
            return "init";
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_power_event_recognized() {
        // Key down (value == 1) for power keys must be recognized
        assert!(is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_POWER.code(),
            1
        ));
        assert!(is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_POWER2.code(),
            1
        ));
        assert!(is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_SLEEP.code(),
            1
        ));

        // Key up (value == 0) or repeat (value == 2) must not trigger shutdown
        assert!(!is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_POWER.code(),
            0
        ));
        assert!(!is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_POWER.code(),
            2
        ));

        // Non-power keys must not trigger shutdown
        assert!(!is_power_event(
            evdev::EventType::KEY,
            evdev::KeyCode::KEY_A.code(),
            1
        ));

        // Non-key event types must not trigger shutdown
        assert!(!is_power_event(
            evdev::EventType::RELATIVE,
            evdev::KeyCode::KEY_POWER.code(),
            1
        ));
    }

    #[test]
    fn test_execute_clean_poweroff_syncs_and_reboots() {
        let sys = crate::init::system::mock::MockSystem::new();
        execute_clean_poweroff(&sys, "test");

        assert_eq!(*sys.sync_calls.lock().unwrap(), 1);
        assert_eq!(
            *sys.reboot_call.lock().unwrap(),
            Some(RebootMode::RB_POWER_OFF)
        );
    }

    #[test]
    fn test_execute_clean_poweroff_fallback_on_error() {
        use std::sync::Mutex;

        struct FallbackMockSystem {
            reboot_calls: Mutex<Vec<RebootMode>>,
        }

        impl PowerOps for FallbackMockSystem {
            fn reboot(&self, mode: RebootMode) -> Result<(), nix::Error> {
                self.reboot_calls.lock().unwrap().push(mode);
                if mode == RebootMode::RB_POWER_OFF {
                    Err(nix::Error::EPERM)
                } else {
                    Ok(())
                }
            }

            fn sync(&self) {}
        }

        let mock = FallbackMockSystem {
            reboot_calls: Mutex::new(Vec::new()),
        };
        execute_clean_poweroff(&mock, "test-fallback");

        let calls = mock.reboot_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], RebootMode::RB_POWER_OFF);
        assert_eq!(calls[1], RebootMode::RB_AUTOBOOT);
    }

    #[tokio::test]
    async fn test_wait_for_shutdown_source_returns_triggered_source() {
        let (tx, mut rx) = watch::channel(None);
        let waiter = tokio::spawn(async move { wait_for_shutdown_source(&mut rx).await });
        let _ = tx.send(Some("acpi"));
        let source = waiter.await.expect("waiter should complete");
        assert_eq!(source, "acpi");
    }
}
