use std::fs;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use trimrouter::services::Service;
use trimrouter::services::observability::{ObservabilityReceivers, ObservabilityService};
use trimrouter::services::utils::WanLeaseReceiver;

const MAX_EXPECTED_OBS_WORKER_FDS: usize = 11;
// 2 inherited (IPC, HTTP listener) + 3 Tokio internal Unix signal-driver FDs
const MAX_EXPECTED_OBS_WORKER_SOCKETS: usize = 5;

fn verify_observability_worker_fd_hygiene(pid: u32) -> Result<(), String> {
    let fd_dir = format!("/proc/{}/fd", pid);
    let entries = fs::read_dir(&fd_dir)
        .map_err(|e| format!("Failed to inspect observability worker {}: {}", fd_dir, e))?;

    let mut total_fds = 0usize;
    let mut socket_fds = 0usize;
    let mut details = Vec::new();

    for entry in entries.flatten() {
        let Some(fd_num) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        total_fds += 1;
        let target = fs::read_link(entry.path())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<unreadable>".to_string());
        details.push(format!("{}->{}", fd_num, target));

        if fd_num >= 3 {
            let allowed = target.starts_with("socket:[")
                || target.starts_with("pipe:[")
                || target.starts_with("anon_inode:[");
            if !allowed {
                return Err(format!(
                    "Unexpected leaked non-socket/non-pipe FD in observability worker (PID {}): {} -> {}",
                    pid, fd_num, target
                ));
            }
            if target.starts_with("socket:[") {
                socket_fds += 1;
            }
        }
    }

    std::println!(
        "[test] Verified observability worker (PID {}) FDs (total={}, sockets={}): {}",
        pid,
        total_fds,
        socket_fds,
        details.join(", ")
    );

    if total_fds > MAX_EXPECTED_OBS_WORKER_FDS {
        return Err(format!(
            "FD leak in observability worker (PID {}): {} exceeds max {}",
            pid, total_fds, MAX_EXPECTED_OBS_WORKER_FDS
        ));
    }
    if socket_fds > MAX_EXPECTED_OBS_WORKER_SOCKETS {
        return Err(format!(
            "Unexpected extra sockets in observability worker (PID {}): {} exceeds max {}",
            pid, socket_fds, MAX_EXPECTED_OBS_WORKER_SOCKETS
        ));
    }

    Ok(())
}

async fn wait_for_worker_ready(svc: &ObservabilityService) -> Result<u32, String> {
    for _ in 0..40 {
        let pid = svc.get_worker_pid();
        if pid != 0 {
            return Ok(pid);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("Observability worker did not spawn within 2s".to_string())
}

async fn http_get_full(port: u16, path: &str, host: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("192.168.1.1", port))
        .await
        .map_err(|e| format!("Failed to connect to {}: {}", path, e))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed to write GET {} request: {}", path, e))?;

    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .await
        .map_err(|e| format!("Failed to read GET {} response: {}", path, e))?;
    Ok(raw)
}

pub async fn test_observability_subsystem(lease_rx: WanLeaseReceiver) -> Result<(), String> {
    std::println!("[test] Starting Observability Subsystem integration test...");

    if let Err(e) = trimrouter::network::configure_interface_ip("lan", "192.168.1.1/24").await {
        return Err(format!(
            "Failed to configure lan IP for observability test: {}",
            e
        ));
    }

    let test_port = 8088;
    let mut svc = ObservabilityService::new(
        "lan".to_string(),
        "192.168.1.1/24".to_string(),
        ObservabilityReceivers::from_wan_lease(lease_rx),
        test_port,
    );

    if let Err(e) = svc.start().await {
        return Err(format!("Failed to start ObservabilityService: {}", e));
    }

    let worker_pid = match wait_for_worker_ready(&svc).await {
        Ok(pid) => pid,
        Err(e) => {
            let _ = svc.stop().await;
            return Err(e);
        }
    };
    tokio::time::sleep(Duration::from_millis(200)).await;

    if let Err(e) = verify_observability_worker_fd_hygiene(worker_pid) {
        let _ = svc.stop().await;
        return Err(e);
    }

    // 1. Connect and test GET /
    let mut stream = TcpStream::connect(("192.168.1.1", test_port))
        .await
        .map_err(|e| format!("Failed to connect to observability server: {}", e))?;

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: router.lan\r\n\r\n")
        .await
        .map_err(|e| format!("Failed to write GET / request: {}", e))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| format!("Failed to read response line: {}", e))?;

    if !status_line.contains("200 OK") {
        let _ = svc.stop().await;
        return Err(format!("Expected 200 OK for GET /, got: {}", status_line));
    }

    // 1b. Connect and test GET /dashboard.js
    let js_resp = http_get_full(test_port, "/dashboard.js", "192.168.1.1:8088").await?;
    if !js_resp.starts_with("HTTP/1.1 200 OK") {
        let _ = svc.stop().await;
        return Err(format!(
            "Expected 200 OK for GET /dashboard.js, got: {}",
            js_resp.lines().next().unwrap_or("")
        ));
    }

    // 2. Connect and test GET /api/status (verifies parent-pushed snapshot payload)
    let api_resp = http_get_full(test_port, "/api/status", "router.lan").await?;
    if !api_resp.starts_with("HTTP/1.1 200 OK") || !api_resp.contains("\"192.168.1.1\"") {
        let _ = svc.stop().await;
        return Err(format!(
            "Expected 200 OK with LAN IP in /api/status, got: {}",
            api_resp
        ));
    }

    // 3. Connect and test GET /api/logs (verifies parent-pushed log ring buffer over IPC)
    let logs_resp = http_get_full(test_port, "/api/logs?lines=20", "router.lan").await?;
    if !logs_resp.starts_with("HTTP/1.1 200 OK") || !logs_resp.contains("total_lines_available") {
        let _ = svc.stop().await;
        return Err(format!(
            "Expected 200 OK with log payload in /api/logs, got: {}",
            logs_resp
        ));
    }

    // 4. Clean shutdown
    if let Err(e) = svc.stop().await {
        return Err(format!("Failed to stop ObservabilityService: {}", e));
    }

    std::println!("[test] Observability Subsystem verified successfully.");
    Ok(())
}
