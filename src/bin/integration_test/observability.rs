use std::fs;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use trimrouter::services::Service;
use trimrouter::services::observability::{
    ObservabilityReceivers, ObservabilityService, StatusResponse,
};
use trimrouter::services::utils::{
    CHROOT_JAIL_PATH, OBSERVABILITY_GID, OBSERVABILITY_UID, WanLeaseReceiver,
};

const MAX_EXPECTED_OBS_WORKER_FDS: usize = 11;
// 2 inherited (IPC, HTTP listener) + 3 Tokio internal Unix signal-driver FDs
const MAX_EXPECTED_OBS_WORKER_SOCKETS: usize = 5;

pub fn verify_worker_sandbox(pid: u32, expected_uid: u32, expected_gid: u32) -> Result<(), String> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid))
        .map_err(|e| format!("Failed to read /proc/{}/status: {}", pid, e))?;
    let expected_uid_line = format!(
        "Uid:\t{}\t{}\t{}\t{}",
        expected_uid, expected_uid, expected_uid, expected_uid
    );
    let expected_gid_line = format!(
        "Gid:\t{}\t{}\t{}\t{}",
        expected_gid, expected_gid, expected_gid, expected_gid
    );
    if !status.lines().any(|l| l == expected_uid_line) {
        return Err(format!(
            "Worker PID {} UID mismatch (expected '{}')",
            pid, expected_uid_line
        ));
    }
    if !status.lines().any(|l| l == expected_gid_line) {
        return Err(format!(
            "Worker PID {} GID mismatch (expected '{}')",
            pid, expected_gid_line
        ));
    }

    let root_link = fs::read_link(format!("/proc/{}/root", pid))
        .map_err(|e| format!("Failed to read /proc/{}/root: {}", pid, e))?;
    if root_link.to_string_lossy() != CHROOT_JAIL_PATH {
        return Err(format!(
            "Worker PID {} chroot mismatch: expected '{}', got '{}'",
            pid,
            CHROOT_JAIL_PATH,
            root_link.display()
        ));
    }

    std::println!(
        "[test] Verified worker PID {} sandbox (uid={}, gid={}, root={})",
        pid,
        expected_uid,
        expected_gid,
        root_link.display()
    );
    Ok(())
}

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

async fn verify_sse_log_stream(port: u16) -> Result<(), String> {
    let mut stream = TcpStream::connect(("192.168.1.1", port))
        .await
        .map_err(|e| format!("Failed to connect to /api/logs/stream: {}", e))?;
    let req = "GET /api/logs/stream HTTP/1.1\r\nHost: router.lan\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed to write SSE request: {}", e))?;

    let marker = format!("obs-sse-marker-{}", rand::random::<u64>());
    tokio::time::sleep(Duration::from_millis(100)).await;
    trimrouter::logging::log(log::Level::Info, "obs-sse", &marker);

    let mut received = String::new();
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                received.push_str(&String::from_utf8_lossy(&buf[..n]));
                if received.contains("text/event-stream") && received.contains(&marker) {
                    return Ok(());
                }
            }
            Ok(Err(e)) => return Err(format!("SSE read error: {}", e)),
            Err(_) => break,
        }
    }
    Err(format!(
        "SSE stream did not deliver expected marker '{}' (got {} bytes)",
        marker,
        received.len()
    ))
}

fn parse_status_json(api_resp: &str) -> Result<StatusResponse, String> {
    let Some((_, api_body)) = api_resp.split_once("\r\n\r\n") else {
        return Err(format!(
            "Malformed HTTP response from /api/status: {}",
            api_resp
        ));
    };
    serde_json::from_str(api_body)
        .map_err(|e| format!("Invalid JSON in /api/status: {} ({})", e, api_body))
}

async fn run_observability_checks(port: u16, worker_pid: u32) -> Result<(), String> {
    verify_worker_sandbox(worker_pid, OBSERVABILITY_UID, OBSERVABILITY_GID)?;
    verify_observability_worker_fd_hygiene(worker_pid)?;

    // 1. GET / checks HTML, CPU elements, and Content-Security-Policy header
    let html_resp = http_get_full(port, "/", "router.lan").await?;
    let html_lower = html_resp.to_ascii_lowercase();
    if !html_resp.starts_with("HTTP/1.1 200 OK")
        || !html_lower.contains("content-security-policy:")
        || !html_resp.contains("id=\"sys-cpu\"")
        || !html_resp.contains("id=\"cpu-cores-grid\"")
    {
        return Err(format!(
            "Expected 200 OK with CSP header and CPU grid for GET /, got: {}",
            html_resp.lines().next().unwrap_or("")
        ));
    }

    // 1b. Host header DNS-rebinding protection rejects foreign Host with 400 Bad Request
    let bad_host_resp = http_get_full(port, "/api/status", "evil.example.com").await?;
    if !bad_host_resp.starts_with("HTTP/1.1 400") {
        return Err(format!(
            "Expected 400 Bad Request for foreign Host header, got: {}",
            bad_host_resp.lines().next().unwrap_or("")
        ));
    }

    // 1c. GET /dashboard.js
    let js_resp = http_get_full(port, "/dashboard.js", "192.168.1.1:8088").await?;
    if !js_resp.starts_with("HTTP/1.1 200 OK")
        || !js_resp.contains("cpu_usage_percent")
        || !js_resp.contains("cpu_cores_percent")
    {
        return Err(format!(
            "Expected 200 OK with per-core CPU renderer for GET /dashboard.js, got: {}",
            js_resp.lines().next().unwrap_or("")
        ));
    }

    // 2. GET /api/status before and after >1s interval (exercises real CPU delta sampling)
    let first_resp = http_get_full(port, "/api/status", "router.lan").await?;
    let first_status = parse_status_json(&first_resp)?;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let second_resp = http_get_full(port, "/api/status", "router.lan").await?;
    let status = parse_status_json(&second_resp)?;
    if !second_resp.starts_with("HTTP/1.1 200 OK")
        || status.network.lan.ip != "192.168.1.1"
        || status.system.uptime_seconds < first_status.system.uptime_seconds
        || !(0.0..=100.0).contains(&status.system.cpu_usage_percent)
        || status.system.cpu_cores_percent.is_empty()
        || !status
            .system
            .cpu_cores_percent
            .iter()
            .all(|p| (0.0..=100.0).contains(p))
    {
        return Err(format!(
            "Unexpected /api/status payload (lan_ip={}, cpu={}, cores={:?})",
            status.network.lan.ip, status.system.cpu_usage_percent, status.system.cpu_cores_percent
        ));
    }

    // 3. GET /api/logs
    let logs_resp = http_get_full(port, "/api/logs?lines=20", "router.lan").await?;
    if !logs_resp.starts_with("HTTP/1.1 200 OK") || !logs_resp.contains("total_lines_available") {
        return Err(format!(
            "Expected 200 OK with log payload in /api/logs, got: {}",
            logs_resp
        ));
    }

    // 4. Live SSE log streaming
    verify_sse_log_stream(port).await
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

    let check_res = run_observability_checks(test_port, worker_pid).await;
    let stop_res = svc
        .stop()
        .await
        .map_err(|e| format!("Failed to stop ObservabilityService: {}", e));
    check_res?;
    stop_res?;

    std::println!("[test] Observability Subsystem verified successfully.");
    Ok(())
}
