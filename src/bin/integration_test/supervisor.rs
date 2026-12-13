use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, fork};
use std::fs;
use std::time::Duration;
use trimrouter::services::DnsForwarder;
use trimrouter::services::utils::build_seccomp_program;

const MAX_EXPECTED_DNS_WORKER_FDS: usize = 12;
// 3 inherited (IPC, UDP:53, TCP:53) + 3 Tokio internal Unix signal-driver FDs
const MAX_EXPECTED_DNS_WORKER_SOCKETS: usize = 6;

fn verify_worker_fd_hygiene(pid: u32, label: &str) -> Result<(), String> {
    let fd_dir = format!("/proc/{}/fd", pid);
    let entries = fs::read_dir(&fd_dir)
        .map_err(|e| format!("Failed to inspect {} for {}: {}", fd_dir, label, e))?;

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
                    "Unexpected leaked non-socket/non-pipe FD in {} (PID {}): {} -> {}",
                    label, pid, fd_num, target
                ));
            }
            if target.starts_with("socket:[") {
                socket_fds += 1;
            }
        }
    }

    std::println!(
        "[test] Verified {} (PID {}) FDs (total={}, sockets={}): {}",
        label,
        pid,
        total_fds,
        socket_fds,
        details.join(", ")
    );

    if total_fds > MAX_EXPECTED_DNS_WORKER_FDS {
        return Err(format!(
            "FD leak detected in {} (PID {}): {} open FDs exceeds max {}",
            label, pid, total_fds, MAX_EXPECTED_DNS_WORKER_FDS
        ));
    }
    if socket_fds > MAX_EXPECTED_DNS_WORKER_SOCKETS {
        return Err(format!(
            "Unexpected extra sockets in {} (PID {}): {} sockets exceeds max {}",
            label, pid, socket_fds, MAX_EXPECTED_DNS_WORKER_SOCKETS
        ));
    }

    Ok(())
}

pub async fn test_dns_supervisor_recovery(
    dns_forwarder: DnsForwarder,
) -> Result<DnsForwarder, String> {
    std::println!("[test] Starting DNS Supervisor Recovery test...");

    // 1. Get original worker PID and verify FD hygiene
    let pid1 = dns_forwarder.get_worker_pid();
    if pid1 == 0 {
        return Err("DNS forwarder has no active worker PID".to_string());
    }
    std::println!("[test] Initial DNS forwarder worker PID: {}", pid1);
    verify_worker_fd_hygiene(pid1, "dns-forwarder initial worker")?;

    // 2. Kill the worker process (simulating a crash)
    let pid_nix = nix::unistd::Pid::from_raw(pid1 as i32);
    nix::sys::signal::kill(pid_nix, nix::sys::signal::Signal::SIGKILL)
        .map_err(|e| format!("Failed to kill worker process: {}", e))?;
    std::println!("[test] Sent SIGKILL to DNS forwarder worker PID {}", pid1);

    // 3. Wait for supervisor to restart it (first restart delay is 2 seconds, let's wait 3.5 seconds)
    std::println!("[test] Waiting for supervisor to restart the crashed worker...");
    tokio::time::sleep(Duration::from_millis(3500)).await;

    // 4. Verify that the new worker PID is active, different, and has clean FDs
    let pid2 = dns_forwarder.get_worker_pid();
    if pid2 == 0 {
        return Err("DNS forwarder supervisor failed to restart worker (PID is 0)".to_string());
    }
    if pid2 == pid1 {
        return Err(format!(
            "DNS forwarder PID did not change after crash: {}",
            pid2
        ));
    }
    std::println!(
        "[test] DNS forwarder supervisor successfully restarted worker. New PID: {}",
        pid2
    );
    verify_worker_fd_hygiene(pid2, "dns-forwarder respawned worker")?;

    // 5. Verify the restarted DNS forwarder is still operational over TCP and UDP
    crate::dns_forwarder::verify_tcp_dns_resolution().await?;

    // We bind to UDP port 23457 to receive the confirmation
    let socket = std::net::UdpSocket::bind("192.168.1.1:23457").map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;

    std::println!("[test-control] TRIGGER_DNS_CLIENT_TEST");

    let mut buf = [0u8; 512];
    let (amt, _src) = socket.recv_from(&mut buf).map_err(|e| {
        format!(
            "Timed out waiting for DNS caching verification after supervisor restart: {}",
            e
        )
    })?;

    if &buf[..amt] == b"DNS_CACHE_OK" {
        std::println!("[test] DNS Forwarder successfully recovered and served queries.");
        Ok(dns_forwarder)
    } else {
        Err(format!(
            "Received invalid DNS verification payload after restart: {:?}",
            String::from_utf8_lossy(&buf[..amt])
        ))
    }
}

fn assert_killed_by_sigsys<F: FnOnce()>(label: &str, action: F) -> Result<(), String> {
    // Compile the BPF program in the parent before fork so the child does no heap allocation.
    let prog =
        build_seccomp_program().map_err(|e| format!("Failed to build seccomp BPF: {}", e))?;
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            if seccompiler::apply_filter_all_threads(&prog).is_err() {
                unsafe { libc::_exit(1) };
            }
            action();
            unsafe { libc::_exit(2) };
        }
        Ok(ForkResult::Parent { child }) => {
            let status =
                waitpid(child, None).map_err(|e| format!("Failed to wait for child: {}", e))?;
            match status {
                WaitStatus::Signaled(_, Signal::SIGSYS, _) => Ok(()),
                other => Err(format!("Expected SIGSYS for {}, got {:?}", label, other)),
            }
        }
        Err(e) => Err(format!("Fork failed: {}", e)),
    }
}

pub fn test_seccomp_sandbox_enforcement() -> Result<(), String> {
    std::println!("[test] Starting Seccomp Sandbox BPF Enforcement test...");

    assert_killed_by_sigsys("SYS_ptrace", || {
        unsafe { libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) };
    })?;

    assert_killed_by_sigsys("SYS_socket", || {
        unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_DGRAM, 0) };
    })?;

    assert_killed_by_sigsys("executable mmap", || unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
    })?;

    assert_killed_by_sigsys("prctl(PR_SET_DUMPABLE)", || {
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
    })?;

    std::println!(
        "[test] Child unauthorized syscalls and arguments were killed with SIGSYS by kernel seccomp BPF filter."
    );
    Ok(())
}
