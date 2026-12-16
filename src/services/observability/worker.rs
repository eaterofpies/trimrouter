use crate::services::ipc::{
    IpcEndpoint, ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg,
};
use crate::services::observability::OBSERVABILITY_SERVICE_NAME;
use crate::services::observability::server::{HttpServer, WorkerLogStore};
use crate::services::observability::status::StatusResponse;
use crate::services::utils::{
    OBSERVABILITY_GID, OBSERVABILITY_UID, SeccompProfile, async_tcp_listener,
    run_sandboxed_worker_with_profile,
};
use log::{info, warn};
use std::io::Error as IoError;
use std::os::unix::io::OwnedFd;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub fn run_observability_worker(
    ipc_fd: OwnedFd,
    http_listener_fd: OwnedFd,
    lan_ip: String,
) -> Result<(), IoError> {
    run_sandboxed_worker_with_profile(
        OBSERVABILITY_SERVICE_NAME,
        OBSERVABILITY_UID,
        OBSERVABILITY_GID,
        SeccompProfile::TcpServer,
        ipc_fd,
        |ipc: IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg>| async move {
            let listener = async_tcp_listener(http_listener_fd)?;
            run_observability_loop(listener, lan_ip, ipc).await;
            Ok(())
        },
    )
}

async fn wait_for_initial_snapshot(
    ipc: &IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg>,
    log_store: &WorkerLogStore,
) -> Option<StatusResponse> {
    loop {
        match ipc.recv().await {
            Ok(Some(ObservabilityParentToWorkerMsg::StatusSnapshot(status))) => {
                return Some(*status);
            }
            Ok(Some(ObservabilityParentToWorkerMsg::LogBatch { lines })) => {
                for line in lines {
                    log_store.push(line);
                }
            }
            Ok(Some(ObservabilityParentToWorkerMsg::LogLine { line })) => {
                log_store.push(line);
            }
            Ok(None) => return None,
            Err(e) => {
                warn!(
                    "[observability-worker] IPC error waiting for initial snapshot: {}",
                    e
                );
                return None;
            }
        }
    }
}

fn apply_parent_msg(
    msg: ObservabilityParentToWorkerMsg,
    status_tx: &watch::Sender<StatusResponse>,
    log_store: &WorkerLogStore,
) {
    match msg {
        ObservabilityParentToWorkerMsg::StatusSnapshot(status) => {
            let _ = status_tx.send(*status);
        }
        ObservabilityParentToWorkerMsg::LogBatch { lines } => {
            for line in lines {
                log_store.push(line);
            }
        }
        ObservabilityParentToWorkerMsg::LogLine { line } => {
            log_store.push(line);
        }
    }
}

pub(super) async fn run_observability_loop(
    listener: TcpListener,
    lan_ip: String,
    ipc: IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg>,
) {
    let log_store = Arc::new(WorkerLogStore::new());
    let Some(initial_status) = wait_for_initial_snapshot(&ipc, &log_store).await else {
        info!("[observability-worker] Parent IPC closed before initial status snapshot.");
        return;
    };

    let (status_tx, status_rx) = watch::channel(initial_status);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let server = HttpServer::from_worker_state(listener, lan_ip, status_rx, log_store.clone());
    let server_handle = tokio::spawn(async move {
        server.run(shutdown_rx).await;
    });

    loop {
        match ipc.recv().await {
            Ok(Some(msg)) => apply_parent_msg(msg, &status_tx, &log_store),
            Ok(None) => {
                info!("[observability-worker] Parent IPC closed. Shutting down HTTP server.");
                break;
            }
            Err(e) => {
                warn!(
                    "[observability-worker] IPC recv error: {}. Shutting down.",
                    e
                );
                break;
            }
        }
    }

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::ipc::create_ipc_channel;
    use crate::services::observability::status::{
        LogsResponse, ObservabilityReceivers, collect_status_response,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_get_body(addr: std::net::SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            path
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        assert!(
            raw.starts_with("HTTP/1.1 200 OK"),
            "unexpected response: {}",
            raw
        );
        raw.split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn test_observability_worker_loop_serves_pushed_status_and_logs() {
        let (parent_ipc, child_fd) =
            create_ipc_channel::<ObservabilityWorkerToParentMsg, ObservabilityParentToWorkerMsg>()
                .unwrap();
        let child_ipc: IpcEndpoint<ObservabilityParentToWorkerMsg, ObservabilityWorkerToParentMsg> =
            IpcEndpoint::from_owned_fd(child_fd).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let worker_task = tokio::spawn(run_observability_loop(
            listener,
            "192.168.1.1/24".to_string(),
            child_ipc,
        ));

        let mut initial_status =
            collect_status_response(&ObservabilityReceivers::default(), "lan", "192.168.1.1/24");
        initial_status.system.uptime_seconds = 1234;
        // Send initial LogBatch BEFORE StatusSnapshot (matching parent startup sequence)
        // so the HTTP server already has initial log history on the first request.
        parent_ipc
            .send(&ObservabilityParentToWorkerMsg::LogBatch {
                lines: vec![
                    "[2026-12-13T19:00:00Z] [INFO] [init] boot ok\n".to_string(),
                    "[2026-12-13T19:00:01Z] [ERROR] [net] sample err\n".to_string(),
                ],
            })
            .await
            .unwrap();
        parent_ipc
            .send(&ObservabilityParentToWorkerMsg::StatusSnapshot(Box::new(
                initial_status.clone(),
            )))
            .await
            .unwrap();
        parent_ipc
            .send(&ObservabilityParentToWorkerMsg::LogLine {
                line: "[2026-12-13T19:00:02Z] [WARN] [dns] sample warn\n".to_string(),
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        let status_body = http_get_body(addr, "/api/status").await;
        let parsed_status: StatusResponse = serde_json::from_str(&status_body).unwrap();
        assert_eq!(parsed_status.system.uptime_seconds, 1234);

        // Push updated status snapshot
        initial_status.system.uptime_seconds = 5678;
        parent_ipc
            .send(&ObservabilityParentToWorkerMsg::StatusSnapshot(Box::new(
                initial_status,
            )))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let updated_body = http_get_body(addr, "/api/status").await;
        let parsed_updated: StatusResponse = serde_json::from_str(&updated_body).unwrap();
        assert_eq!(parsed_updated.system.uptime_seconds, 5678);

        // Verify pushed logs & level filtering
        let logs_body = http_get_body(addr, "/api/logs?lines=10&level=warn").await;
        let parsed_logs: LogsResponse = serde_json::from_str(&logs_body).unwrap();
        assert_eq!(parsed_logs.total_lines_available, 3);
        assert_eq!(parsed_logs.lines.len(), 2);
        assert!(parsed_logs.lines[0].contains("sample err"));
        assert!(parsed_logs.lines[1].contains("sample warn"));

        // Dropping parent IPC must cleanly shut down the worker
        drop(parent_ipc);
        tokio::time::timeout(Duration::from_secs(2), worker_task)
            .await
            .expect("worker exits promptly on parent IPC EOF")
            .expect("worker task did not panic");
    }
}
