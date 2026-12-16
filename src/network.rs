use crate::error::RouterError;
use futures_util::TryStreamExt;
use ipnet::Ipv4Net;
use log::{debug, info, warn};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::LinkFlags;
use rtnetlink::{Error as NetlinkError, Handle, LinkUnspec};
use std::fs;
use std::io::Error as IoError;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::runtime::Id as RuntimeId;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::task::JoinHandle;

pub const WAN_INTERFACE: &str = "wan";
pub const LAN_INTERFACE: &str = "lan";
const PROC_IP_FORWARD_PATH: &str = "/proc/sys/net/ipv4/ip_forward";
const PROC_RP_FILTER_ALL_PATH: &str = "/proc/sys/net/ipv4/conf/all/rp_filter";
const PROC_RP_FILTER_DEFAULT_PATH: &str = "/proc/sys/net/ipv4/conf/default/rp_filter";
const STRICT_RP_FILTER_VALUE: &str = "1";
const NETLINK_EEXIST: i32 = -libc::EEXIST;
const NETLINK_ENOENT: i32 = -libc::ENOENT;
const NETLINK_EADDRNOTAVAIL: i32 = -libc::EADDRNOTAVAIL;

fn is_missing_addr_err(err: &NetlinkError) -> bool {
    matches!(
        err,
        NetlinkError::NetlinkError(msg)
            if matches!(msg.code.map(|c| c.get()), Some(NETLINK_ENOENT | NETLINK_EADDRNOTAVAIL))
    )
}

struct SharedRtnetlink {
    runtime_id: RuntimeId,
    handle: Arc<AsyncMutex<Handle>>,
    connection_task: JoinHandle<()>,
}

static SHARED_RTNETLINK: Mutex<Vec<SharedRtnetlink>> = Mutex::new(Vec::new());

/// Acquires exclusive access to a lazily initialized shared `rtnetlink::Handle` scoped to the
/// current Tokio runtime.
///
/// Reuses a single netlink socket and driver task across callers on the same runtime while
/// serializing requests with an async mutex so concurrent Linux `NLM_F_DUMP` queries cannot
/// collide with `EBUSY` (`os error 16`) on the shared socket.
pub async fn shared_rtnetlink_handle() -> Result<OwnedMutexGuard<Handle>, IoError> {
    let runtime_id = tokio::runtime::Handle::current().id();
    let shared_handle = {
        let mut guard = SHARED_RTNETLINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        guard.retain(|shared| !shared.connection_task.is_finished());

        if let Some(shared) = guard.iter().find(|s| s.runtime_id == runtime_id) {
            Arc::clone(&shared.handle)
        } else {
            let (connection, handle, _) = rtnetlink::new_connection()?;
            let connection_task = tokio::spawn(connection);
            let shared_handle = Arc::new(AsyncMutex::new(handle));
            guard.push(SharedRtnetlink {
                runtime_id,
                handle: Arc::clone(&shared_handle),
                connection_task,
            });
            shared_handle
        }
    };

    Ok(shared_handle.lock_owned().await)
}

pub fn enable_strict_reverse_path_filtering() -> Result<(), RouterError> {
    debug!("[network] Enabling strict Reverse Path Filtering (rp_filter)...");
    fs::write(PROC_RP_FILTER_ALL_PATH, STRICT_RP_FILTER_VALUE).map_err(|e| {
        RouterError::Generic(format!(
            "Failed to write {}: {}",
            PROC_RP_FILTER_ALL_PATH, e
        ))
    })?;
    fs::write(PROC_RP_FILTER_DEFAULT_PATH, STRICT_RP_FILTER_VALUE).map_err(|e| {
        RouterError::Generic(format!(
            "Failed to write {}: {}",
            PROC_RP_FILTER_DEFAULT_PATH, e
        ))
    })?;
    Ok(())
}

pub async fn configure_network_init() -> Result<(), RouterError> {
    // 1. Enable IPv4 Packet Forwarding
    debug!("[network] Enabling IPv4 forwarding...");
    fs::write(PROC_IP_FORWARD_PATH, "1")?;

    // 2. Enable strict Reverse Path Filtering (RFC 3704 / BCP 38)
    enable_strict_reverse_path_filtering()?;

    // 3. Acquire shared rtnetlink handle
    let handle = shared_rtnetlink_handle().await?;

    // 4. Configure Loopback ('lo') (Link UP only, kernel auto-assigns 127.0.0.1/8)
    debug!("[network] Configuring loopback interface (lo)...");
    configure_interface(&handle, "lo", None).await?;

    Ok(())
}

async fn configure_interface(
    handle: &Handle,
    name: &str,
    ip_net: Option<Ipv4Net>,
) -> Result<(), RouterError> {
    // Get link index by name
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    let link = match links.try_next().await {
        Ok(Some(l)) => l,
        Ok(None) => return Err(RouterError::InterfaceNotFound(name.to_string())),
        Err(e) => return Err(e.into()),
    };
    let index = link.header.index;

    // Set link state to UP
    let message = LinkUnspec::new_with_index(index).up().build();
    handle.link().change(message).execute().await?;

    // If an IP/prefix is specified, assign it to the link index
    if let Some(net) = ip_net {
        let ip = IpAddr::V4(net.addr());
        let prefix = net.prefix_len();

        // Attempt to assign the address. If it's already assigned (EEXIST), ignore the error.
        match handle.address().add(index, ip, prefix).execute().await {
            Ok(_) => info!("[network] Successfully assigned {} to {}", net, name),
            Err(NetlinkError::NetlinkError(msg))
                if msg.code.map(|c| c.get()) == Some(NETLINK_EEXIST) =>
            {
                // Address already exists (EEXIST), ignore silently
            }
            Err(e) => {
                warn!(
                    "[network] Address assignment failed for {} ({}): {}",
                    name, net, e
                );
                return Err(e.into());
            }
        }
    }

    Ok(())
}

async fn flush_stale_ipv4_addrs(
    handle: &Handle,
    name: &str,
    index: u32,
    expected_ip: IpAddr,
    expected_prefix: u8,
) -> Result<bool, RouterError> {
    let mut already_configured = false;
    let mut stale_addrs = Vec::new();
    let mut addrs = handle.address().get().execute();
    while let Some(addr_msg) = addrs.try_next().await? {
        if addr_msg.header.index != index || !matches!(addr_msg.header.family, AddressFamily::Inet)
        {
            continue;
        }
        let is_match = addr_msg.attributes.iter().any(|attr| {
            matches!(attr, AddressAttribute::Local(ip) if *ip == expected_ip && addr_msg.header.prefix_len == expected_prefix)
        });
        if is_match {
            already_configured = true;
        } else {
            stale_addrs.push(addr_msg);
        }
    }

    for addr_msg in stale_addrs {
        if let Err(e) = handle.address().del(addr_msg).execute().await
            && !is_missing_addr_err(&e)
        {
            warn!(
                "[network] Failed to delete stale IP from interface {}: {}",
                name, e
            );
            return Err(e.into());
        }
    }
    Ok(already_configured)
}

pub async fn configure_interface_ip(name: &str, ip_cidr: &str) -> Result<bool, RouterError> {
    let handle = shared_rtnetlink_handle().await?;

    let mut links = handle.link().get().match_name(name.to_string()).execute();
    let Some(link) = links.try_next().await? else {
        return Ok(false); // Link does not exist yet (e.g. unplugged)
    };
    let index = link.header.index;

    let expected_net = ip_cidr.parse::<Ipv4Net>()?;
    let expected_ip = IpAddr::V4(expected_net.addr());
    let expected_prefix = expected_net.prefix_len();

    let already_configured =
        flush_stale_ipv4_addrs(&handle, name, index, expected_ip, expected_prefix).await?;
    if !already_configured {
        match handle
            .address()
            .add(index, expected_ip, expected_prefix)
            .execute()
            .await
        {
            Ok(_) => info!("[network] Successfully assigned {} to {}", ip_cidr, name),
            Err(NetlinkError::NetlinkError(msg))
                if msg.code.map(|c| c.get()) == Some(NETLINK_EEXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(true)
}

pub async fn ensure_interface_up(name: &str) -> Result<bool, RouterError> {
    let handle = shared_rtnetlink_handle().await?;

    let mut links = handle.link().get().match_name(name.to_string()).execute();
    let Some(link) = links.try_next().await? else {
        return Ok(false); // Link does not exist yet (e.g. unplugged)
    };
    let index = link.header.index;
    let flags = link.header.flags;
    let is_up = flags.contains(LinkFlags::Up);

    if is_up {
        return Ok(true);
    }

    let message = LinkUnspec::new_with_index(index).up().build();
    handle.link().change(message).execute().await?;
    info!(
        "[network] Successfully set interface {} link state to UP",
        name
    );
    Ok(true)
}

pub async fn get_interface_index(name: &str) -> Option<u32> {
    let handle = shared_rtnetlink_handle().await.ok()?;

    let mut links = handle.link().get().match_name(name.to_string()).execute();
    let link = links.try_next().await.ok()??;
    Some(link.header.index)
}

pub async fn flush_ipv4_addresses(name: &str, index: u32) -> Result<(), RouterError> {
    let handle = shared_rtnetlink_handle().await?;

    let mut to_delete = Vec::new();
    let mut addrs = handle.address().get().execute();
    while let Some(addr_msg) = addrs.try_next().await? {
        if addr_msg.header.index == index && matches!(addr_msg.header.family, AddressFamily::Inet) {
            to_delete.push(addr_msg);
        }
    }

    for addr_msg in to_delete {
        debug!(
            "[network] Deleting address on interface {} (prefix_len={}) during cleanup",
            name, addr_msg.header.prefix_len
        );
        if let Err(e) = handle.address().del(addr_msg).execute().await
            && !is_missing_addr_err(&e)
        {
            warn!("[network] Failed to delete address on {}: {}", name, e);
            return Err(e.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_shared_task_id() -> Option<tokio::task::Id> {
        let runtime_id = tokio::runtime::Handle::current().id();
        let guard = SHARED_RTNETLINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .iter()
            .find(|s| s.runtime_id == runtime_id)
            .map(|s| s.connection_task.id())
    }

    #[tokio::test]
    async fn test_shared_rtnetlink_handle_reuses_driver_task_and_serializes_concurrent_dumps() {
        let idx1 = {
            let h1 = shared_rtnetlink_handle().await.expect("first handle");
            let lo1 = h1
                .link()
                .get()
                .match_name("lo".to_string())
                .execute()
                .try_next()
                .await
                .expect("query lo via h1")
                .expect("lo exists");
            lo1.header.index
        };
        let task_id_1 = current_shared_task_id().expect("task id 1");

        // Run two concurrent RTM_GETADDR dumps to verify serialization avoids kernel EBUSY.
        let dump = || async {
            let h = shared_rtnetlink_handle().await.expect("dump handle");
            let mut addrs = h.address().get().execute();
            let mut count = 0usize;
            while addrs
                .try_next()
                .await
                .expect("dump addr without EBUSY")
                .is_some()
            {
                count += 1;
            }
            count
        };
        let (c1, c2) = tokio::join!(dump(), dump());
        let task_id_2 = current_shared_task_id().expect("task id 2");

        assert_eq!(
            task_id_1, task_id_2,
            "repeated calls on the same runtime must reuse the shared rtnetlink driver task"
        );
        assert!(c1 > 0 && c2 > 0);
        assert_eq!(get_interface_index("lo").await, Some(idx1));
    }

    #[test]
    fn test_shared_rtnetlink_handle_recreates_across_runtimes() {
        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build rt1");
        let (idx1, task_id_1) = rt1.block_on(async {
            let h = shared_rtnetlink_handle().await.expect("rt1 handle");
            let tid = current_shared_task_id().expect("rt1 task id");
            let lo = h
                .link()
                .get()
                .match_name("lo".to_string())
                .execute()
                .try_next()
                .await
                .expect("rt1 query")
                .expect("lo exists");
            (lo.header.index, tid)
        });
        drop(rt1);

        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build rt2");
        let (idx2, task_id_2) = rt2.block_on(async {
            let h = shared_rtnetlink_handle().await.expect("rt2 handle");
            let tid = current_shared_task_id().expect("rt2 task id");
            let lo = h
                .link()
                .get()
                .match_name("lo".to_string())
                .execute()
                .try_next()
                .await
                .expect("rt2 query")
                .expect("lo exists");
            (lo.header.index, tid)
        });

        assert_ne!(
            task_id_1, task_id_2,
            "new runtime must establish a new driver task"
        );
        assert_eq!(idx1, idx2);
    }
}
