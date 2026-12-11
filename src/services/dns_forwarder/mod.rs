pub mod manager;
pub mod rate_limiter;
pub mod worker;

pub use manager::DnsForwarder;
pub use rate_limiter::DnsRateLimiter;
pub use worker::run_dns_forwarder_worker;

use crate::services::utils::is_valid_upstream_resolver;
use std::io::Error as IoError;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const DNS_HEADER_SIZE: usize = 12;
pub(crate) const TCP_MAX_MESSAGE_SIZE: usize = 65535;
pub(crate) const TCP_MAX_CLIENT_QUERY_SIZE: usize = 4096;
const TCP_INITIAL_READ_CAPACITY: usize = 1024;
pub(crate) const FALLBACK_DNS_SERVER: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
pub(crate) const UPSTREAM_TCP_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) fn get_upstream_resolvers(configured: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let valid: Vec<Ipv4Addr> = configured
        .iter()
        .copied()
        .filter(|&ip| is_valid_upstream_resolver(ip))
        .collect();
    if !valid.is_empty() {
        valid
    } else {
        vec![FALLBACK_DNS_SERVER]
    }
}

pub(crate) async fn read_tcp_dns_message<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: Duration,
    max_message_size: usize,
) -> Option<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    let read_len = tokio::time::timeout(timeout, reader.read_exact(&mut len_buf)).await;
    let Ok(Ok(_)) = read_len else {
        return None;
    };

    let msg_len = u16::from_be_bytes(len_buf) as usize;
    let max_allowed = max_message_size.min(TCP_MAX_MESSAGE_SIZE);
    if !(DNS_HEADER_SIZE..=max_allowed).contains(&msg_len) {
        return None;
    }

    // Read incrementally instead of pre-allocating `msg_len` up front so a slow client
    // sending a large 2-byte length prefix cannot pin memory before delivering bytes.
    let mut msg_buf = Vec::with_capacity(msg_len.min(TCP_INITIAL_READ_CAPACITY));
    let mut limited = reader.take(msg_len as u64);
    let read_payload = tokio::time::timeout(timeout, limited.read_to_end(&mut msg_buf)).await;
    match read_payload {
        Ok(Ok(n)) if n == msg_len => Some(msg_buf),
        _ => None,
    }
}

pub(crate) async fn write_tcp_dns_message<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), IoError> {
    if payload.len() > TCP_MAX_MESSAGE_SIZE {
        return Err(IoError::new(
            std::io::ErrorKind::InvalidData,
            "DNS message exceeds TCP max message size",
        ));
    }
    let len_bytes = (payload.len() as u16).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(payload).await?;
    Ok(())
}
