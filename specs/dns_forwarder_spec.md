# Specification: DNS Forwarder

The DNS Forwarder is a local DNS proxy service in `trimrouter` that resolves DNS queries for LAN clients by forwarding them to upstream DNS resolvers, caching responses, and defending against cache poisoning and port exhaustion.

> [!NOTE]
> **Status: Implemented.**

---

## 1. Network & Socket Architecture

*   **Service Binding**: Binds to port `53` (both UDP and TCP per RFC 7766) on the LAN interface to accept client queries.
*   **TCP DNS Framing & Connection Lifecycle (RFC 7766)**:
    *   Accepts inbound TCP connections on port 53.
    *   Frames queries and replies using a 2-byte big-endian unsigned length prefix.
    *   Supports pipelining and connection reuse on persistent streams up to a 10-second idle timeout (`TCP_DNS_IDLE_TIMEOUT`).
    *   Enforces a maximum message size limit of 65,535 bytes (`MAX_TCP_DNS_MESSAGE_SIZE`).
*   **Upstream Relay via Parent Supervisor (RFC 5452)**: The sandboxed `dns-forwarder` worker holds only the client-facing UDP/TCP port 53 sockets and its parent IPC channel — it has **no direct outbound upstream socket**. On a cache miss, the worker sends `UpstreamUdpQuery` over IPC to the parent supervisor, which validates the destination IP against the active upstream resolver list, enforces a bounded concurrency limit (64 in-flight UDP relays), binds a fresh ephemeral UDP socket (`0.0.0.0:0`) per query for RFC 5452 source-port randomization, calls `connect()` to enforce kernel-level `server:53` source filtering, and returns the raw reply bytes over IPC (`UpstreamUdpReply`) for validation and caching in the worker.

### 1.1 Upstream Resolver Selection & Precedence
1. **Custom DNS Overrides**: If custom upstream DNS resolvers are configured in `trimrouter.toml` (e.g. `[network].dns_servers = ["1.1.1.1", "1.0.0.1"]` or `[dns].servers`), the DNS forwarder strictly uses these configured resolvers as upstream servers, ignoring dynamic DNS servers advertised by WAN DHCP leases.
2. **WAN DHCP Dynamic Resolvers**: If no custom DNS servers are configured, the forwarder dynamically updates its upstream resolver list whenever the WAN DHCP client obtains or renews a lease with DNS server options (`OptionCode::DnsServer`).
3. **Fallback Resolver**: If neither custom DNS servers nor WAN DHCP DNS servers are available (e.g. before WAN lease acquisition or if the ISP provides no DNS servers), the forwarder falls back to `8.8.8.8` (`FALLBACK_DNS_SERVER`).

---

## 2. Upstream Forwarding & Security Mechanics

To support concurrent requests over a single socket safely, `trimrouter` implements a transaction mapping and verification pipeline:

```mermaid
sequenceDiagram
    participant Client
    participant Forwarder (Event Loop)
    participant DNS Server

    Client->>Forwarder (Event Loop): DNS Query (Client XID)
    Note over Forwarder (Event Loop): Check Cache (Hit/Miss)
    Note over Forwarder (Event Loop): Generate Random Upstream XID & Record Pending
    Forwarder (Event Loop)->>DNS Server: Forwarded Query (Upstream XID)
    DNS Server->>Forwarder (Event Loop): DNS Reply (Upstream XID)
    Note over Forwarder (Event Loop): Verify Upstream Source IP matches DNS Server
    Note over Forwarder (Event Loop): Restore Client XID & Cache Response
    Forwarder (Event Loop)->>Client: DNS Reply (Client XID)
```

### 2.1 Transaction ID (XID) Randomization
For every query forwarded upstream:
1.  The client's original transaction ID (XID) and destination address are saved.
2.  A new, cryptographically random transaction ID is generated.
3.  A pending record is registered in the `pending_queries` map, mapping the new transaction ID to the client state and deadline.

### 2.2 Cache Poisoning & Spoofing Protection
*   The parent supervisor binds a fresh ephemeral UDP socket (`0.0.0.0:0`) and calls `connect(server:53)` per upstream UDP query, combining ~15 bits of OS source-port entropy (RFC 5452) with the worker's 16-bit randomized transaction ID and blocking packets from unexpected source IPs/ports in the kernel.
*   Because the worker has no outbound socket FD, a compromised worker cannot send arbitrary outbound UDP/TCP packets; the parent rejects any relay target not in the active upstream resolver list.
*   Upon receiving `UpstreamUdpReply` over IPC, the worker verifies the active `request_id`, expected upstream `from_server`, transaction ID, `QR=1` (`MessageType::Response`), `OpCode::Query`, and an identical normalized question (`QNAME`/`QTYPE`/`QCLASS`) before removing pending state, triggering TCP fallback, caching, or fanning out replies.
*   **Discarding**: If the request ID, sender server, message flags, or question do not match, or the transaction ID is unrequested, the packet is logged as a DNS spoofing/mismatch attempt and discarded, protecting the local resolver cache from poisoning.
*   If valid, the response is cached, the original transaction ID is restored, and the reply is returned to the client.

### 2.3 Upstream Target Selection & Fallback
*   Retrieves the list of upstream DNS servers from the WAN interface's active `WanLease` configuration.
*   **Resolver Sanitization**: Filters out loopback (`127.0.0.0/8`), unspecified (`0.0.0.0`), and broadcast (`255.255.255.255`) addresses to prevent amplification loops (CVE-2014-0472).
*   Attempts resolution sequentially across the configured valid upstream resolvers. If an upstream resolver times out or fails to respond, it automatically attempts the next resolver in the list.
*   If the WAN lease has no valid DNS servers or is inactive, falls back to `8.8.8.8` (Google DNS).

### 2.4 Upstream Query Rate Limiting & Flood Defense
To prevent DNS query flooding, amplification abuse, and Denial-of-Service attacks from rogue or infected LAN devices:
*   **Upstream Rate Limiting**: Employs an in-memory token-bucket rate limiter per client `Ipv4Addr` applied strictly to upstream cache misses (allowing local `.lan` hostnames and cached records to be served unthrottled at wire speed).
*   **Default Thresholds**: Allows up to 100 queries/second (`DEFAULT_DNS_RATE_LIMIT_PER_SEC`) with a burst allowance of up to 150 queries (`DEFAULT_DNS_BURST_QUOTA`).
*   **Flooding Defense**: Queries exceeding the burst quota are immediately dropped without forwarding, preventing outbound bandwidth exhaustion and protecting upstream resolvers.
*   **Periodic Key Retention**: Idle client tracking records are automatically reclaimed during the 1-second cleanup timer via `retain_recent()`.

### 2.5 EDNS0 Buffer Sizing & Response Truncation (`TC=1`)
To support large DNS responses (such as DNSSEC signatures and multi-record answers) over UDP while adhering to client buffer constraints per RFC 6891 and RFC 1035:
*   **Client Buffer Inspection**: The forwarder inspects client queries for an EDNS0 `OPT` pseudo-record to determine the advertised maximum UDP payload size. If absent, the payload is constrained to the RFC 1035 default of 512 bytes (`RFC1035_MAX_UDP_PAYLOAD`). If present, the buffer size is respected up to 4096 bytes (`MAX_EDNS_PAYLOAD_SIZE`).
*   **Truncation (`TC=1`) Flag**: If a response (from local lookup, RAM cache, or upstream) exceeds the client's advertised buffer limit, the forwarder sets the `TC=1` (Truncated) flag in the DNS header and truncates the response, signaling the client to retry over TCP.
*   **DNSSEC OK (`DO`) Passthrough**: The client's EDNS0 `OPT` record (including the `DO` bit) is passed upstream to receive `RRSIG` records for DNSSEC validation.

### 2.6 In-Flight Query Deduplication & Request Joining
To prevent redundant upstream WAN queries and eliminate latency during cache-miss query stampedes (e.g., when multiple LAN clients simultaneously query the same un-cached domain):
*   **In-Flight Request Joining**: When an incoming query matches a question (`domain:type:class`) that already has an unresolved query in-flight to an upstream resolver, the forwarder attaches the client request (`ClientOrigin`, `client_xid`, and client max payload constraint) to the existing `PendingQuery` record instead of dispatching a redundant upstream packet.
*   **Multi-Client Response Fanout**: When the upstream resolver responds, the forwarder iterates through all joined client requests, restoring each client's unique transaction ID (`client_xid`) and framing/truncation constraints (`TC=1` if needed per client max payload or TCP framing) and transmitting the response back across their respective UDP or TCP transports.
*   **Join Capacity Bound**: In-flight joining is bounded to at most 64 clients per query (`MAX_JOINED_CLIENTS_PER_QUERY`). If the joined client limit is reached during a flood, new queries are forwarded independently with distinct randomized upstream XIDs.

### 2.7 Upstream TCP Fallback & Secondary Resolver Failover
To guarantee high availability and resolution of large records over the WAN:
*   **Upstream TCP Fallback (`TC=1`) via Parent Supervisor IPC**: Because the sandboxed `dns-forwarder` worker blocks `SYS_socket` and `SYS_connect` via seccomp, when an upstream resolver responds to a UDP query with the Truncation flag set (`TC=1`), the worker forwards an `UpstreamTcpQuery` request over the parent IPC channel. The parent supervisor (`dns-forwarder-parent`) validates that the requested server is in the active upstream resolver list and passes `is_valid_upstream_resolver`, enforces a bounded concurrency limit (16 in-flight TCP relays), establishes a short-lived TCP connection to `upstream_resolver:53` with a 3-second timeout (`UPSTREAM_TCP_TIMEOUT`), relays the 2-byte length-prefixed DNS query/reply, and returns `UpstreamTcpReply` to the worker. The worker validates the reply's TXID, flags, and question before caching and fanning it out to waiting clients (applying truncation only to small-buffer UDP clients). If upstream TCP fallback fails, times out, or returns an invalid reply, the worker delivers the truncated UDP response to clients so client-side fallback can take over.
*   **Secondary Resolver Failover on Server Errors**: If an upstream resolver returns `SERVFAIL` (RCODE 2) or `REFUSED` (RCODE 5), the forwarder immediately fails over to the next configured resolver in `upstream_servers` before returning an error to clients.
*   **Timeout-Based Failover**: If an upstream resolver fails to respond within 3 seconds (`UPSTREAM_TIMEOUT`), the forwarder advances to the next resolver in `upstream_servers` and resends the query.

---


## 3. Cache Design

The forwarder maintains an in-memory cache to reduce external latency and DNS traffic:

*   **Cache Key**: Structured as `domain_name:query_type:query_class` (e.g., `google.com:A:IN`). Queries with non-standard opcodes or zero questions are rejected.
*   **Bounded Capacity**: The cache is bounded to a maximum of 4096 entries (`MAX_CACHE_ENTRIES`). When full, the entry with the earliest expiry is evicted upon inserting a new entry.
*   **TTL Calculation & Semantics**:
    *   Parses response packets using the `hickory-proto` crate.
    *   **Positive Answers (RFC 2181)**: Finds the minimum TTL among all resource records in the answer section. If `TTL == 0`, the response is returned to the client and never cached. Non-zero TTLs are capped at a maximum of 3600 seconds (`MAX_TTL_SECS` / 1 hour).
    *   **Negative Caching (RFC 2308)**:
        *   `NXDOMAIN` (Name Error) and `NODATA` (`NoError` with 0 answers) responses are cached to reduce redundant WAN traffic.
        *   Extracts the SOA record from the Authority section and sets the negative TTL to $\min(\text{SOA.ttl}, \text{SOA.minimum})$, clamped between 5 seconds (`MIN_NEGATIVE_TTL_SECS`) and 300 seconds (`MAX_NEGATIVE_TTL_SECS`).
        *   If no SOA record is present, defaults to 60 seconds (`DEFAULT_NEGATIVE_TTL_SECS`).
        *   Server error responses (`SERVFAIL`, `REFUSED`, `FORMERR`, etc.) are never cached.
*   **Cache Cleanup**: The unified event loop periodically ticks on `CLEANUP_INTERVAL` to prune expired cache entries and check pending query timeouts. Expired entries are also purged upon lookup.

---

## 4. Local Split-Horizon LAN Hostname Resolution

To allow LAN devices to discover and address each other using human-readable names without external DNS dependency, the DNS Forwarder implements local split-horizon resolution:

### 4.1 Local Domain & Host Registration
*   **Designated Local Domain**: `.lan` (e.g., `printer.lan`, `router.lan`).
*   **Static Pre-Registration**: Pre-registers static DHCP lease reservations with configured `hostname` fields into the lookup table on startup and updates their IP mappings if `LanManager` shifts to a fallback subnet.
*   **Dynamic IPC Registration**: Receives dynamic host registrations (`LocalHostEvent::Register { name, ip }` and `LocalHostEvent::Deregister { name }`) from the parent supervisor as dynamic LAN DHCP leases are allocated or released.
*   **Router Gateway Hostname**: Automatically registers the router's own LAN gateway IP under `router` and `router.lan`.

### 4.2 Query Interception & Authoritative Response
Before forwarding a query upstream or checking the cache, the forwarder inspects the question `QNAME` and `QTYPE`:
1.  **Forward Lookups (`A` & Other Types)**:
    *   **Single-Label & Local Domain `A` Queries**: If the query is for `<name>` or `<name>.lan`, and `<name>` matches a registered local host, the forwarder synthesizes an authoritative `A` record response returning the registered LAN IP.
    *   **Dual-Stack Non-`A` Queries (`AAAA`, `HTTPS`, etc.)**: If a query is for a registered local host but requests a non-`A` record type (such as `AAAA`), the forwarder returns an authoritative `NoError` response with an empty answer section (`NODATA` per RFC 4074 / RFC 2308), allowing dual-stack clients to immediately proceed to IPv4 without leaking queries upstream.
    *   **Non-Existent `.lan` Names**: If a query ends with `.lan` but does not match any registered local host, the forwarder immediately returns an authoritative `NXDOMAIN` for all query types without forwarding the request upstream to public DNS resolvers.
2.  **Reverse Lookups (`PTR` Records)**:
    *   If a reverse DNS query (`*.in-addr.arpa`) corresponds to an active local host IP in the LAN subnet (or the gateway IP), the forwarder returns an authoritative `PTR` record mapping the IP back to `<hostname>.lan`.
3.  **Authoritative Answer Flags & TTL**:
    *   Local responses are returned with the `AA` (Authoritative Answer) bit set.
    *   Local records are served with a fixed short TTL of 60 seconds (`LOCAL_DNS_TTL_SECS`).
4.  **Security & Public TLD Isolation**:
    *   Queries for public domains (e.g., `example.com`, `google.com`, `apple.com`) are **never** intercepted by local DHCP hostnames and are strictly resolved via upstream DNS servers.
5.  **Multicast DNS (`.local`) Query Isolation (RFC 6762)**:
    *   Queries for `*.local` received on standard unicast DNS port 53 are **never forwarded upstream to WAN resolvers** (preventing internal LAN query leaks and redundant WAN traffic).
    *   The forwarder immediately returns an authoritative `NXDOMAIN` on port 53, allowing mDNS-capable clients to resolve peer-to-peer over UDP port 5353.

---

## 5. Limitations

*   **Upstream Timeout**: Upstream queries time out after 3 seconds (`UPSTREAM_TIMEOUT`), at which point the pending query entry is evicted to prevent memory growth.
