use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const DEFAULT_DNS_RATE_LIMIT_PER_SEC: f64 = 100.0;
pub const DEFAULT_DNS_BURST_QUOTA: f64 = 150.0;
pub const DEFAULT_GLOBAL_DNS_RATE_LIMIT_PER_SEC: f64 = 1000.0;
pub const DEFAULT_GLOBAL_DNS_BURST_QUOTA: f64 = 1500.0;
pub const IDLE_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_RATE_LIMITER_CLIENTS: usize = 4096;
const CAPACITY_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const RATE_LIMITER_MIN_SHRINK_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
struct ClientBucket {
    tokens: f64,
    last_update: Instant,
}

impl ClientBucket {
    fn new(max_burst: f64, now: Instant) -> Self {
        Self {
            tokens: max_burst,
            last_update: now,
        }
    }

    fn take_token(&mut self, now: Instant, rate_per_sec: f64, max_burst: f64) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_update)
            .as_secs_f64();
        self.last_update = now;
        self.tokens = (self.tokens + elapsed * rate_per_sec).min(max_burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct DnsRateLimiter {
    clients: HashMap<Ipv4Addr, ClientBucket>,
    global_bucket: ClientBucket,
    rate_per_sec: f64,
    max_burst: f64,
    global_rate_per_sec: f64,
    global_max_burst: f64,
    max_clients: usize,
    last_capacity_sweep: Option<Instant>,
}

impl DnsRateLimiter {
    pub fn new(rate_per_sec: f64, max_burst: f64) -> Self {
        Self::with_limits(
            rate_per_sec,
            max_burst,
            DEFAULT_GLOBAL_DNS_RATE_LIMIT_PER_SEC.max(rate_per_sec),
            DEFAULT_GLOBAL_DNS_BURST_QUOTA.max(max_burst),
            MAX_RATE_LIMITER_CLIENTS,
        )
    }

    pub fn with_limits(
        rate_per_sec: f64,
        max_burst: f64,
        global_rate_per_sec: f64,
        global_max_burst: f64,
        max_clients: usize,
    ) -> Self {
        let now = Instant::now();
        let clamped_global_burst = global_max_burst.max(1.0);
        Self {
            clients: HashMap::new(),
            global_bucket: ClientBucket::new(clamped_global_burst, now),
            rate_per_sec: rate_per_sec.max(1.0),
            max_burst: max_burst.max(1.0),
            global_rate_per_sec: global_rate_per_sec.max(1.0),
            global_max_burst: clamped_global_burst,
            max_clients: max_clients.max(1),
            last_capacity_sweep: None,
        }
    }

    fn has_capacity_for_new_client(&mut self, now: Instant) -> bool {
        if self.clients.len() < self.max_clients {
            return true;
        }
        let should_sweep = self
            .last_capacity_sweep
            .is_none_or(|prev| now.saturating_duration_since(prev) >= CAPACITY_SWEEP_INTERVAL);
        if should_sweep {
            self.last_capacity_sweep = Some(now);
            self.retain_recent();
        }
        self.clients.len() < self.max_clients
    }

    pub fn check(&mut self, client_ip: &Ipv4Addr) -> bool {
        let now = Instant::now();
        if !self
            .global_bucket
            .take_token(now, self.global_rate_per_sec, self.global_max_burst)
        {
            return false;
        }

        if let Some(bucket) = self.clients.get_mut(client_ip) {
            return bucket.take_token(now, self.rate_per_sec, self.max_burst);
        }
        if !self.has_capacity_for_new_client(now) {
            return false;
        }

        let mut bucket = ClientBucket::new(self.max_burst, now);
        let allowed = bucket.take_token(now, self.rate_per_sec, self.max_burst);
        self.clients.insert(*client_ip, bucket);
        allowed
    }

    pub fn retain_recent(&mut self) {
        let now = Instant::now();
        self.clients.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_update) <= IDLE_CLIENT_TIMEOUT
        });
        if self.clients.capacity() > RATE_LIMITER_MIN_SHRINK_CAPACITY
            && self.clients.len().saturating_mul(4) < self.clients.capacity()
        {
            let target = RATE_LIMITER_MIN_SHRINK_CAPACITY.max(self.clients.len().saturating_mul(2));
            self.clients.shrink_to(target);
        }
    }
}

impl Default for DnsRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_RATE_LIMIT_PER_SEC, DEFAULT_DNS_BURST_QUOTA)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    #[test]
    fn test_dns_rate_limiter_burst_and_blocking() {
        let mut limiter = DnsRateLimiter::new(10.0, 5.0);
        let client = Ipv4Addr::new(192, 168, 1, 100);

        for _ in 0..5 {
            assert!(limiter.check(&client), "Burst query should be allowed");
        }
        assert!(
            !limiter.check(&client),
            "Query exceeding burst should be blocked"
        );
    }

    #[test]
    fn test_dns_rate_limiter_client_isolation() {
        let mut limiter = DnsRateLimiter::new(10.0, 2.0);
        let client_a = Ipv4Addr::new(192, 168, 1, 100);
        let client_b = Ipv4Addr::new(192, 168, 1, 101);

        assert!(limiter.check(&client_a));
        assert!(limiter.check(&client_a));
        assert!(!limiter.check(&client_a));

        assert!(limiter.check(&client_b));
        assert!(limiter.check(&client_b));
        assert!(!limiter.check(&client_b));
    }

    #[test]
    fn test_dns_rate_limiter_refill() {
        let mut limiter = DnsRateLimiter::new(20.0, 1.0);
        let client = Ipv4Addr::new(192, 168, 1, 100);

        assert!(limiter.check(&client));
        assert!(!limiter.check(&client));

        sleep(Duration::from_millis(100));
        assert!(limiter.check(&client), "Token should have refilled");
    }

    #[test]
    fn test_dns_rate_limiter_retain_recent() {
        let mut limiter = DnsRateLimiter::default();
        let client = Ipv4Addr::new(192, 168, 1, 50);
        assert!(limiter.check(&client));
        assert_eq!(limiter.clients.len(), 1);
        limiter.retain_recent();
        assert_eq!(limiter.clients.len(), 1);
    }

    #[test]
    fn test_dns_rate_limiter_rejects_new_clients_at_capacity_without_eviction_scan() {
        let mut limiter = DnsRateLimiter::with_limits(10.0, 2.0, 100.0, 100.0, 4);
        for i in 1..=4u8 {
            assert!(limiter.check(&Ipv4Addr::new(192, 168, 1, i)));
        }
        assert_eq!(limiter.clients.len(), 4);

        // New unknown clients beyond max_clients are rejected in O(1) while existing clients stay served.
        assert!(!limiter.check(&Ipv4Addr::new(192, 168, 1, 5)));
        assert_eq!(limiter.clients.len(), 4);
        assert!(limiter.check(&Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn test_dns_rate_limiter_global_cap_blocks_spoofed_ip_flood() {
        let mut limiter = DnsRateLimiter::with_limits(100.0, 150.0, 10.0, 3.0, 4096);
        assert!(limiter.check(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(limiter.check(&Ipv4Addr::new(192, 168, 1, 2)));
        assert!(limiter.check(&Ipv4Addr::new(192, 168, 1, 3)));
        assert!(
            !limiter.check(&Ipv4Addr::new(192, 168, 1, 4)),
            "Global burst cap must drop spoofed-IP flood packets"
        );
    }
}
