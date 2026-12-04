//! Gateway request-path counters.
//!
//! Kept apart from the telemetry sink: these are exact numbers, not the lossy
//! audit ledger, and a full queue must not change them.

/// Optional, non-blocking gateway counters for hit/miss attribution.
pub trait GatewayObserver: Send + Sync {
    fn cache_hit(&self, connector: &str, resource: &str);
    fn cache_miss(&self, connector: &str, resource: &str);

    /// One upstream attempt, with `outcome` = success | business | internal.
    fn upstream_request(&self, _connector: &str, _resource: &str, _outcome: &str, _seconds: f64) {}
    /// A retry was scheduled; `reason` is a stable short class.
    fn upstream_retry(&self, _connector: &str, _resource: &str, _reason: &str) {}
    /// Current breaker state: closed | half_open | open.
    fn upstream_circuit_state(&self, _connector: &str, _state: &str) {}
    /// The breaker just transitioned into open.
    fn upstream_circuit_trip(&self, _connector: &str) {}
    /// In-flight request count delta (+1 on start, -1 on drop).
    fn upstream_inflight(&self, _connector: &str, _delta: i64) {}
    /// A request was refused by the local capacity gate.
    fn upstream_capacity_rejected(&self, _connector: &str, _resource: &str) {}
    /// Time spent waiting for a local capacity permit.
    fn upstream_capacity_wait(&self, _connector: &str, _seconds: f64) {}
    /// An upstream reply was a rate limit.
    fn upstream_rate_limited(&self, _connector: &str, _resource: &str) {}
}

/// The observer used when metrics are not wired.
pub struct NoGatewayObserver;

impl GatewayObserver for NoGatewayObserver {
    fn cache_hit(&self, _connector: &str, _resource: &str) {}
    fn cache_miss(&self, _connector: &str, _resource: &str) {}
}
