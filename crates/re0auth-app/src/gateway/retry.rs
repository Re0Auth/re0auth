use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use re0auth_api::connector::{FaultClass, UpstreamError};
use re0auth_api::observer::GatewayObserver;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) const MAX_ATTEMPTS: u32 = 3;
const RETRY_BASE_MS: u64 = 100;

/// Only transport failures are worth a second attempt.
///
/// Every business outcome (401/403/404/400/422) is permanent for this request,
/// and a 500 was mapped to Internal before reaching here.
pub(super) fn retryable(error: &UpstreamError) -> bool {
    matches!(
        error,
        UpstreamError::Unavailable
            | UpstreamError::Timeout
            | UpstreamError::RateLimited { .. }
            | UpstreamError::Busy { .. }
    )
}

/// Keeps the in-flight gauge balanced even when a request future is cancelled.
pub(super) struct InflightObserver {
    pub(super) observer: Arc<dyn GatewayObserver>,
    pub(super) connector: String,
}

impl Drop for InflightObserver {
    fn drop(&mut self) {
        self.observer.upstream_inflight(&self.connector, -1);
    }
}

pub(super) fn fault_label(error: &UpstreamError) -> &'static str {
    match error.fault_class() {
        FaultClass::Business => "business",
        _ => "internal",
    }
}

pub(super) fn retry_reason(error: &UpstreamError) -> &'static str {
    match error {
        UpstreamError::RateLimited { .. } => "rate_limited",
        UpstreamError::Busy { .. } => "busy",
        UpstreamError::Timeout => "timeout",
        UpstreamError::Overloaded => "capacity",
        _ => "unavailable",
    }
}

/// Per-connector and per-resource request permits.
///
/// `ByteBudget` bounds bytes; this bounds concurrent requests, which is the gap
/// for small high-QPS responses. A missing entry means "no limit" so tests and
/// embedded deployments keep working without extra wiring.
#[derive(Default)]
pub struct RequestLimits {
    connectors: HashMap<String, Arc<Semaphore>>,
    resources: HashMap<(String, String), Arc<Semaphore>>,
    wait: Duration,
}

impl RequestLimits {
    #[must_use]
    pub fn new(wait_ms: u64) -> Self {
        Self {
            wait: Duration::from_millis(wait_ms.min(100)),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_connector(mut self, connector: &str, max: usize) -> Self {
        if max > 0 {
            self.connectors
                .insert(connector.to_string(), Arc::new(Semaphore::new(max)));
        }
        self
    }

    #[must_use]
    pub fn with_resource(mut self, connector: &str, resource: &str, max: usize) -> Self {
        if max > 0 {
            self.resources.insert(
                (connector.to_string(), resource.to_string()),
                Arc::new(Semaphore::new(max)),
            );
        }
        self
    }

    pub(super) async fn acquire(
        &self,
        connector: &str,
        resource: &str,
    ) -> Result<Option<OwnedSemaphorePermit>, ()> {
        let semaphore = self
            .resources
            .get(&(connector.to_string(), resource.to_string()))
            .or_else(|| self.connectors.get(connector));
        let Some(semaphore) = semaphore else {
            return Ok(None);
        };
        if self.wait.is_zero() {
            return semaphore
                .clone()
                .try_acquire_owned()
                .map(Some)
                .map_err(|_| ());
        }
        match tokio::time::timeout(self.wait, semaphore.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(Some(permit)),
            _ => Err(()),
        }
    }
}

/// Exponential backoff with jitter, or the upstream's own hint.
///
/// A bad `Retry-After: 3600` must not hold a request for an hour, so the hint is
/// capped. Jitter keeps instances that failed together from retrying together;
/// it deliberately does not go through the clock port.
pub(super) fn retry_delay(error: &UpstreamError, attempt: u32) -> Option<std::time::Duration> {
    if let Some(seconds) = match error {
        UpstreamError::RateLimited { retry_after_secs }
        | UpstreamError::Busy { retry_after_secs } => *retry_after_secs,
        _ => None,
    } {
        if seconds > 5 {
            return None;
        }
        return Some(
            std::time::Duration::from_millis(100).max(std::time::Duration::from_secs(seconds)),
        );
    }
    let base = RETRY_BASE_MS << (attempt - 1).min(4);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::from(elapsed.subsec_nanos()))
        .unwrap_or(0);
    Some(std::time::Duration::from_millis(base + nanos % (base + 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_hints_are_bounded_and_large_hints_stop_retrying() {
        assert_eq!(
            retry_delay(
                &UpstreamError::Busy {
                    retry_after_secs: Some(2)
                },
                1
            ),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            retry_delay(
                &UpstreamError::RateLimited {
                    retry_after_secs: Some(10)
                },
                1
            ),
            None
        );
    }
}
