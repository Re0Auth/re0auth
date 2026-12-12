//! Response cache backed by `moka` (INV-CACHE-01/-02/-03).
//!
//! **`moka` is used as a concurrent map, not as a TTL cache.** Its expiry clock
//! is `std::time::Instant`, hard-wired at construction; its `Mocked` variant is
//! `#[cfg(test)]`-only and there is no public injection point. Using
//! `time_to_live` would therefore make every expiry test sleep, and would leave
//! the stale window — which the outage path depends on — unrepresentable.
//!
//! Instead each entry carries its own absolute deadlines, computed from the
//! injected [`Clock`](re0auth_api::Clock), exactly as the in-memory reference
//! implementation does. `moka` contributes concurrent eviction, size-bounded
//! capacity and cheap concurrent reads; everything time-related stays ours.
//!
//! Entries are never given a `moka` TTL, so a stale entry survives until
//! overwritten or swept. The stale deadline is enforced on read, which is where
//! it matters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use moka::future::Cache as Moka;
use moka::notification::RemovalCause;
use moka::sync::Cache as SyncMoka;
use re0auth_api::cache::{Cache, CachedResponse, FailureCache};
use re0auth_api::connector::UpstreamError;
use re0auth_api::{BindingId, Clock};

/// How long past its fresh TTL an entry may still be served during an outage.
///
/// `test-v1.3.md` §6.8 caps stale data at 1800 s.
pub const STALE_GRACE: Duration = Duration::from_secs(1_800);

/// What is actually stored: the response plus our own two deadlines.
#[derive(Clone)]
struct Entry {
    response: CachedResponse,
    fresh_until: i64,
    stale_until: i64,
    generation: u64,
}

type BindingIndex = Arc<Mutex<HashMap<BindingId, HashMap<String, u64>>>>;

fn binding_id_from_key(key: &str) -> Option<BindingId> {
    let rest = key.strip_prefix("binding:")?;
    let (raw_id, _) = rest.split_once(':')?;
    uuid::Uuid::parse_str(raw_id).ok().map(BindingId)
}

fn binding_id_from_exact_prefix(prefix: &str) -> Option<BindingId> {
    let raw_id = prefix.strip_prefix("binding:")?.strip_suffix(':')?;
    uuid::Uuid::parse_str(raw_id).ok().map(BindingId)
}

fn remove_indexed_key(index: &BindingIndex, binding: BindingId, key: &str, expected_gen: u64) {
    let mut guard = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let remove_binding = if let Some(keys) = guard.get_mut(&binding) {
        if keys.get(key).copied() == Some(expected_gen) {
            keys.remove(key);
        }
        keys.is_empty()
    } else {
        false
    };
    if remove_binding {
        guard.remove(&binding);
    }
}

/// `moka`-backed cache with the port's expiry semantics.
pub struct MokaCache {
    entries: Moka<String, Entry>,
    by_binding: BindingIndex,
    next_gen: AtomicU64,
    clock: Arc<dyn Clock>,
}

impl MokaCache {
    /// Builds a cache whose combined key and response-body weights are bounded
    /// by `max_weight`.
    ///
    /// A capacity is required rather than optional: an unbounded process-local
    /// cache is a memory leak with a friendly name, and the whole point of
    /// taking `moka` was to get eviction. JSON responses and binary assets use
    /// separate instances so their budgets cannot evict one another.
    #[must_use]
    pub fn new(max_weight: u64, clock: Arc<dyn Clock>) -> Self {
        let by_binding: BindingIndex = Arc::new(Mutex::new(HashMap::new()));
        let index_on_evict = Arc::clone(&by_binding);
        let entries = Moka::builder()
            .max_capacity(max_weight)
            // Weight by body size so one 4 MiB response cannot silently occupy
            // the space of thousands of small ones.
            .weigher(|key: &String, entry: &Entry| {
                let body = u32::try_from(entry.response.body().len()).unwrap_or(u32::MAX);
                let key_len = u32::try_from(key.len()).unwrap_or(u32::MAX);
                body.saturating_add(key_len).saturating_add(1)
            })
            .eviction_listener(move |key: Arc<String>, entry: Entry, cause| {
                if cause != RemovalCause::Replaced
                    && let Some(binding_id) = binding_id_from_key(&key)
                {
                    remove_indexed_key(&index_on_evict, binding_id, &key, entry.generation);
                }
            })
            .build();
        Self {
            entries,
            by_binding,
            next_gen: AtomicU64::new(1),
            clock,
        }
    }

    /// Builds the positive binary-asset cache with its independent byte budget.
    /// Keys and the per-entry weight marker are included in the accounting.
    #[must_use]
    pub fn new_asset(asset_max_bytes: u64, clock: Arc<dyn Clock>) -> Self {
        Self::new(asset_max_bytes, clock)
    }

    fn fresh_until(now: i64, fresh_for: Duration) -> i64 {
        now.saturating_add(i64::try_from(fresh_for.as_secs()).unwrap_or(i64::MAX))
    }

    fn stale_until(fresh_until: i64) -> i64 {
        fresh_until.saturating_add(i64::try_from(STALE_GRACE.as_secs()).unwrap_or(i64::MAX))
    }
}

const MAX_FAILURE_ENTRIES: u64 = 10_000;

#[derive(Clone)]
struct FailureEntry {
    error: UpstreamError,
    expires_at: i64,
}

/// Synchronous negative cache for asset requests whose upstream recently failed.
///
/// As with [`MokaCache`], expiry uses the application clock rather than moka's
/// monotonic clock. Expired entries may remain in the map until eviction, but
/// they can never be returned by [`FailureCache::get`].
pub struct MokaFailureCache {
    entries: SyncMoka<String, FailureEntry>,
    clock: Arc<dyn Clock>,
}

impl MokaFailureCache {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            entries: SyncMoka::builder()
                .max_capacity(MAX_FAILURE_ENTRIES)
                .build(),
            clock,
        }
    }
}

impl FailureCache for MokaFailureCache {
    fn get(&self, key: &str) -> Option<UpstreamError> {
        let entry = self.entries.get(key)?;
        (self.clock.now() < entry.expires_at).then_some(entry.error)
    }

    fn put(&self, key: String, error: UpstreamError, ttl: Duration) {
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        let expires_at = self.clock.now().saturating_add(ttl_secs);
        self.entries.insert(key, FailureEntry { error, expires_at });
    }
}

impl std::fmt::Debug for MokaFailureCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MokaFailureCache")
            .field("entries", &self.entries.entry_count())
            .finish()
    }
}

impl std::fmt::Debug for MokaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MokaCache")
            .field("entries", &self.entries.entry_count())
            .finish()
    }
}

#[async_trait]
impl Cache for MokaCache {
    async fn get(&self, key: &str) -> Option<CachedResponse> {
        let now = self.clock.now();
        let entry = self.entries.get(key).await?;
        (now < entry.fresh_until).then(|| entry.response.as_fresh())
    }

    async fn get_any(&self, key: &str) -> Option<CachedResponse> {
        let now = self.clock.now();
        let entry = self.entries.get(key).await?;
        if now >= entry.stale_until {
            return None;
        }
        Some(if now >= entry.fresh_until {
            entry.response.as_stale()
        } else {
            entry.response.as_fresh()
        })
    }

    async fn put(&self, key: &str, value: &CachedResponse, fresh_for: Duration) {
        let now = self.clock.now();
        let fresh_until = Self::fresh_until(now, fresh_for);
        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        if let Some(binding_id) = binding_id_from_key(key) {
            let mut guard = self
                .by_binding
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .entry(binding_id)
                .or_default()
                .insert(key.to_string(), generation);
        }
        self.entries
            .insert(
                key.to_string(),
                Entry {
                    response: value.as_fresh(),
                    fresh_until,
                    stale_until: Self::stale_until(fresh_until),
                    generation,
                },
            )
            .await;
    }

    async fn invalidate(&self, prefix: &str) -> usize {
        if let Some(binding_id) = binding_id_from_exact_prefix(prefix) {
            let doomed: Vec<(String, u64)> = {
                let guard = self
                    .by_binding
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .get(&binding_id)
                    .map(|keys| keys.iter().map(|(k, g)| (k.clone(), *g)).collect())
                    .unwrap_or_default()
            };
            let mut removed = 0;
            for (key, generation) in doomed {
                if self.entries.remove(&key).await.is_some() {
                    removed += 1;
                }
                remove_indexed_key(&self.by_binding, binding_id, &key, generation);
            }
            return removed;
        }

        if let Some(binding_id) = binding_id_from_key(prefix) {
            let doomed: Vec<(String, u64)> = {
                let guard = self
                    .by_binding
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .get(&binding_id)
                    .map(|keys| {
                        keys.iter()
                            .filter(|(k, _)| k.starts_with(prefix))
                            .map(|(k, g)| (k.clone(), *g))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut removed = 0;
            for (key, generation) in doomed {
                if self.entries.remove(&key).await.is_some() {
                    removed += 1;
                }
                remove_indexed_key(&self.by_binding, binding_id, &key, generation);
            }
            return removed;
        }

        // Fallback for non-binding prefixes (e.g. `"shared:"` or `""`):
        // collect first so we do not await inside moka's segment scan lock.
        let doomed: Vec<(String, u64)> = self
            .entries
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, entry)| (key.as_ref().clone(), entry.generation))
            .collect();
        let mut removed = 0;
        for (key, generation) in doomed {
            if self.entries.remove(&key).await.is_some() {
                removed += 1;
            }
            if let Some(binding_id) = binding_id_from_key(&key) {
                remove_indexed_key(&self.by_binding, binding_id, &key, generation);
            }
        }
        removed
    }

    async fn invalidate_bindings(&self, bindings: &[BindingId]) -> usize {
        if bindings.is_empty() {
            return 0;
        }
        let doomed: Vec<(BindingId, String, u64)> = {
            let guard = self
                .by_binding
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            bindings
                .iter()
                .flat_map(|&binding_id| {
                    guard.get(&binding_id).into_iter().flat_map(move |keys| {
                        keys.iter()
                            .map(move |(key, generation)| (binding_id, key.clone(), *generation))
                    })
                })
                .collect()
        };
        let mut removed = 0;
        for (binding_id, key, generation) in doomed {
            if self.entries.remove(&key).await.is_some() {
                removed += 1;
            }
            remove_indexed_key(&self.by_binding, binding_id, &key, generation);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re0auth_api::Unix;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct TestClock(Arc<AtomicI64>);

    impl Clock for TestClock {
        fn now(&self) -> Unix {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn setup() -> (Arc<TestClock>, MokaCache) {
        let clock = Arc::new(TestClock(Arc::new(AtomicI64::new(1_000))));
        let cache = MokaCache::new(100, clock.clone());
        (clock, cache)
    }

    #[tokio::test]
    async fn the_contract_suite_passes() {
        let (clock, cache) = setup();
        let advance = clock.clone();
        re0auth_contract::cache_contract_suite(&cache, move |seconds| {
            advance.0.fetch_add(seconds, Ordering::SeqCst);
        })
        .await;
    }

    #[test]
    fn failure_hits_are_synchronous() {
        let clock = Arc::new(TestClock(Arc::new(AtomicI64::new(1_000))));
        let cache = MokaFailureCache::new(clock);

        cache.put(
            "shared:phisong:jacket".into(),
            UpstreamError::NotFound,
            Duration::from_secs(5),
        );

        assert_eq!(
            cache.get("shared:phisong:jacket"),
            Some(UpstreamError::NotFound)
        );
    }

    #[test]
    fn failure_entries_expire_after_five_seconds_on_the_injected_clock() {
        let clock = Arc::new(TestClock(Arc::new(AtomicI64::new(1_000))));
        let cache = MokaFailureCache::new(clock.clone());
        cache.put(
            "asset".into(),
            UpstreamError::Unavailable,
            Duration::from_secs(5),
        );

        clock.0.store(1_004, Ordering::SeqCst);
        assert_eq!(cache.get("asset"), Some(UpstreamError::Unavailable));
        clock.0.store(1_005, Ordering::SeqCst);
        assert_eq!(cache.get("asset"), None);
    }

    #[test]
    fn failure_cache_is_bounded_to_ten_thousand_entries() {
        let clock = Arc::new(TestClock(Arc::new(AtomicI64::new(1_000))));
        let cache = MokaFailureCache::new(clock);
        for index in 0..=MAX_FAILURE_ENTRIES {
            cache.put(
                format!("asset:{index}"),
                UpstreamError::Unavailable,
                Duration::from_secs(5),
            );
        }
        cache.entries.run_pending_tasks();

        assert!(cache.entries.entry_count() <= MAX_FAILURE_ENTRIES);
    }

    #[tokio::test]
    async fn positive_asset_capacity_is_enforced_by_weight() {
        let clock = Arc::new(TestClock(Arc::new(AtomicI64::new(1_000))));
        // Each three-byte response has weight five: one key byte, three body
        // bytes and the per-entry marker. Both together exceed the budget.
        let cache = MokaCache::new_asset(7, clock);
        let response = CachedResponse::new("image/png", vec![0; 3]);
        cache.put("a", &response, Duration::from_secs(60)).await;
        cache.put("b", &response, Duration::from_secs(60)).await;
        cache.entries.run_pending_tasks().await;

        let weight: usize = cache
            .entries
            .iter()
            .map(|(key, entry)| key.len() + entry.response.body().len() + 1)
            .sum();
        assert!(weight <= 7);
    }

    #[tokio::test]
    async fn a_prefix_sweep_leaves_other_bindings_alone() {
        // The reference implementation proves this too, but `moka`'s iterator
        // and invalidation are different code, so the property is re-asserted
        // against the adapter that actually ships.
        let (_clock, cache) = setup();
        let revoked = re0auth_api::BindingId::new();
        let other = re0auth_api::BindingId::new();
        let value = CachedResponse::new("application/json", b"x".to_vec());
        for resource in ["scores", "profile"] {
            cache
                .put(
                    &re0auth_api::cache::key(&revoked, "phigros", resource),
                    &value,
                    Duration::from_secs(60),
                )
                .await;
        }
        let survivor = re0auth_api::cache::key(&other, "phigros", "scores");
        cache.put(&survivor, &value, Duration::from_secs(60)).await;

        let removed = cache
            .invalidate(&re0auth_api::cache::binding_prefix(&revoked))
            .await;
        assert_eq!(removed, 2);
        assert!(cache.get(&survivor).await.is_some());
    }

    #[tokio::test]
    async fn bulk_binding_sweep_only_removes_the_requested_bindings() {
        let (_clock, cache) = setup();
        let first = re0auth_api::BindingId::new();
        let second = re0auth_api::BindingId::new();
        let survivor = re0auth_api::BindingId::new();
        let value = CachedResponse::new("application/json", b"x".to_vec());
        for binding in [first, second, survivor] {
            cache
                .put(
                    &re0auth_api::cache::key(&binding, "phigros", "scores"),
                    &value,
                    Duration::from_secs(60),
                )
                .await;
        }

        let removed = cache.invalidate_bindings(&[first, second]).await;
        assert_eq!(removed, 2);
        let survivor_key = re0auth_api::cache::key(&survivor, "phigros", "scores");
        assert!(cache.get(&survivor_key).await.is_some());
    }

    #[tokio::test]
    async fn binding_index_cleans_up_on_invalidate_and_reinsert() {
        let (_clock, cache) = setup();
        let binding = re0auth_api::BindingId::new();
        let key = re0auth_api::cache::key(&binding, "phigros", "scores");
        let value = CachedResponse::new("application/json", b"x".to_vec());

        cache.put(&key, &value, Duration::from_secs(60)).await;
        assert_eq!(cache.invalidate_bindings(&[binding]).await, 1);
        assert!(
            cache
                .by_binding
                .lock()
                .expect("index")
                .get(&binding)
                .is_none(),
            "empty binding bucket must be pruned"
        );

        cache.put(&key, &value, Duration::from_secs(60)).await;
        assert!(cache.get(&key).await.is_some());
        assert_eq!(
            cache
                .invalidate(&re0auth_api::cache::binding_prefix(&binding))
                .await,
            1
        );
        assert!(cache.by_binding.lock().expect("index").is_empty());
    }
}
