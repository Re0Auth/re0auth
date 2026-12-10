//! Upstream revocation outbox repo for the in-memory store.

use async_trait::async_trait;
use re0auth_api::Unix;
use re0auth_api::ports::{
    PendingUpstreamRevocation, RepoError, RepoResult, UpstreamRevocationOutboxRepo,
};

use super::MemoryStore;

#[async_trait]
impl UpstreamRevocationOutboxRepo for MemoryStore {
    async fn enqueue(&self, item: &PendingUpstreamRevocation) -> RepoResult<()> {
        let mut inner = self.lock();
        if inner.upstream_revocations.contains_key(&item.id) {
            return Err(RepoError::Conflict("outbox id"));
        }
        inner
            .upstream_revocations
            .insert(item.id.clone(), item.clone());
        Ok(())
    }

    async fn list_due(&self, now: Unix, limit: u32) -> RepoResult<Vec<PendingUpstreamRevocation>> {
        let inner = self.lock();
        let mut items: Vec<PendingUpstreamRevocation> = inner
            .upstream_revocations
            .values()
            .filter(|item| item.next_retry_at <= now)
            .cloned()
            .collect();
        items.sort_by_key(|item| (item.next_retry_at, item.created_at, item.id.clone()));
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(items)
    }

    async fn mark_retry(
        &self,
        id: &str,
        attempts: u32,
        next_retry_at: Unix,
        last_error: &str,
        now: Unix,
    ) -> RepoResult<()> {
        let mut inner = self.lock();
        let Some(item) = inner.upstream_revocations.get_mut(id) else {
            return Err(RepoError::NotFound);
        };
        item.attempts = attempts;
        item.next_retry_at = next_retry_at;
        item.last_error = Some(last_error.to_string());
        item.updated_at = now;
        Ok(())
    }

    async fn delete(&self, id: &str) -> RepoResult<()> {
        self.lock().upstream_revocations.remove(id);
        Ok(())
    }
}
