//! Pending identity repo for the in-memory store.

use async_trait::async_trait;
use re0auth_api::Unix;
use re0auth_api::ports::{PendingIdentity, PendingIdentityRepo, RepoError, RepoResult};

use super::MemoryStore;

#[async_trait]
impl PendingIdentityRepo for MemoryStore {
    async fn insert(&self, pending: &PendingIdentity) -> RepoResult<()> {
        let mut inner = self.lock();
        if inner.pending_identities.contains_key(&pending.ticket_hash) {
            return Err(RepoError::Conflict("pending identity ticket"));
        }
        inner
            .pending_identities
            .insert(pending.ticket_hash.clone(), pending.clone());
        Ok(())
    }

    async fn find_active(
        &self,
        ticket_hash: &[u8],
        now: Unix,
    ) -> RepoResult<Option<PendingIdentity>> {
        let inner = self.lock();
        let Some(entry) = inner.pending_identities.get(ticket_hash) else {
            return Ok(None);
        };
        if entry.consumed_at.is_some() || entry.expires_at <= now {
            return Ok(None);
        }
        Ok(Some(entry.clone()))
    }

    async fn consume(&self, ticket_hash: &[u8], now: Unix) -> RepoResult<PendingIdentity> {
        let mut inner = self.lock();
        let Some(entry) = inner.pending_identities.get_mut(ticket_hash) else {
            return Err(RepoError::NotFound);
        };
        if entry.consumed_at.is_some() {
            return Err(RepoError::AlreadyConsumed);
        }
        if entry.expires_at <= now {
            return Err(RepoError::Expired);
        }
        entry.consumed_at = Some(now);
        Ok(entry.clone())
    }

    async fn purge_expired(&self, before: Unix) -> RepoResult<u64> {
        let mut inner = self.lock();
        let previous = inner.pending_identities.len();
        inner.pending_identities.retain(|_, entry| {
            entry.expires_at > before && entry.consumed_at.is_none_or(|at| at > before)
        });
        Ok((previous - inner.pending_identities.len()) as u64)
    }
}
