//! Outbox entries for asynchronous upstream credential revocation (F-6).
//!
//! Split out of `ports.rs` to stay inside the per-file line budget.

use async_trait::async_trait;

use super::{REDACTED, RepoResult};
use crate::secret::SealedSecret;
use crate::{BindingId, Unix};

/// INV-NOLOG-01: `sealed` carries encrypted credential material and is redacted.
#[derive(Clone, Eq, PartialEq)]
pub struct PendingUpstreamRevocation {
    pub id: String,
    pub binding_id: BindingId,
    pub upstream_id: String,
    pub sealed: SealedSecret,
    pub attempts: u32,
    pub next_retry_at: Unix,
    pub last_error: Option<String>,
    pub created_at: Unix,
    pub updated_at: Unix,
}

impl std::fmt::Debug for PendingUpstreamRevocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingUpstreamRevocation")
            .field("id", &self.id)
            .field("binding_id", &self.binding_id)
            .field("upstream_id", &self.upstream_id)
            .field("sealed", &REDACTED)
            .field("attempts", &self.attempts)
            .field("next_retry_at", &self.next_retry_at)
            .field("last_error", &self.last_error)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[async_trait]
pub trait UpstreamRevocationOutboxRepo: Send + Sync {
    async fn enqueue(&self, item: &PendingUpstreamRevocation) -> RepoResult<()>;
    async fn list_due(&self, now: Unix, limit: u32) -> RepoResult<Vec<PendingUpstreamRevocation>>;
    async fn mark_retry(
        &self,
        id: &str,
        attempts: u32,
        next_retry_at: Unix,
        last_error: &str,
        now: Unix,
    ) -> RepoResult<()>;
    async fn delete(&self, id: &str) -> RepoResult<()>;
}
