//! Pending external identities awaiting first-login onboarding.
//!
//! Split out of `ports.rs` to stay inside the per-file line budget.

use async_trait::async_trait;

use super::{REDACTED, RepoResult};
use crate::Unix;

/// INV-NOLOG-01: `ticket_hash` and `subject` are redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct PendingIdentity {
    pub ticket_hash: Vec<u8>,
    pub provider: String,
    pub issuer: String,
    pub subject: String,
    pub display_name: String,
    pub return_to: String,
    pub created_at: Unix,
    pub expires_at: Unix,
    pub consumed_at: Option<Unix>,
}

impl std::fmt::Debug for PendingIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingIdentity")
            .field("ticket_hash", &REDACTED)
            .field("provider", &self.provider)
            .field("issuer", &self.issuer)
            .field("subject", &REDACTED)
            .field("display_name", &self.display_name)
            .field("return_to", &self.return_to)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish()
    }
}

#[async_trait]
pub trait PendingIdentityRepo: Send + Sync {
    async fn insert(&self, pending: &PendingIdentity) -> RepoResult<()>;
    async fn find_active(
        &self,
        ticket_hash: &[u8],
        now: Unix,
    ) -> RepoResult<Option<PendingIdentity>>;
    async fn consume(&self, ticket_hash: &[u8], now: Unix) -> RepoResult<PendingIdentity>;
    async fn purge_expired(&self, before: Unix) -> RepoResult<u64>;
}
