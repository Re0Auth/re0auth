//! Asynchronous upstream revocation outbox (F-6).
//!
//! When an upstream provider cannot confirm revocation synchronously, the local
//! binding is still revoked atomically together with an encrypted outbox item,
//! and a scheduled task drains retries in the background.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use re0auth_api::audit::{AuditAction, SecurityFact};
use re0auth_api::connector::{ConnectorAuth, ConnectorRegistry};
use re0auth_api::ports::{
    Binding, BindingStatus, PendingUpstreamRevocation as OutboxEntry, RepoError, Storage,
};
use re0auth_api::schedule::{ScheduledTask, TaskError};
use re0auth_api::secret::{SealedSecret, SecretSealer};
use re0auth_api::{Clock, Unix, UserId};

use crate::auth::{AuthError, BindingRevocationSummary, FailedRevocation};
use crate::binding::BindingService;
use crate::credentials::StoredCredential;
use crate::gateway::connector_id_for_name;

const OUTBOX_BATCH_LIMIT: u32 = 50;
const INITIAL_RETRY_DELAY_SECS: i64 = 60;
const MAX_RETRY_DELAY_SECS: i64 = 3600;

impl BindingService {
    /// Revokes every non-revoked binding in `bindings` locally and schedules
    /// upstream notification in the outbox whenever a synchronous call fails.
    pub(crate) async fn cascade_revoke_bindings(
        &self,
        bindings: Vec<Binding>,
        actor: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let now = self.clock.now();
        let mut revoked = 0u64;
        let mut queued = 0u64;
        let mut revoked_ids = Vec::new();
        let mut failed = Vec::new();
        let mut promoted_default_id = None;
        let multi = bindings.len() > 1;

        for binding in bindings {
            if binding.status == BindingStatus::Revoked {
                continue;
            }
            let outbox = self.try_revoke_upstream_or_enqueue(&binding, now).await;
            let was_queued = outbox.is_some();

            let fact = SecurityFact::new(
                AuditAction::BindingRevoked,
                now,
                format!("binding:{}", binding.id.0),
            )
            .actor(actor)
            .with_request_id(correlation_id);
            match self
                .storage
                .bindings()
                .revoke_with_outbox(&binding.id, outbox.as_ref(), &fact, now)
                .await
            {
                Ok(promoted) => {
                    revoked_ids.push(binding.id);
                    revoked += 1;
                    if was_queued {
                        queued += 1;
                    }
                    if !multi {
                        promoted_default_id = promoted.map(|id| id.0.to_string());
                    }
                }
                Err(RepoError::NotFound) => {}
                Err(error) => {
                    tracing::warn!(
                        binding = %binding.id.0,
                        error = %error,
                        "cascade revoke failed locally"
                    );
                    failed.push(FailedRevocation {
                        id: binding.id.0.to_string(),
                        upstream: binding.upstream_id.clone(),
                        reason: "local_storage_error",
                    });
                }
            }
        }
        self.cache.invalidate_bindings(&revoked_ids).await;
        Ok(BindingRevocationSummary {
            revoked,
            queued,
            failed,
            promoted_default_id,
        })
    }

    async fn try_revoke_upstream_or_enqueue(
        &self,
        binding: &Binding,
        now: Unix,
    ) -> Option<OutboxEntry> {
        let Ok(Some((sealed, credential))) = self.load_sealed_and_token(&binding.id).await else {
            return None;
        };
        let Ok(endpoint) = self.lookup(&binding.upstream_id).await else {
            return None;
        };
        match self.auth.revoke_token(&endpoint, &credential).await {
            Ok(()) => None,
            Err(error) => Some(OutboxEntry {
                id: Uuid::now_v7().to_string(),
                binding_id: binding.id,
                upstream_id: binding.upstream_id.clone(),
                sealed,
                attempts: 1,
                next_retry_at: now + INITIAL_RETRY_DELAY_SECS,
                last_error: Some(truncate_error(&error.to_string())),
                created_at: now,
                updated_at: now,
            }),
        }
    }

    async fn load_sealed_and_token(
        &self,
        binding_id: &re0auth_api::BindingId,
    ) -> Result<Option<(SealedSecret, re0auth_api::SecretString)>, crate::binding::BindingError>
    {
        let Some(sealed) = self
            .storage
            .bindings()
            .load_sub_credential(binding_id)
            .await
            .map_err(|error| crate::binding::BindingError::Internal(error.to_string()))?
        else {
            return Ok(None);
        };
        let raw = self
            .sealer
            .open(binding_id, &sealed)
            .map_err(|error| crate::binding::BindingError::Internal(error.to_string()))?;
        let token = StoredCredential::decode(&raw).revocation_token();
        Ok(Some((sealed, token)))
    }
}

/// Drains queued upstream revocations via `re0auth_runtime::Scheduler`.
pub struct UpstreamRevocationDrainJob {
    storage: Arc<dyn Storage>,
    connectors: Arc<dyn ConnectorRegistry>,
    auth: Arc<dyn ConnectorAuth>,
    sealer: Arc<dyn SecretSealer>,
    clock: Arc<dyn Clock>,
    interval: Duration,
}

impl UpstreamRevocationDrainJob {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        connectors: Arc<dyn ConnectorRegistry>,
        auth: Arc<dyn ConnectorAuth>,
        sealer: Arc<dyn SecretSealer>,
        clock: Arc<dyn Clock>,
        interval: Duration,
    ) -> Self {
        Self {
            storage,
            connectors,
            auth,
            sealer,
            clock,
            interval,
        }
    }

    async fn drain_one(&self, entry: OutboxEntry, now: Unix) -> Result<(), String> {
        let Ok(endpoint) = self
            .connectors
            .resolve(&connector_id_for_name(&entry.upstream_id))
            .await
        else {
            self.storage
                .upstream_revocations()
                .delete(&entry.id)
                .await
                .map_err(|error| error.to_string())?;
            return Ok(());
        };
        let Ok(raw) = self.sealer.open(&entry.binding_id, &entry.sealed) else {
            self.storage
                .upstream_revocations()
                .delete(&entry.id)
                .await
                .map_err(|error| error.to_string())?;
            return Ok(());
        };
        let token = StoredCredential::decode(&raw).revocation_token();
        match self.auth.revoke_token(&endpoint, &token).await {
            Ok(()) => {
                self.storage
                    .upstream_revocations()
                    .delete(&entry.id)
                    .await
                    .map_err(|error| error.to_string())?;
                Ok(())
            }
            Err(error) => {
                let next_attempts = entry.attempts.saturating_add(1);
                let shift = next_attempts.min(10);
                let delay = (INITIAL_RETRY_DELAY_SECS << (shift.saturating_sub(1)))
                    .min(MAX_RETRY_DELAY_SECS);
                let next_retry_at = now + delay;
                let msg = truncate_error(&error.to_string());
                self.storage
                    .upstream_revocations()
                    .mark_retry(&entry.id, next_attempts, next_retry_at, &msg, now)
                    .await
                    .map_err(|err| err.to_string())?;
                Err(msg)
            }
        }
    }
}

#[async_trait]
impl ScheduledTask for UpstreamRevocationDrainJob {
    fn name(&self) -> &'static str {
        "upstream-revocation-drain"
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    async fn run(&self) -> Result<(), TaskError> {
        let now = self.clock.now();
        let due = self
            .storage
            .upstream_revocations()
            .list_due(now, OUTBOX_BATCH_LIMIT)
            .await
            .map_err(|error| TaskError::failed(error.to_string()))?;
        let mut errors = Vec::new();
        for entry in due {
            if let Err(err) = self.drain_one(entry, now).await {
                errors.push(err);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(TaskError::failed(format!(
                "{} upstream revocation retry item(s) still pending",
                errors.len()
            )))
        }
    }
}

fn truncate_error(error: &str) -> String {
    const MAX: usize = 240;
    if error.chars().count() <= MAX {
        error.to_string()
    } else {
        error.chars().take(MAX).collect()
    }
}
