//! Binding a user to an upstream account (INV-BIND-01..03).
//!
//! Binding is a second authorization: the user is sent to the upstream's own
//! consent screen, and what comes back is a code that only Re0Auth can redeem.
//! That is the whole reason a user never has to hand us a token.
//!
//! Three properties are load-bearing and each has a way to get it wrong:
//!
//! - the flow is tied to the session that started it, so a leaked state cannot
//!   bind either direction: an attacker cannot attach their account to a victim,
//!   and a victim's completed flow cannot be claimed by the attacker
//!   (INV-BIND-04);
//! - `return_to` is never echoed from the query string, or the callback becomes
//!   an open redirect; what may be stored there is decided by [`crate::return_to`];
//! - re-binding replaces the credential and says so in the audit trail, because
//!   "the user switched accounts" and "the user lost access" are different facts.

use std::sync::Arc;

use secrecy::ExposeSecret;

use re0auth_api::audit::{AuditAction, SecurityFact};
use re0auth_api::cache::{Cache, NoCache, binding_prefix};
use re0auth_api::connector::{
    ConnectorAuth, ConnectorEndpoint, ConnectorRegistry, ExchangedCredential, UpstreamError,
};
use re0auth_api::ports::{
    Binding, BindingQuery, BindingStatus, PendingBinding, RepoError, Storage,
};
use re0auth_api::secret::SecretSealer;
use re0auth_api::{BindingId, Clock, Random, Unix, UserId};
use re0auth_domain::gateway;
use re0auth_domain::pkce;

use crate::auth::{AuthError, BindingRevocationSummary, FailedRevocation};
use crate::credentials::StoredCredential;
use crate::gateway::connector_id_for_name;
use crate::return_to;

/// How long a binding flow stays redeemable.
///
/// Long enough for a user to log in at the upstream on a phone, short enough that
/// a state left in a browser history is not useful tomorrow.
pub const PENDING_BINDING_TTL_SECS: Unix = 600;

/// A binding flow that has been started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedBinding {
    /// URL to redirect the browser to.
    pub authorization_url: String,
    /// The state value; also handed to the upstream so the callback can be
    /// matched. Returned so tests and the HTTP layer can assert on it.
    pub state: String,
}

/// A credential captured before its binding is revoked.
///
/// Held only long enough to tell the upstream; it never reaches a caller that
/// could log it.
pub struct PendingUpstreamRevocation {
    upstream_id: String,
    credential: re0auth_api::SecretString,
}

/// A binding flow that completed.
#[derive(Debug, Clone)]
pub struct CompletedBinding {
    pub binding: Binding,
    /// True when an existing binding was replaced rather than created.
    pub rebound: bool,
    pub return_to: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BindingError {
    #[error("unknown connector")]
    UnknownConnector,
    #[error("the binding flow is no longer valid")]
    FlowNotValid,
    #[error("the connector refused the authorization code: {0}")]
    UpstreamRejected(String),
    #[error("upstream is unavailable: {0}")]
    UpstreamUnavailable(String),
    #[error("insufficient scope for this connector")]
    InsufficientScope,
    #[error("this connector does not offer browser authorization")]
    OAuthNotConfigured,
    #[error("this connector does not accept a pasted token")]
    TokenNotSupported,
    #[error("the token is empty or malformed")]
    InvalidToken,
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<UpstreamError> for BindingError {
    fn from(error: UpstreamError) -> Self {
        match error {
            UpstreamError::CredentialExpired
            | UpstreamError::Rejected
            | UpstreamError::RejectedWithDetail(_) => Self::UpstreamRejected(error.to_string()),
            UpstreamError::InsufficientScope => Self::InsufficientScope,
            // `UpstreamError` is `#[non_exhaustive]`: a variant added later must
            // degrade into "the upstream is unhappy", never into a business
            // rejection, because a business rejection tells the user to stop
            // trying and that would be a lie for a new failure mode.
            other => Self::UpstreamUnavailable(other.to_string()),
        }
    }
}

/// Starts and completes binding flows.
pub struct BindingService {
    storage: Arc<dyn Storage>,
    connectors: Arc<dyn ConnectorRegistry>,
    auth: Arc<dyn ConnectorAuth>,
    sealer: Arc<dyn SecretSealer>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    cache: Arc<dyn Cache>,
    redirect_uri: String,
    /// Upstreams whose connector declares OAuth, so a flow can be redeemed.
    ///
    /// A `ConnectorRegistry` cannot enumerate, so the list is fixed at wiring
    /// time, from the same configuration the authorization URLs come from.
    bindable: Vec<BindableUpstream>,
}

/// One upstream the portal may offer to connect.
///
/// The id is the binding key and the URL segment; the display name is only a
/// label, so renaming the provider never touches stored bindings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindableUpstream {
    pub id: String,
    pub display_name: String,
    /// Whether the browser authorization-code flow is configured.
    pub oauth: bool,
    /// Whether a pasted token can be verified against a userinfo endpoint.
    pub token: bool,
}

impl BindingService {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        connectors: Arc<dyn ConnectorRegistry>,
        auth: Arc<dyn ConnectorAuth>,
        sealer: Arc<dyn SecretSealer>,
        clock: Arc<dyn Clock>,
        random: Arc<dyn Random>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            connectors,
            auth,
            sealer,
            clock,
            random,
            cache: Arc::new(NoCache),
            redirect_uri: redirect_uri.into(),
            bindable: Vec::new(),
        }
    }

    /// Shares the response cache so a rebind can sweep its old entries.
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = cache;
        self
    }

    /// Declares which upstreams the portal may offer to connect.
    ///
    /// Only the composition root can produce this list, because a
    /// `ConnectorRegistry` resolves by id and cannot enumerate.
    #[must_use]
    pub fn with_bindable_upstreams(mut self, bindable: Vec<BindableUpstream>) -> Self {
        self.bindable = bindable;
        self
    }

    /// The upstreams a user can bind, as configured and sorted.
    #[must_use]
    pub fn bindable_upstreams(&self) -> &[BindableUpstream] {
        &self.bindable
    }

    /// Creates the flow and returns where to send the browser.
    ///
    /// The connector must exist before a flow is created: otherwise the user gets
    /// sent to an authorization page for something we cannot redeem.
    pub async fn start(
        &self,
        user: UserId,
        upstream_id: &str,
        return_to: &str,
    ) -> Result<StartedBinding, BindingError> {
        let endpoint = self.lookup(upstream_id).await?;

        let now = self.clock.now();
        let state = hex::encode(self.random.bytes(32));
        let verifier = hex::encode(self.random.bytes(32));
        let challenge = pkce::challenge_s256(&verifier);

        let url = self
            .auth
            .authorization_url(&endpoint, &state, &self.redirect_uri, Some(&challenge))
            .map_err(|error| match error {
                UpstreamError::NotFound => BindingError::OAuthNotConfigured,
                other => other.into(),
            })?;

        let revocation_generation = self
            .storage
            .bindings()
            .revocation_generation(&user, upstream_id)
            .await
            .map_err(|error| BindingError::Internal(error.to_string()))?;
        self.storage
            .pending_bindings()
            .insert(&PendingBinding {
                state_hash: pkce::sha256(state.as_bytes()).to_vec(),
                user_id: user,
                upstream_id: upstream_id.to_string(),
                pkce_verifier: verifier,
                return_to: return_to::or_fallback(return_to),
                revocation_generation,
                created_at: now,
                expires_at: now + PENDING_BINDING_TTL_SECS,
                consumed_at: None,
            })
            .await
            .map_err(|error| BindingError::Internal(error.to_string()))?;

        Ok(StartedBinding {
            authorization_url: url,
            state,
        })
    }

    /// Stores a token the user pasted, after the upstream names its subject.
    ///
    /// There is no authorization code and no pending flow: the token is the
    /// grant. The subject still comes from the upstream's userinfo response,
    /// never from the request, so a caller cannot choose whose account the
    /// binding addresses.
    pub async fn import_token(
        &self,
        user: UserId,
        upstream_id: &str,
        token: re0auth_api::SecretString,
    ) -> Result<CompletedBinding, BindingError> {
        validate_pasted_token(&token)?;
        let endpoint = self.lookup(upstream_id).await?;
        let exchanged =
            self.auth
                .import_token(&endpoint, token)
                .await
                .map_err(|error| match error {
                    UpstreamError::Rejected => BindingError::TokenNotSupported,
                    other => other.into(),
                })?;
        gateway::validate_subject(&exchanged.subject)
            .map_err(|_| BindingError::Internal("upstream returned an invalid subject".into()))?;

        let now = self.clock.now();
        let generation = self
            .storage
            .bindings()
            .revocation_generation(&user, upstream_id)
            .await
            .map_err(|error| BindingError::Internal(error.to_string()))?;
        self.commit_values(
            user,
            upstream_id.to_string(),
            generation,
            "/account".to_string(),
            exchanged,
            now,
        )
        .await
    }

    /// Redeems the callback and stores the resulting credential.
    ///
    /// The user comes from the consumed flow, never from the callback: the
    /// callback is authenticated by the state alone, and a state is a bearer
    /// value. Binding to whoever presents it would let a leaked state attach an
    /// attacker's upstream account to the victim's list.
    pub async fn complete(
        &self,
        user: UserId,
        state: &str,
        code: &str,
    ) -> Result<CompletedBinding, BindingError> {
        let now = self.clock.now();
        let state_hash = pkce::sha256(state.as_bytes());
        let pending = self
            .storage
            .pending_bindings()
            .consume(&state_hash, now)
            .await
            .map_err(|_| BindingError::FlowNotValid)?;

        // INV-BIND-04: the callback must arrive in the session that started the
        // flow. Without this, an attacker can hand the upstream URL to a victim
        // and have the victim's account bound to the attacker's user. The flow is
        // consumed before the check on purpose: a mismatched callback burns it, so
        // an attacker cannot retry against the victim's browser.
        if pending.user_id != user {
            return Err(BindingError::FlowNotValid);
        }

        let endpoint = self.lookup(&pending.upstream_id).await?;

        let verifier = if pending.pkce_verifier.is_empty() {
            None
        } else {
            Some(pending.pkce_verifier.as_str())
        };
        // The flow is consumed before this call, so a rejected code costs the
        // user a new flow. That is intentional: the alternative is a state that
        // stays valid across attempts, which is the replay we are avoiding.
        let exchanged = self
            .auth
            .exchange_code(&endpoint, code, &self.redirect_uri, verifier)
            .await?;

        // The subject comes from the upstream and is stored, then substituted
        // into a path template on every later read. Validating it here is the
        // boundary check (`AGENTS.md` §3): the gateway would reject it on use,
        // but by then a binding exists that can never serve anything.
        gateway::validate_subject(&exchanged.subject)
            .map_err(|_| BindingError::Internal("upstream returned an invalid subject".into()))?;

        self.commit(pending, exchanged, now).await
    }

    async fn commit(
        &self,
        pending: PendingBinding,
        exchanged: ExchangedCredential,
        now: Unix,
    ) -> Result<CompletedBinding, BindingError> {
        self.commit_values(
            pending.user_id,
            pending.upstream_id,
            pending.revocation_generation,
            pending.return_to,
            exchanged,
            now,
        )
        .await
    }

    async fn commit_values(
        &self,
        user_id: UserId,
        upstream_id: String,
        revocation_generation: u64,
        return_to: String,
        exchanged: ExchangedCredential,
        now: Unix,
    ) -> Result<CompletedBinding, BindingError> {
        // sealer 的 AAD 是 binding id，先读 id 再封；存储层会校验并发 winner
        let existing = self
            .storage
            .bindings()
            .find(&user_id, &upstream_id)
            .await
            .map_err(|error| BindingError::Internal(error.to_string()))?;

        let rebound = existing
            .as_ref()
            .is_some_and(|binding| binding.status != BindingStatus::Revoked);
        let id = existing.as_ref().map_or_else(BindingId::new, |b| b.id);
        let stored_credential = StoredCredential::from_exchange(&exchanged, now);

        let binding = Binding {
            id,
            user_id,
            upstream_id: upstream_id.clone(),
            // The upstream account is the one the credential identifies. The code
            // exchange is the only thing that establishes it; nothing from the
            // callback is trusted for this. It arrives with the credential rather
            // than being derived here: there is nothing local to derive it from,
            // and the gateway addresses every read by this value.
            upstream_user_id: exchanged.subject,
            status: BindingStatus::Active,
            created_at: existing.as_ref().map_or(now, |b| b.created_at),
            updated_at: now,
            last_refreshed_at: Some(now),
            last_error_code: None,
        };
        let fact = SecurityFact::new(
            if rebound {
                AuditAction::BindingRebound
            } else {
                AuditAction::BindingCreated
            },
            now,
            "binding",
        )
        .actor(user_id);

        // The binding row first: the credential has a foreign key to it, so a
        // store that enforces referential integrity (SQLite does) rejects the
        // credential before the binding exists. Sealing happens before either
        // write, so a sealer failure leaves nothing behind.
        let sealed = self
            .sealer
            .seal(
                &id,
                &re0auth_api::SecretString::from(stored_credential.encode()),
            )
            .map_err(|error| BindingError::Internal(error.to_string()))?;
        let stored = self
            .storage
            .bindings()
            .upsert_with_credential(&binding, &sealed, &fact, revocation_generation, now)
            .await
            .map_err(|error| match error {
                RepoError::Conflict("binding revoked") => BindingError::FlowNotValid,
                error => BindingError::Internal(error.to_string()),
            })?;
        // Commit first, then sweep: a concurrent read must never repopulate the
        // old key before the new binding is durable.
        self.cache.invalidate(&binding_prefix(&stored.id)).await;

        Ok(CompletedBinding {
            binding: stored,
            rebound,
            return_to,
        })
    }

    async fn lookup(&self, upstream_id: &str) -> Result<ConnectorEndpoint, BindingError> {
        self.connectors
            .resolve(&connector_id_for_name(upstream_id))
            .await
            .map_err(|_| BindingError::UnknownConnector)
    }

    /// Captures what a revocation is about to destroy.
    ///
    /// Must run before the local revoke: the store deletes the credential in the
    /// same transaction that marks the binding revoked, so anything read after
    /// is already gone. `only` narrows it to one binding for the single-revoke
    /// route; `None` covers the killswitch.
    ///
    /// A binding whose credential cannot be read is skipped rather than fatal:
    /// the local revocation is the user's actual request, and a credential we
    /// cannot open is one we could not have sent upstream anyway.
    pub async fn prepare_revocation(
        &self,
        user: UserId,
        only: Option<BindingId>,
    ) -> Vec<PendingUpstreamRevocation> {
        let Ok(bindings) = self.storage.bindings().list_by_user(&user).await else {
            return Vec::new();
        };
        let mut pending = Vec::new();
        for binding in bindings {
            if binding.status == BindingStatus::Revoked {
                continue;
            }
            if only.is_some_and(|id| id != binding.id) {
                continue;
            }
            let Ok(Some(credential)) = self.capture_credential(&binding.id).await else {
                continue;
            };
            pending.push(PendingUpstreamRevocation {
                upstream_id: binding.upstream_id,
                credential,
            });
        }
        pending
    }

    /// Tells each upstream that its credential is no longer ours.
    ///
    /// Best effort by contract: the local revocation already committed and is
    /// what the user asked for, so an unreachable upstream must not turn a
    /// successful unbind into a failed one. Returns how many upstreams
    /// acknowledged, for the caller to log — never to report to the user.
    pub async fn notify_upstreams(&self, pending: Vec<PendingUpstreamRevocation>) -> usize {
        let mut acknowledged = 0;
        for item in pending {
            let Ok(endpoint) = self.lookup(&item.upstream_id).await else {
                continue;
            };
            if self
                .auth
                .revoke_token(&endpoint, &item.credential)
                .await
                .is_ok()
            {
                acknowledged += 1;
            }
        }
        acknowledged
    }

    /// 级联撤销：先问上游，失败就保留本地（F-6）。
    ///
    /// 与 notify_upstreams 的方向相反：解绑以用户的请求为准，上游宕机不能
    /// 把人质留在本地；而级联撤销一旦删掉本地行，就丢掉了唯一还能通知上游的
    /// 凭据。逐条隔离，一条失败不影响其余条目。
    pub async fn cascade_revoke(
        &self,
        user: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let bindings = self
            .storage
            .bindings()
            .list_by_user(&user)
            .await
            .map_err(AuthError::Repo)?;
        self.cascade_revoke_bindings(bindings, user, correlation_id)
            .await
    }

    /// 单条级联撤销：与批量同一语义，上游不确认就保留本地行（F-6）。
    ///
    /// 复用同一个循环而不是另写一份：单条与全量的区别只在取哪些行。
    pub async fn cascade_revoke_one(
        &self,
        user: UserId,
        binding_id: BindingId,
        actor: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let binding = self
            .storage
            .bindings()
            .list_by_user(&user)
            .await
            .map_err(AuthError::Repo)?
            .into_iter()
            .find(|binding| binding.id == binding_id);
        let Some(binding) = binding else {
            return Err(AuthError::NotFound);
        };
        self.cascade_revoke_bindings(vec![binding], actor, correlation_id)
            .await
    }

    /// Admin-initiated cascade for one user's bindings (B16).
    ///
    /// The audit fact names the admin as actor while the rows belong to the
    /// user; that is what makes "who cut this account off" answerable.
    pub async fn cascade_revoke_as(
        &self,
        user: UserId,
        actor: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let bindings = self
            .storage
            .bindings()
            .list_by_user(&user)
            .await
            .map_err(AuthError::Repo)?;
        self.cascade_revoke_bindings(bindings, actor, correlation_id)
            .await
    }

    /// Admin killswitch for the whole instance (B16).
    ///
    /// Pages through every binding and applies the same per-item cascade; one
    /// unreachable upstream never stops the sweep.
    pub async fn cascade_revoke_all(
        &self,
        actor: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let query = BindingQuery {
            user: None,
            upstream: None,
            status: None,
        };
        let mut all = Vec::new();
        let mut cursor: Option<BindingId> = None;
        loop {
            let page = self
                .storage
                .bindings()
                .list_all(cursor.as_ref(), &query, 500)
                .await
                .map_err(AuthError::Repo)?;
            let more = page.len() == 500;
            let Some(last) = page.last().map(|binding| binding.id) else {
                break;
            };
            cursor = Some(last);
            all.extend(page);
            if !more {
                break;
            }
        }
        self.cascade_revoke_bindings(all, actor, correlation_id)
            .await
    }

    /// The one cascade loop: upstream first, keep the row when it refuses.
    async fn cascade_revoke_bindings(
        &self,
        bindings: Vec<Binding>,
        actor: UserId,
        correlation_id: Option<&str>,
    ) -> Result<BindingRevocationSummary, AuthError> {
        let now = self.clock.now();
        let mut revoked = 0u64;
        let mut revoked_ids = Vec::new();
        let mut failed = Vec::new();
        for binding in bindings {
            if binding.status == BindingStatus::Revoked {
                continue;
            }
            if self.upstream_refuses(&binding).await {
                failed.push(FailedRevocation {
                    id: binding.id.0.to_string(),
                    upstream: binding.upstream_id.clone(),
                    reason: "upstream_unavailable",
                });
                continue;
            }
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
                .revoke(&binding.id, &fact, now)
                .await
            {
                Ok(()) => {
                    // INV-CACHE-02: 本地已生效，扫缓存不能被后面的错误跳过。
                    revoked_ids.push(binding.id);
                    revoked += 1;
                }
                Err(RepoError::NotFound) => {}
                Err(error) => {
                    // One local failure must not lose the rest of the batch;
                    // the caller gets this entry in `failed`.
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
        Ok(BindingRevocationSummary { revoked, failed })
    }

    /// True only when the upstream is reachable and refused the revocation.
    ///
    /// A missing connector or an unreadable credential is not a refusal: there
    /// is nothing to notify, so the local revoke may proceed.
    async fn upstream_refuses(&self, binding: &Binding) -> bool {
        let Ok(Some(credential)) = self.capture_credential(&binding.id).await else {
            return false;
        };
        match self.lookup(&binding.upstream_id).await {
            Ok(endpoint) => self
                .auth
                .revoke_token(&endpoint, &credential)
                .await
                .is_err(),
            Err(_) => false,
        }
    }

    async fn capture_credential(
        &self,
        binding_id: &BindingId,
    ) -> Result<Option<re0auth_api::SecretString>, BindingError> {
        let Some(sealed) = self
            .storage
            .bindings()
            .load_sub_credential(binding_id)
            .await
            .map_err(|error| BindingError::Internal(error.to_string()))?
        else {
            return Ok(None);
        };
        let raw = self
            .sealer
            .open(binding_id, &sealed)
            .map_err(|error| BindingError::Internal(error.to_string()))?;
        Ok(Some(StoredCredential::decode(&raw).revocation_token()))
    }
}

/// Rejects a pasted token that cannot be a bearer value.
///
/// Empty values and control bytes are refused before any upstream call: the
/// former hides a copy/paste mistake, the latter is a header-injection attempt.
/// The token itself is never trimmed or rewritten.
fn validate_pasted_token(token: &re0auth_api::SecretString) -> Result<(), BindingError> {
    let raw = token.expose_secret();
    if raw.trim().is_empty() || raw.len() > 8192 {
        return Err(BindingError::InvalidToken);
    }
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(BindingError::InvalidToken);
    }
    Ok(())
}

/// Whether a stored binding's credential can be used as-is.
///
/// Exists so the gateway does not have to know about `BindingStatus`, and so
/// "needs reauth" is one reading rather than a scattered comparison.
#[must_use]
pub fn is_usable(status: BindingStatus) -> bool {
    matches!(status, BindingStatus::Active)
}
