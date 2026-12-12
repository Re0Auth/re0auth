//! Login, session/CSRF, and device-approval use cases.
use re0auth_api::audit::{AuditAction, SecurityFact};

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use uuid::Uuid;

use re0auth_api::idp::{IdpClient, IdpError};
use re0auth_api::oauth::{APPROVAL_TICKET_USE, ApprovalTicketClaims, TokenSigner};
use re0auth_api::ports::{
    ApprovalDecision, ApprovalTicket, Binding, BindingStatus, Identity, LoginPurpose,
    LoginTransaction, RepoError, Session, Storage, User, UserStatus,
};
use re0auth_api::{BindingId, ClientId, Clock, IdentityId, Random, SessionId, UserId};
use re0auth_domain::{
    approval_ticket_ttl, device, login_state_ttl, pkce, session_absolute_ttl, session_idle_ttl,
};
use serde::Serialize;

use crate::oauth::hash_secret;
use crate::return_to;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("login required")]
    LoginRequired,
    /// The account exists but is not admitted (B15).
    #[error("account is banned")]
    AccountBanned,
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("invalid csrf token")]
    Csrf,
    #[error("login state not found")]
    StateInvalid,
    #[error("login state expired")]
    StateExpired,
    #[error("login state already used")]
    StateConsumed,
    #[error("identity provider is not configured")]
    IdpUnavailable,
    /// The requested provider name is not in the configuration.
    #[error("unknown identity provider")]
    UnknownIdentityProvider,
    /// Several providers exist and the caller did not pick one.
    #[error("identity provider must be chosen")]
    IdentityProviderRequired,
    #[error("identity provider: {0}")]
    Idp(#[from] IdpError),
    #[error("storage: {0}")]
    Repo(#[from] RepoError),
    #[error("invalid approval ticket")]
    InvalidTicket,
    #[error("approval ticket expired")]
    TicketExpired,
    #[error("approval ticket already used")]
    TicketConsumed,
    #[error("device code is not available")]
    DeviceUnavailable,
    #[error("not found")]
    NotFound,
    /// The account has one identity left; removing it would lock the account out
    /// for good. Deleting the account is the operation that intent needs.
    #[error("an account must keep at least one identity")]
    LastIdentity,
    /// A live upstream binding could not be revoked, so deleting now would
    /// leave a credential nobody can retract.
    #[error("upstream credentials could not be revoked")]
    BindingsNotRevocable,
    /// The identity is already attached to a different account. There is no merge.
    #[error("this identity is already bound to another account")]
    IdentityAlreadyBound,
    /// A login arrived while signed in with an identity this server has never
    /// seen. Creating an account there is how one person gets two orphans, so the
    /// only way forward is the account page.
    #[error("you are signed in; attach the login method from the account page")]
    LoginRequiresAttach,
    /// A login arrived while signed in and would switch accounts. Switching is a
    /// deliberate act, so it has to start from a signed-out state.
    #[error("sign out before signing in with another account")]
    LoginRequiresLogout,
    #[error("too many attempts")]
    RateLimited,
    #[error("internal error")]
    Internal,
}

pub type AuthResult<T> = Result<T, AuthError>;

#[derive(Clone)]
pub struct LoginStart {
    pub url: String,
    /// The `state` handed to the identity provider.
    ///
    /// INV-LOGIN-05: the HTTP layer binds it to the browser that started the
    /// login. It is a short-lived secret, so `Debug` redacts it.
    pub state: String,
}

impl std::fmt::Debug for LoginStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginStart")
            .field("url", &self.url)
            .field("state", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct CreatedSession {
    pub cookie: String,
    pub csrf_token: String,
    pub session: Session,
}

#[derive(Clone, Debug)]
pub struct SessionContext {
    pub session: Session,
    pub user: User,
}

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub client_id: ClientId,
    pub scopes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct AuthorizationView {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One upstream binding, as shown in the account portal.
///
/// Deliberately excludes the sealed sub-credential: the portal needs to know
/// that a binding exists and whether it is usable, never what it can decrypt to.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct BindingView {
    pub id: String,
    pub connector: String,
    pub upstream_user_id: String,
    pub upstream_display_name: String,
    pub account_label: String,
    pub is_default: bool,
    pub status: &'static str,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_refreshed_at: Option<i64>,
    /// The upstream's own error code, e.g. `upstream_401`. Present only when the
    /// binding needs the user to re-authorize.
    pub last_error_code: Option<String>,
}

/// The outcome of the binding killswitch.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct BindingRevocationSummary {
    pub revoked: u64,
    pub queued: u64,
    pub failed: Vec<FailedRevocation>,
    pub promoted_default_id: Option<String>,
}

/// One binding a cascade could not revoke upstream.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct FailedRevocation {
    pub id: String,
    pub upstream: String,
    pub reason: &'static str,
}

const MAX_DEVICE_ATTEMPT_KEYS: usize = 4096;

fn prune_device_attempts(attempts: &mut HashMap<String, Vec<i64>>, now: i64) {
    let cutoff = now - device::device_attempt_window();
    attempts.retain(|_, timestamps| {
        timestamps.retain(|at| *at > cutoff);
        !timestamps.is_empty()
    });
}

fn make_device_attempt_room(attempts: &mut HashMap<String, Vec<i64>>, client_ip: &str) {
    if !attempts.contains_key(client_ip)
        && attempts.len() >= MAX_DEVICE_ATTEMPT_KEYS
        && let Some(oldest) = attempts.keys().next().cloned()
    {
        attempts.remove(&oldest);
    }
}

fn binding_status_str(status: BindingStatus) -> &'static str {
    match status {
        BindingStatus::Pending => "pending",
        BindingStatus::Active => "active",
        BindingStatus::NeedsReauth => "needs_reauth",
        BindingStatus::Revoked => "revoked",
    }
}

#[derive(Clone, Debug)]
pub enum LoginOutcome {
    Session {
        created: CreatedSession,
        return_to: String,
    },
    DeviceApproval {
        ticket: String,
        user_code: String,
        client_id: ClientId,
        scopes: Vec<String>,
    },
    /// First-time unknown external identity awaits user confirmation on `/onboarding`.
    Onboarding { ticket: String, return_to: String },
    /// The identity was attached to the account that started the flow. No session
    /// is created: the caller already has one.
    IdentityAttached,
}

#[derive(Clone)]
pub struct AuthService {
    pub(crate) storage: Arc<dyn Storage>,
    /// INV-IDP-01: providers keyed by their stable name. Empty means login is
    /// unavailable, which is the same state as "not configured" before.
    idps: Vec<NamedIdp>,
    signer: Arc<dyn TokenSigner>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) random: Arc<dyn Random>,
    issuer: String,
    secure_cookies: bool,
    /// Bounded: stale keys are pruned on access and the map has a hard cap, so
    /// a scanner cannot grow it without limit.
    device_attempts: Arc<Mutex<HashMap<String, Vec<i64>>>>,
    /// INV-CACHE-02: swept when a binding is revoked, so the stale path cannot
    /// keep serving a player's data after they unbound.
    cache: Arc<dyn re0auth_api::cache::Cache>,
    /// 推断凭证失效的秒数阈值，0 表示不推断
    binding_probe_after_secs: i64,
}

/// One configured identity provider and the name that selects it.
#[derive(Clone)]
pub struct NamedIdp {
    pub name: String,
    /// Human-readable label for the login selector. Defaults to `name`.
    pub display_name: String,
    pub client: Arc<dyn IdpClient>,
}

impl std::fmt::Debug for NamedIdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamedIdp")
            .field("name", &self.name)
            .field("display_name", &self.display_name)
            .finish()
    }
}

/// A provider as exposed to the login UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ProviderView {
    pub name: String,
    pub display_name: String,
}

impl AuthService {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        idps: Vec<NamedIdp>,
        signer: Arc<dyn TokenSigner>,
        clock: Arc<dyn Clock>,
        random: Arc<dyn Random>,
        issuer: impl Into<String>,
    ) -> Self {
        let (issuer, secure_cookies) = canonical_issuer(&issuer.into());
        Self {
            storage,
            idps,
            signer,
            clock,
            random,
            issuer,
            secure_cookies,
            device_attempts: Arc::new(Mutex::new(HashMap::new())),
            cache: Arc::new(re0auth_api::cache::NoCache),
            binding_probe_after_secs: 0,
        }
    }

    /// 启用超时未刷新即视为失效的推断
    #[must_use]
    pub fn with_binding_probe(mut self, after_days: u64) -> Self {
        self.binding_probe_after_secs = i64::try_from(after_days)
            .unwrap_or(i64::MAX)
            .saturating_mul(86_400);
        self
    }

    /// Enables cache invalidation on binding revoke (INV-CACHE-02).
    ///
    /// Separate from [`Self::new`] so wiring that has no cache keeps compiling,
    /// and so "no invalidation" is an explicit default rather than an oversight.
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<dyn re0auth_api::cache::Cache>) -> Self {
        self.cache = cache;
        self
    }

    /// The default provider, or `None` when none is configured.
    ///
    /// Used only to render a selector and to keep the single-provider path free
    /// of a required query parameter. Never used to pick a provider at callback
    /// time — that comes from the login transaction (INV-IDP-01).
    fn sole_or_none(&self) -> Option<&NamedIdp> {
        self.idps.first()
    }

    /// Resolves the provider a login should start against.
    ///
    /// An omitted name means "the only configured provider"; with several, the
    /// caller must choose. Guessing would silently log users into the wrong IdP.
    fn provider_for_start(&self, requested: Option<&str>) -> AuthResult<&NamedIdp> {
        match (
            requested.map(str::trim).filter(|name| !name.is_empty()),
            self.idps.len(),
        ) {
            (Some(name), _) => self
                .idps
                .iter()
                .find(|idp| idp.name == name)
                .ok_or(AuthError::UnknownIdentityProvider),
            (None, 1) => self.sole_or_none().ok_or(AuthError::IdpUnavailable),
            (None, 0) => Err(AuthError::IdpUnavailable),
            (None, _) => Err(AuthError::IdentityProviderRequired),
        }
    }

    /// Providers in configuration order, for rendering a login selector.
    #[must_use]
    pub fn providers(&self) -> Vec<ProviderView> {
        self.idps
            .iter()
            .map(|idp| ProviderView {
                name: idp.name.clone(),
                display_name: idp.display_name.clone(),
            })
            .collect()
    }

    #[must_use]
    pub fn secure_cookies(&self) -> bool {
        self.secure_cookies
    }

    #[must_use]
    pub fn device_attempt_allowed(&self, client_ip: &str) -> bool {
        let now = self.clock.now();
        let mut attempts = self
            .device_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_device_attempts(&mut attempts, now);
        make_device_attempt_room(&mut attempts, client_ip);
        attempts.entry(client_ip.to_string()).or_default().len() < device::device_attempt_limit()
    }

    pub fn record_device_failure(&self, client_ip: &str) {
        let now = self.clock.now();
        let mut attempts = self
            .device_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_device_attempts(&mut attempts, now);
        make_device_attempt_room(&mut attempts, client_ip);
        let entries = attempts.entry(client_ip.to_string()).or_default();
        if entries.len() < device::device_attempt_limit() {
            entries.push(now);
        }
    }

    pub fn clear_device_attempts(&self, client_ip: &str) {
        self.device_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(client_ip);
    }

    #[must_use]
    pub fn device_attempt_retry_after_secs(&self) -> u64 {
        u64::try_from(device::device_attempt_window()).unwrap_or(u64::MAX)
    }

    pub async fn device_code_attempt_locked(
        &self,
        client_ip: &str,
        user_code: &str,
    ) -> AuthResult<bool> {
        let hash = hash_secret(&device::normalize_user_code(user_code));
        let misses = self
            .storage
            .device_attempts()
            .misses(client_ip, &hash, self.clock.now())
            .await?;
        Ok(misses >= device::device_attempt_limit() as u32)
    }

    pub async fn record_device_code_miss(
        &self,
        client_ip: &str,
        user_code: &str,
    ) -> AuthResult<()> {
        let hash = hash_secret(&device::normalize_user_code(user_code));
        self.storage
            .device_attempts()
            .record_miss(client_ip, &hash, self.clock.now())
            .await?;
        Ok(())
    }

    pub async fn clear_device_code_attempts(
        &self,
        client_ip: &str,
        user_code: &str,
    ) -> AuthResult<()> {
        let hash = hash_secret(&device::normalize_user_code(user_code));
        self.storage
            .device_attempts()
            .clear(client_ip, &hash)
            .await?;
        Ok(())
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub async fn start_login(
        &self,
        return_to: &str,
        provider: Option<&str>,
    ) -> AuthResult<LoginStart> {
        self.start(return_to, provider, LoginPurpose::Login, None)
            .await
    }

    /// Starts an attach flow: the identity that comes back joins `user`.
    ///
    /// The intent travels in the transaction because an IdP has one configured
    /// redirect URI: both flows land on `/auth/callback`, and only the stored
    /// purpose can tell them apart (ADR-0050).
    pub async fn start_attach(
        &self,
        user: UserId,
        return_to: &str,
        provider: Option<&str>,
    ) -> AuthResult<LoginStart> {
        self.start(return_to, provider, LoginPurpose::Attach, Some(user))
            .await
    }

    async fn start(
        &self,
        return_to: &str,
        provider: Option<&str>,
        purpose: LoginPurpose,
        initiator: Option<UserId>,
    ) -> AuthResult<LoginStart> {
        if !return_to::is_safe(return_to) {
            return Err(AuthError::InvalidRequest("invalid return_to"));
        }
        let idp = self.provider_for_start(provider)?;
        let now = self.clock.now();
        let state = URL_SAFE_NO_PAD.encode(self.random.bytes(32));
        let nonce = URL_SAFE_NO_PAD.encode(self.random.bytes(16));
        let verifier = URL_SAFE_NO_PAD.encode(self.random.bytes(32));
        let challenge = pkce::challenge_s256(&verifier);
        let transaction = LoginTransaction {
            state_hash: hash_secret(&state),
            nonce: nonce.clone(),
            pkce_verifier: verifier,
            return_to: return_to.to_string(),
            // INV-IDP-01: bound here, read back at the callback.
            provider: idp.name.clone(),
            purpose,
            initiator,
            created_at: now,
            expires_at: now + login_state_ttl(now),
            consumed_at: None,
        };
        self.storage
            .login_transactions()
            .insert(&transaction)
            .await?;
        Ok(LoginStart {
            url: idp.client.authorization_url(&state, &nonce, &challenge),
            state,
        })
    }

    pub async fn complete_login(
        &self,
        code: &str,
        state: &str,
        current: Option<UserId>,
    ) -> AuthResult<LoginOutcome> {
        self.complete_login_with_meta(code, state, current, "", "")
            .await
    }

    pub async fn complete_login_with_meta(
        &self,
        code: &str,
        state: &str,
        current: Option<UserId>,
        user_agent: &str,
        ip_prefix: &str,
    ) -> AuthResult<LoginOutcome> {
        // Checked before the state lookup on purpose: an instance with no provider
        // configured cannot complete any login, so saying so is more honest than
        // reporting the state as invalid and sending the user to retry.
        if self.idps.is_empty() {
            return Err(AuthError::IdpUnavailable);
        }
        let now = self.clock.now();
        let transaction = match self
            .storage
            .login_transactions()
            .consume(&hash_secret(state), now)
            .await
        {
            Ok(transaction) => transaction,
            Err(RepoError::NotFound) => return Err(AuthError::StateInvalid),
            Err(RepoError::Expired) => return Err(AuthError::StateExpired),
            Err(RepoError::AlreadyConsumed) => return Err(AuthError::StateConsumed),
            Err(error) => return Err(AuthError::Repo(error)),
        };

        // INV-IDP-01: the provider comes from the transaction, never from the
        // callback's query string. A caller must not be able to present one IdP's
        // code to another IdP's token endpoint.
        let idp = self
            .idps
            .iter()
            .find(|idp| idp.name == transaction.provider)
            .ok_or(AuthError::UnknownIdentityProvider)?;

        let identity = idp
            .client
            .exchange_code(code, &transaction.pkce_verifier, &transaction.nonce)
            .await?;

        // Resolved before the device branch on purpose: an attach flow never
        // approves a device, whatever its `return_to` says.
        if transaction.purpose == LoginPurpose::Attach {
            return self
                .attach_identity(&identity, &idp.name, &transaction, current, now)
                .await;
        }

        let Some(user_id) = self.resolve_existing_identity(&identity, current).await? else {
            return self
                .create_pending_onboarding(&idp.name, &identity, &transaction.return_to, now)
                .await;
        };

        self.finish_login_outcome(user_id, transaction.return_to, now, user_agent, ip_prefix)
            .await
    }

    pub(crate) async fn finish_login_outcome(
        &self,
        user_id: UserId,
        return_to: String,
        now: i64,
        user_agent: &str,
        ip_prefix: &str,
    ) -> AuthResult<LoginOutcome> {
        if let Some(user_code) = device_user_code(&return_to)? {
            let normalized = device::normalize_user_code(&user_code);
            let device_code = self
                .storage
                .device_codes()
                .find_by_user_code_hash(&hash_secret(&normalized))
                .await?
                .ok_or(AuthError::DeviceUnavailable)?;
            if !device_code.state.is_pending() || device_code.expires_at <= now {
                return Err(AuthError::DeviceUnavailable);
            }

            let formatted = device::format_user_code(&normalized);
            let jti = URL_SAFE_NO_PAD.encode(self.random.bytes(16));
            let expires_at = now + approval_ticket_ttl(now);
            let claims = ApprovalTicketClaims {
                iss: self.issuer.clone(),
                sub: user_id.0.to_string(),
                aud: self.issuer.clone(),
                user_code: formatted.clone(),
                exp: expires_at,
                iat: now,
                jti: jti.clone(),
                token_use: APPROVAL_TICKET_USE.to_string(),
            };
            // RSA signing is CPU-bound; keep it off the async worker like the
            // token path does.
            let signer = self.signer.clone();
            let ticket = tokio::task::spawn_blocking(move || signer.sign_approval_ticket(&claims))
                .await
                .map_err(|_| AuthError::Internal)?
                .map_err(|_| AuthError::Internal)?;
            self.storage
                .approval_tickets()
                .insert(&ApprovalTicket {
                    jti,
                    user_id,
                    user_code: formatted.clone(),
                    expires_at,
                    consumed_at: None,
                })
                .await?;
            return Ok(LoginOutcome::DeviceApproval {
                ticket,
                user_code: formatted,
                client_id: device_code.client_id,
                scopes: device_code.scopes,
            });
        }

        let created = self
            .create_session_with_meta(user_id, user_agent, ip_prefix)
            .await?;
        Ok(LoginOutcome::Session { created, return_to })
    }

    pub async fn create_session(&self, user_id: UserId) -> AuthResult<CreatedSession> {
        self.create_session_with_meta(user_id, "", "").await
    }

    pub async fn create_session_with_meta(
        &self,
        user_id: UserId,
        user_agent: &str,
        ip_prefix: &str,
    ) -> AuthResult<CreatedSession> {
        Ok(create_session_record_with_meta(
            self.storage.as_ref(),
            self.clock.as_ref(),
            self.random.as_ref(),
            user_id,
            user_agent,
            ip_prefix,
        )
        .await?)
    }

    pub async fn session_context(&self, cookie: &str) -> AuthResult<SessionContext> {
        // 封禁后再访问会话入口一律拒绝；会话本身通常已被撤销，这里是第二道闸。
        let now = self.clock.now();
        let id_hash = hash_secret(cookie);
        let session = self
            .storage
            .sessions()
            .find_active(&id_hash, now)
            .await?
            .ok_or(AuthError::LoginRequired)?;
        if should_touch_session(session.last_seen_at, session.idle_expires_at, now) {
            self.storage
                .sessions()
                .touch(&id_hash, now, now + session_idle_ttl(now))
                .await
                .map_err(|error| match error {
                    RepoError::NotFound | RepoError::Revoked => AuthError::LoginRequired,
                    other => AuthError::Repo(other),
                })?;
        }
        let user = self
            .storage
            .users()
            .get(&session.user_id)
            .await?
            .ok_or(AuthError::LoginRequired)?;
        if user.status == UserStatus::Banned {
            return Err(AuthError::AccountBanned);
        }
        Ok(SessionContext { session, user })
    }

    #[must_use]
    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    #[must_use]
    pub fn validate_csrf(&self, session: &Session, token: &str) -> bool {
        csrf_matches(token, &session.csrf_hash)
    }

    pub async fn logout(&self, cookie: &str) -> AuthResult<()> {
        let now = self.clock.now();
        match self
            .storage
            .sessions()
            .revoke(&hash_secret(cookie), now)
            .await
        {
            Ok(()) | Err(RepoError::NotFound) => Ok(()),
            Err(error) => Err(AuthError::Repo(error)),
        }
    }

    pub async fn logout_all(&self, user_id: UserId) -> AuthResult<u64> {
        Ok(self
            .storage
            .sessions()
            .revoke_all(&user_id, self.clock.now())
            .await?)
    }

    /// The login methods attached to an account, oldest first.
    ///
    /// The subject never leaves the app layer: the portal only needs an id to act
    /// on and something to show, and the subject is the IdP-side identifier.
    pub async fn list_identities(&self, user_id: UserId) -> AuthResult<Vec<Identity>> {
        Ok(self.storage.users().list_identities(&user_id).await?)
    }

    /// Detaches one login method from an account.
    ///
    /// The last one cannot go: an account with zero identities can never be
    /// entered again, so allowing it would be an irreversible self-lockout
    /// dressed up as cleanup. Deleting the account is the operation for that.
    pub async fn detach_identity(&self, user_id: UserId, identity: IdentityId) -> AuthResult<()> {
        // The store enforces the floor atomically; asking it first also closes
        // the window where two detaches both read "two identities".
        let fact = SecurityFact::new(
            AuditAction::IdentityDetached,
            self.clock.now(),
            format!("identity:{}", identity.0),
        )
        .actor(user_id);
        if self
            .storage
            .users()
            .unlink_identity(&user_id, &identity, &fact)
            .await?
        {
            return Ok(());
        }
        let identities = self.storage.users().list_identities(&user_id).await?;
        if identities.iter().any(|candidate| candidate.id == identity) {
            Err(AuthError::LastIdentity)
        } else {
            Err(AuthError::NotFound)
        }
    }

    /// Deletes the account and everything hanging off it.
    ///
    /// The fact commits with the deletion (`UserRepo::delete_with_fact`); the
    /// foreign key nulls its actor, so the trail keeps the target and loses the
    /// link to a person who no longer exists.
    ///
    /// Revoking upstream credentials is **not** done here: that needs the binding
    /// surface, and a live credential left behind because the local row vanished
    /// is the exact failure F-6 exists to prevent. The caller cascades first and
    /// aborts when an upstream refuses.
    pub async fn delete_account(
        &self,
        user_id: UserId,
        correlation_id: Option<&str>,
    ) -> AuthResult<()> {
        let fact = SecurityFact::new(
            AuditAction::AccountDeleted,
            self.clock.now(),
            format!("user:{}", user_id.0),
        )
        .actor(user_id)
        .with_request_id(correlation_id);
        if !self
            .storage
            .users()
            .delete_with_fact(&user_id, &fact)
            .await?
        {
            // The row survives only when a live binding was inserted after the
            // cascade; a missing user is the other explanation.
            if self.storage.users().get(&user_id).await?.is_some() {
                return Err(AuthError::BindingsNotRevocable);
            }
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    /// Whether any live binding remains, for the account-deletion gate.
    pub async fn has_revocable_bindings(&self, user_id: UserId) -> AuthResult<bool> {
        Ok(self
            .storage
            .bindings()
            .list_by_user(&user_id)
            .await?
            .iter()
            .any(|binding| binding.status != BindingStatus::Revoked))
    }

    pub async fn list_authorizations(&self, user_id: UserId) -> AuthResult<Vec<AuthorizationView>> {
        Ok(self
            .storage
            .consents()
            .list_with_client_names(&user_id)
            .await?
            .into_iter()
            .map(|row| AuthorizationView {
                client_id: row.consent.client_id.0.to_string(),
                client_name: row.client_name,
                scopes: row.consent.scopes,
                created_at: row.consent.created_at,
                updated_at: row.consent.updated_at,
            })
            .collect())
    }

    pub async fn revoke_authorization(
        &self,
        user_id: UserId,
        client_id: ClientId,
        correlation_id: Option<&str>,
    ) -> AuthResult<()> {
        let now = self.clock.now();
        // 先收令牌再撤销 consent；清理失败时授权仍有效，可重试
        self.storage
            .device_codes()
            .revoke_approved_for_client(&user_id, &client_id)
            .await
            .map_err(AuthError::Repo)?;
        let fact = SecurityFact::new(
            AuditAction::RefreshTokenRevoked,
            now,
            format!("user:{}:client:{}", user_id.0, client_id.0),
        )
        .actor(user_id)
        .client(client_id)
        .with_request_id(correlation_id);
        self.storage
            .refresh_tokens()
            .revoke_all_for_client(&user_id, &client_id, &fact, now)
            .await
            .map_err(AuthError::Repo)?;
        match self
            .storage
            .consents()
            .revoke(
                &user_id,
                &client_id,
                &SecurityFact::new(
                    AuditAction::ConsentRevoked,
                    now,
                    format!("consent:{client_id:?}"),
                )
                .actor(user_id)
                .client(client_id)
                .with_request_id(correlation_id),
                now,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(RepoError::NotFound) => Err(AuthError::NotFound),
            Err(error) => Err(AuthError::Repo(error)),
        }
    }

    /// Lists the caller's upstream bindings.
    ///
    /// Revoked rows are filtered out: the row survives so the audit trail still
    /// resolves, but showing it in the portal would make a user who just pressed
    /// "unlink" believe the action did not work.
    pub async fn list_bindings(&self, user_id: UserId) -> AuthResult<Vec<BindingView>> {
        let bindings = self.storage.bindings().list_by_user(&user_id).await?;
        let now = self.clock.now();
        let mut views = Vec::with_capacity(bindings.len());
        for mut binding in bindings {
            if binding.status == BindingStatus::Revoked {
                continue;
            }
            self.downgrade_if_stale(&mut binding, now).await;
            views.push(BindingView {
                id: binding.id.0.to_string(),
                connector: binding.upstream_id,
                upstream_user_id: binding.upstream_user_id,
                upstream_display_name: binding.upstream_display_name,
                account_label: binding.account_label,
                is_default: binding.is_default,
                status: binding_status_str(binding.status),
                created_at: binding.created_at,
                updated_at: binding.updated_at,
                last_refreshed_at: binding.last_refreshed_at,
                last_error_code: binding.last_error_code,
            });
        }
        Ok(views)
    }

    /// 超过阈值未刷新则推断凭证失效
    async fn downgrade_if_stale(&self, binding: &mut Binding, now: i64) {
        if self.binding_probe_after_secs <= 0 || binding.status != BindingStatus::Active {
            return;
        }
        let since = binding.last_refreshed_at.unwrap_or(binding.created_at);
        if now.saturating_sub(since) <= self.binding_probe_after_secs {
            return;
        }
        let fact = SecurityFact::new(
            AuditAction::BindingNeedsReauth,
            now,
            format!("binding:{}", binding.id.0),
        )
        .actor(binding.user_id);
        let marked = self
            .storage
            .bindings()
            .mark_needs_reauth(&binding.id, "stale_credential", &fact, now)
            .await;
        // 标记失败不阻断列表，下次访问再试
        if marked.is_ok() {
            binding.status = BindingStatus::NeedsReauth;
            binding.last_error_code = Some("stale_credential".to_string());
        }
    }

    /// Revokes a binding and deletes its stored sub-credential atomically.
    ///
    /// Ownership is enforced by the query, not by a read-then-write check: a
    /// caller passing someone else's binding id must get `NotFound` rather than
    /// a race window.
    ///
    /// Returns `1` when a live binding moved and `0` when it was already
    /// revoked, so a retried request reports nothing to do instead of failing.
    pub async fn revoke_binding(
        &self,
        user_id: UserId,
        binding_id: BindingId,
        correlation_id: Option<&str>,
    ) -> AuthResult<u64> {
        let now = self.clock.now();
        let existing = self
            .storage
            .bindings()
            .list_by_user(&user_id)
            .await?
            .into_iter()
            .find(|binding| binding.id == binding_id);
        let Some(existing) = existing else {
            return Err(AuthError::NotFound);
        };
        let was_active = existing.status != BindingStatus::Revoked;
        let fact = SecurityFact::new(
            AuditAction::BindingRevoked,
            now,
            format!("binding:{}", binding_id.0),
        )
        .actor(user_id)
        .with_request_id(correlation_id);
        match self
            .storage
            .bindings()
            .revoke(&binding_id, &fact, now)
            .await
        {
            Ok(()) => {
                // INV-CACHE-02: the revoke is already durable, so the sweep
                // cannot be skipped by a later error. Doing it before the write
                // would open a window where a concurrent fetch repopulates the
                // cache for a binding that is about to disappear.
                self.cache
                    .invalidate(&re0auth_api::cache::binding_prefix(&binding_id))
                    .await;
                Ok(u64::from(was_active))
            }
            Err(RepoError::NotFound) => Err(AuthError::NotFound),
            Err(error) => Err(AuthError::Repo(error)),
        }
    }

    /// Revokes every binding the caller owns, in one transaction.
    ///
    /// The killswitch answers "my account is compromised, cut everything". It is
    /// deliberately all-or-nothing: a half-revoked account is the state hardest
    /// to reason about. `revoked` counts what moved, so a retry after an
    /// uncertain response reports zero rather than failing.
    pub async fn revoke_all_bindings(
        &self,
        user_id: UserId,
        correlation_id: Option<&str>,
    ) -> AuthResult<BindingRevocationSummary> {
        let now = self.clock.now();
        // Read the ids first: INV-CACHE-02 needs the prefix of every binding
        // that is about to disappear, and a bulk update does not report them.
        let active: Vec<BindingId> = self
            .storage
            .bindings()
            .list_by_user(&user_id)
            .await?
            .into_iter()
            .filter(|binding| binding.status != BindingStatus::Revoked)
            .map(|binding| binding.id)
            .collect();
        let fact = SecurityFact::new(
            AuditAction::BindingRevoked,
            now,
            format!("user:{}", user_id.0),
        )
        .actor(user_id)
        .with_request_id(correlation_id);
        let revoked = self
            .storage
            .bindings()
            .revoke_all(&user_id, &fact, now)
            .await?;
        // After the commit, for the same reason as the single revoke: a later
        // error must not skip the sweep, and sweeping first would let a
        // concurrent fetch repopulate a binding that is about to vanish.
        for id in &active {
            self.cache
                .invalidate(&re0auth_api::cache::binding_prefix(id))
                .await;
        }
        Ok(BindingRevocationSummary {
            revoked,
            queued: 0,
            failed: Vec::new(),
            promoted_default_id: None,
        })
    }

    #[must_use]
    pub fn device_verification_uri(&self, user_code: &str) -> String {
        let formatted = device::format_user_code(&device::normalize_user_code(user_code));
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("user_code", &formatted);
        format!("{}/device?{}", self.issuer, serializer.finish())
    }

    pub async fn device_info(&self, user_code: &str) -> AuthResult<DeviceInfo> {
        let normalized = device::normalize_user_code(user_code);
        if normalized.len() != 8 {
            return Err(AuthError::DeviceUnavailable);
        }
        let now = self.clock.now();
        let code = self
            .storage
            .device_codes()
            .find_by_user_code_hash(&hash_secret(&normalized))
            .await?
            .ok_or(AuthError::DeviceUnavailable)?;
        if !code.state.is_pending() || code.expires_at <= now {
            return Err(AuthError::DeviceUnavailable);
        }
        Ok(DeviceInfo {
            client_id: code.client_id,
            scopes: code.scopes,
        })
    }

    pub async fn decide_device(
        &self,
        ticket: &str,
        decision: ApprovalDecision,
        correlation_id: Option<&str>,
    ) -> AuthResult<ClientId> {
        let claims = self
            .signer
            .verify_approval_ticket(ticket)
            .map_err(|_| AuthError::InvalidTicket)?;
        let user_id = Uuid::parse_str(&claims.sub)
            .map(UserId)
            .map_err(|_| AuthError::InvalidTicket)?;
        // B15: a ticket issued before the ban must not approve a device code.
        let user = self
            .storage
            .users()
            .get(&user_id)
            .await?
            .ok_or(AuthError::DeviceUnavailable)?;
        if user.status == UserStatus::Banned {
            return Err(AuthError::AccountBanned);
        }
        let user_code = device::normalize_user_code(&claims.user_code);
        let now = self.clock.now();
        // INV-AUDIT-01: the device approval is the authorization decision ADR-0025
        // names, and the only point where the flow can be attributed to a client.
        // `client_id` is filled in by the store, which reads it off the device
        // code in the same transaction — the ticket does not carry it.
        let action = match decision {
            ApprovalDecision::Approve => AuditAction::DeviceApproved,
            ApprovalDecision::Deny => AuditAction::DeviceDenied,
        };
        // `target` carries the hashed user code, never the code itself: a device
        // approval row outlives the flow, and the plain code is a credential.
        let target = format!(
            "user_code_hash:{}",
            URL_SAFE_NO_PAD.encode(hash_secret(&user_code))
        );
        let fact = SecurityFact::new(action, now, target)
            .actor(user_id)
            .with_request_id(correlation_id);
        match self
            .storage
            .approval_tickets()
            .consume_and_decide(
                &claims.jti,
                user_id,
                &hash_secret(&user_code),
                decision,
                &fact,
                now,
            )
            .await
        {
            Ok(client_id) => Ok(client_id),
            Err(RepoError::AlreadyConsumed) => Err(AuthError::TicketConsumed),
            Err(RepoError::Expired) => Err(AuthError::TicketExpired),
            Err(RepoError::NotFound | RepoError::Conflict(_)) => Err(AuthError::DeviceUnavailable),
            Err(error) => Err(AuthError::Repo(error)),
        }
    }

    /// Resolves an already-known `(issuer, subject)` or enforces signed-in refusals.
    async fn resolve_existing_identity(
        &self,
        identity: &re0auth_api::idp::IdpIdentity,
        current: Option<UserId>,
    ) -> AuthResult<Option<UserId>> {
        if let Some(user) = self
            .storage
            .users()
            .find_by_identity(&identity.issuer, &identity.subject)
            .await?
        {
            if current.is_some_and(|current| current != user.id) {
                return Err(AuthError::LoginRequiresLogout);
            }
            if user.status == UserStatus::Banned {
                return Err(AuthError::AccountBanned);
            }
            return Ok(Some(user.id));
        }

        if current.is_some() {
            return Err(AuthError::LoginRequiresAttach);
        }

        Ok(None)
    }

    async fn attach_identity(
        &self,
        identity: &re0auth_api::idp::IdpIdentity,
        provider: &str,
        transaction: &LoginTransaction,
        current: Option<UserId>,
        now: i64,
    ) -> AuthResult<LoginOutcome> {
        let initiator = transaction.initiator.ok_or(AuthError::StateInvalid)?;
        if current != Some(initiator) {
            return Err(AuthError::LoginRequiresLogout);
        }
        match self
            .storage
            .users()
            .find_by_identity(&identity.issuer, &identity.subject)
            .await?
        {
            Some(user) if user.id == initiator => {}
            Some(_) => return Err(AuthError::IdentityAlreadyBound),
            None => {
                let linked = Identity {
                    id: IdentityId::new(),
                    user_id: initiator,
                    provider: provider.to_string(),
                    display_label: display_name(identity),
                    issuer: identity.issuer.clone(),
                    subject: identity.subject.clone(),
                    created_at: now,
                };
                let fact = SecurityFact::new(
                    AuditAction::IdentityAttached,
                    now,
                    format!("identity:{}", linked.id.0),
                )
                .actor(initiator);
                self.storage
                    .users()
                    .link_identity(&linked, &fact)
                    .await
                    .map_err(|error| match error {
                        RepoError::Conflict(_) => AuthError::IdentityAlreadyBound,
                        other => AuthError::Repo(other),
                    })?;
            }
        }
        Ok(LoginOutcome::IdentityAttached)
    }
}

pub async fn create_session_record(
    storage: &dyn Storage,
    clock: &dyn Clock,
    random: &dyn Random,
    user_id: UserId,
) -> Result<CreatedSession, RepoError> {
    create_session_record_with_meta(storage, clock, random, user_id, "", "").await
}

pub async fn create_session_record_with_meta(
    storage: &dyn Storage,
    clock: &dyn Clock,
    random: &dyn Random,
    user_id: UserId,
    user_agent: &str,
    ip_prefix: &str,
) -> Result<CreatedSession, RepoError> {
    let now = clock.now();
    let raw = URL_SAFE_NO_PAD.encode(random.bytes(32));
    let csrf_token = URL_SAFE_NO_PAD.encode(random.bytes(32));
    let session = Session {
        id: SessionId::new(),
        id_hash: hash_secret(&raw),
        user_id,
        csrf_hash: hash_secret(&csrf_token),
        user_agent: user_agent.to_string(),
        ip_prefix: ip_prefix.to_string(),
        created_at: now,
        last_seen_at: now,
        idle_expires_at: now + session_idle_ttl(now),
        absolute_expires_at: now + session_absolute_ttl(now),
        revoked_at: None,
    };
    storage.sessions().create(&session).await?;
    Ok(CreatedSession {
        cookie: raw,
        csrf_token,
        session,
    })
}

fn device_user_code(return_to: &str) -> AuthResult<Option<String>> {
    let url = return_to::parse(return_to).ok_or(AuthError::InvalidRequest("invalid return_to"))?;
    if url.path() != "/device" {
        return Ok(None);
    }
    if url
        .query_pairs()
        .any(|(key, value)| key == "mode" && value == "spa")
    {
        return Ok(None);
    }
    Ok(url
        .query_pairs()
        .find(|(key, _)| key == "user_code")
        .map(|(_, value)| value.into_owned()))
}

/// Compares a presented CSRF token against the stored digest.
///
/// Both sides are SHA-256 digests, so they are the same length and the compare
/// leaks nothing about position. `==` on slices short-circuits at the first
/// differing byte; the client-secret verifier already avoids that, and the CSRF
/// token is the same kind of secret. Not exploitable over a network in practice
/// — recovering a 256-bit digest from timing noise is not realistic — but the
/// rule has to hold everywhere or it is not a rule.
fn csrf_matches(token: &str, stored: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    let digest = hash_secret(token);
    bool::from(subtle::ConstantTimeEq::ct_eq(digest.as_slice(), stored))
}

/// Canonicalises the issuer once, so the cookie flag and the `iss` claim agree.
///
/// A literal `starts_with("https://")` disagreed with the URL-based config
/// validation: `HTTPS://host` passed validation but silently produced cookies
/// without `Secure`/`__Host-`, letting a sibling subdomain plant them.
fn canonical_issuer(raw: &str) -> (String, bool) {
    match url::Url::parse(raw.trim()) {
        Ok(url) => (
            url.as_str().trim_end_matches('/').to_string(),
            url.scheme() == "https",
        ),
        Err(_) => (raw.trim().trim_end_matches('/').to_string(), false),
    }
}

pub(crate) fn display_name(identity: &re0auth_api::idp::IdpIdentity) -> String {
    if identity.display_name.trim().is_empty() {
        identity.subject.clone()
    } else {
        identity.display_name.clone()
    }
}

const SESSION_TOUCH_INTERVAL_SECS: i64 = 60;

fn should_touch_session(last_seen_at: i64, idle_expires_at: i64, now: i64) -> bool {
    now.saturating_sub(last_seen_at) >= SESSION_TOUCH_INTERVAL_SECS
        || idle_expires_at <= now.saturating_add(SESSION_TOUCH_INTERVAL_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_accepts_only_the_matching_token() {
        let stored = hash_secret("csrf-token");
        assert!(csrf_matches("csrf-token", &stored));
        assert!(!csrf_matches("csrf-toke", &stored));
        assert!(!csrf_matches("csrf-tokens", &stored));
        assert!(!csrf_matches("", &stored), "an empty token is never valid");
        assert!(
            !csrf_matches("csrf-token", &[]),
            "an empty digest matches nothing"
        );
    }

    #[test]
    fn csrf_rejects_a_digest_of_the_wrong_length() {
        // The constant-time comparison must report "not equal" rather than
        // panicking when the stored digest is not 32 bytes. A short-circuiting
        // `==` would also be false here, which is why this asserts the path that
        // the constant-time primitive touches.
        let mut stored = hash_secret("csrf-token");
        stored.truncate(8);
        assert!(!csrf_matches("csrf-token", &stored));
        stored.extend_from_slice(&[0u8; 4]);
        assert!(!csrf_matches("csrf-token", &stored));
    }

    #[test]
    fn device_attempt_map_has_a_hard_cap() {
        let mut attempts = HashMap::new();
        for index in 0..MAX_DEVICE_ATTEMPT_KEYS + 100 {
            let client = format!("peer-{index}");
            make_device_attempt_room(&mut attempts, &client);
            attempts.entry(client).or_insert_with(|| vec![1]);
        }
        assert!(attempts.len() <= MAX_DEVICE_ATTEMPT_KEYS);
    }

    #[test]
    fn device_user_code_distinguishes_legacy_ssr_and_spa() {
        assert_eq!(
            device_user_code("/device?user_code=ABCD-EFGH").unwrap(),
            Some("ABCD-EFGH".to_string())
        );
        assert_eq!(
            device_user_code("/device?user_code=ABCD-EFGH&mode=spa").unwrap(),
            None
        );
        assert_eq!(device_user_code("/device").unwrap(), None);
        assert_eq!(device_user_code("/account").unwrap(), None);
    }

    #[test]
    fn session_touch_throttles_within_interval() {
        let now = 1_000_000;
        assert!(!should_touch_session(now, now + 3_600, now));
        assert!(!should_touch_session(now - 59, now + 3_600, now));
        assert!(should_touch_session(now - 60, now + 3_600, now));
        assert!(should_touch_session(now, now + 60, now));
    }
}

#[cfg(test)]
mod issuer_tests {
    use super::canonical_issuer;

    #[test]
    fn s03_issuer_scheme_is_parsed_not_prefix_matched() {
        for raw in [
            "https://auth.example.com",
            "HTTPS://auth.example.com",
            " https://auth.example.com ",
            "https://auth.example.com/",
        ] {
            let (issuer, secure) = canonical_issuer(raw);
            assert!(secure, "{raw:?} must be recognised as https");
            assert_eq!(issuer, "https://auth.example.com", "{raw:?}");
        }
        let (issuer, secure) = canonical_issuer("http://127.0.0.1:8080");
        assert!(!secure);
        assert_eq!(issuer, "http://127.0.0.1:8080");
    }
}
