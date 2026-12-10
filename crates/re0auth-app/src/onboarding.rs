//! First-login onboarding and unknown-identity claim flows.
//!
//! Keeps `auth.rs` within the per-file line budget while ensuring unknown
//! external identities never silently mint orphan accounts without user choice.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use re0auth_api::audit::{AuditAction, SecurityFact};
use re0auth_api::idp::IdpIdentity;
use re0auth_api::ports::{Identity, PendingIdentity, RepoError, User, UserRole, UserStatus};
use re0auth_api::{IdentityId, UserId};

use crate::auth::{AuthError, AuthResult, AuthService, LoginOutcome, display_name};
use crate::oauth::hash_secret;

/// Short lifetime for an unauthenticated first-login onboarding ticket.
const ONBOARDING_TTL_SECS: i64 = 600;

/// Public preview of a pending external identity waiting on `/onboarding`.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct OnboardingView {
    pub provider: String,
    pub display_name: String,
    pub return_to: String,
    pub expires_at: i64,
}

impl AuthService {
    /// Parks an unknown `(issuer, subject)` as a one-time onboarding ticket.
    pub(crate) async fn create_pending_onboarding(
        &self,
        provider: &str,
        identity: &IdpIdentity,
        return_to: &str,
        now: i64,
    ) -> AuthResult<LoginOutcome> {
        let ticket = URL_SAFE_NO_PAD.encode(self.random.bytes(32));
        let pending = PendingIdentity {
            ticket_hash: hash_secret(&ticket),
            provider: provider.to_string(),
            issuer: identity.issuer.clone(),
            subject: identity.subject.clone(),
            display_name: display_name(identity),
            return_to: return_to.to_string(),
            created_at: now,
            expires_at: now + ONBOARDING_TTL_SECS,
            consumed_at: None,
        };
        self.storage.pending_identities().insert(&pending).await?;
        Ok(LoginOutcome::Onboarding {
            ticket,
            return_to: return_to.to_string(),
        })
    }

    /// Reads an active onboarding ticket without consuming it.
    pub async fn get_onboarding(&self, ticket: &str) -> AuthResult<OnboardingView> {
        if ticket.trim().is_empty() {
            return Err(AuthError::StateInvalid);
        }
        let now = self.clock.now();
        let pending = self
            .storage
            .pending_identities()
            .find_active(&hash_secret(ticket), now)
            .await?
            .ok_or(AuthError::StateInvalid)?;
        Ok(OnboardingView {
            provider: pending.provider,
            display_name: pending.display_name,
            return_to: pending.return_to,
            expires_at: pending.expires_at,
        })
    }

    /// Consumes the onboarding ticket, creates a new account, and completes login.
    pub async fn complete_onboarding_create(
        &self,
        ticket: &str,
        requested_display_name: &str,
        user_agent: &str,
        ip_prefix: &str,
    ) -> AuthResult<LoginOutcome> {
        if ticket.trim().is_empty() {
            return Err(AuthError::StateInvalid);
        }
        let trimmed = requested_display_name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 64 {
            return Err(AuthError::InvalidRequest(
                "display_name must be between 1 and 64 characters",
            ));
        }
        let now = self.clock.now();
        let pending = self.consume_onboarding_ticket(ticket, now).await?;

        let user = User {
            id: UserId::new(),
            display_name: trimmed.to_string(),
            role: UserRole::User,
            status: UserStatus::Active,
            created_at: now,
            updated_at: now,
        };
        let linked = Identity {
            id: IdentityId::new(),
            user_id: user.id,
            provider: pending.provider,
            display_label: pending.display_name,
            issuer: pending.issuer.clone(),
            subject: pending.subject.clone(),
            created_at: now,
        };
        let fact = SecurityFact::new(
            AuditAction::IdentityAttached,
            now,
            format!("identity:{}", linked.id.0),
        )
        .actor(user.id);
        let user_id = match self
            .storage
            .users()
            .create_with_identity(&user, &linked, &fact)
            .await
        {
            Ok(()) => user.id,
            Err(RepoError::Conflict(_)) => {
                let existing = self
                    .storage
                    .users()
                    .find_by_identity(&pending.issuer, &pending.subject)
                    .await?
                    .ok_or(AuthError::Internal)?;
                if existing.status == UserStatus::Banned {
                    return Err(AuthError::AccountBanned);
                }
                existing.id
            }
            Err(error) => return Err(AuthError::Repo(error)),
        };

        let created = self
            .create_session_with_meta(user_id, user_agent, ip_prefix)
            .await?;
        Ok(LoginOutcome::Session {
            created,
            return_to: pending.return_to,
        })
    }

    /// Consumes the onboarding ticket and attaches the pending identity to `user_id`.
    pub async fn claim_onboarding(&self, ticket: &str, user_id: UserId) -> AuthResult<String> {
        if ticket.trim().is_empty() {
            return Err(AuthError::StateInvalid);
        }
        let user = self
            .storage
            .users()
            .get(&user_id)
            .await?
            .ok_or(AuthError::LoginRequired)?;
        if user.status == UserStatus::Banned {
            return Err(AuthError::AccountBanned);
        }
        let now = self.clock.now();
        let pending = self.consume_onboarding_ticket(ticket, now).await?;

        match self
            .storage
            .users()
            .find_by_identity(&pending.issuer, &pending.subject)
            .await?
        {
            Some(owner) if owner.id == user_id => Ok(pending.return_to),
            Some(_) => Err(AuthError::IdentityAlreadyBound),
            None => {
                let linked = Identity {
                    id: IdentityId::new(),
                    user_id,
                    provider: pending.provider,
                    display_label: pending.display_name,
                    issuer: pending.issuer,
                    subject: pending.subject,
                    created_at: now,
                };
                let fact = SecurityFact::new(
                    AuditAction::IdentityAttached,
                    now,
                    format!("identity:{}", linked.id.0),
                )
                .actor(user_id);
                self.storage
                    .users()
                    .link_identity(&linked, &fact)
                    .await
                    .map_err(|error| match error {
                        RepoError::Conflict(_) => AuthError::IdentityAlreadyBound,
                        other => AuthError::Repo(other),
                    })?;
                Ok(pending.return_to)
            }
        }
    }

    /// Discards an onboarding ticket if it is still active.
    pub async fn cancel_onboarding(&self, ticket: &str) -> AuthResult<()> {
        if ticket.trim().is_empty() {
            return Ok(());
        }
        let now = self.clock.now();
        match self
            .storage
            .pending_identities()
            .consume(&hash_secret(ticket), now)
            .await
        {
            Ok(_) | Err(RepoError::NotFound | RepoError::Expired | RepoError::AlreadyConsumed) => {
                Ok(())
            }
            Err(error) => Err(AuthError::Repo(error)),
        }
    }

    async fn consume_onboarding_ticket(
        &self,
        ticket: &str,
        now: i64,
    ) -> AuthResult<PendingIdentity> {
        self.storage
            .pending_identities()
            .consume(&hash_secret(ticket), now)
            .await
            .map_err(|error| match error {
                RepoError::NotFound => AuthError::StateInvalid,
                RepoError::Expired => AuthError::StateExpired,
                RepoError::AlreadyConsumed => AuthError::StateConsumed,
                other => AuthError::Repo(other),
            })
    }
}
