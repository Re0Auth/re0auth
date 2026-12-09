//! Self-service account portal queries, profile updates, and SPA device approval.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use re0auth_api::audit::{AuditAction, SecurityFact};
use re0auth_api::ports::{
    ApprovalDecision, BindingHints, ClientStatus, MissingBinding, RepoError, User, UserStatus,
};
use re0auth_api::{SessionId, UserId};
use re0auth_domain::device;

use crate::auth::{AuthError, AuthResult, AuthService};
use crate::oauth::hash_secret;

/// One active browser session visible in the user's device/session list.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct SessionView {
    pub id: String,
    pub current: bool,
    pub user_agent: String,
    pub ip_prefix: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

/// One user-scoped security/activity event shown in the account portal.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct ActivityItemView {
    pub id: String,
    pub action: &'static str,
    pub occurred_at: i64,
    pub target: String,
    pub client_id: Option<String>,
    pub outcome: &'static str,
    pub detail: String,
}

/// Device-code details rendered by the SPA `/device` verification screen.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct PendingDeviceView {
    pub user_code: String,
    pub client_id: String,
    pub client_name: String,
    pub client_description: String,
    pub client_homepage_url: String,
    pub client_logo_url: String,
    pub scopes: Vec<String>,
    #[schema(value_type = Vec<crate::oauth::MissingBindingShape>)]
    pub missing_bindings: Vec<MissingBinding>,
    pub expires_at: i64,
}

impl AuthService {
    /// Updates the signed-in user's profile display name.
    pub async fn update_display_name(
        &self,
        user_id: UserId,
        display_name: &str,
    ) -> AuthResult<User> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 64 {
            return Err(AuthError::InvalidRequest(
                "display_name must be between 1 and 64 characters",
            ));
        }
        let now = self.clock.now();
        self.storage
            .users()
            .update_display_name(&user_id, trimmed, now)
            .await
            .map_err(|error| match error {
                RepoError::NotFound => AuthError::NotFound,
                other => AuthError::Repo(other),
            })
    }

    /// Lists all active browser sessions owned by `user_id`.
    pub async fn list_sessions(
        &self,
        user_id: UserId,
        current_session_id: SessionId,
    ) -> AuthResult<Vec<SessionView>> {
        let now = self.clock.now();
        let rows = self
            .storage
            .sessions()
            .list_active_by_user(&user_id, now)
            .await?;
        Ok(rows
            .into_iter()
            .map(|session| SessionView {
                id: session.id.0.to_string(),
                current: session.id == current_session_id,
                user_agent: session.user_agent,
                ip_prefix: session.ip_prefix,
                created_at: session.created_at,
                last_seen_at: session.last_seen_at,
                expires_at: session.idle_expires_at.min(session.absolute_expires_at),
            })
            .collect())
    }

    /// Revokes one browser session owned by `user_id`.
    pub async fn revoke_session(&self, user_id: UserId, target: SessionId) -> AuthResult<()> {
        let now = self.clock.now();
        let revoked = self
            .storage
            .sessions()
            .revoke_by_id(&user_id, &target, now)
            .await?;
        if revoked {
            Ok(())
        } else {
            Err(AuthError::NotFound)
        }
    }

    /// Reads recent audit activity initiated by `user_id`.
    pub async fn list_user_activity(
        &self,
        user_id: UserId,
        limit: Option<u32>,
    ) -> AuthResult<Vec<ActivityItemView>> {
        let clamped = limit.unwrap_or(50).clamp(1, 100);
        let records = self.storage.audits().by_actor(&user_id, clamped).await?;
        Ok(records
            .into_iter()
            .map(|record| ActivityItemView {
                id: record.id.0.to_string(),
                action: record.action.as_str(),
                occurred_at: record.occurred_at,
                target: record.target,
                client_id: record.client_id.map(|id| id.0.to_string()),
                outcome: record.outcome.as_str(),
                detail: record.detail,
            })
            .collect())
    }

    /// Looks up a pending device authorization for the signed-in SPA `/device` flow.
    pub async fn pending_device(
        &self,
        user_id: UserId,
        user_code: &str,
        hints: &dyn BindingHints,
    ) -> AuthResult<PendingDeviceView> {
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
        let client = self
            .storage
            .clients()
            .get(&code.client_id)
            .await?
            .ok_or(AuthError::DeviceUnavailable)?;
        if client.status != ClientStatus::Approved {
            return Err(AuthError::DeviceUnavailable);
        }
        let missing_bindings = hints
            .missing(&user_id, &code.scopes)
            .await
            .unwrap_or_default();
        Ok(PendingDeviceView {
            user_code: device::format_user_code(&normalized),
            client_id: client.id.0.to_string(),
            client_name: client.name,
            client_description: client.description,
            client_homepage_url: client.homepage_url,
            client_logo_url: client.logo_url,
            scopes: code.scopes,
            missing_bindings,
            expires_at: code.expires_at,
        })
    }

    /// Approves or denies a device code directly using the caller's live session.
    pub async fn decide_device_by_session(
        &self,
        user_id: UserId,
        user_code: &str,
        decision: ApprovalDecision,
        correlation_id: Option<&str>,
    ) -> AuthResult<()> {
        let normalized = device::normalize_user_code(user_code);
        if normalized.len() != 8 {
            return Err(AuthError::DeviceUnavailable);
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
        let hash = hash_secret(&normalized);
        let code = self
            .storage
            .device_codes()
            .find_by_user_code_hash(&hash)
            .await?
            .ok_or(AuthError::DeviceUnavailable)?;
        if !code.state.is_pending() || code.expires_at <= now {
            return Err(AuthError::DeviceUnavailable);
        }
        match decision {
            ApprovalDecision::Approve => {
                self.storage
                    .device_codes()
                    .approve(&hash, user_id, now)
                    .await
                    .map_err(|error| match error {
                        RepoError::NotFound | RepoError::Conflict(_) | RepoError::AlreadyConsumed => {
                            AuthError::DeviceUnavailable
                        }
                        RepoError::Expired => AuthError::TicketExpired,
                        other => AuthError::Repo(other),
                    })?;
            }
            ApprovalDecision::Deny => {
                self.storage
                    .device_codes()
                    .deny(&hash, now)
                    .await
                    .map_err(|error| match error {
                        RepoError::NotFound | RepoError::Conflict(_) | RepoError::AlreadyConsumed => {
                            AuthError::DeviceUnavailable
                        }
                        RepoError::Expired => AuthError::TicketExpired,
                        other => AuthError::Repo(other),
                    })?;
            }
        }
        let action = match decision {
            ApprovalDecision::Approve => AuditAction::DeviceApproved,
            ApprovalDecision::Deny => AuditAction::DeviceDenied,
        };
        let target = format!("user_code_hash:{}", URL_SAFE_NO_PAD.encode(&hash));
        let fact = SecurityFact::new(action, now, target)
            .actor(user_id)
            .client(code.client_id)
            .with_request_id(correlation_id);
        self.storage.audits().record_fact(&fact).await?;
        Ok(())
    }
}
