use re0auth_api::connector::{FaultClass, UpstreamError};
use re0auth_domain::gateway::InvalidResource;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GatewayError {
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("invalid {0}")]
    InvalidResource(InvalidResource),
    #[error("insufficient scope")]
    InsufficientScope,
    #[error("binding required")]
    BindingRequired,
    #[error("binding needs reauthentication")]
    BindingNeedsReauth,
    #[error("binding is not active")]
    BindingInactive,
    #[error("binding has been revoked")]
    BindingRevoked,
    /// The upstream JSON does not satisfy the declared view (ADR-0049).
    #[error("upstream response does not match the declared view: {0}")]
    ContractChanged(String),
    /// The account is banned (B15); checked on every data-plane read.
    #[error("account is banned")]
    AccountBanned,
    #[error("connector not registered")]
    ConnectorNotFound,
    #[error("resource not registered on this connector")]
    UnknownResource,
    /// INV-RAW-01: the client is not approved for the raw view. Distinct from
    /// `insufficient_scope` on purpose — the caller cannot fix this by asking
    /// for another scope, because `raw_access` is an operator decision.
    #[error("client is not allowed the raw view")]
    RawNotAllowed,
    #[error("asset accept header does not allow a configured content type")]
    NotAcceptable,
    #[error("circuit open")]
    CircuitOpen { retry_after_secs: i64 },
    #[error("upstream: {0}")]
    Upstream(#[from] UpstreamError),
    #[error("internal error")]
    Internal,
}

impl GatewayError {
    /// Only internal failures feed metrics and breakers (INV-GW-03).
    #[must_use]
    pub fn fault_class(&self) -> FaultClass {
        match self {
            Self::Upstream(error) => error.fault_class(),
            Self::Internal => FaultClass::Internal,
            _ => FaultClass::Business,
        }
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) | Self::InvalidResource(_) => "invalid_request",
            Self::InvalidParameter(_) => "invalid_parameter",
            Self::InsufficientScope => "insufficient_scope",
            Self::BindingRequired => "binding_required",
            Self::BindingNeedsReauth => "upstream_needs_reauth",
            Self::BindingInactive => "access_denied",
            Self::BindingRevoked => "binding_revoked",
            Self::ContractChanged(_) => "upstream_contract_changed",
            Self::AccountBanned => "account_banned",
            Self::ConnectorNotFound => "unknown_connector",
            Self::UnknownResource => "endpoint_not_found",
            Self::RawNotAllowed => "raw_not_allowed",
            Self::NotAcceptable => "not_acceptable",
            Self::CircuitOpen { .. } => "upstream_busy",
            Self::Upstream(UpstreamError::CredentialExpired) => "upstream_needs_reauth",
            Self::Upstream(UpstreamError::InsufficientScope) => "insufficient_scope",
            Self::Upstream(UpstreamError::NotFound) => "not_found",
            Self::Upstream(UpstreamError::ContractChanged) => "upstream_contract_changed",
            Self::Upstream(UpstreamError::RateLimited { .. }) => "upstream_rate_limited",
            Self::Upstream(UpstreamError::Busy { .. }) => "upstream_busy",
            Self::Upstream(UpstreamError::Timeout) => "upstream_timeout",
            Self::Upstream(UpstreamError::Truncated) => "upstream_response_too_large",
            // The upstream refused the parameters we sent. That is a request
            // problem on this endpoint, not a broken upstream, and it must not
            // share `upstream_unavailable` — that would read as "the upstream is
            // down" and send operators looking in the wrong place.
            Self::Upstream(UpstreamError::Rejected)
            | Self::Upstream(UpstreamError::RejectedWithDetail(_)) => "invalid_parameter",
            // INV-RES-01: distinct from `upstream_unavailable` on purpose. The
            // upstream is healthy; we refused the request before sending it. An
            // operator who sees `upstream_unavailable` here would investigate the
            // wrong system.
            Self::Upstream(UpstreamError::Overloaded) => "upstream_capacity_exhausted",
            Self::Upstream(_) => "upstream_unavailable",
            Self::Internal => "internal_error",
        }
    }
}
