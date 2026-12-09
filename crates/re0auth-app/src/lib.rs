#![forbid(unsafe_code)]

//! Use-case orchestration. Knows ports, not adapters.

use re0auth_api::{Clock, Unix};

pub mod account_portal;
pub mod admin;
pub mod admin_service;
pub mod asset_runtime;
pub mod auth;
pub mod binding;
pub mod circuit;
pub mod credentials;
pub mod gateway;
mod gateway_assets;
pub mod hints;
pub mod housekeeping;
pub mod oauth;
pub mod onboarding;
pub mod return_to;
pub mod revocation_outbox;
pub mod rotation;
pub mod upstream_models;

pub use auth::{AuthError, AuthService, CreatedSession, LoginOutcome};
pub use revocation_outbox::UpstreamRevocationDrainJob;

pub fn now(clock: &dyn Clock) -> Unix {
    clock.now()
}

pub fn access_token_ttl(now: Unix) -> Unix {
    re0auth_domain::access_token_ttl(now)
}

pub fn build_info() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
