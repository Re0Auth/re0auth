//! First-login onboarding routes for unknown external identities.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use re0auth_app::auth::{AuthError, LoginOutcome};
use serde::{Deserialize, Serialize};

use crate::authz::session_principal;
use crate::cookies::{
    clear_onboarding_cookie, onboarding_ticket_from, with_session_cookies,
};
use crate::routes::session::extract_session_meta;
use crate::{ApiError, AppState, auth_error, no_store, require_csrf};

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct CompleteOnboardingBody {
    display_name: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct OnboardingOutcomeView {
    pub redirect_to: String,
}

fn require_ticket(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    onboarding_ticket_from(headers, state.auth.secure_cookies())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| auth_error(AuthError::StateInvalid))
}

#[utoipa::path(
    get,
    path = "/api/onboarding",
    tag = "auth",
    responses(
        (status = 200, body = re0auth_app::onboarding::OnboardingView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn onboarding_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ticket = require_ticket(&state, &headers)?;
    let view = state
        .auth
        .get_onboarding(&ticket)
        .await
        .map_err(auth_error)?;
    Ok(no_store(Json(view).into_response()))
}

#[utoipa::path(
    post,
    path = "/api/onboarding/complete",
    tag = "auth",
    request_body = CompleteOnboardingBody,
    responses(
        (status = 200, body = OnboardingOutcomeView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn onboarding_complete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CompleteOnboardingBody>,
) -> Result<Response, ApiError> {
    let ticket = require_ticket(&state, &headers)?;
    let secure = state.auth.secure_cookies();
    let (user_agent, ip_prefix) = extract_session_meta(&state, addr, &headers);
    let outcome = state
        .auth
        .complete_onboarding_create(&ticket, &body.display_name, &user_agent, &ip_prefix)
        .await
        .map_err(auth_error)?;
    let mut response = match outcome {
        LoginOutcome::Session { created, return_to } => {
            let redirect_to = re0auth_app::return_to::or_fallback(&return_to);
            with_session_cookies(
                &state,
                created,
                Json(OnboardingOutcomeView { redirect_to }).into_response(),
            )
        }
        LoginOutcome::DeviceApproval { user_code, .. } => {
            let redirect_to = state.auth.device_verification_uri(&user_code);
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("user_code", &user_code);
            let _ = redirect_to;
            let relative = format!("/device?{}", serializer.finish());
            Json(OnboardingOutcomeView {
                redirect_to: relative,
            })
            .into_response()
        }
        LoginOutcome::Onboarding { .. } | LoginOutcome::IdentityAttached => {
            return Err(auth_error(AuthError::Internal));
        }
    };
    clear_onboarding_cookie(&mut response, secure);
    Ok(no_store(response))
}

#[utoipa::path(
    post,
    path = "/api/onboarding/claim",
    tag = "auth",
    security(("session" = [])),
    params(("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")),
    responses(
        (status = 200, body = OnboardingOutcomeView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 409, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn onboarding_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let crate::authz::SessionPrincipal(context) = session_principal(&state, &headers).await?;
    require_csrf(&state, &context, &headers)?;
    let ticket = require_ticket(&state, &headers)?;
    let return_to = state
        .auth
        .claim_onboarding(&ticket, context.user.id)
        .await
        .map_err(auth_error)?;
    let mut response = Json(OnboardingOutcomeView {
        redirect_to: re0auth_app::return_to::or_fallback(&return_to),
    })
    .into_response();
    clear_onboarding_cookie(&mut response, state.auth.secure_cookies());
    Ok(no_store(response))
}

#[utoipa::path(
    post,
    path = "/api/onboarding/cancel",
    tag = "auth",
    responses((status = 204))
)]
pub(crate) async fn onboarding_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let secure = state.auth.secure_cookies();
    if let Some(ticket) = onboarding_ticket_from(&headers, secure) {
        let _ = state.auth.cancel_onboarding(&ticket).await;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    clear_onboarding_cookie(&mut response, secure);
    Ok(no_store(response))
}
