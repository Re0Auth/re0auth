//! Device verification and the one-time approval form.

use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use qrcodegen::{QrCode, QrCodeEcc};
use re0auth_api::ports::ApprovalDecision;
use re0auth_app::auth::AuthError;
use serde::Deserialize;
use url::form_urlencoded;

use crate::AppState;
use crate::authz::SessionPrincipal;
use crate::cookies::{append_set_cookie, login_intent_cookie};
use crate::copy;
use crate::error::{ApiError, Shape};
use crate::pages::{HtmlFailure, auth_error_html, device_error_page, device_result_page};
use crate::rate::charge_unauthenticated;
use crate::{auth_error, invalid_request, no_store, request_id, require_csrf};

#[derive(Debug, Deserialize)]
pub(crate) struct DevicePageQuery {
    user_code: Option<String>,
    /// INV-IDP-01: the device verification page is where a user is sent to log
    /// in, so with several providers it must be able to carry the choice. The
    /// device flow itself never picks one — the user does, here.
    idp: Option<String>,
}

#[utoipa::path(
    get,
    path = "/device/start",
    tag = "device",
    params(
        ("user_code" = String, Query, description = "The code shown on the device."),
        ("idp" = Option<String>, Query, description = "Selects the provider on the device page.")
    ),
    responses(
        (status = 302, description = "To the identity provider so the user can sign in before approving."),
        (status = 429, description = "Too many attempts for this address or code; the page says so.", body = String, content_type = "text/html")
    )
)]
pub(crate) async fn device_start(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<DevicePageQuery>,
) -> Response {
    let client_ip = state.client_address(addr, &headers);
    // INV-RATE-01: the device page is unauthenticated, so it uses the same
    // keyed budget as login rather than a second, unbounded counter.
    if let Err(error) = charge_unauthenticated(&state, &client_ip, Shape::Problem) {
        return rate_limited_html(error);
    }
    if !state.auth.device_attempt_allowed(&client_ip) {
        return device_limited_html(&state);
    }
    let Some(user_code) = query.user_code else {
        return device_error_page(copy::t(&copy::current_locale(), "missing_user_code"));
    };
    match state
        .auth
        .device_code_attempt_locked(&client_ip, &user_code)
        .await
    {
        Ok(true) => return auth_error_html(AuthError::RateLimited).into_response(),
        Ok(false) => {}
        Err(error) => return auth_error_html(error).into_response(),
    }
    if let Err(error) = state.auth.device_info(&user_code).await {
        if let Err(record_error) = state
            .auth
            .record_device_code_miss(&client_ip, &user_code)
            .await
        {
            return auth_error_html(record_error).into_response();
        }
        state.auth.record_device_failure(&client_ip);
        return auth_error_html(error).into_response();
    }
    if let Err(error) = state
        .auth
        .clear_device_code_attempts(&client_ip, &user_code)
        .await
    {
        return auth_error_html(error).into_response();
    }
    state.auth.clear_device_attempts(&client_ip);
    let return_to = {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("user_code", &user_code);
        format!("/device?{}", serializer.finish())
    };
    match state
        .auth
        .start_login(&return_to, query.idp.as_deref())
        .await
    {
        Ok(start) => {
            let mut response = Redirect::to(&start.url).into_response();
            append_set_cookie(
                &mut response,
                login_intent_cookie(state.auth.secure_cookies(), &start.state),
            );
            response
        }
        // Several providers: the device page owns the selector, so send the
        // browser back there with the code intact rather than showing an error.
        Err(AuthError::IdentityProviderRequired) => {
            let mut serializer = form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("user_code", &user_code);
            let location = format!("/device?{}", serializer.finish());
            Redirect::to(&location).into_response()
        }
        Err(error) => auth_error_html(error).into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/device/qr.svg",
    tag = "device",
    params(("user_code" = String, Query, description = "The code to encode.")),
    responses(
        (status = 200, description = "An SVG QR code for the verification URI. An unknown code answers an HTML error page instead.", body = String, content_type = "image/svg+xml")
    )
)]
pub(crate) async fn device_qr(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<DevicePageQuery>,
) -> Result<Response, HtmlFailure> {
    // Same budget as the verification page: rendering the QR is a user_code
    // lookup, so it must not be a free oracle for whether a code is live.
    let client_ip = state.client_address(addr, &headers);
    if let Err(error) = charge_unauthenticated(&state, &client_ip, Shape::Problem) {
        return Ok(rate_limited_html(error));
    }
    if !state.auth.device_attempt_allowed(&client_ip) {
        return Ok(device_limited_html(&state));
    }
    let Some(user_code) = query.user_code else {
        return Ok(device_error_page(copy::t(
            &copy::current_locale(),
            "missing_user_code",
        )));
    };
    match state
        .auth
        .device_code_attempt_locked(&client_ip, &user_code)
        .await
    {
        Ok(true) => return Ok(auth_error_html(AuthError::RateLimited).into_response()),
        Ok(false) => {}
        Err(error) => return Ok(auth_error_html(error).into_response()),
    }
    if let Err(error) = state.auth.device_info(&user_code).await {
        if let Err(record_error) = state
            .auth
            .record_device_code_miss(&client_ip, &user_code)
            .await
        {
            return Ok(auth_error_html(record_error).into_response());
        }
        state.auth.record_device_failure(&client_ip);
        return Ok(auth_error_html(error).into_response());
    }
    if let Err(error) = state
        .auth
        .clear_device_code_attempts(&client_ip, &user_code)
        .await
    {
        return Ok(auth_error_html(error).into_response());
    }
    state.auth.clear_device_attempts(&client_ip);
    let uri = state.auth.device_verification_uri(&user_code);
    let svg = qr_svg(&uri).map_err(|_| auth_error_html(AuthError::Internal))?;
    let mut response = ([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

/// Keeps the shared limiter's hint on the HTML lane too.
fn rate_limited_html(error: ApiError) -> Response {
    let retry_after = error.headers.get(header::RETRY_AFTER).cloned();
    let mut response = auth_error_html(AuthError::RateLimited).into_response();
    if let Some(value) = retry_after {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The bounded per-peer failure lockout, with the same observable contract as
/// the shared limiter's 429.
fn device_limited_html(state: &AppState) -> Response {
    state
        .metrics
        .inc("rate_limit_denied_total", &[("lane", "device")]);
    let mut response = auth_error_html(AuthError::RateLimited).into_response();
    if let Ok(value) =
        HeaderValue::from_str(&state.auth.device_attempt_retry_after_secs().to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(crate) fn qr_svg(text: &str) -> Result<String, qrcodegen::DataTooLong> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium)?;
    let border = 4;
    let size = code.size() + border * 2;
    let mut path = String::new();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                let _ = write!(path, "M{} {}h1v1h-1z", x + border, y + border);
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" \
         shape-rendering=\"crispEdges\"><rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>\
         <path d=\"{path}\" fill=\"#171717\"/></svg>"
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct DeviceDecisionForm {
    ticket: Option<String>,
}

#[utoipa::path(
    post,
    path = "/device/approve",
    tag = "device",
    request_body(content = DeviceDecisionForm, content_type = "application/x-www-form-urlencoded"),
    responses((status = 200, description = "The result page telling the user to return to their device.", body = String, content_type = "text/html"))
)]
pub(crate) async fn device_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DeviceDecisionForm>,
) -> Result<Response, HtmlFailure> {
    decide_device(&state, &headers, form, ApprovalDecision::Approve).await
}

#[utoipa::path(
    post,
    path = "/device/deny",
    tag = "device",
    request_body(content = DeviceDecisionForm, content_type = "application/x-www-form-urlencoded"),
    responses((status = 200, description = "The result page telling the user the request was denied.", body = String, content_type = "text/html"))
)]
pub(crate) async fn device_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DeviceDecisionForm>,
) -> Result<Response, HtmlFailure> {
    decide_device(&state, &headers, form, ApprovalDecision::Deny).await
}

async fn decide_device(
    state: &AppState,
    headers: &HeaderMap,
    form: DeviceDecisionForm,
    decision: ApprovalDecision,
) -> Result<Response, HtmlFailure> {
    let ticket = form
        .ticket
        .as_deref()
        .ok_or_else(|| auth_error_html(AuthError::InvalidTicket))?;
    state
        .auth
        .decide_device(ticket, decision, request_id::of(headers))
        .await
        .map_err(auth_error_html)?;
    Ok(device_result_page(matches!(
        decision,
        ApprovalDecision::Approve
    )))
}

#[derive(Debug, Deserialize)]
pub(crate) struct PendingDeviceQuery {
    user_code: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DeviceDecisionKind {
    Approve,
    Deny,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct DeviceDecideBody {
    user_code: String,
    decision: DeviceDecisionKind,
}

#[utoipa::path(
    get,
    path = "/api/device/pending",
    tag = "device",
    security(("session" = [])),
    params(("user_code" = String, Query, description = "User code shown on the device.")),
    responses(
        (status = 200, body = re0auth_app::account_portal::PendingDeviceView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn device_pending(
    State(state): State<AppState>,
    Query(query): Query<PendingDeviceQuery>,
    SessionPrincipal(context): SessionPrincipal,
) -> Result<Response, ApiError> {
    if query.user_code.trim().is_empty() {
        return Err(invalid_request("user_code is required", Shape::Problem));
    }
    let view = state
        .auth
        .pending_device(
            context.user.id,
            &query.user_code,
            state.oauth.binding_hints(),
        )
        .await
        .map_err(auth_error)?;
    Ok(no_store(Json(view).into_response()))
}

#[utoipa::path(
    post,
    path = "/api/device/decide",
    tag = "device",
    security(("session" = [])),
    params(("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")),
    request_body = DeviceDecideBody,
    responses(
        (status = 204),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn device_decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    SessionPrincipal(context): SessionPrincipal,
    Json(body): Json<DeviceDecideBody>,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let decision = match body.decision {
        DeviceDecisionKind::Approve => ApprovalDecision::Approve,
        DeviceDecisionKind::Deny => ApprovalDecision::Deny,
    };
    state
        .auth
        .decide_device_by_session(
            context.user.id,
            &body.user_code,
            decision,
            request_id::of(&headers),
        )
        .await
        .map_err(auth_error)?;
    Ok(no_store(StatusCode::NO_CONTENT.into_response()))
}
