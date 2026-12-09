//! The admin API: `/api/admin/*` (B1).
//!
//! Every route requires a session whose user has `role=admin`; every write also
//! checks CSRF. Connectors are deliberately read-only: configuration is the
//! source of truth (ADR-0015/0032), so a write route here would only teach
//! clients that runtime edits stick when they do not.
//!
//! Kept out of `lib.rs` for the usual reason: the router file has a line
//! budget, and the twelve routes deserve one home that describes them together.

use std::collections::HashMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use uuid::Uuid;

use re0auth_api::audit::{AuditAction, AuditTier};
use re0auth_api::ports::{
    AuditFilter, BindingQuery, BindingStatus, ClientStatus, UserRole, UserStatus,
};
use re0auth_api::{AuditId, BindingId, ClientId, ConnectorId, UserId};
use re0auth_app::admin_service::{AdminService, ClientPatch, NewClientInput, Page};
use re0auth_app::auth::SessionContext;

use crate::authz::AdminPrincipal;
use crate::{
    ApiError, AppState, Shape, admin_error, admin_required, auth_error, invalid_request, no_store,
    problem_response, request_id, require_csrf, session_context_from_headers,
};

type Params = HashMap<String, String>;

/// The service, or the 404 a deployment without it answers.
///
/// `None` is a deliberate state, not a bug: an embedded instance or a test may
/// run the identity surface and never expose administration.
fn service(state: &AppState) -> Result<&AdminService, ApiError> {
    state.admin.as_deref().ok_or_else(|| {
        problem_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "the admin API is not configured",
        )
    })
}

/// Resolves the session and enforces `role=admin`.
///
/// 401 (no session) and 403 (not an admin) stay distinct: collapsing them would
/// tell a logged-in non-admin to log in again, which cannot change the outcome.
pub(crate) async fn admin_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionContext, ApiError> {
    let context = session_context_from_headers(state, headers).await?;
    if context.user.role != UserRole::Admin {
        return Err(admin_required());
    }
    Ok(context)
}

fn limit(params: &Params) -> Result<Option<u32>, ApiError> {
    match params.get("limit") {
        None => Ok(None),
        Some(raw) => raw
            .parse()
            .map(Some)
            .map_err(|_| invalid_request("limit must be a number", Shape::Problem)),
    }
}

/// A UUID query parameter, wrapped into its domain id type.
///
/// Parsed by hand rather than via a typed `Query<T>`: a serde rejection would
/// answer axum's plain-text 400, and this lane owes the client a problem body
/// with a stable `code` (API-SURFACE.md §5.1).
fn uuid_param<T>(
    params: &Params,
    key: &str,
    message: &'static str,
    wrap: impl FnOnce(Uuid) -> T,
) -> Result<Option<T>, ApiError> {
    match params.get(key) {
        None => Ok(None),
        Some(raw) => Uuid::parse_str(raw)
            .map(|id| Some(wrap(id)))
            .map_err(|_| invalid_request(message, Shape::Problem)),
    }
}

fn path_id<T>(
    raw: &str,
    message: &'static str,
    wrap: impl FnOnce(Uuid) -> T,
) -> Result<T, ApiError> {
    Uuid::parse_str(raw)
        .map(wrap)
        .map_err(|_| invalid_request(message, Shape::Problem))
}

fn unix_param(params: &Params, key: &str) -> Result<Option<i64>, ApiError> {
    match params.get(key) {
        None => Ok(None),
        Some(raw) => raw
            .parse()
            .map(Some)
            .map_err(|_| invalid_request("time filters must be Unix seconds", Shape::Problem)),
    }
}

fn client_status(raw: &str) -> Result<ClientStatus, ApiError> {
    Ok(match raw {
        "pending" => ClientStatus::Pending,
        "approved" => ClientStatus::Approved,
        "suspended" => ClientStatus::Suspended,
        "revoked" => ClientStatus::Revoked,
        _ => {
            return Err(invalid_request(
                "status must be pending, approved, suspended or revoked",
                Shape::Problem,
            ));
        }
    })
}

fn user_status(raw: &str) -> Result<UserStatus, ApiError> {
    UserStatus::parse(raw)
        .ok_or_else(|| invalid_request("status must be active or banned", Shape::Problem))
}

fn user_role(raw: &str) -> Result<UserRole, ApiError> {
    Ok(match raw {
        "admin" => UserRole::Admin,
        "user" => UserRole::User,
        _ => {
            return Err(invalid_request(
                "role must be admin or user",
                Shape::Problem,
            ));
        }
    })
}

fn binding_status(raw: &str) -> Result<BindingStatus, ApiError> {
    Ok(match raw {
        "pending" => BindingStatus::Pending,
        "active" => BindingStatus::Active,
        "needs_reauth" => BindingStatus::NeedsReauth,
        "revoked" => BindingStatus::Revoked,
        _ => return Err(invalid_request("unknown binding status", Shape::Problem)),
    })
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value)
        .map_err(|_| invalid_request("invalid JSON body", Shape::Problem))
}

/// 入库前的唯一关口
fn check_redirect_uris(values: &[String]) -> Result<(), ApiError> {
    for value in values {
        re0auth_api::redirect_uri::validate(value)
            .map_err(|error| invalid_request(error.description(), Shape::Problem))?;
    }
    Ok(())
}

fn check_client_metadata(
    description: Option<&str>,
    homepage_url: Option<&str>,
    logo_url: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(desc) = description
        && desc.chars().count() > 500
    {
        return Err(invalid_request(
            "description must be at most 500 characters",
            Shape::Problem,
        ));
    }
    for (field, candidate) in [("homepage_url", homepage_url), ("logo_url", logo_url)] {
        let Some(raw) = candidate else { continue };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 2048 {
            return Err(invalid_request(
                "client url must be at most 2048 bytes",
                Shape::Problem,
            ));
        }
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| invalid_request("client url is invalid", Shape::Problem))?;
        if parsed.scheme() != "https" || !parsed.has_host() {
            let _ = field;
            return Err(invalid_request(
                "client url must use https with a host",
                Shape::Problem,
            ));
        }
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/admin/stats",
    tag = "admin",
    security(("session" = [])),
    responses(
        (status = 200, body = re0auth_app::admin_service::AdminStatsView),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json")
    )
)]
pub(crate) async fn stats(
    State(state): State<AppState>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let view = service(&state)?.stats().await.map_err(admin_error)?;
    Ok(no_store(Json(view).into_response()))
}

// ---- Clients -------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/admin/clients",
    tag = "admin",
    security(("session" = [])),
    params(
        ("cursor" = Option<String>, Query, description = "Last id of the previous page."),
        ("limit" = Option<u32>, Query)
    ),
    responses(
        (status = 200, body = re0auth_app::admin_service::Page<re0auth_app::admin_service::AdminClientView>),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn list_clients(
    State(state): State<AppState>,
    Query(params): Query<Params>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let page = service(&state)?
        .list_clients(
            uuid_param(&params, "cursor", "cursor must be a UUID", ClientId)?,
            limit(&params)?,
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(page).into_response()))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct CreateClientBody {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    homepage_url: String,
    #[serde(default)]
    logo_url: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    allowed_scopes: Vec<String>,
    #[serde(default)]
    confidential: bool,
    #[serde(default)]
    raw_access: bool,
    #[serde(default)]
    status: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/admin/clients",
    tag = "admin",
    security(("session" = [])),
    params(("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")),
    request_body = CreateClientBody,
    responses(
        (status = 201, body = re0auth_app::admin_service::CreatedClientView, description = "The secret is returned here exactly once."),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn create_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    AdminPrincipal(context): AdminPrincipal,
    body: Result<Json<CreateClientBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let body = json_body(body)?;
    // A new client is not usable until an admin approves it. Defaulting to
    // approved would turn the create route into a silent privilege grant.
    let status = match body.status.as_deref() {
        None => ClientStatus::Pending,
        Some(raw) => client_status(raw)?,
    };
    check_redirect_uris(&body.redirect_uris)?;
    check_client_metadata(
        Some(&body.description),
        Some(&body.homepage_url),
        Some(&body.logo_url),
    )?;
    let created = service(&state)?
        .create_client(
            context.user.id,
            request_id::of(&headers),
            NewClientInput {
                name: body.name,
                description: body.description.trim().to_string(),
                homepage_url: body.homepage_url.trim().to_string(),
                logo_url: body.logo_url.trim().to_string(),
                redirect_uris: body.redirect_uris,
                allowed_scopes: body.allowed_scopes,
                raw_access: body.raw_access,
                confidential: body.confidential,
                status,
            },
        )
        .await
        .map_err(admin_error)?;
    let location = format!("/api/admin/clients/{}", created.id);
    let mut response = Json(created).into_response();
    *response.status_mut() = StatusCode::CREATED;
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&location).expect("a UUID is a valid header value"),
    );
    Ok(no_store(response))
}

#[utoipa::path(
    get,
    path = "/api/admin/clients/{id}",
    tag = "admin",
    security(("session" = [])),
    params(("id" = String, Path, description = "The client id.")),
    responses(
        (status = 200, body = re0auth_app::admin_service::AdminClientView),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn get_client(
    State(state): State<AppState>,
    Path(id): Path<String>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let id = path_id(&id, "client id must be a UUID", ClientId)?;
    let view = service(&state)?
        .get_client(&id)
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(view).into_response()))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct UpdateClientBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage_url: Option<String>,
    #[serde(default)]
    logo_url: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    allowed_scopes: Option<Vec<String>>,
    #[serde(default)]
    raw_access: Option<bool>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    expected_updated_at: Option<i64>,
}

#[utoipa::path(
    patch,
    path = "/api/admin/clients/{id}",
    tag = "admin",
    security(("session" = [])),
    params(
        ("id" = String, Path, description = "The client id."),
        ("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")
    ),
    request_body = UpdateClientBody,
    responses(
        (status = 200, body = re0auth_app::admin_service::AdminClientView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

        (status = 409, body = crate::ProblemBody, content_type = "application/problem+json", description = "expected_updated_at did not match.")
    )
)]
pub(crate) async fn update_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    AdminPrincipal(context): AdminPrincipal,
    body: Result<Json<UpdateClientBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let body = json_body(body)?;
    let id = path_id(&id, "client id must be a UUID", ClientId)?;
    let status = match body.status.as_deref() {
        None => None,
        Some(raw) => Some(client_status(raw)?),
    };
    if let Some(uris) = &body.redirect_uris {
        check_redirect_uris(uris)?;
    }
    check_client_metadata(
        body.description.as_deref(),
        body.homepage_url.as_deref(),
        body.logo_url.as_deref(),
    )?;
    let view = service(&state)?
        .update_client(
            context.user.id,
            &id,
            ClientPatch {
                name: body.name,
                description: body.description.map(|s| s.trim().to_string()),
                homepage_url: body.homepage_url.map(|s| s.trim().to_string()),
                logo_url: body.logo_url.map(|s| s.trim().to_string()),
                redirect_uris: body.redirect_uris,
                allowed_scopes: body.allowed_scopes,
                raw_access: body.raw_access,
                status,
                expected_updated_at: body.expected_updated_at,
            },
            request_id::of(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(view).into_response()))
}

#[utoipa::path(
    post,
    path = "/api/admin/clients/{id}/rotate-secret",
    tag = "admin",
    security(("session" = [])),
    params(
        ("id" = String, Path, description = "The client id."),
        ("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")
    ),
    responses(
        (status = 200, body = re0auth_app::admin_service::RotatedSecretView, description = "The new secret, returned exactly once."),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn rotate_client_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    AdminPrincipal(context): AdminPrincipal,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let id = path_id(&id, "client id must be a UUID", ClientId)?;
    let rotated = service(&state)?
        .rotate_client_secret(context.user.id, &id, request_id::of(&headers))
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(rotated).into_response()))
}

// ---- Users ---------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/admin/users",
    tag = "admin",
    security(("session" = [])),
    params(
        ("cursor" = Option<String>, Query, description = "Last id of the previous page."),
        ("limit" = Option<u32>, Query)
    ),
    responses(
        (status = 200, body = re0auth_app::admin_service::Page<re0auth_app::admin_service::AdminUserView>),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn list_users(
    State(state): State<AppState>,
    Query(params): Query<Params>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let page = service(&state)?
        .list_users(
            uuid_param(&params, "cursor", "cursor must be a UUID", UserId)?,
            limit(&params)?,
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(page).into_response()))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct UpdateUserBody {
    /// At least one of \`role\` / \`status\` must be present.
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[utoipa::path(
    patch,
    path = "/api/admin/users/{id}",
    tag = "admin",
    security(("session" = [])),
    params(
        ("id" = String, Path, description = "The user id."),
        ("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")
    ),
    request_body = UpdateUserBody,
    responses(
        (status = 200, body = re0auth_app::admin_service::AdminUserView),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

        (status = 409, body = crate::ProblemBody, content_type = "application/problem+json", description = "Self-demotion, banning the last admin, or self-ban.")
    )
)]
pub(crate) async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    AdminPrincipal(context): AdminPrincipal,
    body: Result<Json<UpdateUserBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let body = json_body(body)?;
    let target = path_id(&id, "user id must be a UUID", UserId)?;
    if body.role.is_none() && body.status.is_none() {
        return Err(invalid_request(
            "role or status is required",
            Shape::Problem,
        ));
    }
    let service = service(&state)?;
    let role = body.role.as_deref().map(user_role).transpose()?;
    let status = body.status.as_deref().map(user_status).transpose()?;
    let view = service
        .update_user(
            context.user.id,
            target,
            role,
            status,
            request_id::of(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(view).into_response()))
}

// ---- Connectors (read-only) ----------------------------------------------

#[utoipa::path(
    get,
    path = "/api/admin/connectors",
    tag = "admin",
    security(("session" = [])),
    responses(
        (status = 200, body = re0auth_app::admin_service::Page<re0auth_app::admin_service::AdminConnectorView>, description = "Read-only: configuration is the source of truth."),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn list_connectors(
    State(state): State<AppState>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let items = service(&state)?
        .list_connectors()
        .await
        .map_err(admin_error)?;
    // The registry is small and not cursor-paged; the envelope stays uniform so
    // a client parses one list shape everywhere.
    let page = Page {
        items,
        next_cursor: None,
    };
    Ok(no_store(Json(page).into_response()))
}

#[utoipa::path(
    get,
    path = "/api/admin/connectors/{id}",
    tag = "admin",
    security(("session" = [])),
    params(("id" = String, Path, description = "The connector id.")),
    responses(
        (status = 200, body = re0auth_app::admin_service::AdminConnectorView),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn get_connector(
    State(state): State<AppState>,
    Path(id): Path<String>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let id = path_id(&id, "connector id must be a UUID", ConnectorId)?;
    let view = service(&state)?
        .get_connector(&id)
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(view).into_response()))
}

// ---- Bindings ------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/admin/bindings",
    tag = "admin",
    security(("session" = [])),
    params(
        ("user" = Option<String>, Query, description = "Only this user's bindings."),
        ("connector" = Option<String>, Query, description = "Only this upstream."),
        ("status" = Option<String>, Query, description = "pending, active, needs_reauth or revoked."),
        ("cursor" = Option<String>, Query, description = "Last id of the previous page."),
        ("limit" = Option<u32>, Query)
    ),
    responses(
        (status = 200, body = re0auth_app::admin_service::Page<re0auth_app::admin_service::AdminBindingView>),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn list_bindings(
    State(state): State<AppState>,
    Query(params): Query<Params>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let query = BindingQuery {
        user: uuid_param(&params, "user", "user filter must be a UUID", UserId)?,
        upstream: params.get("connector").cloned(),
        status: match params.get("status") {
            None => None,
            Some(raw) => Some(binding_status(raw)?),
        },
    };
    let page = service(&state)?
        .list_bindings(
            uuid_param(&params, "cursor", "cursor must be a UUID", BindingId)?,
            query,
            limit(&params)?,
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(page).into_response()))
}

/// The admin killswitch: revokes any binding, and the fact names the admin.
#[utoipa::path(
    delete,
    path = "/api/admin/bindings/{id}",
    tag = "admin",
    security(("session" = [])),
    params(
        ("id" = String, Path, description = "The binding id."),
        ("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")
    ),
    responses(
        (status = 204, description = "Revoked. The upstream is told afterwards, best effort, exactly like the user-facing unbind."),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn revoke_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    AdminPrincipal(context): AdminPrincipal,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let id = path_id(&id, "binding id must be a UUID", BindingId)?;
    service(&state)?
        .revoke_binding(context.user.id, id, request_id::of(&headers))
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- Audit ---------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/admin/audit",
    tag = "admin",
    security(("session" = [])),
    params(
        ("actor" = Option<String>, Query, description = "Only facts whose actor is this user."),
        ("client" = Option<String>, Query, description = "Only facts about this client."),
        ("action" = Option<String>, Query, description = "One audit action name, e.g. user_banned."),
        ("tier" = Option<String>, Query, description = "fact or telemetry."),
        ("from" = Option<i64>, Query, description = "Earliest time, Unix seconds."),
        ("to" = Option<i64>, Query, description = "Latest time, Unix seconds."),
        ("cursor" = Option<String>, Query, description = "Last id of the previous page."),
        ("limit" = Option<u32>, Query)
    ),
    responses(
        (status = 200, body = re0auth_app::admin_service::Page<re0auth_app::admin_service::AdminAuditView>),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

    )
)]
pub(crate) async fn list_audit(
    State(state): State<AppState>,
    Query(params): Query<Params>,
    AdminPrincipal(_context): AdminPrincipal,
) -> Result<Response, ApiError> {
    let filter = AuditFilter {
        actor: uuid_param(&params, "actor", "actor filter must be a UUID", UserId)?,
        client: uuid_param(&params, "client", "client filter must be a UUID", ClientId)?,
        action: match params.get("action") {
            None => None,
            Some(raw) => Some(
                AuditAction::parse(raw)
                    .ok_or_else(|| invalid_request("unknown audit action", Shape::Problem))?,
            ),
        },
        tier: match params.get("tier") {
            None => None,
            Some(raw) => Some(
                AuditTier::parse(raw)
                    .ok_or_else(|| invalid_request("unknown audit tier", Shape::Problem))?,
            ),
        },
        from: unix_param(&params, "from")?,
        to: unix_param(&params, "to")?,
    };
    let page = service(&state)?
        .list_audit(
            filter,
            uuid_param(&params, "cursor", "cursor must be a UUID", AuditId)?,
            limit(&params)?,
        )
        .await
        .map_err(admin_error)?;
    Ok(no_store(Json(page).into_response()))
}

/// Admin killswitch: revokes every binding of one user, or the whole instance.
///
/// Same per-item cascade as the user-facing killswitch (F-6/B16): an upstream
/// that refuses keeps its row and shows up in "failed" instead of silently
/// disappearing from the local database.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct KillswitchBody {
    #[serde(default)]
    user: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/admin/killswitch",
    tag = "admin",
    security(("session" = [])),
    params(("X-CSRF-Token" = String, Header, description = "CSRF token from GET /api/me.")),
    request_body = KillswitchBody,
    responses(
        (status = 200, body = re0auth_app::auth::BindingRevocationSummary, description = "What was revoked, and what the upstream refused to confirm."),
        (status = 400, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 401, body = crate::ProblemBody, content_type = "application/problem+json"),
        (status = 403, body = crate::ProblemBody, content_type = "application/problem+json"),

        (status = 404, body = crate::ProblemBody, content_type = "application/problem+json", description = "Binding is not configured on this deployment.")
    )
)]
pub(crate) async fn killswitch(
    State(state): State<AppState>,
    headers: HeaderMap,
    AdminPrincipal(context): AdminPrincipal,
    body: Result<Json<KillswitchBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_csrf(&state, &context, &headers)?;
    let body = json_body(body)?;
    let Some(binding) = state.binding.as_ref() else {
        return Err(problem_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "binding is not configured for this deployment",
        ));
    };
    let summary = match body.user.as_deref() {
        Some(raw) => {
            let user = Uuid::parse_str(raw)
                .map(UserId)
                .map_err(|_| invalid_request("user must be a UUID", Shape::Problem))?;
            binding
                .cascade_revoke_as(user, context.user.id, request_id::of(&headers))
                .await
                .map_err(auth_error)?
        }
        None => binding
            .cascade_revoke_all(context.user.id, request_id::of(&headers))
            .await
            .map_err(auth_error)?,
    };
    Ok(no_store(Json(summary).into_response()))
}
