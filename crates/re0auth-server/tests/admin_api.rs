//! The admin HTTP surface (B1).
//!
//! Covers the rules that make the surface safe — admin-only, CSRF on every
//! write, one-time secrets — plus the audit correlation, because those are the
//! properties a refactor is most likely to quietly drop.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use axum::body::{Body, to_bytes};
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use re0auth_adapters::client_secret::HmacClientSecretHasher;
use re0auth_adapters::clock::SystemClock;
use re0auth_adapters::crypto::RsaTokenSigner;
use re0auth_adapters::random::OsRandom;
use re0auth_adapters::storage::SqliteStore;
use re0auth_api::audit::SecurityFact;
use re0auth_api::ports::{
    Identity, RepoResult, Session, SessionRepo, Storage, User, UserRepo, UserRole,
};
use re0auth_api::secret::ClientSecretHasher;
use re0auth_api::{Clock, IdentityId, Unix, UserId};
use re0auth_app::admin_service::AdminService;
use re0auth_app::auth::AuthService;
use re0auth_app::oauth::OAuthService;
use re0auth_http::{AppState, router};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://auth.example.com";
const TEST_MASTER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct QueryCounts {
    find_active: AtomicUsize,
    touch: AtomicUsize,
    user_get: AtomicUsize,
}

impl QueryCounts {
    fn reset(&self) {
        self.find_active.store(0, Ordering::SeqCst);
        self.touch.store(0, Ordering::SeqCst);
        self.user_get.store(0, Ordering::SeqCst);
    }

    fn snapshot(&self) -> (usize, usize, usize) {
        (
            self.find_active.load(Ordering::SeqCst),
            self.touch.load(Ordering::SeqCst),
            self.user_get.load(Ordering::SeqCst),
        )
    }
}

struct CountingSessionRepo {
    inner: SqliteStore,
    counts: Arc<QueryCounts>,
}

struct CountingUserRepo {
    inner: SqliteStore,
    counts: Arc<QueryCounts>,
}

struct CountingStore {
    inner: SqliteStore,
    sessions: CountingSessionRepo,
    users: CountingUserRepo,
}

impl CountingStore {
    fn new(inner: SqliteStore, counts: Arc<QueryCounts>) -> Self {
        Self {
            sessions: CountingSessionRepo {
                inner: inner.clone(),
                counts: counts.clone(),
            },
            users: CountingUserRepo {
                inner: inner.clone(),
                counts,
            },
            inner,
        }
    }
}

#[async_trait::async_trait]
impl UserRepo for CountingUserRepo {
    async fn create(&self, user: &User) -> RepoResult<()> {
        self.inner.users().create(user).await
    }

    async fn create_with_identity(
        &self,
        user: &User,
        identity: &Identity,
        fact: &SecurityFact,
    ) -> RepoResult<()> {
        self.inner
            .users()
            .create_with_identity(user, identity, fact)
            .await
    }

    async fn get(&self, id: &UserId) -> RepoResult<Option<User>> {
        self.counts.user_get.fetch_add(1, Ordering::SeqCst);
        self.inner.users().get(id).await
    }

    async fn link_identity(&self, identity: &Identity, fact: &SecurityFact) -> RepoResult<()> {
        self.inner.users().link_identity(identity, fact).await
    }

    async fn find_by_identity(&self, issuer: &str, subject: &str) -> RepoResult<Option<User>> {
        self.inner.users().find_by_identity(issuer, subject).await
    }

    async fn list_identities(&self, user: &UserId) -> RepoResult<Vec<Identity>> {
        self.inner.users().list_identities(user).await
    }

    async fn unlink_identity(
        &self,
        user: &UserId,
        id: &IdentityId,
        fact: &SecurityFact,
    ) -> RepoResult<bool> {
        self.inner.users().unlink_identity(user, id, fact).await
    }

    async fn delete_with_fact(&self, id: &UserId, fact: &SecurityFact) -> RepoResult<bool> {
        self.inner.users().delete_with_fact(id, fact).await
    }

    async fn delete(&self, id: &UserId) -> RepoResult<bool> {
        self.inner.users().delete(id).await
    }

    async fn list(&self, before: Option<&UserId>, limit: u32) -> RepoResult<Vec<User>> {
        self.inner.users().list(before, limit).await
    }

    async fn count(&self) -> RepoResult<u64> {
        self.inner.users().count().await
    }

    async fn set_role(
        &self,
        id: &UserId,
        role: UserRole,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        self.inner.users().set_role(id, role, fact, now).await
    }

    async fn set_status(
        &self,
        id: &UserId,
        status: re0auth_api::ports::UserStatus,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        self.inner.users().set_status(id, status, fact, now).await
    }

    async fn set_role_and_status(
        &self,
        id: &UserId,
        role: UserRole,
        status: re0auth_api::ports::UserStatus,
        role_fact: &SecurityFact,
        status_fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        self.inner
            .users()
            .set_role_and_status(id, role, status, role_fact, status_fact, now)
            .await
    }

    async fn set_status_and_revoke_sessions(
        &self,
        id: &UserId,
        status: re0auth_api::ports::UserStatus,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        self.inner
            .users()
            .set_status_and_revoke_sessions(id, status, fact, now)
            .await
    }

    async fn count_admins(&self) -> RepoResult<u64> {
        self.inner.users().count_admins().await
    }

    async fn update_display_name(
        &self,
        id: &UserId,
        display_name: &str,
        now: Unix,
    ) -> RepoResult<User> {
        self.inner
            .users()
            .update_display_name(id, display_name, now)
            .await
    }
}

#[async_trait::async_trait]
impl SessionRepo for CountingSessionRepo {
    async fn create(&self, session: &Session) -> RepoResult<()> {
        self.inner.sessions().create(session).await
    }

    async fn find_active(&self, id_hash: &[u8], now: Unix) -> RepoResult<Option<Session>> {
        self.counts.find_active.fetch_add(1, Ordering::SeqCst);
        self.inner.sessions().find_active(id_hash, now).await
    }

    async fn list_active_by_user(&self, user: &UserId, now: Unix) -> RepoResult<Vec<Session>> {
        self.inner.sessions().list_active_by_user(user, now).await
    }

    async fn touch(&self, id_hash: &[u8], now: Unix, idle_expires_at: Unix) -> RepoResult<()> {
        self.counts.touch.fetch_add(1, Ordering::SeqCst);
        self.inner
            .sessions()
            .touch(id_hash, now, idle_expires_at)
            .await
    }

    async fn revoke(&self, id_hash: &[u8], now: Unix) -> RepoResult<()> {
        self.inner.sessions().revoke(id_hash, now).await
    }

    async fn revoke_by_id(
        &self,
        user: &UserId,
        id: &re0auth_api::SessionId,
        now: Unix,
    ) -> RepoResult<bool> {
        self.inner.sessions().revoke_by_id(user, id, now).await
    }

    async fn revoke_all(&self, user: &UserId, now: Unix) -> RepoResult<u64> {
        self.inner.sessions().revoke_all(user, now).await
    }

    async fn purge_expired(&self, before: Unix) -> RepoResult<u64> {
        self.inner.sessions().purge_expired(before).await
    }
}

#[async_trait::async_trait]
impl Storage for CountingStore {
    fn users(&self) -> &dyn UserRepo {
        &self.users
    }

    fn sessions(&self) -> &dyn SessionRepo {
        &self.sessions
    }

    fn auth_codes(&self) -> &dyn re0auth_api::ports::AuthCodeRepo {
        self.inner.auth_codes()
    }

    fn refresh_tokens(&self) -> &dyn re0auth_api::ports::RefreshTokenRepo {
        self.inner.refresh_tokens()
    }

    fn access_tokens(&self) -> &dyn re0auth_api::ports::AccessTokenRepo {
        self.inner.access_tokens()
    }

    fn bindings(&self) -> &dyn re0auth_api::ports::BindingRepo {
        self.inner.bindings()
    }

    fn connectors(&self) -> &dyn re0auth_api::ports::ConnectorRepo {
        self.inner.connectors()
    }

    fn clients(&self) -> &dyn re0auth_api::ports::ClientRepo {
        self.inner.clients()
    }

    fn device_codes(&self) -> &dyn re0auth_api::ports::DeviceCodeRepo {
        self.inner.device_codes()
    }

    fn device_attempts(&self) -> &dyn re0auth_api::ports::DeviceAttemptRepo {
        self.inner.device_attempts()
    }

    fn login_transactions(&self) -> &dyn re0auth_api::ports::LoginTransactionRepo {
        self.inner.login_transactions()
    }

    fn pending_bindings(&self) -> &dyn re0auth_api::ports::PendingBindingRepo {
        self.inner.pending_bindings()
    }

    fn pending_identities(&self) -> &dyn re0auth_api::ports::PendingIdentityRepo {
        self.inner.pending_identities()
    }

    fn upstream_revocations(&self) -> &dyn re0auth_api::ports::UpstreamRevocationOutboxRepo {
        self.inner.upstream_revocations()
    }

    fn approval_tickets(&self) -> &dyn re0auth_api::ports::ApprovalTicketRepo {
        self.inner.approval_tickets()
    }

    fn consents(&self) -> &dyn re0auth_api::ports::ConsentRepo {
        self.inner.consents()
    }

    fn pending_authorizations(&self) -> &dyn re0auth_api::ports::PendingAuthorizationRepo {
        self.inner.pending_authorizations()
    }

    fn audits(&self) -> &dyn re0auth_api::ports::AuditRepo {
        self.inner.audits()
    }

    fn signing_keys(&self) -> &dyn re0auth_api::ports::SigningKeyRepo {
        self.inner.signing_keys()
    }

    async fn ping(&self) -> RepoResult<()> {
        self.inner.ping().await
    }
}

struct KeyGuard(PathBuf);

impl Drop for KeyGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct App {
    router: axum::Router,
    admin_id: UserId,
    user_id: UserId,
    admin_cookie: String,
    admin_csrf: String,
    user_cookie: String,
    query_counts: Option<Arc<QueryCounts>>,
    _key: KeyGuard,
}

async fn app() -> App {
    app_with_admin(true).await
}

async fn app_with_admin(with_admin: bool) -> App {
    build_app(with_admin, false).await
}

async fn build_app(with_admin: bool, count_queries: bool) -> App {
    let clock = TestClock(Arc::new(AtomicI64::new(SystemClock.now())));
    let key_path = std::env::temp_dir().join(format!("re0auth-admin-{}.pem", uuid::Uuid::now_v7()));
    let key = KeyGuard(key_path.clone());
    let signer =
        Arc::new(RsaTokenSigner::load_or_generate(&key_path, ISSUER, 1_000, &[]).expect("signer"));
    let store = SqliteStore::connect("sqlite::memory:")
        .await
        .expect("store");
    let now = clock.now();

    let admin_id = UserId::new();
    store
        .users()
        .create(&User {
            id: admin_id,
            display_name: "Root".to_string(),
            role: UserRole::Admin,
            status: re0auth_api::ports::UserStatus::Active,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("admin");
    let user_id = UserId::new();
    store
        .users()
        .create(&User {
            id: user_id,
            display_name: "Member".to_string(),
            role: UserRole::User,
            status: re0auth_api::ports::UserStatus::Active,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("user");

    let query_counts = Arc::new(QueryCounts::default());
    let storage: Arc<dyn Storage> = if count_queries {
        Arc::new(CountingStore::new(store.clone(), query_counts.clone()))
    } else {
        Arc::new(store.clone())
    };

    // The same hasher serves the OAuth engine and client-secret creation, so a
    // rotated secret verifies against exactly what issued it.
    let hasher: Arc<dyn ClientSecretHasher> =
        Arc::new(HmacClientSecretHasher::new(TEST_MASTER).expect("hasher"));
    let oauth = OAuthService::new(
        storage.clone(),
        signer.clone(),
        Arc::new(clock.clone()),
        Arc::new(OsRandom),
        Arc::clone(&hasher),
        ISSUER,
    );
    let auth = AuthService::new(
        storage.clone(),
        vec![],
        signer,
        Arc::new(clock.clone()),
        Arc::new(OsRandom),
        ISSUER,
    );
    let admin = AdminService::new(
        storage.clone(),
        Arc::new(clock.clone()),
        Arc::new(OsRandom),
        hasher,
    );

    let (admin_cookie, admin_csrf) = session(&store, &clock, admin_id).await;
    let (user_cookie, _) = session(&store, &clock, user_id).await;
    query_counts.reset();

    let mut state = AppState::new(oauth, auth).with_metrics(true);
    if with_admin {
        state = state.with_admin(Arc::new(admin));
    }
    App {
        router: router(state).layer(MockConnectInfo(SocketAddr::from(([203, 0, 113, 7], 4444)))),
        admin_id,
        user_id,
        admin_cookie,
        admin_csrf,
        user_cookie,
        query_counts: count_queries.then_some(query_counts),
        _key: key,
    }
}

async fn session(store: &SqliteStore, clock: &TestClock, user: UserId) -> (String, String) {
    let created = re0auth_app::admin::create_session(store, clock, &OsRandom, user)
        .await
        .expect("session");
    (
        format!(
            "__Host-re0auth_session={}; __Host-re0auth_csrf={}",
            created.cookie, created.csrf_token
        ),
        created.csrf_token,
    )
}

async fn send(
    app: &App,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    request_id: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value, HeaderMap) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    if let Some(id) = request_id {
        builder = builder.header("x-request-id", id);
    }
    let body = match body {
        None => Body::empty(),
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(value).expect("json"))
        }
    };
    let response = app
        .router
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).to_string();
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value, headers)
}

async fn get(app: &App, uri: &str, cookie: &str) -> (StatusCode, Value) {
    let (status, body, _) = send(app, Method::GET, uri, Some(cookie), None, None, None).await;
    (status, body)
}

async fn write(
    app: &App,
    method: Method,
    uri: &str,
    csrf: Option<&str>,
    request_id: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value, HeaderMap) {
    send(
        app,
        method,
        uri,
        Some(&app.admin_cookie),
        csrf,
        request_id,
        body,
    )
    .await
}

#[tokio::test]
async fn every_admin_operation_rejects_anonymous_and_member_callers() {
    let app = app().await;
    let id = UserId::new().0.to_string();
    let operations = vec![
        (Method::GET, "/api/admin/stats".to_string(), None),
        (Method::GET, "/api/admin/clients".to_string(), None),
        (
            Method::POST,
            "/api/admin/clients".to_string(),
            Some(json!({"name": "bot"})),
        ),
        (Method::GET, format!("/api/admin/clients/{id}"), None),
        (
            Method::PATCH,
            format!("/api/admin/clients/{id}"),
            Some(json!({})),
        ),
        (
            Method::POST,
            format!("/api/admin/clients/{id}/rotate-secret"),
            None,
        ),
        (Method::GET, "/api/admin/users".to_string(), None),
        (
            Method::PATCH,
            format!("/api/admin/users/{id}"),
            Some(json!({"role": "user"})),
        ),
        (Method::GET, "/api/admin/connectors".to_string(), None),
        (Method::GET, format!("/api/admin/connectors/{id}"), None),
        (Method::GET, "/api/admin/bindings".to_string(), None),
        (Method::DELETE, format!("/api/admin/bindings/{id}"), None),
        (
            Method::POST,
            "/api/admin/killswitch".to_string(),
            Some(json!({})),
        ),
        (Method::GET, "/api/admin/audit".to_string(), None),
    ];

    for (method, uri, body) in operations {
        let (status, anonymous, _) =
            send(&app, method.clone(), &uri, None, None, None, body.as_ref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {method} {uri}");
        assert_eq!(anonymous["code"], "login_required");

        let (status, member, _) = send(
            &app,
            method.clone(),
            &uri,
            Some(&app.user_cookie),
            None,
            None,
            body.as_ref(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "member {method} {uri}");
        assert_eq!(member["code"], "forbidden");
    }
}

#[tokio::test]
async fn missing_admin_service_does_not_hide_authentication_failures() {
    let app = app_with_admin(false).await;

    let (status, body, _) = send(
        &app,
        Method::GET,
        "/api/admin/stats",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "login_required");

    let (status, body) = get(&app, "/api/admin/stats", &app.user_cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "forbidden");

    let (status, body) = get(&app, "/api/admin/stats", &app.admin_cookie).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "not_found");
}

#[tokio::test]
async fn principals_resolve_a_session_and_user_exactly_once() {
    let app = build_app(true, true).await;
    let counts = app.query_counts.as_ref().expect("query counts");

    // Session and user are each read once per request; `touch` is throttled
    // within 60s of `last_seen_at` to avoid concurrent write amplification.
    let (status, body) = get(&app, "/api/me", &app.user_cookie).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(counts.snapshot(), (1, 0, 1));

    counts.reset();
    let (status, body) = get(&app, "/api/admin/stats", &app.admin_cookie).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(counts.snapshot(), (1, 0, 1));

    counts.reset();
    let (status, _, _) = send(&app, Method::GET, "/api/me", None, None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(counts.snapshot(), (0, 0, 0));
}

#[tokio::test]
async fn admin_routes_require_an_admin_session() {
    let app = app().await;

    // No session at all: 401, so a client knows to log in.
    let (status, body, _) = send(
        &app,
        Method::GET,
        "/api/admin/clients",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "login_required");

    // A logged-in member is refused with 403: logging in again cannot help.
    let (status, body) = get(&app, "/api/admin/clients", &app.user_cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "forbidden");

    // Authentication runs before CSRF, so an anonymous write is still a 401.
    let (status, body, _) = send(
        &app,
        Method::POST,
        "/api/admin/clients",
        None,
        None,
        None,
        Some(&json!({"name": "bot"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "login_required");
}

#[tokio::test]
async fn writes_require_csrf_and_bad_queries_are_bad_requests() {
    let app = app().await;

    let (status, body, _) = write(
        &app,
        Method::POST,
        "/api/admin/clients",
        None,
        None,
        Some(&json!({"name": "bot"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "invalid_csrf");

    let (status, body, _) = send(
        &app,
        Method::GET,
        "/api/admin/audit?cursor=not-a-uuid",
        Some(&app.admin_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "invalid_request");

    let (status, body, _) = send(
        &app,
        Method::GET,
        "/api/admin/audit?action=nonsense",
        Some(&app.admin_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "invalid_request");
}

#[tokio::test]
async fn creating_a_client_returns_the_secret_once_and_links_it() {
    let app = app().await;
    let (status, created, headers) = write(
        &app,
        Method::POST,
        "/api/admin/clients",
        Some(&app.admin_csrf),
        Some("test-create-1"),
        Some(&json!({
            "name": "bot",
            "redirect_uris": ["https://bot.example/cb"],
            "allowed_scopes": ["openid"],
            "confidential": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {created}");
    let id = created["id"].as_str().expect("id").to_string();
    let secret = created["secret"].as_str().expect("secret").to_string();
    assert!(!secret.is_empty());
    let location = headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("Location");
    assert_eq!(location, format!("/api/admin/clients/{id}"));

    // The list shows the secret exists, never the secret.
    let (status, list) = get(&app, "/api/admin/clients", &app.admin_cookie).await;
    assert_eq!(status, StatusCode::OK);
    let item = &list["items"][0];
    assert_eq!(item["id"], id);
    assert_eq!(item["has_secret"], true);
    assert_eq!(
        item["status"], "pending",
        "a fresh client is not usable yet"
    );
    assert!(
        item.get("secret").is_none(),
        "the list must never carry the secret: {item}"
    );

    // Rotation returns a different secret, exactly once.
    let (status, rotated, _) = write(
        &app,
        Method::POST,
        &format!("/api/admin/clients/{id}/rotate-secret"),
        Some(&app.admin_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(rotated["secret"], secret);

    // The create fact carries the request id the caller sent.
    let (status, audit) = get(
        &app,
        "/api/admin/audit?action=client_created",
        &app.admin_cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fact = &audit["items"][0];
    assert_eq!(fact["action"], "client_created");
    assert_eq!(fact["request_id"], "test-create-1");
    assert_eq!(fact["actor_user_id"], app.admin_id.0.to_string());
}

#[tokio::test]
async fn the_last_admin_cannot_be_demoted_but_a_member_can_be_promoted() {
    let app = app().await;

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.admin_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({"role": "user"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "conflict");

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.user_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({"role": "admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["role"], "admin");
}

#[tokio::test]
async fn connectors_are_read_only_and_use_the_shared_envelope() {
    let app = app().await;

    let (status, body) = get(&app, "/api/admin/connectors", &app.admin_cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"], json!([]));
    assert!(body["next_cursor"].is_null());

    // No write route exists: configuration is the source of truth.
    let (status, _, _) = write(
        &app,
        Method::POST,
        "/api/admin/connectors",
        Some(&app.admin_csrf),
        None,
        Some(&json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn banning_a_user_revokes_the_session_and_writes_the_fact() {
    let app = app().await;

    // The member's session works before the ban.
    let (status, _) = get(&app, "/api/me", &app.user_cookie).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.user_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({"status": "banned"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], "banned");

    // The ban kills the open session outright.
    let (status, _) = get(&app, "/api/me", &app.user_cookie).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = get(
        &app,
        "/api/admin/audit?action=user_banned",
        &app.admin_cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        body["items"][0]["target"],
        json!(format!("user:{}", app.user_id.0))
    );
}

#[tokio::test]
async fn an_admin_cannot_ban_themselves_and_bad_status_is_rejected() {
    let app = app().await;

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.admin_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({"status": "banned"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["code"], "conflict");

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.user_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({"status": "frozen"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_request");

    let (status, body, _) = write(
        &app,
        Method::PATCH,
        &format!("/api/admin/users/{}", app.user_id.0),
        Some(&app.admin_csrf),
        None,
        Some(&json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
}

#[tokio::test]
async fn killswitch_requires_a_configured_binding_service() {
    let app = app().await;
    let (status, body, _) = write(
        &app,
        Method::POST,
        "/api/admin/killswitch",
        Some(&app.admin_csrf),
        None,
        Some(&json!({})),
    )
    .await;
    // This instance has no connectors, so there is no cascade to run.
    assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");
    assert_eq!(body["code"], "not_found");
}

#[tokio::test]
async fn killswitch_requires_an_admin_session() {
    let app = app().await;
    let (status, body, _) = send(
        &app,
        Method::POST,
        "/api/admin/killswitch",
        Some(&app.user_cookie),
        Some(&app.admin_csrf),
        None,
        Some(&json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], "forbidden");
}

#[tokio::test]
async fn stats_reports_instance_counts_to_admins() {
    let app = app().await;
    let (status, body) = get(&app, "/api/admin/stats", &app.admin_cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["users"].as_u64().expect("users") >= 2, "{body}");
    assert!(body["clients"].is_u64(), "{body}");
    assert!(body["active_bindings"].is_u64(), "{body}");
    assert!(body["audit_records"].is_u64(), "{body}");
}

#[tokio::test]
async fn stats_is_admin_only() {
    let app = app().await;
    let (status, _) = get(&app, "/api/admin/stats", &app.user_cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn metrics_is_admin_gated_when_enabled() {
    let app = app().await;
    let response = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::COOKIE, &app.admin_cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("metrics");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );

    let response = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::COOKIE, &app.user_cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("metrics");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
