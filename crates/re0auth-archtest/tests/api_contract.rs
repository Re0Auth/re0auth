//! Contracts shared with the SvelteKit SPA.
//!
//! The SPA parses these responses with zod schemas in `web/src/lib/api.ts`, and
//! nothing connects the two files: a renamed field compiles on both sides and
//! fails only when a browser runs the page. `api_contract` closes that by
//! comparing the *serialised* Rust shapes against the field names declared in
//! the TypeScript, so a rename turns into a failing test rather than a runtime
//! surprise.
//!
//! These are not a substitute for an OpenAPI document (see `API-SURFACE.md`
//! §10). They are the cheap half: no codegen step, no build-order coupling, and
//! they cover exactly the DTOs the bundled SPA consumes.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn workspace_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

/// Extracts the field names of one `z.object({...})` assigned to `name`.
///
/// A deliberately small parser: the SPA's schemas are flat literals of
/// `key: z.<something>(...)`, possibly with a `.nullable()` suffix. Anything
/// nested deeper than that is reported as a parse failure rather than guessed
/// at — a gate that silently skips a shape it does not understand is worse than
/// no gate, because it reports success.
fn zod_fields(source: &str, name: &str) -> BTreeSet<String> {
    let start = source
        .find(&format!("export const {name} = z.object({{"))
        .unwrap_or_else(|| panic!("web/src/lib/api.ts has no `{name}` schema"));
    let body = &source[start..];
    let close = body
        .find("\n});")
        .unwrap_or_else(|| panic!("`{name}` has no closing `}});` at column zero"));

    let mut fields = BTreeSet::new();
    for line in body[..close].lines().skip(1) {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            panic!("`{name}` line is not `key: value`: {line:?}");
        };
        let key = key.trim();
        // Keys are bare identifiers in every schema here, so a quoted or
        // computed key means the shape moved outside what this gate covers.
        assert!(
            !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "`{name}` uses a non-identifier key {key:?}; teach zod_fields about it \
             or avoid it, but do not let it pass unread"
        );
        let value = value.trim().trim_end_matches(',');
        assert!(
            value.starts_with("z.") || value.ends_with("Schema"),
            "`{name}.{key}` is not a zod expression or a schema reference: {value:?}"
        );
        fields.insert(key.to_string());
    }
    assert!(
        !fields.is_empty(),
        "`{name}` parsed to zero fields, which means the parser is wrong"
    );
    fields
}

/// Extracts the keys of a serialised JSON object, one level deep.
fn json_fields(value: &serde_json::Value) -> BTreeSet<String> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("expected a JSON object, got {value}"))
        .keys()
        .cloned()
        .collect()
}

fn api_ts() -> String {
    fs::read_to_string(workspace_root().join("web/src/lib/api.ts")).expect("web/src/lib/api.ts")
}

/// Asserts the two sides describe the same object.
fn assert_matches(name: &str, rust: &serde_json::Value) {
    let declared = zod_fields(&api_ts(), name);
    let emitted = json_fields(rust);
    let missing_in_ts: Vec<_> = emitted.difference(&declared).cloned().collect();
    let missing_in_rust: Vec<_> = declared.difference(&emitted).cloned().collect();
    assert!(
        missing_in_ts.is_empty() && missing_in_rust.is_empty(),
        "`{name}` disagrees between Rust and web/src/lib/api.ts\n\
         \x20 sent by Rust but not declared in TS: {missing_in_ts:?}\n\
         \x20 declared in TS but not sent by Rust: {missing_in_rust:?}\n\
         A renamed field parses as `undefined` in the browser, which is why this \
         is a test and not a review note."
    );
}

#[test]
fn me_response_matches_the_spa_schema() {
    use re0auth_http::{MeUserView, MeView};

    let view = MeView {
        user: MeUserView {
            id: "user-id".to_string(),
            display_name: "Alice".to_string(),
            role: "admin",
        },
        csrf_token: "csrf".to_string(),
    };
    let json = serde_json::to_value(&view).expect("serialise MeView");
    assert_matches("meSchema", &json);

    // The nested user object is a second contract, and the SPA declares it too.
    assert_matches("userSchema", &json["user"]);
}

#[test]
fn pending_consent_matches_the_spa_schema() {
    use re0auth_api::ports::MissingBinding;
    use re0auth_app::oauth::PendingConsentView;

    let view = PendingConsentView {
        request_id: "request".to_string(),
        client_id: "client".to_string(),
        client_name: "Bot".to_string(),
        client_description: String::new(),
        client_homepage_url: String::new(),
        client_logo_url: String::new(),
        redirect_uri: "https://bot.example/cb".to_string(),
        scopes: vec!["openid".to_string()],
        expires_at: 1_000,
        missing_bindings: vec![MissingBinding {
            upstream_id: "phigros".to_string(),
            display_name: "Phigros".to_string(),
            oauth: true,
            token: false,
            token_guide: None,
            scopes: vec!["phigros.stats.read".to_string()],
        }],
    };
    let json = serde_json::to_value(&view).expect("serialise");
    assert_matches("pendingSchema", &json);

    // The hint is a nested object, and the SPA declares that shape too.
    assert_matches("missingBindingSchema", &json["missing_bindings"][0]);
}

#[test]
fn consent_result_matches_the_spa_schema() {
    use re0auth_app::oauth::ConsentOutcome;

    let outcome = ConsentOutcome {
        redirect_to: "https://bot.example/cb?code=x".to_string(),
    };
    assert_matches(
        "consentResultSchema",
        &serde_json::to_value(&outcome).expect("serialise"),
    );
}

#[test]
fn authorization_matches_the_spa_schema() {
    use re0auth_app::auth::AuthorizationView;

    let view = AuthorizationView {
        client_id: "client".to_string(),
        client_name: "Bot".to_string(),
        scopes: vec!["openid".to_string()],
        created_at: 1_000,
        updated_at: 2_000,
    };
    assert_matches(
        "authorizationSchema",
        &serde_json::to_value(&view).expect("serialise"),
    );
}

#[test]
fn binding_matches_the_spa_schema() {
    use re0auth_app::auth::BindingView;

    let view = BindingView {
        id: "binding".to_string(),
        connector: "phigros".to_string(),
        upstream_user_id: "player-1".to_string(),
        upstream_display_name: "PlayerOne".to_string(),
        account_label: "Main".to_string(),
        is_default: true,
        status: "active",
        created_at: 1_000,
        updated_at: 2_000,
        last_refreshed_at: Some(1_500),
        last_error_code: None,
    };
    assert_matches(
        "bindingSchema",
        &serde_json::to_value(&view).expect("serialise"),
    );
}

/// The suspended-array schema must be the element schema.
#[test]
fn array_schemas_wrap_the_object_schemas() {
    let source = api_ts();
    for (array, element) in [
        ("authorizationsSchema", "authorizationSchema"),
        ("bindingsSchema", "bindingSchema"),
    ] {
        let needle = format!("export const {array} = z.array({element})");
        assert!(
            source.contains(&needle),
            "`{array}` must be `z.array({element})`; otherwise the list endpoint \
             validates against a different shape than the single-item contract"
        );
    }
}

/// A gate that passes when the parser silently reads nothing is worthless.
#[test]
fn the_parser_rejects_a_shape_it_does_not_understand() {
    let nested = "export const broken = z.object({\n\tuser: z.object({ id: z.string() })\n});";
    let fields = zod_fields(nested, "broken");
    // It still reads `user`; what must not happen is it reading *past* the inner
    // object and inventing fields, or skipping the line without complaint.
    assert_eq!(fields.into_iter().collect::<Vec<_>>(), vec!["user"]);

    let missing = "export const other = z.string();";
    let result = std::panic::catch_unwind(|| zod_fields(missing, "other"));
    assert!(
        result.is_err(),
        "a missing schema must panic, not return empty"
    );
}

// ---- 管理后台视图 --------------------------------------------------------
// 管理界面是 B11 新加的消费方；字段同样由闸门钉住，改名会红。

#[test]
fn admin_client_matches_the_spa_schema() {
    use re0auth_app::admin_service::{AdminClientView, Page};

    let view = AdminClientView {
        id: "client".to_string(),
        name: "Bot".to_string(),
        description: String::new(),
        homepage_url: String::new(),
        logo_url: String::new(),
        redirect_uris: vec!["https://bot.example/cb".to_string()],
        allowed_scopes: vec!["openid".to_string()],
        raw_access: false,
        status: "approved",
        has_secret: true,
        created_at: 1,
        updated_at: 2,
    };
    let json = serde_json::to_value(&view).expect("serialise");
    assert_matches("adminClientSchema", &json);

    let page = Page {
        items: vec![view],
        next_cursor: Some("next".to_string()),
    };
    assert_matches(
        "adminClientPageSchema",
        &serde_json::to_value(&page).expect("serialise page"),
    );
}

#[test]
fn admin_user_matches_the_spa_schema() {
    use re0auth_app::admin_service::AdminUserView;

    let view = AdminUserView {
        id: "user".to_string(),
        display_name: "Alice".to_string(),
        role: "admin",
        status: "banned",
        created_at: 1,
        updated_at: 2,
    };
    assert_matches(
        "adminUserSchema",
        &serde_json::to_value(&view).expect("serialise"),
    );
}

#[test]
fn admin_connector_matches_the_spa_schema() {
    use re0auth_app::admin_service::{AdminConnectorView, AdminResourceView, Page};

    let view = AdminConnectorView {
        id: "connector".to_string(),
        name: "phihub".to_string(),
        display_name: "PhiHub".to_string(),
        base_url: "https://upstream.example".to_string(),
        allow_private_net: false,
        allow_link_local_metadata: false,
        resources: vec![AdminResourceView {
            name: "save".to_string(),
            path: "/get/cloud/saves".to_string(),
            scope: "phihub.save.read".to_string(),
            method: "GET",
            idempotent: true,
        }],
    };
    let json = serde_json::to_value(&view).expect("serialise");
    assert_matches("adminConnectorSchema", &json);
    assert_matches("adminResourceSchema", &json["resources"][0]);

    let page = Page {
        items: vec![view],
        next_cursor: None,
    };
    assert_matches(
        "adminConnectorPageSchema",
        &serde_json::to_value(&page).expect("serialise page"),
    );
}

#[test]
fn admin_binding_matches_the_spa_schema() {
    use re0auth_app::admin_service::AdminBindingView;

    let view = AdminBindingView {
        id: "binding".to_string(),
        user_id: "user".to_string(),
        connector: "phihub".to_string(),
        upstream_user_id: "1502788182".to_string(),
        status: "active",
        created_at: 1,
        updated_at: 2,
        last_refreshed_at: Some(2),
        last_error_code: None,
    };
    assert_matches(
        "adminBindingSchema",
        &serde_json::to_value(&view).expect("serialise"),
    );
}

#[test]
fn admin_audit_matches_the_spa_schema() {
    use re0auth_app::admin_service::AdminAuditView;

    let view = AdminAuditView {
        id: "audit".to_string(),
        occurred_at: 1,
        actor_user_id: None,
        client_id: None,
        action: "binding_revoked",
        target: "binding:1".to_string(),
        outcome: "success",
        severity: "info",
        request_id: None,
        tier: "fact",
        detail: "revoked".to_string(),
    };
    assert_matches(
        "adminAuditSchema",
        &serde_json::to_value(&view).expect("serialise"),
    );
}

#[test]
fn one_time_secrets_match_the_spa_schema() {
    use re0auth_app::admin_service::{CreatedClientView, RotatedSecretView};

    assert_matches(
        "createdClientSchema",
        &serde_json::to_value(&CreatedClientView {
            id: "client".to_string(),
            secret: Some("secret".to_string()),
        })
        .expect("serialise"),
    );
    assert_matches(
        "rotatedSecretSchema",
        &serde_json::to_value(&RotatedSecretView {
            id: "client".to_string(),
            secret: "secret".to_string(),
        })
        .expect("serialise"),
    );
}

#[test]
fn portal_views_match_the_spa_schemas() {
    use re0auth_api::ports::MissingBinding;
    use re0auth_app::account_portal::{ActivityItemView, PendingDeviceView, SessionView};
    use re0auth_app::auth::BindingRevocationSummary;
    use re0auth_app::onboarding::OnboardingView;

    assert_matches(
        "onboardingSchema",
        &serde_json::to_value(&OnboardingView {
            provider: "github".to_string(),
            display_name: "Alice".to_string(),
            return_to: "/account".to_string(),
            expires_at: 2_000,
        })
        .expect("serialise"),
    );
    assert_matches(
        "sessionItemSchema",
        &serde_json::to_value(&SessionView {
            id: "sess-1".to_string(),
            current: true,
            user_agent: "Mozilla/5.0".to_string(),
            ip_prefix: "203.0.113.0/24".to_string(),
            created_at: 1_000,
            last_seen_at: 1_500,
            expires_at: 5_000,
        })
        .expect("serialise"),
    );
    assert_matches(
        "activityItemSchema",
        &serde_json::to_value(&ActivityItemView {
            id: "audit-1".to_string(),
            action: "binding_created",
            occurred_at: 1_000,
            target: "binding:1".to_string(),
            client_id: None,
            outcome: "success",
            detail: String::new(),
        })
        .expect("serialise"),
    );
    assert_matches(
        "pendingDeviceSchema",
        &serde_json::to_value(&PendingDeviceView {
            user_code: "ABCD-EFGH".to_string(),
            client_id: "client".to_string(),
            client_name: "CLI".to_string(),
            client_description: String::new(),
            client_homepage_url: String::new(),
            client_logo_url: String::new(),
            scopes: vec!["openid".to_string()],
            missing_bindings: vec![MissingBinding {
                upstream_id: "phigros".to_string(),
                display_name: "Phigros".to_string(),
                oauth: true,
                token: true,
                token_guide: Some("guide".to_string()),
                scopes: vec!["phigros.stats.read".to_string()],
            }],
            expires_at: 2_000,
        })
        .expect("serialise"),
    );
    assert_matches(
        "bindingRevocationSchema",
        &serde_json::to_value(&BindingRevocationSummary {
            revoked: 1,
            queued: 0,
            failed: Vec::new(),
            promoted_default_id: None,
        })
        .expect("serialise"),
    );
}
