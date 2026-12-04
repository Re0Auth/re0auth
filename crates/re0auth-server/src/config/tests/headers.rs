use super::*;
use crate::config::connector::{HeaderConfig, PaginationConfig};

#[test]
fn connector_headers_resolve_placeholders_and_secret_files() {
    use re0auth_api::connector::{HeaderSpec, HeaderValue};

    let dir = std::env::temp_dir().join(format!("re0auth-header-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let key_path = dir.join("api-key");
    std::fs::write(&key_path, "service-key\n").expect("write");

    let toml = format!(
        r#"
id = "invtwd"
base_url = "https://arc.example.com"
[[headers]]
name = "x-api-key"
value_file = {key_path:?}
[[headers]]
name = "x-user-id"
value = "{{subject}}"
[[headers]]
name = "x-device-id"
value = "{{credential}}"
"#
    );
    let connector: ConnectorConfig = Figment::new()
        .merge(figment::providers::Toml::string(&toml))
        .extract()
        .expect("connector parses");

    assert_eq!(
        connector.header_specs().expect("headers"),
        vec![
            HeaderSpec::new("x-api-key", HeaderValue::Literal("service-key".to_string()))
                .expect("spec"),
            HeaderSpec::new("x-user-id", HeaderValue::Subject).expect("spec"),
            HeaderSpec::new("x-device-id", HeaderValue::Credential).expect("spec"),
        ]
    );
}

#[test]
fn a_connector_header_needs_exactly_one_usable_source() {
    fn connector(body: &str) -> ConnectorConfig {
        let toml = format!("id = \"c\"\nbase_url = \"https://a.example\"\n{body}");
        Figment::new()
            .merge(figment::providers::Toml::string(&toml))
            .extract()
            .expect("connector parses")
    }

    let both = connector("[[headers]]\nname = \"x-a\"\nvalue = \"v\"\nvalue_file = \"/f\"\n");
    assert!(both.header_specs().is_err(), "two sources is ambiguous");

    let neither = connector("[[headers]]\nname = \"x-a\"\n");
    assert!(neither.header_specs().is_err(), "no source is unusable");

    let reserved = connector("[[headers]]\nname = \"authorization\"\nvalue = \"v\"\n");
    assert!(
        reserved.header_specs().is_err(),
        "the credential path owns authorization"
    );

    let missing = connector("[[headers]]\nname = \"x-a\"\nvalue_file = \"/nonexistent/key\"\n");
    assert!(
        missing.header_specs().is_err(),
        "a missing secret file must fail at load, not at the first fetch"
    );

    let bad_value = connector("[[headers]]\nname = \"x-a\"\nvalue = \"a\\nb\"\n");
    assert!(bad_value.header_specs().is_err(), "CRLF is refused");
}

#[test]
fn a_resource_header_overrides_the_connector_header_of_the_same_name() {
    use re0auth_api::connector::{HeaderSpec, HeaderValue};

    let toml = r#"
id = "invtwd"
base_url = "https://arc.example.com"
[[headers]]
name = "x-api-key"
value = "service-key"
[[headers]]
name = "x-device-id"
value = "shared-device"
[[resources]]
name = "me"
path = "/api/v1/user/me"
[[resources.headers]]
name = "x-device-id"
value = "{subject}"
[[resources.headers]]
name = "x-user-id"
value = "{subject}"
"#;
    let connector: ConnectorConfig = Figment::new()
        .merge(figment::providers::Toml::string(toml))
        .extract()
        .expect("connector parses");

    assert_eq!(
        connector
            .resource_header_specs(&connector.resources[0])
            .expect("merged"),
        vec![
            HeaderSpec::new("x-api-key", HeaderValue::Literal("service-key".to_string()))
                .expect("spec"),
            HeaderSpec::new("x-device-id", HeaderValue::Subject).expect("spec"),
            HeaderSpec::new("x-user-id", HeaderValue::Subject).expect("spec"),
        ],
        "one entry per name, sorted, resource value winning"
    );
}

#[test]
fn a_shared_resource_cannot_send_a_binding_derived_header() {
    use HeaderConfig;

    let mut cfg = example();
    cfg.connectors.push(ConnectorConfig {
        id: "invtwd".into(),
        display_name: "Invtwd".into(),
        base_url: "https://arc.example.com".into(),
        allow_private_net: false,
        allow_link_local_metadata: false,
        allow_loopback: false,
        expose_in_openapi: true,
        resources: vec![ResourceConfig {
            name: "queue_status".to_string(),
            path: "/api/v1/queue/status".to_string(),
            shared: true,
            max_inflight_requests: None,
            timeout_secs: None,
            total_timeout_secs: None,
            max_retries: None,
            ..resource_with_view(None)
        }],
        headers: vec![HeaderConfig {
            name: "x-user-id".to_string(),
            value: Some("{subject}".to_string()),
            value_file: None,
        }],
        oauth: None,
        token: None,
        max_inflight_requests: None,
        timeout_secs: None,
        total_timeout_secs: None,
        max_retries: None,
    });

    let error = validate(&cfg).expect_err("a shared resource has no binding");
    assert!(error.to_string().contains("shared resource"), "{error}");
}

#[test]
fn a_header_config_never_prints_its_literal_value() {
    let header = HeaderConfig {
        name: "x-api-key".to_string(),
        value: Some("super-secret".to_string()),
        value_file: None,
    };
    let rendered = format!("{header:?}");
    assert!(!rendered.contains("super-secret"), "got {rendered}");
    assert!(rendered.contains("<redacted>"), "got {rendered}");
}

#[test]
fn a_connector_token_bind_parses_and_validates() {
    let toml = r#"
id = "api-key-upstream"
base_url = "https://api.example.com"
[token]
userinfo_endpoint = "https://api.example.com/whoami"
subject_field = "id"
revocation_endpoint = "https://api.example.com/revoke"
"#;
    let connector: ConnectorConfig = Figment::new()
        .merge(figment::providers::Toml::string(toml))
        .extract()
        .expect("connector token config parses");
    let token = connector.token.as_ref().expect("token section");
    crate::config::connector::validate_connector_token(&connector, token)
        .expect("valid token config");
}

#[test]
fn a_connector_token_bind_requires_a_userinfo_endpoint() {
    let toml = r#"
id = "api-key-upstream"
base_url = "https://api.example.com"
[token]
userinfo_endpoint = ""
subject_field = "id"
"#;
    let connector: ConnectorConfig = Figment::new()
        .merge(figment::providers::Toml::string(toml))
        .extract()
        .expect("connector token config parses");
    let token = connector.token.as_ref().expect("token section");
    let error = crate::config::connector::validate_connector_token(&connector, token)
        .expect_err("empty userinfo is refused");
    assert!(error.to_string().contains("userinfo_endpoint"), "{error}");
}

#[test]
fn view_fields_carry_type_and_nullability_annotations() {
    let resource = resource_with_view(Some(ViewConfig {
        data_path: Some("$.data".to_string()),
        items_path: None,
        fields: Some(std::collections::BTreeMap::from([
            ("score".to_string(), "$.score|integer?".to_string()),
            ("name".to_string(), "$.name|string|null".to_string()),
        ])),
    }));
    let spec = resource.to_spec().expect("typed view");
    let view = spec.view.expect("view is attached");
    let score = view
        .fields
        .iter()
        .find(|field| field.name == "score")
        .expect("score field");
    assert_eq!(score.kind, re0auth_api::view::FieldType::Integer);
    assert!(score.optional);
    assert!(!score.nullable);
    let name = view
        .fields
        .iter()
        .find(|field| field.name == "name")
        .expect("name field");
    assert!(name.nullable);
}

#[test]
fn an_unknown_view_field_type_is_rejected_at_load() {
    let resource = resource_with_view(Some(ViewConfig {
        data_path: Some("$.data".to_string()),
        items_path: None,
        fields: Some(std::collections::BTreeMap::from([(
            "score".to_string(),
            "$.score|float".to_string(),
        )])),
    }));
    let error = resource.to_spec().expect_err("unknown type");
    assert!(error.to_string().contains("unknown field type"), "{error}");
}

#[test]
fn pagination_config_is_validated_and_conflicts_are_rejected() {
    let make = || {
        let mut resource = resource_with_view(Some(ViewConfig {
            data_path: None,
            items_path: Some("$.data.items".to_string()),
            fields: Some(std::collections::BTreeMap::from([(
                "id".to_string(),
                "$.id|string".to_string(),
            )])),
        }));
        resource.pagination = Some(PaginationConfig {
            mode: "upstream_cursor".to_string(),
            cursor_param: "page_cursor".to_string(),
            limit_param: "page_size".to_string(),
            next_cursor_path: Some("$.next".to_string()),
            total_path: Some("$.total".to_string()),
            max_limit: 50,
            max_local_items: 100,
        });
        resource
    };
    let spec = make().to_spec().expect("pagination spec");
    let pagination = spec.pagination.expect("pagination");
    assert_eq!(pagination.cursor_param, "page_cursor");
    assert_eq!(pagination.max_limit, 50);

    let mut conflict = make();
    conflict.params.push(ParamConfig {
        name: "page_cursor".to_string(),
        location: Some("query".to_string()),
        upstream: Some("page_cursor".to_string()),
        kind: Some("string".to_string()),
        required: false,
        min_len: None,
        max_len: None,
        min: None,
        max: None,
        values: Vec::new(),
        array: false,
        max_items: None,
    });
    let error = conflict.to_spec().expect_err("conflict");
    assert!(error.to_string().contains("collides"), "{error}");

    let mut missing = make();
    missing.pagination = Some(PaginationConfig {
        mode: "upstream_cursor".to_string(),
        cursor_param: "cursor".to_string(),
        limit_param: "limit".to_string(),
        next_cursor_path: None,
        total_path: None,
        max_limit: 100,
        max_local_items: 2000,
    });
    assert!(missing.to_spec().is_err());
}

#[test]
fn binary_config_accepts_audio_pdf_zip_and_rejects_active_types() {
    let mut resource = resource_with_view(None);
    resource.response = Some("binary".to_string());
    resource.content_types = vec!["application/pdf".to_string()];
    resource.disposition = Some("attachment".to_string());
    resource.filename = Some("{song}.pdf".to_string());
    let spec = resource.to_spec().expect("pdf asset");
    assert_eq!(spec.disposition.as_deref(), Some("attachment"));

    resource.content_types = vec!["image/svg+xml".to_string()];
    assert!(resource.to_spec().is_err());
    resource.content_types = vec!["text/html".to_string()];
    assert!(resource.to_spec().is_err());
}
