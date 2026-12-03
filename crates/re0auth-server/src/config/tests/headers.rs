use super::*;
use crate::config::connector::HeaderConfig;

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
            ..resource_with_view(None)
        }],
        headers: vec![HeaderConfig {
            name: "x-user-id".to_string(),
            value: Some("{subject}".to_string()),
            value_file: None,
        }],
        oauth: None,
        token: None,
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
