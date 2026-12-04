mod header_tests;

use super::*;
use re0auth_api::connector::BodyField;
use re0auth_api::connector::FaultClass;
use re0auth_api::connector::ResourceSpec;
use re0auth_api::connector::{HeaderSpec, HeaderValue};
use re0auth_api::connector::{ParamKind, ParamLocation, ParamSpec};

fn interpolate(
    value: &serde_json::Value,
    subject: &str,
    credential: &str,
) -> Result<serde_json::Value, UpstreamError> {
    interpolate_tracked(value, subject, credential, &mut false)
}

fn endpoint() -> ConnectorEndpoint {
    ConnectorEndpoint {
        id: ConnectorId::new(),
        name: "test-connector".to_string(),
        base_url: "https://api.example.com".to_string(),
        egress: EgressPolicy::Public,
        resources: vec![
            ResourceSpec::new("scores", "/v1/scores/{subject}").expect("spec"),
            ResourceSpec::new("me", "/v1/me").expect("spec"),
        ],
    }
}

fn param(name: &str, upstream: &str, location: ParamLocation, kind: ParamKind) -> ParamSpec {
    ParamSpec {
        name: name.to_string(),
        upstream: upstream.to_string(),
        location,
        kind,
        required: true,
        min_len: None,
        max_len: None,
        min: None,
        max: None,
        values: Vec::new(),
        array: false,
        max_items: None,
    }
}

#[test]
fn substitutes_and_encodes_the_subject() {
    let url = build_url(
        "https://api.example.com",
        "/v1/scores/{subject}",
        "ab12cd34",
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .expect("url");
    assert_eq!(url, "https://api.example.com/v1/scores/ab12cd34");
}

#[test]
fn encodes_path_separators_in_the_subject() {
    let url = build_url(
        "https://api.example.com",
        "/v1/scores/{subject}",
        "a/b",
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .expect("url");
    assert_eq!(url, "https://api.example.com/v1/scores/a%2Fb");
}

#[test]
fn encodes_traversal_in_the_subject() {
    let url = build_url(
        "https://api.example.com",
        "/v1/scores/{subject}",
        "../etc",
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .expect("url");
    assert_eq!(url, "https://api.example.com/v1/scores/..%2Fetc");
}

#[test]
fn rejects_templates_that_escape_the_base_path() {
    assert!(
        build_url(
            "https://api.example.com",
            "//evil.example/x",
            "s",
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
    assert!(
        build_url(
            "https://api.example.com",
            "/v1/../../x",
            "s",
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
    assert!(
        build_url(
            "https://api.example.com",
            "v1/scores",
            "s",
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
}

#[test]
fn keeps_a_base_path_prefix() {
    let url = build_url(
        "https://api.example.com/api",
        "/v1/me",
        "s",
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .expect("url");
    assert_eq!(url, "https://api.example.com/api/v1/me");
}

#[test]
fn keeps_a_fixed_query_string_in_the_template() {
    let url = build_url(
        "https://seekend.xtower.site",
        "/api/v1/save?calculate_rks=true",
        "s",
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .expect("url");
    assert_eq!(
        url,
        "https://seekend.xtower.site/api/v1/save?calculate_rks=true"
    );
}

#[test]
fn rejects_base_urls_with_query_or_fragment() {
    assert!(
        build_url(
            "https://api.example.com?x=1",
            "/v1/me",
            "s",
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
    assert!(
        build_url(
            "https://api.example.com#frag",
            "/v1/me",
            "s",
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
}

/// Pins the exact character set, because the encoder is now a library call
/// configured by a set rather than a visible match arm. Getting the set
/// wrong would either escape characters upstreams expect (`~`) or leave a
/// separator (`/`) able to change the path.
#[test]
fn percent_encoding_matches_the_rfc3986_unreserved_set() {
    assert_eq!(percent_encode("abcXYZ019"), "abcXYZ019");
    assert_eq!(
        percent_encode("-._~"),
        "-._~",
        "unreserved must pass through"
    );
    assert_eq!(percent_encode("a b"), "a%20b");
    assert_eq!(percent_encode("a/b"), "a%2Fb");
    assert_eq!(percent_encode("a+b"), "a%2Bb");
    assert_eq!(percent_encode("a@b"), "a%40b");
    assert_eq!(
        percent_encode("a%2Fb"),
        "a%252Fb",
        "existing escapes double"
    );
    assert_eq!(percent_encode("日本"), "%E6%97%A5%E6%9C%AC");
}

#[tokio::test]
async fn registry_returns_business_error_for_unknown_id() {
    let registry = StaticRegistry::new(vec![endpoint()]);
    let missing = ConnectorId::new();
    assert!(matches!(
        registry.resolve(&missing).await,
        Err(Re0Error::Business(_))
    ));
}

#[tokio::test]
async fn registry_resolves_configured_endpoints() {
    let configured = endpoint();
    let id = configured.id;
    let registry = StaticRegistry::new(vec![configured.clone()]);
    assert_eq!(registry.resolve(&id).await.expect("resolve"), configured);
}

#[test]
fn egress_policy_maps_to_one_client_policy() {
    assert_eq!(
        runtime_policy(EgressPolicy::Public),
        (OutboundPolicy::PublicOnly, false)
    );
    assert_eq!(
        runtime_policy(EgressPolicy::PrivateNet),
        (OutboundPolicy::AllowPrivateNet, false)
    );
    assert_eq!(
        runtime_policy(EgressPolicy::LinkLocalMetadata),
        (OutboundPolicy::AllowLinkLocalMetadata, false)
    );
    assert_eq!(
        runtime_policy(EgressPolicy::Loopback),
        (OutboundPolicy::AllowLoopback, true)
    );
}

/// The same address must be allowed or denied according to the connector
/// that owns the request, not a process-wide switch.
#[tokio::test]
async fn connector_policies_are_isolated() {
    let mut public = endpoint();
    public.egress = EgressPolicy::Public;
    let mut private = endpoint();
    private.id = ConnectorId::new();
    private.egress = EgressPolicy::PrivateNet;
    let mut metadata = endpoint();
    metadata.id = ConnectorId::new();
    metadata.egress = EgressPolicy::LinkLocalMetadata;
    let mut loopback = endpoint();
    loopback.id = ConnectorId::new();
    loopback.egress = EgressPolicy::Loopback;

    let clients = ConnectorClients::new(
        &[
            public.clone(),
            private.clone(),
            metadata.clone(),
            loopback.clone(),
        ],
        TlsConfig::default(),
        std::time::Duration::from_secs(10),
    )
    .expect("clients");

    let public_client = clients.get(&public).expect("public client");
    let private_client = clients.get(&private).expect("private client");
    let metadata_client = clients.get(&metadata).expect("metadata client");
    let loopback_client = clients.get(&loopback).expect("loopback client");

    assert!(
        public_client.vet("https://10.1.2.3/").await.is_err(),
        "a public connector must not reach RFC1918"
    );
    assert!(
        private_client.vet("https://10.1.2.3/").await.is_ok(),
        "the private connector must reach RFC1918"
    );
    assert!(
        private_client
            .vet("https://169.254.169.254/")
            .await
            .is_err(),
        "private-net must not imply metadata"
    );
    assert!(
        metadata_client
            .vet("https://169.254.169.254/")
            .await
            .is_ok(),
        "the metadata connector must reach its explicit range"
    );
    assert!(
        public_client.vet("https://127.0.0.1/").await.is_err(),
        "loopback must not be inherited"
    );
    assert!(
        loopback_client.vet("https://127.0.0.1/").await.is_ok(),
        "the explicit loopback connector must reach loopback"
    );
}

/// INV-RES-01: an exhausted budget refuses the fetch *before* any request is
/// built. The broker targets `api.example.com`, which no test environment can
/// reach — so reaching it would surface as a transport error, not
/// `Overloaded`. Getting `Overloaded` proves the request was never attempted.
#[tokio::test]
async fn an_exhausted_budget_refuses_before_reaching_out() {
    let endpoint = endpoint();
    // A budget smaller than the response cap, so one reservation fills it.
    let budget = Arc::new(crate::ByteBudget::new(1024));
    let held = budget.reserve(&endpoint.id, 1024).expect("fill the budget");
    let clients = ConnectorClients::new(
        std::slice::from_ref(&endpoint),
        TlsConfig::default(),
        std::time::Duration::from_secs(10),
    )
    .expect("clients");
    let broker = HttpBroker::new(clients, 4 * 1024 * 1024).with_inflight_budget(budget);

    let result = broker
        .fetch_raw_data(
            &endpoint,
            &SecretString::from("token".to_string()),
            &ResourceRequest::new("scores", "player-1"),
        )
        .await;

    assert!(
        matches!(result, Err(UpstreamError::Overloaded)),
        "must refuse before sending, got {result:?}"
    );
    drop(held);
}

#[test]
fn an_exhausted_budget_is_a_business_fault() {
    // INV-GW-03: counting this as internal would let a busy minute open a
    // 30-minute circuit for every user of the connector.
    assert_eq!(
        UpstreamError::Overloaded.fault_class(),
        FaultClass::Business
    );
    assert_eq!(
        UpstreamError::Overloaded.binding_action(),
        re0auth_api::connector::BindingAction::Keep,
        "capacity pressure must never force a re-login"
    );
}

fn transport(status: u16) -> anyhow::Error {
    re0auth_runtime::http_client::UpstreamStatus {
        status,
        retry_after_secs: None,
        error_code: None,
        body_preview: None,
    }
    .into()
}

#[test]
fn transport_status_classes_follow_the_upstream_contract() {
    // 401 and 403 stay distinct: merging them sends users into a
    // re-authorize loop that never resolves (ADR-0025).
    assert_eq!(
        map_transport_error(&transport(401)),
        UpstreamError::CredentialExpired
    );
    assert_eq!(
        map_transport_error(&transport(403)),
        UpstreamError::InsufficientScope
    );
    assert_eq!(
        map_transport_error(&transport(404)),
        UpstreamError::NotFound
    );
    assert_eq!(
        map_transport_error(&transport(429)),
        UpstreamError::RateLimited {
            retry_after_secs: None
        }
    );
    // 500 is a broken upstream, not a transient one (F-4).
    assert_eq!(
        map_transport_error(&transport(500)),
        UpstreamError::Internal
    );
}

#[test]
fn a_503_with_retry_after_is_busy_and_without_it_is_an_outage() {
    let hinted = re0auth_runtime::http_client::UpstreamStatus {
        status: 503,
        retry_after_secs: Some(2),
        error_code: None,
        body_preview: None,
    };
    assert_eq!(
        map_transport_error(&hinted.into()),
        UpstreamError::Busy {
            retry_after_secs: Some(2)
        }
    );
    let plain = re0auth_runtime::http_client::UpstreamStatus {
        status: 503,
        retry_after_secs: None,
        error_code: None,
        body_preview: None,
    };
    assert_eq!(
        map_transport_error(&plain.into()),
        UpstreamError::Unavailable
    );
}

#[test]
fn a_400_with_a_redacted_preview_keeps_the_detail() {
    let error = re0auth_runtime::http_client::UpstreamStatus {
        status: 422,
        retry_after_secs: None,
        error_code: None,
        body_preview: Some(r#"{"error":"song_id is invalid"}"#.to_string()),
    };
    assert_eq!(
        map_transport_error(&error.into()),
        UpstreamError::RejectedWithDetail(r#"{"error":"song_id is invalid"}"#.to_string())
    );
}

#[test]
fn a_rate_limit_hint_is_carried_through_verbatim() {
    // The upstream is the only party that knows when it will be ready, so its
    // hint has to survive the classification instead of being dropped on the
    // floor — the client then retries blind and adds to the load.
    let error = re0auth_runtime::http_client::UpstreamStatus {
        status: 429,
        retry_after_secs: Some(42),
        error_code: None,
        body_preview: None,
    };
    assert_eq!(
        map_transport_error(&error.into()),
        UpstreamError::RateLimited {
            retry_after_secs: Some(42)
        }
    );
}

#[test]
fn a_rejected_parameter_is_business_not_internal() {
    // A 400 is our request being wrong, not the upstream being sick. If it
    // landed in Unavailable it would count toward the breaker, so one
    // misconfigured resource could trip the whole connector for everyone.
    for status in [400, 422] {
        let mapped = map_transport_error(&transport(status));
        assert_eq!(mapped, UpstreamError::Rejected, "status {status}");
        assert_eq!(mapped.fault_class(), FaultClass::Business);
    }
}

#[test]
fn transport_failures_are_the_only_retryable_class() {
    // The gateway retries exactly Unavailable. 502/503/504 are transient;
    // everything else is a judgement the retry loop must not second-guess.
    for status in [502, 503, 504] {
        assert_eq!(
            map_transport_error(&transport(status)),
            UpstreamError::Unavailable,
            "status {status}"
        );
    }
}

#[test]
fn classification_ignores_message_text() {
    // The old implementation matched substrings of the error message, so any
    // error whose text contained "401" became an auth failure. A plain
    // transport error mentioning 401 is still not an auth failure.
    let misleading = anyhow::anyhow!("connection reset after upstream returned 401");
    assert_eq!(map_transport_error(&misleading), UpstreamError::Unavailable);

    let oversized =
        anyhow::Error::new(re0auth_runtime::http_client::UpstreamTooLarge { limit: 1024 });
    assert_eq!(map_transport_error(&oversized), UpstreamError::Truncated);
}

fn post_spec(body: Vec<BodyField>) -> ResourceSpec {
    ResourceSpec::new("scores", "/v1/read")
        .expect("spec")
        .with_transport(ResourceMethod::Post, body, true)
        .expect("transport")
}

#[test]
fn a_subject_is_json_encoded_not_interpolated() {
    // A subject carrying JSON punctuation must stay one string value, or the
    // caller could change the document's shape through the binding.
    let spec = post_spec(vec![
        BodyField {
            name: "api_user_id".to_string(),
            value: BodyValue::Subject,
        },
        BodyField {
            name: "token".to_string(),
            value: BodyValue::Credential,
        },
    ]);
    let (body, credential_in_body) =
        build_body(&spec, "a\"b,}", "secret", &BTreeMap::new()).expect("body");
    assert!(credential_in_body, "the credential is a body field");
    assert_eq!(body["api_user_id"], serde_json::Value::from("a\"b,}"));
    assert_eq!(
        body.as_object().expect("object").len(),
        2,
        "an injected comma must not add a field"
    );
}

#[test]
fn a_body_without_a_credential_field_keeps_the_bearer() {
    let spec = post_spec(vec![BodyField {
        name: "api_user_id".to_string(),
        value: BodyValue::Subject,
    }]);
    let (body, credential_in_body) =
        build_body(&spec, "player", "secret", &BTreeMap::new()).expect("body");
    assert!(!credential_in_body);
    assert_eq!(body["api_user_id"], serde_json::Value::from("player"));
    assert!(body.get("secret").is_none());
}

#[test]
fn a_constant_is_a_literal_and_a_get_resource_has_no_body() {
    let spec = post_spec(vec![BodyField {
        name: "scope".to_string(),
        value: BodyValue::Literal(serde_json::Value::String("read".to_string())),
    }]);
    let (body, credential_in_body) =
        build_body(&spec, "player", "secret", &BTreeMap::new()).expect("body");
    assert!(!credential_in_body);
    assert_eq!(body["scope"], serde_json::Value::from("read"));

    let get = ResourceSpec::new("me", "/v1/me").expect("spec");
    let (body, credential_in_body) =
        build_body(&get, "player", "secret", &BTreeMap::new()).expect("body");
    assert!(!credential_in_body);
    assert!(body.as_object().expect("object").is_empty());
}

#[test]
fn declared_query_parameters_are_appended_after_the_fixed_query() {
    let mut spec = ResourceSpec::new("scores", "/v1/scores/{subject}?fixed=1").expect("spec");
    spec.params.push(param(
        "rank",
        "rank",
        ParamLocation::Query,
        ParamKind::String,
    ));
    let params = BTreeMap::from([(
        "rank".to_string(),
        ValidatedParamValue::String("a b".to_string()),
    )]);
    let url = build_url(
        "https://api.example.com",
        &spec.path_template,
        "player",
        &BTreeMap::new(),
        &params,
    )
    .expect("url");
    assert_eq!(
        url,
        "https://api.example.com/v1/scores/player?fixed=1&rank=a+b"
    );
}

#[test]
fn number_query_parameters_keep_the_raw_literal() {
    let mut spec = ResourceSpec::new("scores", "/v1/scores/{subject}").expect("spec");
    spec.params.push(param(
        "ratio",
        "ratio",
        ParamLocation::Query,
        ParamKind::Number,
    ));
    let params = BTreeMap::from([(
        "ratio".to_string(),
        ValidatedParamValue::Number {
            raw: "1.5000000000000001".to_string(),
            value: serde_json::Number::from_f64(1.5).expect("finite"),
        },
    )]);
    let url = build_url(
        "https://api.example.com",
        &spec.path_template,
        "player",
        &BTreeMap::new(),
        &params,
    )
    .expect("url");
    assert!(url.ends_with("?ratio=1.5000000000000001"), "{url}");
}

#[test]
fn an_array_param_becomes_a_json_array_in_the_body() {
    let mut spec = post_spec(vec![BodyField {
        name: "delegation_token".to_string(),
        value: BodyValue::Credential,
    }]);
    let mut sections = param("request", "request", ParamLocation::Body, ParamKind::Enum);
    sections.array = true;
    spec.params = vec![sections];
    let params = BTreeMap::from([(
        "request".to_string(),
        ValidatedParamValue::List(vec![
            ValidatedParamValue::String("data".to_string()),
            ValidatedParamValue::String("rks".to_string()),
        ]),
    )]);
    let (body, credential_in_body) = build_body(&spec, "player", "secret", &params).expect("body");
    assert!(credential_in_body);
    assert_eq!(body["request"], serde_json::json!(["data", "rks"]));
}

#[test]
fn an_array_param_repeats_its_pairs_in_the_query() {
    let params = BTreeMap::from([(
        "tag".to_string(),
        ValidatedParamValue::List(vec![
            ValidatedParamValue::String("a".to_string()),
            ValidatedParamValue::String("b".to_string()),
        ]),
    )]);
    let url = build_url(
        "https://api.example.com",
        "/v1/scores",
        "player",
        &BTreeMap::new(),
        &params,
    )
    .expect("url");
    assert_eq!(url, "https://api.example.com/v1/scores?tag=a&tag=b");
}

#[test]
fn dynamic_path_segments_reencode_values_without_query_interpolation() {
    let path = BTreeMap::from([
        (
            "song".to_string(),
            ValidatedParamValue::String("IN/OUT".to_string()),
        ),
        (
            "user".to_string(),
            ValidatedParamValue::String("C#".to_string()),
        ),
    ]);
    let query = BTreeMap::from([(
        "fixed".to_string(),
        ValidatedParamValue::String("{credential}".to_string()),
    )]);
    let url = build_url(
        "https://api.example.com",
        "/v1/{user}/songs/{song}",
        "player",
        &path,
        &query,
    )
    .expect("url");
    assert_eq!(
        url,
        "https://api.example.com/v1/C%23/songs/IN%2FOUT?fixed=%7Bcredential%7D"
    );

    assert!(
        build_url(
            "https://api.example.com",
            "/v1/{user}/{song}",
            "player",
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .is_err()
    );
    assert!(
        build_url(
            "https://api.example.com",
            "/v1/{user}",
            "player",
            &path,
            &BTreeMap::new(),
        )
        .is_err()
    );
}

#[test]
fn path_segment_encoding_covers_reserved_separators() {
    for (raw, encoded) in [
        ("Ain Soph Aur", "Ain%20Soph%20Aur"),
        ("IN+", "IN%2B"),
        ("Re:End", "Re%3AEnd"),
        ("te.st@example", "te.st%40example"),
        ("What?", "What%3F"),
        ("A&B", "A%26B"),
        ("A%B", "A%25B"),
    ] {
        let path = BTreeMap::from([(
            "song".to_string(),
            ValidatedParamValue::String(raw.to_string()),
        )]);
        let url = build_url(
            "https://api.example.com",
            "/v1/{song}",
            "",
            &path,
            &BTreeMap::new(),
        )
        .expect("url");
        assert_eq!(url, format!("https://api.example.com/v1/{encoded}"));
    }
}

#[test]
fn declared_body_parameters_keep_their_wire_type() {
    let mut spec = post_spec(vec![
        BodyField {
            name: "delegation_token".to_string(),
            value: BodyValue::Credential,
        },
        BodyField {
            name: "api_user_id".to_string(),
            value: BodyValue::Subject,
        },
    ]);
    spec.params = vec![
        param("song_id", "songId", ParamLocation::Body, ParamKind::String),
        param("rank", "rank", ParamLocation::Body, ParamKind::Enum),
        param(
            "b30_limit",
            "limit",
            ParamLocation::Body,
            ParamKind::Integer,
        ),
        param(
            "is_full_combo",
            "is_full_combo",
            ParamLocation::Body,
            ParamKind::Boolean,
        ),
        param("ratio", "ratio", ParamLocation::Body, ParamKind::Number),
    ];
    let params = BTreeMap::from([
        (
            "song_id".to_string(),
            ValidatedParamValue::String("song-1".to_string()),
        ),
        (
            "rank".to_string(),
            ValidatedParamValue::String("IN".to_string()),
        ),
        ("b30_limit".to_string(), ValidatedParamValue::Integer(30)),
        (
            "is_full_combo".to_string(),
            ValidatedParamValue::Boolean(true),
        ),
        (
            "ratio".to_string(),
            ValidatedParamValue::Number {
                raw: "1.5000000000000001".to_string(),
                value: serde_json::Number::from_f64(1.5).expect("finite"),
            },
        ),
    ]);
    let (body, credential_in_body) =
        build_body(&spec, "player-1", "secret", &params).expect("body");
    assert!(credential_in_body, "the credential stays in the body");
    assert_eq!(body["delegation_token"], serde_json::Value::from("secret"));
    assert_eq!(body["api_user_id"], serde_json::Value::from("player-1"));
    assert_eq!(body["songId"], serde_json::Value::from("song-1"));
    assert_eq!(body["rank"], serde_json::Value::from("IN"));
    assert_eq!(body["limit"], serde_json::Value::from(30));
    assert_eq!(body["is_full_combo"], serde_json::Value::from(true));
    assert_eq!(body["ratio"], serde_json::Value::from(1.5));
}

fn raw_post_spec(raw: serde_json::Value) -> ResourceSpec {
    ResourceSpec::new("sync", "/v1/sync")
        .expect("spec")
        .with_transport_declared(ResourceMethod::Post, Vec::new(), false, true)
        .expect("transport")
        .with_raw_body(raw)
        .expect("raw body")
}

#[test]
fn raw_body_is_exact_json() {
    let spec = raw_post_spec(serde_json::json!({"history": null}));
    let (body, credential_in_body) =
        build_body(&spec, "player", "secret", &BTreeMap::new()).expect("body");
    assert_eq!(body, serde_json::json!({"history": null}));
    assert!(!credential_in_body);
}

#[test]
fn nested_raw_body_interpolates_prefixes_and_escapes() {
    let spec = raw_post_spec(serde_json::json!({
        "auth": {"token": "Bearer {credential}"},
        "filter": null,
        "literal": ["{{subject}}", "{{credential}}", "prefix-{subject}"]
    }));
    let (body, credential_in_body) =
        build_body(&spec, "player", "secret", &BTreeMap::new()).expect("body");
    assert_eq!(body["auth"]["token"], "Bearer secret");
    assert_eq!(body["filter"], serde_json::Value::Null);
    assert_eq!(
        body["literal"],
        serde_json::json!(["{subject}", "{credential}", "prefix-player"])
    );
    assert!(credential_in_body);
}

#[test]
fn typed_subject_placeholders_emit_json_scalars() {
    assert_eq!(
        interpolate(&serde_json::json!("{subject:int}"), "238124", "secret").expect("int"),
        serde_json::json!(238124)
    );
    assert_eq!(
        interpolate(&serde_json::json!("{subject:int}"), "001234", "secret").expect("int"),
        serde_json::json!(1234)
    );
    assert_eq!(
        interpolate(
            &serde_json::json!("{subject:uint}"),
            "18446744073709551615",
            "secret"
        )
        .expect("uint"),
        serde_json::json!(u64::MAX)
    );
    assert_eq!(
        interpolate(&serde_json::json!("{subject:bool}"), "true", "secret").expect("bool"),
        serde_json::json!(true)
    );
    assert_eq!(
        interpolate(&serde_json::json!("{subject:number}"), "1.25", "secret").expect("number"),
        serde_json::json!(1.25)
    );
}

#[test]
fn invalid_and_embedded_typed_placeholders_are_rejected() {
    for (template, subject) in [
        ("{subject:int}", "18446744073709551615"),
        ("{subject:uint}", "-1"),
        ("{subject:number}", "NaN"),
        ("{subject:bool}", "yes"),
        ("id-{subject:int}", "12"),
        ("{subject:int}-id", "12"),
    ] {
        assert_eq!(
            interpolate(&serde_json::json!(template), subject, "secret"),
            Err(UpstreamError::Rejected),
            "{template} with {subject}"
        );
    }
}

#[test]
fn literal_body_values_preserve_json_types() {
    let spec = post_spec(vec![
        BodyField {
            name: "enabled".to_string(),
            value: BodyValue::Literal(serde_json::json!(false)),
        },
        BodyField {
            name: "limit".to_string(),
            value: BodyValue::Literal(serde_json::json!(30)),
        },
        BodyField {
            name: "labels".to_string(),
            value: BodyValue::Literal(serde_json::json!(["a", "b"])),
        },
        BodyField {
            name: "nested".to_string(),
            value: BodyValue::Literal(serde_json::json!({"mode": "x"})),
        },
    ]);
    let (body, _) = build_body(&spec, "player", "secret", &BTreeMap::new()).expect("body");
    assert_eq!(body["enabled"], false);
    assert_eq!(body["limit"], 30);
    assert_eq!(body["labels"], serde_json::json!(["a", "b"]));
    assert_eq!(body["nested"], serde_json::json!({"mode": "x"}));
}
