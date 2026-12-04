//! Production connector registry and broker.
//!
//! The registry is the only source of upstream URLs (ADR-0008). The broker
//! builds request paths from the registry's templates only: it never accepts a
//! URL or a raw path (ADR-0032), and every request goes through
//! [`GuardedClient`] so the SSRF guard applies (HR-05).
//!
//! Neither type starts background work; expiry and probing belong to the
//! composition root's single scheduler.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use secrecy::ExposeSecret;
use url::Url;

use re0auth_api::connector::{
    AssetStream, BodyValue, ConnectorBroker, ConnectorEndpoint, ConnectorRegistry, EgressPolicy,
    HeaderValue, InflightBudget, ParamLocation, ResourceMethod, ResourceRequest, ResourceSpec,
    ResponseKind, UnlimitedInflight, UpstreamError, UpstreamPayload, ValidatedParamValue,
    validate_header_value,
};
use re0auth_api::{ConnectorId, Re0Error, Re0Result, SecretString};

use re0auth_runtime::http_client::GuardedClient;
use re0auth_runtime::outbound::OutboundPolicy;
use re0auth_runtime::tls::TlsConfig;

/// Static registry loaded from config at startup.
///
/// A `connectors` table is not implemented yet (`ISSUE-0003`); changing a
/// connector means editing config and restarting, which `ADR-0015` accepts.
#[derive(Clone, Debug, Default)]
pub struct StaticRegistry {
    endpoints: HashMap<ConnectorId, ConnectorEndpoint>,
}

impl StaticRegistry {
    #[must_use]
    pub fn new(endpoints: Vec<ConnectorEndpoint>) -> Self {
        let endpoints = endpoints
            .into_iter()
            .map(|endpoint| (endpoint.id, endpoint))
            .collect();
        Self { endpoints }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
}

#[async_trait]
impl ConnectorRegistry for StaticRegistry {
    async fn resolve(&self, id: &ConnectorId) -> Re0Result<ConnectorEndpoint> {
        self.endpoints
            .get(id)
            .cloned()
            .ok_or_else(|| Re0Error::Business(format!("unknown connector {}", id.0)))
    }
}

/// One guarded client per connector, built from that connector's egress policy.
///
/// A shared client cannot express "A may reach the private network, B may not":
/// its policy and its host→client pool are fixed. The map is the boundary that
/// keeps a BYOC exception from widening every other connector.
#[derive(Clone)]
pub struct ConnectorClients {
    clients: HashMap<ConnectorId, Arc<GuardedClient>>,
}

impl ConnectorClients {
    pub fn new(
        endpoints: &[ConnectorEndpoint],
        tls: TlsConfig,
        timeout: std::time::Duration,
    ) -> anyhow::Result<Self> {
        let mut clients = HashMap::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let (policy, allow_http) = runtime_policy(endpoint.egress);
            let client =
                GuardedClient::with_tls(policy, allow_http, tls.clone())?.with_timeout(timeout);
            clients.insert(endpoint.id, Arc::new(client));
        }
        Ok(Self { clients })
    }

    pub(crate) fn get(
        &self,
        endpoint: &ConnectorEndpoint,
    ) -> Result<Arc<GuardedClient>, UpstreamError> {
        self.clients
            .get(&endpoint.id)
            .cloned()
            .ok_or(UpstreamError::Unavailable)
    }
}

fn runtime_policy(egress: EgressPolicy) -> (OutboundPolicy, bool) {
    match egress {
        EgressPolicy::Public => (OutboundPolicy::PublicOnly, false),
        EgressPolicy::PrivateNet => (OutboundPolicy::AllowPrivateNet, false),
        EgressPolicy::LinkLocalMetadata => (OutboundPolicy::AllowLinkLocalMetadata, false),
        EgressPolicy::Loopback => (OutboundPolicy::AllowLoopback, true),
    }
}

fn mapped_params(
    spec: &ResourceSpec,
    resource: &ResourceRequest,
    location: ParamLocation,
) -> BTreeMap<String, ValidatedParamValue> {
    spec.params
        .iter()
        .filter(|param| param.location == location)
        .filter_map(|param| {
            resource
                .params
                .get(&param.name)
                .cloned()
                .map(|value| (param.upstream.clone(), value))
        })
        .collect()
}

/// Fetches a registered resource over the connector's guarded client.
pub struct HttpBroker {
    clients: ConnectorClients,
    max_body: usize,
    /// INV-RES-01: aggregate bytes in flight across this connector's fetches.
    /// `Unlimited` when no budget is configured, which is a deliberate choice
    /// recorded in config, not an accidental absence.
    inflight: Arc<dyn InflightBudget>,
}

impl HttpBroker {
    /// `max_body` mirrors `limits.upstream_response_bytes` (HR-02).
    #[must_use]
    pub fn new(clients: ConnectorClients, max_body: usize) -> Self {
        Self {
            clients,
            max_body,
            inflight: Arc::new(UnlimitedInflight),
        }
    }

    /// Applies `limits.upstream_inflight_bytes` to every fetch.
    #[must_use]
    pub fn with_inflight_budget(mut self, inflight: Arc<dyn InflightBudget>) -> Self {
        self.inflight = inflight;
        self
    }
}

#[async_trait]
impl ConnectorBroker for HttpBroker {
    async fn fetch_raw_data(
        &self,
        endpoint: &ConnectorEndpoint,
        sub_token: &SecretString,
        resource: &ResourceRequest,
    ) -> Result<UpstreamPayload, UpstreamError> {
        let spec = endpoint
            .resource(&resource.resource)
            .ok_or(UpstreamError::NotFound)?;

        let query_params = spec
            .params
            .iter()
            .filter(|param| param.location == ParamLocation::Query)
            .filter_map(|param| {
                resource
                    .params
                    .get(&param.name)
                    .cloned()
                    .map(|value| (param.upstream.clone(), value))
            })
            .collect::<BTreeMap<_, _>>();
        let path_params = mapped_params(spec, resource, ParamLocation::Path);
        let url = build_url(
            &endpoint.base_url,
            &spec.path_template,
            &resource.subject,
            &path_params,
            &query_params,
        )
        .map_err(|_| UpstreamError::Rejected)?;

        // INV-RES-01: reserve before the request, release on drop. Reserving the
        // whole response cap is deliberate — it is the worst case, so the budget
        // can never be exceeded by a body that turns out larger than expected.
        let _reservation = self
            .inflight
            .reserve(&endpoint.id, self.max_body as u64)
            .ok_or(UpstreamError::Overloaded)?;

        let http = self.clients.get(endpoint)?;
        let headers = build_headers(spec, &resource.subject, sub_token.expose_secret())?;
        let response = match spec.method {
            ResourceMethod::Get => {
                http.get_with_bearer_and_headers(
                    &url,
                    (!spec.shared).then(|| sub_token.expose_secret()),
                    &headers,
                    self.max_body,
                )
                .await
            }
            ResourceMethod::Post => {
                let (body, credential_in_body) = build_body(
                    spec,
                    &resource.subject,
                    sub_token.expose_secret(),
                    &resource.params,
                )?;
                // The credential goes in the body when the template says so, and
                // then it must not also travel in the header: sending the same
                // secret twice doubles where it can leak and buys nothing.
                let bearer = if credential_in_body || spec.shared {
                    None
                } else {
                    Some(sub_token.expose_secret())
                };
                http.post_json_raw_with_headers(&url, bearer, &headers, &body, self.max_body)
                    .await
            }
        }
        .map_err(|error| map_transport_error(&error))?;

        Ok(UpstreamPayload {
            content_type: response.content_type,
            body: response.body,
        })
    }

    async fn fetch_asset_stream(
        &self,
        endpoint: &ConnectorEndpoint,
        sub_token: &SecretString,
        resource: &ResourceRequest,
        accept: &str,
        max_body: usize,
    ) -> Result<AssetStream, UpstreamError> {
        use futures_util::StreamExt;

        let spec = endpoint
            .resource(&resource.resource)
            .filter(|spec| spec.response == ResponseKind::Binary)
            .ok_or(UpstreamError::NotFound)?;
        if spec.method != ResourceMethod::Get {
            return Err(UpstreamError::Rejected);
        }
        let query_params = spec
            .params
            .iter()
            .filter(|param| param.location == ParamLocation::Query)
            .filter_map(|param| {
                resource
                    .params
                    .get(&param.name)
                    .cloned()
                    .map(|value| (param.upstream.clone(), value))
            })
            .collect::<BTreeMap<_, _>>();
        let path_params = mapped_params(spec, resource, ParamLocation::Path);
        let url = build_url(
            &endpoint.base_url,
            &spec.path_template,
            &resource.subject,
            &path_params,
            &query_params,
        )
        .map_err(|_| UpstreamError::Rejected)?;
        let reservation = self
            .inflight
            .reserve(&endpoint.id, max_body as u64)
            .ok_or(UpstreamError::Overloaded)?;
        let http = self.clients.get(endpoint)?;
        let bearer = (!spec.shared).then(|| sub_token.expose_secret());
        let headers = build_headers(spec, &resource.subject, sub_token.expose_secret())?;
        let response = http
            .get_stream_with_bearer_and_headers(&url, bearer, accept, &headers, max_body)
            .await
            .map_err(|error| map_transport_error(&error))?;
        let body = response
            .body
            .map(move |chunk| {
                let _ = &reservation;
                chunk.map_err(|error| map_transport_error(&error))
            })
            .boxed();
        Ok(AssetStream {
            content_type: response.content_type,
            disposition: None,
            body,
        })
    }
}

/// Resolves the declared headers into wire pairs.
///
/// A value derived from the subject or the credential must be non-empty: an
/// empty one would reach the upstream as "header present but blank", which is
/// indistinguishable from a wrong key and much harder to diagnose. A literal is
/// allowed to be empty only if config asked for it explicitly.
fn build_headers(
    spec: &ResourceSpec,
    subject: &str,
    credential: &str,
) -> Result<Vec<(String, String)>, UpstreamError> {
    let mut headers = Vec::with_capacity(spec.headers.len());
    for header in &spec.headers {
        let (value, derived) = match &header.value {
            HeaderValue::Literal(value) => (value.clone(), false),
            HeaderValue::Subject => (subject.to_string(), true),
            HeaderValue::Credential => (credential.to_string(), true),
        };
        if derived && value.is_empty() {
            return Err(UpstreamError::Rejected);
        }
        if validate_header_value(&value).is_err() {
            return Err(UpstreamError::Rejected);
        }
        headers.push((header.name.clone(), value));
    }
    Ok(headers)
}

fn build_body(
    spec: &ResourceSpec,
    subject: &str,
    credential: &str,
    params: &BTreeMap<String, ValidatedParamValue>,
) -> Result<(serde_json::Value, bool), UpstreamError> {
    let mut credential_in_body = false;
    let mut map = match &spec.raw_body {
        Some(raw) => interpolate_tracked(raw, subject, credential, &mut credential_in_body)?
            .as_object()
            .cloned()
            .ok_or(UpstreamError::Rejected)?,
        None => serde_json::Map::new(),
    };
    for field in &spec.body {
        let value = match &field.value {
            BodyValue::Literal(value) => {
                interpolate_tracked(value, subject, credential, &mut credential_in_body)?
            }
            BodyValue::Subject => serde_json::Value::String(subject.to_string()),
            BodyValue::Credential => {
                credential_in_body = true;
                serde_json::Value::String(credential.to_string())
            }
        };
        map.insert(field.name.clone(), value);
    }
    for param in spec
        .params
        .iter()
        .filter(|param| param.location == ParamLocation::Body)
    {
        if let Some(value) = params.get(&param.name) {
            map.insert(param.upstream.clone(), param_value_json(value));
        }
    }
    Ok((serde_json::Value::Object(map), credential_in_body))
}

fn interpolate_tracked(
    value: &serde_json::Value,
    subject: &str,
    credential: &str,
    credential_in_body: &mut bool,
) -> Result<serde_json::Value, UpstreamError> {
    match value {
        serde_json::Value::String(input) => {
            interpolate_string(input, subject, credential, credential_in_body)
        }
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| interpolate_tracked(item, subject, credential, credential_in_body))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
        serde_json::Value::Object(object) => object
            .iter()
            .map(|(key, value)| {
                interpolate_tracked(value, subject, credential, credential_in_body)
                    .map(|value| (key.clone(), value))
            })
            .collect::<Result<serde_json::Map<_, _>, _>>()
            .map(serde_json::Value::Object),
        scalar => Ok(scalar.clone()),
    }
}

fn interpolate_string(
    input: &str,
    subject: &str,
    credential: &str,
    credential_in_body: &mut bool,
) -> Result<serde_json::Value, UpstreamError> {
    if let Some(kind) = input
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .filter(|_| !input.starts_with("{{") && !input.ends_with("}}"))
    {
        let scalar = match kind {
            "subject:int" => Some(
                subject
                    .parse::<i64>()
                    .map(serde_json::Value::from)
                    .map_err(|_| UpstreamError::Rejected)?,
            ),
            "subject:uint" => Some(
                subject
                    .parse::<u64>()
                    .map(serde_json::Value::from)
                    .map_err(|_| UpstreamError::Rejected)?,
            ),
            "subject:number" => {
                let number = subject
                    .parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite())
                    .and_then(serde_json::Number::from_f64)
                    .ok_or(UpstreamError::Rejected)?;
                Some(serde_json::Value::Number(number))
            }
            "subject:bool" => Some(serde_json::Value::Bool(match subject {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return Err(UpstreamError::Rejected),
            })),
            _ => None,
        };
        if let Some(scalar) = scalar {
            return Ok(scalar);
        }
    }

    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < input.len() {
        let rest = &input[cursor..];
        if rest.starts_with("{{") {
            output.push('{');
            cursor += 2;
            continue;
        }
        if rest.starts_with("}}") {
            output.push('}');
            cursor += 2;
            continue;
        }
        if rest.starts_with('{')
            && let Some(end) = rest.find('}')
        {
            let token = &rest[1..end];
            match token {
                "subject" => output.push_str(subject),
                "credential" => {
                    *credential_in_body = true;
                    output.push_str(credential);
                }
                "subject:int" | "subject:uint" | "subject:number" | "subject:bool" => {
                    return Err(UpstreamError::Rejected);
                }
                _ => {
                    output.push_str(&rest[..=end]);
                }
            }
            cursor += end + 1;
            continue;
        }
        let character = rest.chars().next().expect("nonempty remainder");
        output.push(character);
        cursor += character.len_utf8();
    }
    Ok(serde_json::Value::String(output))
}

fn param_value_json(value: &ValidatedParamValue) -> serde_json::Value {
    match value {
        ValidatedParamValue::String(value) => serde_json::Value::String(value.clone()),
        ValidatedParamValue::Integer(value) => {
            serde_json::Value::Number(serde_json::Number::from(*value))
        }
        ValidatedParamValue::Number { value, .. } => serde_json::Value::Number(value.clone()),
        ValidatedParamValue::Boolean(value) => serde_json::Value::Bool(*value),
        ValidatedParamValue::List(items) => {
            serde_json::Value::Array(items.iter().map(param_value_json).collect())
        }
    }
}

/// Joins the registry's base URL with the template, percent-encoding the
/// subject. Rejects anything that escapes the base path.
pub fn build_url(
    base_url: &str,
    path_template: &str,
    subject: &str,
    path_params: &BTreeMap<String, ValidatedParamValue>,
    query_params: &BTreeMap<String, ValidatedParamValue>,
) -> Result<String, &'static str> {
    let allowed = path_params
        .keys()
        .cloned()
        .chain(std::iter::once("subject".to_string()))
        .collect();
    let placeholders = re0auth_api::connector::validate_path_placeholders(path_template, &allowed)
        .map_err(|_| "invalid template")?;
    if path_params.keys().any(|name| !placeholders.contains(name)) {
        return Err("path parameter has no placeholder");
    }

    let mut base = Url::parse(base_url).map_err(|_| "invalid base url")?;
    if base.scheme() != "https" && base.scheme() != "http" {
        return Err("base url must be http(s)");
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err("base url must not carry a query or fragment");
    }

    let base_path = base.path().trim_end_matches('/').to_string();
    // Treat the base as a directory, or `Url::join` would drop its last segment.
    base.set_path(&format!("{base_path}/"));

    let mut filled = path_template.replace("{subject}", &percent_encode(subject));
    for name in placeholders
        .iter()
        .filter(|name| name.as_str() != "subject")
    {
        let value = path_params.get(name).ok_or("missing path parameter")?;
        filled = filled.replace(
            &format!("{{{name}}}"),
            &percent_encode(&value.as_query_string()),
        );
    }
    if filled.contains('{') || filled.contains('}') {
        return Err("unresolved path placeholder");
    }
    // Templates are relative to the base path, so a leading slash is stripped
    // before joining; otherwise `Url::join` would replace the whole path.
    let relative = filled.trim_start_matches('/');

    let mut url = base
        .join(relative)
        .map_err(|_| "template does not join with the base url")?;

    // Defence in depth: `..` is rejected above, but a normalising join could
    // still escape the base path.
    let expected_prefix = format!("{base_path}/");
    let resolved = url.path().to_string();
    if !resolved.starts_with(&expected_prefix) && format!("{resolved}/") != expected_prefix {
        return Err("template escapes the base path");
    }
    // A fixed query is part of the registry's template, not caller input; the
    // subject is percent-encoded above, so it cannot add parameters. The
    // fragment stays forbidden because it never reaches an HTTP server.
    if url.fragment().is_some() {
        return Err("template must not introduce a fragment");
    }
    if !query_params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (name, value) in query_params {
            match value {
                // A set travels as repeated pairs; the comma-joined form is
                // only for display and cache keys.
                ValidatedParamValue::List(items) => {
                    for item in items {
                        pairs.append_pair(name, &item.as_query_string());
                    }
                }
                scalar => {
                    pairs.append_pair(name, &scalar.as_query_string());
                }
            }
        }
    }
    Ok(url.to_string())
}

/// Percent-encodes everything outside the RFC 3986 unreserved set, so a subject
/// can never introduce a path separator or a query.
///
/// `NON_ALPHANUMERIC` escapes all but `A-Za-z0-9`; the four unreserved
/// punctuation characters are added back. A subject containing `%` therefore
/// becomes `%25` rather than being taken as an escape.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn percent_encode(value: &str) -> String {
    utf8_percent_encode(value, PATH_SEGMENT).to_string()
}

pub(crate) fn map_transport_error(error: &anyhow::Error) -> UpstreamError {
    use re0auth_runtime::http_client::{UpstreamStatus, UpstreamTooLarge};

    // Typed downcasts, not message text. String matching classified by accident:
    // any error whose text contained "401" became an auth failure regardless of
    // what actually went wrong.
    if error.downcast_ref::<UpstreamTooLarge>().is_some() {
        return UpstreamError::Truncated;
    }
    let Some(reported) = error.downcast_ref::<UpstreamStatus>() else {
        return UpstreamError::Unavailable;
    };
    match reported.status {
        401 => UpstreamError::CredentialExpired,
        403 => UpstreamError::InsufficientScope,
        404 => UpstreamError::NotFound,
        // The hint is passed through rather than invented: the upstream knows
        // when it will be ready and we do not, and a made-up value either gives
        // up too early or hammers a source that asked for room.
        429 => UpstreamError::RateLimited {
            retry_after_secs: reported.retry_after_secs,
        },
        // A 400 means we sent something the upstream rejected — a bad parameter,
        // not a broken upstream. Classifying it as internal would count it toward
        // the breaker and let a permanently-misconfigured resource trip the whole
        // connector for unrelated callers (ADR-0025).
        400 | 422 => match reported.body_preview.clone() {
            Some(detail) => UpstreamError::RejectedWithDetail(detail),
            None => UpstreamError::Rejected,
        },
        // A 503 that names a wait is flow control, not an outage. Without the
        // hint it is indistinguishable from a dead upstream and stays internal.
        503 => match reported.retry_after_secs {
            Some(retry_after_secs) => UpstreamError::Busy {
                retry_after_secs: Some(retry_after_secs),
            },
            None => UpstreamError::Unavailable,
        },
        // 500 is a broken upstream, not a transient one: retrying it just
        // multiplies the load that broke it. It still counts as an internal
        // fault, so the breaker can open on a real outage.
        500 => UpstreamError::Internal,
        _ => UpstreamError::Unavailable,
    }
}

#[cfg(test)]
mod tests;
