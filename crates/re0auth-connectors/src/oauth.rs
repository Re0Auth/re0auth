//! Authorization-code exchange against a configured upstream (INV-BIND-03).
//!
//! Kept separate from [`crate::connector::HttpBroker`]: the broker reads data with
//! a credential that already exists, this mints one. The separation is structural
//! rather than stylistic — the gateway must not be able to reach a
//! credential-minting call at all.
//!
//! Configuration lives here rather than on `ConnectorEndpoint` because the
//! registry answers "where may this connector fetch", and the endpoints below are
//! not fetch targets: they are navigated to by a browser and called once during a
//! bind.

use async_trait::async_trait;
use secrecy::ExposeSecret;
use serde::Deserialize;
use std::collections::HashMap;
use url::Url;

use crate::connector::ConnectorClients;
use re0auth_api::SecretString;
use re0auth_api::connector::{
    ConnectorAuth, ConnectorEndpoint, ConnectorRefresh, ExchangedCredential, RefreshedCredential,
    UpstreamError,
};

/// One connector's authorization-code endpoints and client identity.
#[derive(Clone, Debug)]
pub struct ConnectorOAuthConfig {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// Optional refresh endpoint. Without it, the connector never issues a
    /// refresh token and an expired credential requires reauthorization.
    pub refresh_endpoint: Option<String>,
    pub client_id: String,
    pub client_secret: SecretString,
    pub scopes: Vec<String>,
    /// Where the upstream account is read after the exchange.
    ///
    /// Required, not optional: the exchange yields a credential but not whose it
    /// is, and the gateway's `subject` must name the upstream account. A
    /// configuration that omits this cannot produce a usable binding, so
    /// `validate` rejects it rather than letting a bind store a credential
    /// nobody can address.
    pub userinfo_endpoint: String,
    /// Where a credential is invalidated when its binding is revoked.
    ///
    /// Optional: an upstream that offers no revocation endpoint leaves the
    /// credential valid until it expires, and the local revocation still happens.
    pub revocation_endpoint: Option<String>,
    /// The JSON field in the userinfo document that names the account.
    ///
    /// A field name rather than a JSON path: `INV-CONN-01` forbids digging
    /// through an undeclared document, and every upstream worth binding has a
    /// flat identifier here (`sub`, `openid`, `login`, `uid`, `user_id`).
    pub subject_field: String,
}

/// Exchanges codes for credentials for every connector that declares endpoints.
pub struct ConfiguredConnectorAuth {
    clients: ConnectorClients,
    configs: HashMap<String, ConnectorOAuthConfig>,
    token_configs: HashMap<String, ConnectorTokenConfig>,
}

/// How a connector verifies a token the user pasted.
///
/// Separate from [`ConnectorOAuthConfig`] because there is no authorization
/// endpoint and no client secret: the upstream either answers a userinfo
/// request for the token or cannot be bound this way at all.
#[derive(Clone, Debug)]
pub struct ConnectorTokenConfig {
    pub userinfo_endpoint: String,
    pub subject_field: String,
    pub revocation_endpoint: Option<String>,
}

impl ConfiguredConnectorAuth {
    #[must_use]
    pub fn new(clients: ConnectorClients, configs: HashMap<String, ConnectorOAuthConfig>) -> Self {
        Self {
            clients,
            configs,
            token_configs: HashMap::new(),
        }
    }

    #[must_use]
    pub fn with_token_configs(
        mut self,
        token_configs: HashMap<String, ConnectorTokenConfig>,
    ) -> Self {
        self.token_configs = token_configs;
        self
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.configs.is_empty() && self.token_configs.is_empty()
    }

    fn config(&self, endpoint: &ConnectorEndpoint) -> Result<&ConnectorOAuthConfig, UpstreamError> {
        self.configs
            .get(&endpoint.name)
            .ok_or(UpstreamError::NotFound)
    }
}

/// The token response, as far as we care.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_expires_in: Option<u64>,
}

/// Builds the browser-facing authorization URL.
///
/// The query is assembled by `url`'s serialiser rather than by `format!`: a
/// template has to remember to escape every value, and it silently yields two
/// `?` when the configured endpoint already carries a query.
fn authorization_url(
    endpoint: &str,
    client_id: &str,
    state: &str,
    redirect_uri: &str,
    scopes: &[String],
    pkce_challenge: Option<&str>,
) -> Result<String, UpstreamError> {
    let mut url = Url::parse(endpoint).map_err(|_| UpstreamError::Unavailable)?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("state", state)
            .append_pair("redirect_uri", redirect_uri);
        if !scopes.is_empty() {
            pairs.append_pair("scope", &scopes.join(" "));
        }
        if let Some(challenge) = pkce_challenge {
            pairs
                .append_pair("code_challenge", challenge)
                .append_pair("code_challenge_method", "S256");
        }
    }
    Ok(url.to_string())
}

#[async_trait]
impl ConnectorAuth for ConfiguredConnectorAuth {
    fn authorization_url(
        &self,
        endpoint: &ConnectorEndpoint,
        state: &str,
        redirect_uri: &str,
        pkce_challenge: Option<&str>,
    ) -> Result<String, UpstreamError> {
        let config = self.config(endpoint)?;
        authorization_url(
            &config.authorization_endpoint,
            &config.client_id,
            state,
            redirect_uri,
            &config.scopes,
            pkce_challenge,
        )
    }

    async fn exchange_code(
        &self,
        endpoint: &ConnectorEndpoint,
        code: &str,
        redirect_uri: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<ExchangedCredential, UpstreamError> {
        let config = self.config(endpoint)?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri.to_string()),
            ("client_id", config.client_id.clone()),
            (
                "client_secret",
                config.client_secret.expose_secret().to_string(),
            ),
        ];
        if let Some(verifier) = pkce_verifier {
            form.push(("code_verifier", verifier.to_string()));
        }

        // Goes through the outbound guard: a connector's token endpoint is as
        // capable of pointing at the metadata service as any other URL, and being
        // configured does not make it trusted.
        let client = self.clients.get(endpoint)?;
        let response: TokenResponse = client
            .post_form(&config.token_endpoint, &form)
            .await
            .map_err(|error| map_auth_error(&error))?;
        let credential = SecretString::from(response.access_token);
        let refresh_token = response.refresh_token.map(SecretString::from);

        let (subject, display_name) = self
            .account_identity(
                client.as_ref(),
                &config.userinfo_endpoint,
                config.subject_field.as_str(),
                &credential,
            )
            .await?;
        Ok(ExchangedCredential {
            credential,
            refresh_token,
            expires_in: response.expires_in,
            refresh_expires_in: response.refresh_expires_in,
            subject,
            display_name,
        })
    }

    async fn import_token(
        &self,
        endpoint: &ConnectorEndpoint,
        credential: SecretString,
    ) -> Result<ExchangedCredential, UpstreamError> {
        let config = self
            .token_configs
            .get(&endpoint.name)
            .ok_or(UpstreamError::Rejected)?;
        let client = self.clients.get(endpoint)?;
        let (subject, display_name) = self
            .account_identity(
                client.as_ref(),
                &config.userinfo_endpoint,
                &config.subject_field,
                &credential,
            )
            .await?;
        Ok(ExchangedCredential {
            credential,
            refresh_token: None,
            expires_in: None,
            refresh_expires_in: None,
            subject,
            display_name,
        })
    }

    async fn revoke_token(
        &self,
        endpoint: &ConnectorEndpoint,
        credential: &SecretString,
    ) -> Result<(), UpstreamError> {
        let client = self.clients.get(endpoint)?;
        // An OAuth connector revokes with its client identity; a token-bind
        // connector only has the token itself.
        if let Some(config) = self.configs.get(&endpoint.name) {
            let Some(url) = config.revocation_endpoint.as_deref() else {
                // Nothing to call: the credential dies on its own expiry. Not an
                // error, because the connector never promised revocation.
                return Ok(());
            };
            let form = [
                ("token", credential.expose_secret().to_string()),
                ("client_id", config.client_id.clone()),
                (
                    "client_secret",
                    config.client_secret.expose_secret().to_string(),
                ),
            ];
            let pairs: Vec<(&str, &str)> = form
                .iter()
                .map(|(key, value)| (*key, value.as_str()))
                .collect();
            client
                .post_form_text(url, &pairs, "application/json")
                .await
                .map_err(|_| UpstreamError::Unavailable)?;
            return Ok(());
        }
        let Some(config) = self.token_configs.get(&endpoint.name) else {
            return Ok(());
        };
        let Some(url) = config.revocation_endpoint.as_deref() else {
            return Ok(());
        };
        let form = [("token", credential.expose_secret())];
        client
            .post_form_text(url, &form, "application/json")
            .await
            .map_err(|_| UpstreamError::Unavailable)?;
        Ok(())
    }
}

/// Maps a token or userinfo failure, logging what the upstream actually said.
///
/// Collapsing every transport error to `Unavailable` hid the status and the
/// OAuth error code, so a rejected client secret and a dead network looked
/// identical in both the log and the response.
fn map_auth_error(error: &anyhow::Error) -> UpstreamError {
    use re0auth_runtime::http_client::UpstreamStatus;
    match error.downcast_ref::<UpstreamStatus>() {
        Some(status) => tracing::warn!(
            status = status.status,
            error = status.error_code.as_deref(),
            "connector auth request rejected"
        ),
        None => tracing::warn!(error = ?error, "connector auth request failed"),
    }
    crate::connector::map_transport_error(error)
}

fn refresh_transport_error(error: anyhow::Error) -> UpstreamError {
    use re0auth_runtime::http_client::UpstreamStatus;
    let Some(status) = error.downcast_ref::<UpstreamStatus>() else {
        return UpstreamError::Unavailable;
    };
    match status.status {
        // Only `invalid_grant` means the user must reauthorize. A 401/403 or an
        // `invalid_client` from a rotated secret is an operator problem, and
        // flipping the binding to `needs_reauth` would make it permanent.
        400 | 401 | 403 => match status.error_code.as_deref() {
            Some("invalid_grant") => UpstreamError::Rejected,
            _ => UpstreamError::Unavailable,
        },
        429 => UpstreamError::RateLimited {
            retry_after_secs: status.retry_after_secs,
        },
        500 => UpstreamError::Internal,
        _ => UpstreamError::Unavailable,
    }
}

#[async_trait]
impl ConnectorRefresh for ConfiguredConnectorAuth {
    async fn refresh_token(
        &self,
        endpoint: &ConnectorEndpoint,
        refresh_token: &SecretString,
    ) -> Result<Option<RefreshedCredential>, UpstreamError> {
        let config = self.config(endpoint)?;
        let Some(url) = config.refresh_endpoint.as_deref() else {
            return Ok(None);
        };
        let form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.expose_secret().to_string()),
            ("client_id", config.client_id.clone()),
            (
                "client_secret",
                config.client_secret.expose_secret().to_string(),
            ),
        ];
        let client = self.clients.get(endpoint)?;
        let response: TokenResponse = client
            .post_form(url, &form)
            .await
            .map_err(refresh_transport_error)?;
        Ok(Some(RefreshedCredential {
            credential: SecretString::from(response.access_token),
            refresh_token: response.refresh_token.map(SecretString::from),
            expires_in: response.expires_in,
            refresh_expires_in: response.refresh_expires_in,
        }))
    }
}

/// 只读配置声明的扁平字段。
///
/// 缺字段不回退其他标识。
/// 接受字符串和数字。
/// 空串与其余类型拒绝。
fn read_subject(document: &serde_json::Value, field: &str) -> Option<String> {
    match document.get(field)? {
        serde_json::Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn read_display_name(document: &serde_json::Value) -> Option<String> {
    for key in ["display_name", "nickname", "name", "username", "login"] {
        if let Some(serde_json::Value::String(text)) = document.get(key) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

impl ConfiguredConnectorAuth {
    /// Reads the upstream account this credential speaks for.
    ///
    /// A failure here fails the bind. Storing a credential whose owner we could
    /// not establish would leave a binding the gateway cannot address — every
    /// later read would send the wrong subject upstream — so the exchange is
    /// treated as incomplete rather than partially successful.
    async fn account_identity(
        &self,
        client: &re0auth_runtime::http_client::GuardedClient,
        userinfo_endpoint: &str,
        field: &str,
        credential: &SecretString,
    ) -> Result<(String, Option<String>), UpstreamError> {
        let document: serde_json::Value = client
            .get_json_with_bearer(userinfo_endpoint, credential.expose_secret())
            .await
            .map_err(|error| map_auth_error(&error))?;
        let subject = read_subject(&document, field).ok_or(UpstreamError::NotFound)?;
        let display_name = read_display_name(&document);
        Ok((subject, display_name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(url: &str) -> Vec<(String, String)> {
        Url::parse(url)
            .expect("an authorization url")
            .query_pairs()
            .into_owned()
            .collect()
    }

    #[test]
    fn every_value_is_escaped_and_survives_a_round_trip() {
        let url = authorization_url(
            "https://upstream.example/oauth/authorize",
            "client id&x=1",
            "st ate",
            "https://re0auth.example/binding/callback?x=1",
            &["read".to_string(), "profile extra".to_string()],
            Some("chal/enge+="),
        )
        .expect("url");
        assert_eq!(
            pairs(&url),
            [
                ("response_type".to_string(), "code".to_string()),
                ("client_id".to_string(), "client id&x=1".to_string()),
                ("state".to_string(), "st ate".to_string()),
                (
                    "redirect_uri".to_string(),
                    "https://re0auth.example/binding/callback?x=1".to_string()
                ),
                ("scope".to_string(), "read profile extra".to_string()),
                ("code_challenge".to_string(), "chal/enge+=".to_string()),
                ("code_challenge_method".to_string(), "S256".to_string()),
            ]
        );
    }

    /// A template string produced `endpoint?tenant=a?response_type=code` here.
    #[test]
    fn an_endpoint_that_already_has_a_query_keeps_one_question_mark() {
        let url = authorization_url(
            "https://upstream.example/auth?tenant=a",
            "client",
            "state",
            "https://re0auth.example/cb",
            &[],
            None,
        )
        .expect("url");
        assert_eq!(url.matches('?').count(), 1, "{url}");
        let pairs = pairs(&url);
        assert!(pairs.contains(&("tenant".to_string(), "a".to_string())));
        assert!(pairs.contains(&("state".to_string(), "state".to_string())));
        assert!(!pairs.iter().any(|(key, _)| key == "scope"));
        assert!(!pairs.iter().any(|(key, _)| key == "code_challenge"));
    }

    #[test]
    fn an_endpoint_that_is_not_an_absolute_url_is_refused() {
        for endpoint in ["", "not-a-url", "/relative"] {
            assert!(
                authorization_url(endpoint, "c", "s", "r", &[], None).is_err(),
                "{endpoint:?}"
            );
        }
    }

    fn parse(json: &str) -> serde_json::Value {
        serde_json::from_str(json).expect("a userinfo document")
    }

    /// 旧五字段仍可绑定，避免修复后回归。
    #[test]
    fn the_five_previously_declared_fields_still_resolve() {
        for (field, json, expected) in [
            ("sub", r#"{"sub": "oidc-sub"}"#, "oidc-sub"),
            ("id", r#"{"id": "abc"}"#, "abc"),
            (
                "openid",
                r#"{"openid": "qq-openid", "name": "nick"}"#,
                "qq-openid",
            ),
            ("login", r#"{"login": "someone"}"#, "someone"),
            ("name", r#"{"name": "nick"}"#, "nick"),
        ] {
            assert_eq!(
                read_subject(&parse(json), field).as_deref(),
                Some(expected),
                "{field}"
            );
        }
    }

    #[test]
    fn an_identifier_the_configuration_declares_is_read() {
        // 字段名来自配置，不是白名单。
        assert_eq!(
            read_subject(&parse(r#"{"uid": "player-42"}"#), "uid").as_deref(),
            Some("player-42")
        );
        assert_eq!(
            read_subject(&parse(r#"{"user_id": "abc"}"#), "user_id").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn a_numeric_identifier_is_read_as_decimal_text() {
        // GitHub 的 id 是数字。
        assert_eq!(
            read_subject(&parse(r#"{"id": 12345, "login": "someone"}"#), "id").as_deref(),
            Some("12345")
        );
        assert_eq!(
            read_subject(&parse(r#"{"user_id": 9007199254740991}"#), "user_id").as_deref(),
            Some("9007199254740991")
        );
    }

    #[test]
    fn a_missing_field_is_never_substituted_by_another_identifier() {
        // 不拿 login/openid 顶替。
        let document = parse(r#"{"login": "someone", "openid": "qq-openid", "id": 7}"#);
        assert_eq!(read_subject(&document, "uid"), None);
        assert_eq!(read_subject(&document, "user_id"), None);
    }

    #[test]
    fn only_a_non_blank_string_or_a_number_is_a_subject() {
        let document = parse(
            r#"{"blank": "   ", "empty": "", "null": null, "flag": true,
                "object": {"id": 1}, "list": [1]}"#,
        );
        for field in ["blank", "empty", "null", "flag", "object", "list", "absent"] {
            assert_eq!(read_subject(&document, field), None, "{field}");
        }
    }

    /// 先发 token，再发 userinfo。
    fn serve_exchange(userinfo: &str) -> std::net::SocketAddr {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let bodies = [
            r#"{"access_token":"access-token","expires_in":3600}"#.to_string(),
            userinfo.to_string(),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            for body in bodies {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                let header_end = loop {
                    let read = stream.read(&mut chunk).expect("read");
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).to_lowercase();
                let content_length = headers
                    .split("\r\n")
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while request.len() < header_end + content_length {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body,
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        address
    }

    /// 走真实交换流程。
    async fn exchange(field: &str, userinfo: &str) -> Result<ExchangedCredential, UpstreamError> {
        use std::time::Duration;

        use re0auth_api::ConnectorId;
        use re0auth_api::connector::EgressPolicy;
        use re0auth_runtime::tls::TlsConfig;

        let address = serve_exchange(userinfo);
        let endpoint = ConnectorEndpoint {
            id: ConnectorId::new(),
            name: "upstream".to_string(),
            base_url: format!("http://{address}"),
            egress: EgressPolicy::Loopback,
            resources: Vec::new(),
        };
        let clients = ConnectorClients::new(
            std::slice::from_ref(&endpoint),
            TlsConfig::default(),
            Duration::from_secs(5),
        )
        .expect("clients");
        let config = ConnectorOAuthConfig {
            authorization_endpoint: "http://example.invalid/authorize".to_string(),
            token_endpoint: format!("http://{address}/token"),
            refresh_endpoint: None,
            client_id: "re0auth".to_string(),
            client_secret: SecretString::from("secret"),
            scopes: vec!["read".to_string()],
            userinfo_endpoint: format!("http://{address}/userinfo"),
            revocation_endpoint: None,
            subject_field: field.to_string(),
        };
        let configs = HashMap::from([("upstream".to_string(), config)]);
        let auth = ConfiguredConnectorAuth::new(clients, configs);
        auth.exchange_code(&endpoint, "code", "https://re0auth.example/cb", None)
            .await
    }

    #[tokio::test]
    async fn a_bind_reads_a_uid_from_the_upstream_document() {
        // uid 是游戏后端常见拼写。
        let exchanged = exchange("uid", r#"{"uid": "player-uid", "openid": "other"}"#)
            .await
            .expect("exchange");
        assert_eq!(exchanged.subject, "player-uid");
    }

    #[tokio::test]
    async fn a_bind_reads_a_numeric_user_id_from_the_upstream_document() {
        let exchanged = exchange("user_id", r#"{"user_id": 9007199254740991}"#)
            .await
            .expect("exchange");
        assert_eq!(exchanged.subject, "9007199254740991");
    }

    #[tokio::test]
    async fn a_bind_fails_instead_of_binding_by_another_identifier() {
        let error = exchange("uid", r#"{"id": 7, "openid": "qq", "login": "someone"}"#)
            .await
            .expect_err("no uid");
        assert_eq!(error, UpstreamError::NotFound);
    }

    #[tokio::test]
    async fn a_bind_rejects_a_blank_or_non_scalar_subject() {
        for userinfo in [
            r#"{"uid": ""}"#,
            r#"{"uid": "   "}"#,
            r#"{"uid": null}"#,
            r#"{"uid": true}"#,
            r#"{"uid": {"id": 1}}"#,
        ] {
            let error = exchange("uid", userinfo)
                .await
                .expect_err("not an identifier");
            assert_eq!(error, UpstreamError::NotFound, "{userinfo}");
        }
    }

    #[tokio::test]
    async fn refresh_exchanges_a_form_and_returns_the_rotated_pair() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use re0auth_api::ConnectorId;
        use re0auth_api::connector::EgressPolicy;
        use re0auth_runtime::tls::TlsConfig;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let seen = Arc::new(Mutex::new(String::new()));
        let server_seen = Arc::clone(&seen);
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            let header_end = loop {
                let read = stream.read(&mut chunk).expect("read");
                if read == 0 {
                    panic!("request ended before headers");
                }
                request.extend_from_slice(&chunk[..read]);
                if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    break position + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_lowercase();
            let content_length = headers
                .split("\r\n")
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let read = stream.read(&mut chunk).expect("body");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
            }
            *server_seen.lock().expect("seen") = String::from_utf8_lossy(&request).to_string();
            let body = r#"{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"refresh_expires_in":86400}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body,
            );
            stream.write_all(response.as_bytes()).expect("write");
        });

        let endpoint = ConnectorEndpoint {
            id: ConnectorId::new(),
            name: "phihub".to_string(),
            base_url: format!("http://{address}"),
            egress: EgressPolicy::Loopback,
            resources: Vec::new(),
        };
        let clients = ConnectorClients::new(
            std::slice::from_ref(&endpoint),
            TlsConfig::default(),
            Duration::from_secs(5),
        )
        .expect("clients");
        let config = ConnectorOAuthConfig {
            authorization_endpoint: "http://example.invalid/authorize".to_string(),
            token_endpoint: "http://example.invalid/token".to_string(),
            refresh_endpoint: Some(format!("http://{address}/refresh")),
            client_id: "re0auth".to_string(),
            client_secret: SecretString::from("secret"),
            scopes: vec!["phihub.save.read".to_string()],
            userinfo_endpoint: "http://example.invalid/me".to_string(),
            revocation_endpoint: None,
            subject_field: "id".to_string(),
        };
        let auth =
            ConfiguredConnectorAuth::new(clients, HashMap::from([("phihub".to_string(), config)]));
        let refreshed = auth
            .refresh_token(&endpoint, &SecretString::from("old-refresh"))
            .await
            .expect("refresh")
            .expect("configured");
        assert_eq!(refreshed.credential.expose_secret(), "new-access");
        assert_eq!(
            refreshed
                .refresh_token
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            Some("new-refresh")
        );
        assert_eq!(refreshed.expires_in, Some(3_600));
        assert_eq!(refreshed.refresh_expires_in, Some(86_400));
        let seen = seen.lock().expect("seen");
        assert!(seen.contains("refresh_token=old-refresh"), "{seen}");
        assert!(seen.contains("client_id=re0auth"), "{seen}");
        assert!(seen.contains("client_secret=secret"), "{seen}");
    }
}

#[cfg(test)]
mod s11_tests {
    use super::*;
    use re0auth_runtime::http_client::UpstreamStatus;

    fn status(code: Option<&str>) -> UpstreamStatus {
        UpstreamStatus {
            status: 400,
            retry_after_secs: None,
            error_code: code.map(str::to_string),
            body_preview: None,
        }
    }

    #[test]
    fn s11_only_invalid_grant_forces_reauthorization() {
        assert_eq!(
            refresh_transport_error(status(Some("invalid_grant")).into()),
            UpstreamError::Rejected
        );
        for code in [Some("invalid_client"), Some("invalid_request"), None] {
            assert_eq!(
                refresh_transport_error(status(code).into()),
                UpstreamError::Unavailable,
                "{code:?} must not flip the binding"
            );
        }
    }
}
