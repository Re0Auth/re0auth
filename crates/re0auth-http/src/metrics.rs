//! Prometheus metrics and exposition.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use axum::extract::{ConnectInfo, MatchedPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use prometheus::{
    Encoder, GaugeVec, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, Opts, Registry,
    TextEncoder,
};

use re0auth_app::circuit::CircuitState;

use crate::AppState;

const BUCKETS: [f64; 6] = [0.005, 0.025, 0.1, 0.5, 1.0, 5.0];
const MAX_GATEWAY_SERIES: usize = 1024;

#[derive(Default)]
struct GatewaySeries {
    by_connector: HashMap<String, HashSet<String>>,
    total: usize,
}

impl GatewaySeries {
    fn contains(&self, connector: &str, resource: &str) -> bool {
        self.by_connector
            .get(connector)
            .is_some_and(|resources| resources.contains(resource))
    }

    fn insert(&mut self, connector: &str, resource: &str) {
        let entry = self.by_connector.entry(connector.to_string()).or_default();
        if entry.insert(resource.to_string()) {
            self.total += 1;
        }
    }
}

pub struct Metrics {
    registry: Registry,
    http_requests: IntCounterVec,
    http_duration: HistogramVec,
    gateway_requests: IntCounterVec,
    gateway_cache_hits: IntCounterVec,
    gateway_cache_misses: IntCounterVec,
    circuit_open: GaugeVec,
    rate_limit_denied: IntCounterVec,
    oauth_token_issued: IntCounterVec,
    refresh_rotations: IntCounter,
    upstream_duration: HistogramVec,
    upstream_retries: IntCounterVec,
    upstream_circuit_state: GaugeVec,
    upstream_circuit_trips: IntCounterVec,
    upstream_inflight: GaugeVec,
    upstream_capacity_rejected: IntCounterVec,
    upstream_capacity_wait: HistogramVec,
    upstream_rate_limited: IntCounterVec,
    gateway_series: RwLock<GatewaySeries>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    #[must_use]
    pub fn new() -> Self {
        let registry = Registry::new();
        let http_requests = IntCounterVec::new(
            Opts::new(
                "http_requests_total",
                "HTTP requests by route, method, and status.",
            ),
            &["route", "method", "status"],
        )
        .expect("valid http counter");
        let http_duration = HistogramVec::new(
            HistogramOpts::new(
                "http_request_duration_seconds",
                "HTTP request duration in seconds.",
            )
            .buckets(BUCKETS.to_vec()),
            &["route", "method"],
        )
        .expect("valid http histogram");
        let gateway_requests = IntCounterVec::new(
            Opts::new(
                "gateway_requests_total",
                "Gateway requests by connector, resource, and status.",
            ),
            &["connector", "resource", "status"],
        )
        .expect("valid gateway counter");
        let gateway_cache_hits = IntCounterVec::new(
            Opts::new(
                "gateway_cache_hits_total",
                "Gateway reads served from the response cache.",
            ),
            &["connector", "resource"],
        )
        .expect("valid cache-hit counter");
        let gateway_cache_misses = IntCounterVec::new(
            Opts::new(
                "gateway_cache_misses_total",
                "Gateway reads that missed the cache and may reach upstream.",
            ),
            &["connector", "resource"],
        )
        .expect("valid cache-miss counter");
        let circuit_open = GaugeVec::new(
            Opts::new(
                "circuit_breaker_open",
                "Whether a connector circuit is open.",
            ),
            &["connector"],
        )
        .expect("valid circuit gauge");
        let rate_limit_denied = IntCounterVec::new(
            Opts::new("rate_limit_denied_total", "Rate-limit denials by lane."),
            &["lane"],
        )
        .expect("valid rate-limit counter");
        let oauth_token_issued = IntCounterVec::new(
            Opts::new("oauth_token_issued_total", "Tokens issued by grant type."),
            &["grant_type"],
        )
        .expect("valid token counter");
        let refresh_rotations = IntCounter::new(
            "refresh_rotations_total",
            "Refresh-token rotations performed.",
        )
        .expect("valid refresh counter");
        let upstream_duration = HistogramVec::new(
            HistogramOpts::new(
                "upstream_request_duration_seconds",
                "Upstream request duration by connector, resource, and outcome.",
            )
            .buckets(vec![0.005, 0.025, 0.1, 0.5, 1.0, 5.0, 10.0]),
            &["connector", "resource", "outcome"],
        )
        .expect("valid upstream duration");
        let upstream_retries = IntCounterVec::new(
            Opts::new(
                "upstream_retries_total",
                "Upstream retries by connector, resource, and reason.",
            ),
            &["connector", "resource", "reason"],
        )
        .expect("valid upstream retries");
        let upstream_circuit_state = GaugeVec::new(
            Opts::new(
                "upstream_circuit_state",
                "Breaker state: 0 closed, 1 half-open, 2 open.",
            ),
            &["connector"],
        )
        .expect("valid upstream circuit state");
        let upstream_circuit_trips = IntCounterVec::new(
            Opts::new(
                "upstream_circuit_trips_total",
                "Times a connector breaker transitioned into open.",
            ),
            &["connector"],
        )
        .expect("valid circuit trips");
        let upstream_inflight = GaugeVec::new(
            Opts::new(
                "upstream_inflight_requests",
                "In-flight upstream requests by connector.",
            ),
            &["connector"],
        )
        .expect("valid inflight gauge");
        let upstream_capacity_rejected = IntCounterVec::new(
            Opts::new(
                "upstream_capacity_rejected_total",
                "Requests refused by the local capacity gate.",
            ),
            &["connector", "resource"],
        )
        .expect("valid capacity counter");
        let upstream_capacity_wait = HistogramVec::new(
            HistogramOpts::new(
                "upstream_capacity_wait_seconds",
                "Time spent waiting for a local capacity permit.",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1]),
            &["connector"],
        )
        .expect("valid capacity wait histogram");
        let upstream_rate_limited = IntCounterVec::new(
            Opts::new(
                "upstream_rate_limited_total",
                "Upstream rate-limit replies.",
            ),
            &["connector", "resource"],
        )
        .expect("valid rate-limit counter");

        for metric in [
            Box::new(http_requests.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(http_duration.clone()),
            Box::new(gateway_requests.clone()),
            Box::new(gateway_cache_hits.clone()),
            Box::new(gateway_cache_misses.clone()),
            Box::new(circuit_open.clone()),
            Box::new(rate_limit_denied.clone()),
            Box::new(oauth_token_issued.clone()),
            Box::new(refresh_rotations.clone()),
            Box::new(upstream_duration.clone()),
            Box::new(upstream_retries.clone()),
            Box::new(upstream_circuit_state.clone()),
            Box::new(upstream_circuit_trips.clone()),
            Box::new(upstream_inflight.clone()),
            Box::new(upstream_capacity_rejected.clone()),
            Box::new(upstream_capacity_wait.clone()),
            Box::new(upstream_rate_limited.clone()),
        ] {
            registry.register(metric).expect("unique metric");
        }

        Self {
            registry,
            http_requests,
            http_duration,
            gateway_requests,
            gateway_cache_hits,
            gateway_cache_misses,
            circuit_open,
            rate_limit_denied,
            oauth_token_issued,
            refresh_rotations,
            upstream_duration,
            upstream_retries,
            upstream_circuit_state,
            upstream_circuit_trips,
            upstream_inflight,
            upstream_capacity_rejected,
            upstream_capacity_wait,
            upstream_rate_limited,
            gateway_series: RwLock::new(GatewaySeries::default()),
        }
    }

    pub(crate) fn inc(&self, name: &str, labels: &[(&str, &str)]) {
        match name {
            "http_requests_total" => self
                .http_requests
                .with_label_values(&[
                    label(labels, "route"),
                    label(labels, "method"),
                    label(labels, "status"),
                ])
                .inc(),
            "gateway_requests_total" => self
                .gateway_requests
                .with_label_values(&[
                    label(labels, "connector"),
                    label(labels, "resource"),
                    label(labels, "status"),
                ])
                .inc(),
            "rate_limit_denied_total" => self
                .rate_limit_denied
                .with_label_values(&[label(labels, "lane")])
                .inc(),
            "oauth_token_issued_total" => self
                .oauth_token_issued
                .with_label_values(&[label(labels, "grant_type")])
                .inc(),
            "refresh_rotations_total" => self.refresh_rotations.inc(),
            _ => {}
        }
    }

    pub(crate) fn observe(&self, name: &str, value: f64, labels: &[(&str, &str)]) {
        if name == "http_request_duration_seconds" {
            self.http_duration
                .with_label_values(&[label(labels, "route"), label(labels, "method")])
                .observe(value);
        }
    }

    pub(crate) fn gauge(&self, name: &str, value: f64, labels: &[(&str, &str)]) {
        if name == "circuit_breaker_open" {
            self.circuit_open
                .with_label_values(&[label(labels, "connector")])
                .set(value);
        }
    }

    pub(crate) fn set_upstream_circuit_state(&self, connector: &str, state: CircuitState) {
        let (connector, _) = self.gateway_labels(connector, "");
        let value = match state {
            CircuitState::Open => 2.0,
            CircuitState::HalfOpen => 1.0,
            CircuitState::Closed => 0.0,
        };
        self.upstream_circuit_state
            .with_label_values(&[connector])
            .set(value);
    }

    fn gateway_labels<'a>(&self, connector: &'a str, resource: &'a str) -> (&'a str, &'a str) {
        {
            let seen = self
                .gateway_series
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if seen.contains(connector, resource) {
                return (connector, resource);
            }
            if seen.total >= MAX_GATEWAY_SERIES {
                return ("other", "other");
            }
        }
        let mut seen = self
            .gateway_series
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if seen.contains(connector, resource) {
            return (connector, resource);
        }
        if seen.total >= MAX_GATEWAY_SERIES {
            return ("other", "other");
        }
        seen.insert(connector, resource);
        (connector, resource)
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut output = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut output)
            .expect("encode metrics");
        String::from_utf8(output).expect("metrics are UTF-8")
    }
}

impl re0auth_api::ports::GatewayObserver for Metrics {
    fn cache_hit(&self, connector: &str, resource: &str) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.gateway_cache_hits
            .with_label_values(&[connector, resource])
            .inc();
    }

    fn cache_miss(&self, connector: &str, resource: &str) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.gateway_cache_misses
            .with_label_values(&[connector, resource])
            .inc();
    }

    fn upstream_request(&self, connector: &str, resource: &str, outcome: &str, seconds: f64) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.upstream_duration
            .with_label_values(&[connector, resource, outcome])
            .observe(seconds);
    }

    fn upstream_retry(&self, connector: &str, resource: &str, reason: &str) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.upstream_retries
            .with_label_values(&[connector, resource, reason])
            .inc();
    }

    fn upstream_circuit_state(&self, connector: &str, state: &str) {
        let (connector, _) = self.gateway_labels(connector, "");
        let value = match state {
            "open" => 2.0,
            "half_open" => 1.0,
            _ => 0.0,
        };
        self.upstream_circuit_state
            .with_label_values(&[connector])
            .set(value);
    }

    fn upstream_circuit_trip(&self, connector: &str) {
        let (connector, _) = self.gateway_labels(connector, "");
        self.upstream_circuit_trips
            .with_label_values(&[connector])
            .inc();
    }

    fn upstream_inflight(&self, connector: &str, delta: i64) {
        let (connector, _) = self.gateway_labels(connector, "");
        self.upstream_inflight
            .with_label_values(&[connector])
            .add(delta as f64);
    }

    fn upstream_capacity_rejected(&self, connector: &str, resource: &str) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.upstream_capacity_rejected
            .with_label_values(&[connector, resource])
            .inc();
    }

    fn upstream_capacity_wait(&self, connector: &str, seconds: f64) {
        let (connector, _) = self.gateway_labels(connector, "");
        self.upstream_capacity_wait
            .with_label_values(&[connector])
            .observe(seconds);
    }

    fn upstream_rate_limited(&self, connector: &str, resource: &str) {
        let (connector, resource) = self.gateway_labels(connector, resource);
        self.upstream_rate_limited
            .with_label_values(&[connector, resource])
            .inc();
    }
}

fn label<'a>(labels: &'a [(&str, &str)], key: &str) -> &'a str {
    labels
        .iter()
        .find_map(|(name, value)| (*name == key).then_some(*value))
        .unwrap_or("")
}

pub(crate) async fn layer(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let matched_path = request.extensions().get::<MatchedPath>().cloned();
    let route = matched_path.as_ref().map_or("unknown", MatchedPath::as_str);
    let gateway_path = (route != "unknown")
        .then(|| gateway_path_labels(request.uri().path()))
        .flatten()
        .map(|(connector, resource)| (connector.to_string(), resource.to_string()));
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status_code = response.status();
    let status = status_code.as_str();
    if route != "/metrics" {
        state.metrics.inc(
            "http_requests_total",
            &[
                ("route", route),
                ("method", method.as_str()),
                ("status", status),
            ],
        );
        state.metrics.observe(
            "http_request_duration_seconds",
            started.elapsed().as_secs_f64(),
            &[("route", route), ("method", method.as_str())],
        );
    }
    if let Some((connector, resource)) = &gateway_path {
        let (connector_label, resource_label) = state.metrics.gateway_labels(connector, resource);
        state.metrics.inc(
            "gateway_requests_total",
            &[
                ("connector", connector_label),
                ("resource", resource_label),
                ("status", status),
            ],
        );
        // A 503 can mean circuit open OR the in-flight byte budget being full.
        // Report the breaker's actual state instead of inferring it from status.
        if let Some(gateway) = &state.gateway {
            let circuit = gateway.circuit_state(connector);
            state
                .metrics
                .set_upstream_circuit_state(connector_label, circuit);
            state.metrics.gauge(
                "circuit_breaker_open",
                if circuit == CircuitState::Open {
                    1.0
                } else {
                    0.0
                },
                &[("connector", connector_label)],
            );
        }
    }
    response
}

fn gateway_path_labels(path: &str) -> Option<(&str, &str)> {
    let mut parts = path.trim_start_matches('/').split('/');
    if parts.next()? != "api" || parts.next()? != "v1" {
        return None;
    }
    let kind = parts.next()?;
    if kind != "upstreams" && kind != "raw" {
        return None;
    }
    Some((parts.next()?, parts.next()?))
}

#[utoipa::path(
    get,
    path = "/metrics",
    tag = "ops",
    responses(
        (status = 200, description = "Prometheus text exposition.", body = String, content_type = "text/plain; version=0.0.4"),
        (status = 403, description = "Metrics are enabled but the caller is neither loopback nor an admin."),
        (status = 404, description = "Metrics are disabled.")
    )
)]
pub(crate) async fn endpoint(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.metrics_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    // A same-host reverse proxy makes every request arrive from loopback, so
    // the peer address alone cannot separate "direct local scrape" from "public
    // request through the proxy". Forwarding headers are the discriminator: a
    // proxied call always needs an admin session.
    let proxied = headers.contains_key("x-forwarded-for") || headers.contains_key("forwarded");
    if (!addr.ip().is_loopback() || proxied)
        && crate::admin::admin_session(&state, &headers).await.is_err()
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        state.metrics.render(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_text_format(text: &str) {
        for line in text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let (sample, value) = line.rsplit_once(' ').expect("sample and value");
            assert!(value.parse::<f64>().is_ok(), "bad value in {line:?}");
            let mut depth = 0_i32;
            let mut quoted = false;
            for character in sample.chars() {
                match character {
                    '"' => quoted = !quoted,
                    '{' if !quoted => depth += 1,
                    '}' if !quoted => depth -= 1,
                    _ => {}
                }
                assert!(depth >= 0, "unbalanced braces in {line:?}");
            }
            assert_eq!(depth, 0, "unbalanced braces in {line:?}");
        }
    }

    #[test]
    fn histogram_bucket_lines_close_their_labels() {
        let metrics = Metrics::new();
        metrics.observe(
            "http_request_duration_seconds",
            0.01,
            &[("route", "/oauth/token"), ("method", "POST")],
        );
        let rendered = metrics.render();
        assert_text_format(&rendered);
        let buckets = rendered
            .lines()
            .filter(|line| line.starts_with("http_request_duration_seconds_bucket"))
            .collect::<Vec<_>>();
        assert!(!buckets.is_empty());
        for line in buckets {
            assert!(line.contains('}'), "{line}");
        }
    }

    #[test]
    fn gateway_series_are_bounded() {
        let metrics = Metrics::new();
        for index in 0..=MAX_GATEWAY_SERIES {
            let _ = metrics.gateway_labels(&format!("connector-{index}"), "resource");
        }
        assert_eq!(
            metrics.gateway_labels("overflow", "resource"),
            ("other", "other")
        );
    }
}

#[cfg(test)]
mod observer_tests {
    use super::*;

    #[test]
    fn upstream_observer_metrics_carry_labels() {
        use re0auth_api::observer::GatewayObserver;

        let metrics = Metrics::new();
        metrics.upstream_request("phigros", "scores", "business", 0.02);
        metrics.upstream_retry("phigros", "scores", "timeout");
        metrics.upstream_inflight("phigros", 1);
        metrics.upstream_capacity_rejected("phigros", "scores");
        metrics.upstream_capacity_wait("phigros", 0.01);
        metrics.upstream_rate_limited("phigros", "scores");

        let rendered = metrics.render();
        let cases = [
            (
                "upstream_request_duration_seconds_count",
                "outcome=\"business\"",
            ),
            ("upstream_retries_total", "reason=\"timeout\""),
            ("upstream_inflight_requests", "connector=\"phigros\""),
            ("upstream_capacity_rejected_total", "resource=\"scores\""),
            (
                "upstream_capacity_wait_seconds_count",
                "connector=\"phigros\"",
            ),
            ("upstream_rate_limited_total", "resource=\"scores\""),
        ];
        for (name, label) in cases {
            let line = rendered
                .lines()
                .find(|line| line.starts_with(name))
                .unwrap_or_else(|| panic!("missing {name} in:\n{rendered}"));
            assert!(line.contains(label), "missing {label} in {line}");
            assert!(line.ends_with(" 1"), "unexpected count in {line}");
        }
    }

    #[test]
    fn cache_observer_counts_and_circuit_gauge_can_reset() {
        let metrics = Metrics::new();
        re0auth_api::ports::GatewayObserver::cache_miss(&metrics, "phigros", "scores");
        re0auth_api::ports::GatewayObserver::cache_hit(&metrics, "phigros", "scores");
        metrics.gauge("circuit_breaker_open", 1.0, &[("connector", "phigros")]);
        metrics.gauge("circuit_breaker_open", 0.0, &[("connector", "phigros")]);

        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "gateway_cache_misses_total{connector=\"phigros\",resource=\"scores\"} 1"
            ),
            "{rendered}"
        );
        assert!(
            rendered
                .contains("gateway_cache_hits_total{connector=\"phigros\",resource=\"scores\"} 1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("circuit_breaker_open{connector=\"phigros\"} 0"),
            "{rendered}"
        );
    }
}
