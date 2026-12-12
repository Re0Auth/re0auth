use super::*;

use crate::gateway_assets::{MagicStatus, asset_stream, validate_magic_prefix};
use re0auth_api::connector::{AssetPayload, AssetResponse, ResponseKind};

struct FlightGuard {
    key: String,
    flights: FlightMap,
    flight: Arc<AssetFlight>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    detached: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.flights.lock().remove(&self.key);
        if self.flight.outcome().is_none() {
            self.flight.finish(Err(UpstreamError::Internal));
        }
    }
}

impl GatewayService {
    /// INV-RAW-01: two independent gates, both required.
    pub(super) async fn authorize_raw(
        &self,
        request: &GatewayRequest<'_>,
        connector_name: &str,
        preverified: Option<VerifiedCaller>,
    ) -> Result<(), GatewayError> {
        let raw_access = match preverified {
            Some(caller) => caller.raw_access,
            None => {
                let client_id: ClientId = request
                    .client_id
                    .parse::<Uuid>()
                    .map(ClientId)
                    .map_err(|_| GatewayError::InvalidRequest("client id is malformed"))?;
                let client = self
                    .storage
                    .clients()
                    .get(&client_id)
                    .await
                    .map_err(|_| GatewayError::Internal)?
                    .ok_or(GatewayError::InvalidRequest("client is unknown"))?;
                client.raw_access
            }
        };
        if !raw_access {
            return Err(GatewayError::RawNotAllowed);
        }
        let raw_scope = format!("{connector_name}.raw.read");
        if !gateway::scope_allows(request.granted_scopes, &raw_scope) {
            return Err(GatewayError::RawNotAllowed);
        }
        Ok(())
    }

    pub async fn fetch_asset(
        &self,
        request: GatewayRequest<'_>,
        accept: Option<&str>,
    ) -> Result<AssetResponse, GatewayError> {
        self.fetch_asset_inner(request, accept, None).await
    }

    pub async fn fetch_asset_verified(
        &self,
        request: GatewayRequest<'_>,
        accept: Option<&str>,
        caller: VerifiedCaller,
    ) -> Result<AssetResponse, GatewayError> {
        self.fetch_asset_inner(request, accept, Some(caller)).await
    }

    async fn fetch_asset_inner(
        &self,
        request: GatewayRequest<'_>,
        accept: Option<&str>,
        preverified: Option<VerifiedCaller>,
    ) -> Result<AssetResponse, GatewayError> {
        let AuthorizedFetch {
            endpoint,
            spec,
            binding,
            subject,
            params,
            cache_key,
            ..
        } = self.authorize(&request, preverified).await?;
        if spec.response != ResponseKind::Binary {
            return Err(GatewayError::UnknownResource);
        }
        if self.asset_spawner.is_none() {
            return Err(GatewayError::Internal);
        }
        let negotiated =
            negotiate_accept(accept, &spec.content_types).ok_or(GatewayError::NotAcceptable)?;
        let disposition = content_disposition(&spec, request.resource, &params, &negotiated);
        let mut cache_key = cache_key;
        let _ = std::fmt::Write::write_fmt(
            &mut cache_key,
            format_args!(":ct:{}:{}", negotiated.len(), negotiated),
        );
        if let Some(cached) = self.asset_cache.get(&cache_key).await {
            self.observer.cache_hit(&endpoint.name, request.resource);
            self.record_access(&request, &endpoint, AccessSource::Cache, 0);
            return Ok(AssetResponse::Buffered(AssetPayload {
                content_type: cached.content_type().to_string(),
                disposition,
                body: cached.body_bytes(),
            }));
        }
        self.observer.cache_miss(&endpoint.name, request.resource);

        if let Some(flight) = self.existing_flight(&cache_key)? {
            return asset_stream(flight, disposition)
                .await
                .map(AssetResponse::Streaming)
                .map_err(GatewayError::Upstream);
        }

        let now = self.clock.now();
        let connector_probe = self
            .circuit
            .probe(CircuitKey::Connector(endpoint.id), now)
            .map_err(|retry_after_secs| GatewayError::CircuitOpen { retry_after_secs })?;
        let binding_probe = match &binding {
            Some(binding) => Some(
                self.circuit
                    .probe(CircuitKey::Binding(endpoint.id, binding.id), now)
                    .map_err(|retry_after_secs| GatewayError::CircuitOpen { retry_after_secs })?,
            ),
            None => None,
        };
        let sub_token = match &binding {
            Some(binding) => {
                self.access_token(binding, now, request.correlation_id)
                    .await?
            }
            None => re0auth_api::SecretString::from(String::new()),
        };
        let permit = match tokio::time::timeout(
            self.asset_acquire_timeout,
            self.global_loaders.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(UpstreamError::Overloaded.into()),
        };
        let (flight, created) = {
            let mut flights = self.flights.lock();
            if let Some(flight) = flights.get(&cache_key) {
                (Arc::clone(flight), false)
            } else {
                if let Some(error) = self
                    .failure_cache
                    .as_ref()
                    .and_then(|cache| cache.get(&cache_key))
                {
                    return Err(GatewayError::Upstream(error));
                }
                let flight = AssetFlight::new();
                flights.insert(cache_key.clone(), Arc::clone(&flight));
                (flight, true)
            }
        };
        if !created {
            drop(permit);
            return asset_stream(flight, disposition)
                .await
                .map(AssetResponse::Streaming)
                .map_err(GatewayError::Upstream);
        }
        let resource = ResourceRequest::new(request.resource, subject).with_params(params);
        self.spawn_asset_loader(
            endpoint,
            spec,
            sub_token,
            resource,
            negotiated,
            cache_key,
            Arc::clone(&flight),
            binding,
            request.correlation_id.map(str::to_string),
            permit,
            connector_probe,
            binding_probe,
        );
        asset_stream(flight, disposition)
            .await
            .map(AssetResponse::Streaming)
            .map_err(GatewayError::Upstream)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_asset_loader(
        &self,
        endpoint: ConnectorEndpoint,
        spec: ResourceSpec,
        sub_token: re0auth_api::SecretString,
        resource: ResourceRequest,
        accept: String,
        cache_key: String,
        flight: Arc<AssetFlight>,
        binding: Option<Binding>,
        correlation_id: Option<String>,
        permit: tokio::sync::OwnedSemaphorePermit,
        mut connector_probe: Probe,
        mut binding_probe: Option<Probe>,
    ) {
        use futures_util::FutureExt;

        let service = self.clone();
        let spawner = self
            .asset_spawner
            .clone()
            .expect("asset spawner checked by fetch_asset");
        let task = async move {
            let mut guard = FlightGuard {
                key: cache_key.clone(),
                flights: Arc::clone(&service.flights),
                flight: Arc::clone(&flight),
                _permit: permit,
                detached: None,
            };
            let now = service.clock.now();
            let result = tokio::time::timeout(service.asset_deadline, async {
                let (content_type, full) = service
                    .run_asset_loader(
                        &endpoint,
                        &spec,
                        &sub_token,
                        &resource,
                        &accept,
                        Arc::clone(&flight),
                        &mut guard,
                    )
                    .await?;
                service
                    .asset_cache
                    .put(
                        &cache_key,
                        &re0auth_api::cache::CachedResponse::new(
                            content_type.clone(),
                            full.clone(),
                        ),
                        service.cache_ttl,
                    )
                    .await;
                Ok::<_, UpstreamError>((content_type, full))
            })
            .await;
            match result {
                Ok(Ok((_content_type, full))) => {
                    flight.finish(Ok(full));
                    connector_probe.settle(Outcome::Success, now);
                    if let Some(probe) = &mut binding_probe {
                        probe.settle(Outcome::Success, now);
                    }
                }
                Ok(Err(error)) => {
                    let error = if let (Some(binding), Some(probe)) = (&binding, &mut binding_probe)
                    {
                        match service
                            .apply_failure(
                                binding,
                                &mut connector_probe,
                                probe,
                                &error,
                                now,
                                correlation_id.as_deref(),
                            )
                            .await
                        {
                            Ok(()) => error,
                            Err(apply_error) => {
                                tracing::error!(error = %apply_error, "failed to record asset credential status");
                                UpstreamError::Internal
                            }
                        }
                    } else {
                        let outcome = Outcome::from_fault_class(error.fault_class());
                        connector_probe.settle(outcome, now);
                        error
                    };
                    if !service.asset_negative_ttl.is_zero()
                        && matches!(
                            error,
                            UpstreamError::NotFound
                                | UpstreamError::Unavailable
                                | UpstreamError::ContractChanged
                        )
                        && let Some(cache) = &service.failure_cache
                    {
                        cache.put(cache_key, error.clone(), service.asset_negative_ttl);
                    }
                    let outcome = Outcome::from_fault_class(error.fault_class());
                    flight.finish(Err(error));
                    connector_probe.settle(outcome, now);
                    if let Some(probe) = &mut binding_probe {
                        probe.settle(outcome, now);
                    }
                }
                Err(_) => {
                    let outcome = Outcome::Internal;
                    flight.finish(Err(UpstreamError::Unavailable));
                    connector_probe.settle(outcome, now);
                    if let Some(probe) = &mut binding_probe {
                        probe.settle(outcome, now);
                    }
                }
            }
        };
        spawner.spawn(Box::pin(async move {
            if let Err(panic) = std::panic::AssertUnwindSafe(task).catch_unwind().await {
                let message = panic
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("non-string panic");
                tracing::error!(message, "asset loader panicked");
            }
        }));
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_asset_loader(
        &self,
        endpoint: &ConnectorEndpoint,
        spec: &ResourceSpec,
        sub_token: &re0auth_api::SecretString,
        resource: &ResourceRequest,
        accept: &str,
        flight: Arc<AssetFlight>,
        guard: &mut FlightGuard,
    ) -> Result<(String, bytes::Bytes), UpstreamError> {
        use futures_util::StreamExt;

        let max_body = spec
            .max_bytes
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or(self.max_response_bytes)
            .min(self.max_response_bytes);
        let mut upstream = self
            .broker
            .fetch_asset_stream(endpoint, sub_token, resource, accept, max_body)
            .await?;
        if upstream.content_type != accept {
            return Err(UpstreamError::ContractChanged);
        }
        let content_type = upstream.content_type;
        const PUBLISH_CHUNK_BYTES: usize = 64 * 1024;
        let mut buffered = bytes::BytesMut::new();
        let mut published = false;
        let mut total = 0usize;
        while let Some(chunk) = upstream.body.next().await {
            let chunk = chunk?;
            total = total
                .checked_add(chunk.len())
                .filter(|total| *total <= max_body)
                .ok_or(UpstreamError::Truncated)?;
            if chunk.is_empty() {
                // 空块仍须触发孤儿取消检查
                if published {
                    self.ensure_asset_reader_permit(&flight, guard)?;
                }
                continue;
            }
            if !published {
                buffered.extend_from_slice(&chunk);
                if buffered.len() < 12 {
                    continue;
                }
                match validate_magic_prefix(&content_type, &buffered, false) {
                    MagicStatus::Incomplete => continue,
                    MagicStatus::Invalid => return Err(UpstreamError::ContractChanged),
                    MagicStatus::Valid => {}
                }
                flight.publish_content_type(Ok(content_type.clone()));
                published = true;
            } else {
                buffered.extend_from_slice(&chunk);
            }
            self.ensure_asset_reader_permit(&flight, guard)?;
            if buffered.len() >= PUBLISH_CHUNK_BYTES {
                flight.append(buffered.split().freeze());
            }
        }
        if !published {
            if validate_magic_prefix(&content_type, &buffered, true) != MagicStatus::Valid {
                return Err(UpstreamError::ContractChanged);
            }
            flight.publish_content_type(Ok(content_type.clone()));
        }
        if !buffered.is_empty() {
            self.ensure_asset_reader_permit(&flight, guard)?;
            flight.append(buffered.freeze());
        }
        Ok((content_type, flight.assemble()))
    }

    fn ensure_asset_reader_permit(
        &self,
        flight: &Arc<AssetFlight>,
        guard: &mut FlightGuard,
    ) -> Result<(), UpstreamError> {
        if flight.subscriber_count() == 0 && guard.detached.is_none() {
            let permit = self
                .detached_fill
                .clone()
                .try_acquire_owned()
                .map_err(|_| UpstreamError::Internal)?;
            guard.detached = Some(permit);
        }
        Ok(())
    }

    fn existing_flight(&self, cache_key: &str) -> Result<Option<Arc<AssetFlight>>, GatewayError> {
        let flights = self.flights.lock();
        if let Some(flight) = flights.get(cache_key) {
            return Ok(Some(Arc::clone(flight)));
        }
        if let Some(error) = self
            .failure_cache
            .as_ref()
            .and_then(|cache| cache.get(cache_key))
        {
            return Err(GatewayError::Upstream(error));
        }
        Ok(None)
    }
}

fn negotiate_accept(accept: Option<&str>, allowed: &[String]) -> Option<String> {
    let accept = accept?;
    let mut ranges: Vec<(String, u8, f32)> = Vec::new();
    for entry in accept.split(',') {
        let mut parts = entry.split(';');
        let Some(media) = parts.next().map(|media| media.trim().to_ascii_lowercase()) else {
            continue;
        };
        let Some((kind, subtype)) = media.split_once('/') else {
            continue;
        };
        if kind.is_empty() || subtype.is_empty() || subtype.contains('/') {
            continue;
        }
        let specificity = match (kind, subtype) {
            ("*", "*") => 0,
            (_, "*") => 1,
            ("*", _) => continue,
            _ => 2,
        };
        let mut q = 1.0_f32;
        let mut valid_q = true;
        for parameter in parts {
            let Some((key, raw_q)) = parameter.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("q") {
                if let Ok(parsed) = raw_q.trim().parse::<f32>()
                    && parsed.is_finite()
                    && (0.0..=1.0).contains(&parsed)
                {
                    q = parsed;
                } else {
                    valid_q = false;
                    break;
                }
            }
        }
        if valid_q {
            ranges.push((media, specificity, q));
        }
    }

    let mut best: Option<(&str, f32, u8)> = None;
    for candidate in allowed {
        let candidate_lower = candidate.to_ascii_lowercase();
        let Some((candidate_kind, _)) = candidate_lower.split_once('/') else {
            continue;
        };
        let mut matched: Option<(u8, f32)> = None;
        for (media, specificity, q) in &ranges {
            let matches = match *specificity {
                0 => true,
                1 => media
                    .strip_suffix("/*")
                    .is_some_and(|prefix| prefix == candidate_kind),
                _ => *media == candidate_lower,
            };
            if matches
                && matched
                    .is_none_or(|(best_spec, best_q)| (*specificity, *q) > (best_spec, best_q))
            {
                matched = Some((*specificity, *q));
            }
        }
        let Some((specificity, q)) = matched else {
            continue;
        };
        if q <= 0.0 {
            continue;
        }
        if best.is_none_or(|(_, best_q, best_spec)| (q, specificity) > (best_q, best_spec)) {
            best = Some((candidate.as_str(), q, specificity));
        }
    }
    best.map(|(candidate, _, _)| candidate.to_string())
}

fn content_disposition(
    spec: &ResourceSpec,
    resource: &str,
    params: &std::collections::BTreeMap<String, re0auth_api::connector::ValidatedParamValue>,
    content_type: &str,
) -> Option<String> {
    if spec.disposition.as_deref() != Some("attachment") {
        return None;
    }
    let extension = match content_type {
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "image/avif" => ".avif",
        "audio/mpeg" => ".mp3",
        "audio/ogg" => ".ogg",
        "audio/flac" => ".flac",
        "audio/wav" => ".wav",
        "application/pdf" => ".pdf",
        "application/zip" => ".zip",
        _ => "",
    };
    let template = spec
        .filename
        .clone()
        .unwrap_or_else(|| format!("{resource}{extension}"));
    let mut filename = template;
    for (name, value) in params {
        filename = filename.replace(&format!("{{{name}}}"), &value.as_query_string());
    }
    filename = filename
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if filename.trim_matches('.').is_empty() {
        filename = "download".to_string();
    }
    Some(format!("attachment; filename=\"{filename}\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use re0auth_api::connector::{ResourceSpec, ValidatedParamValue};

    fn spec() -> ResourceSpec {
        let mut spec = ResourceSpec::new("file", "/file").expect("spec");
        spec.content_types = vec![
            "image/png".to_string(),
            "image/webp".to_string(),
            "application/pdf".to_string(),
        ];
        spec.disposition = Some("attachment".to_string());
        spec.filename = Some("{song}.pdf".to_string());
        spec
    }

    #[test]
    fn accept_negotiation_honours_q_values_and_wildcards() {
        let allowed = spec().content_types;
        assert_eq!(
            negotiate_accept(Some("image/*, application/pdf;q=0.9"), &allowed),
            Some("image/png".to_string())
        );
        assert_eq!(
            negotiate_accept(Some("image/png;q=0.2, image/webp"), &allowed),
            Some("image/webp".to_string())
        );
        assert_eq!(negotiate_accept(Some("text/html"), &allowed), None);
        assert_eq!(negotiate_accept(Some("image/png;q=0"), &allowed), None);
        assert_eq!(
            negotiate_accept(Some("image/png;q=0, */*;q=0.5"), &allowed),
            Some("image/webp".to_string())
        );
        assert_eq!(
            negotiate_accept(Some("*/*, image/webp"), &allowed),
            Some("image/webp".to_string())
        );
        assert_eq!(
            negotiate_accept(Some("image/webp; Q = 0.8, image/png; q=0.2"), &allowed),
            Some("image/webp".to_string())
        );
    }

    #[test]
    fn attachment_filename_is_sanitized_and_resolved_from_params() {
        let spec = spec();
        let params = std::collections::BTreeMap::from([(
            "song".to_string(),
            ValidatedParamValue::String("../bad name".to_string()),
        )]);
        let header = content_disposition(&spec, "file", &params, "application/pdf")
            .expect("attachment header");
        assert!(header.starts_with("attachment; filename="));
        assert!(!header.contains('/'));
        assert!(!header.contains('"') || header.matches('"').count() == 2);
        assert!(header.contains("bad_name"));
    }
}
