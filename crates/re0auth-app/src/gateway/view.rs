use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::Value;

use re0auth_api::connector::{PaginationMode, PaginationSpec, ResourceSpec};
use re0auth_api::view::{ViewOutput, ViewSpec};

use crate::upstream_models::UpstreamData;

use super::{GatewayError, GatewayRequest, Pagination};

pub(super) const DEFAULT_PAGE_LIMIT: u32 = 20;
pub(super) const MAX_PAGE_LIMIT: u32 = 100;

pub(super) fn effective_pagination(
    spec: &ResourceSpec,
    request: &GatewayRequest<'_>,
) -> Pagination {
    let page_spec = pagination_spec(spec);
    let value = |name: &str| {
        request
            .params
            .get(name)
            .and_then(|values| values.first())
            .cloned()
    };
    Pagination {
        limit: request
            .pagination
            .limit
            .or_else(|| value(&page_spec.limit_param)?.parse().ok()),
        cursor: request
            .pagination
            .cursor
            .clone()
            .or_else(|| value(&page_spec.cursor_param)),
    }
}

/// The implicit local-offset declaration used by old list resources.
pub(super) fn pagination_spec(spec: &ResourceSpec) -> PaginationSpec {
    spec.pagination.clone().unwrap_or(PaginationSpec {
        mode: PaginationMode::LocalOffset,
        cursor_param: "cursor".to_string(),
        limit_param: "limit".to_string(),
        next_cursor_path: None,
        total_path: None,
        max_limit: MAX_PAGE_LIMIT,
        max_local_items: 2000,
    })
}

/// One page of a list view, carried inside the envelope's `data`.
#[derive(Serialize, utoipa::ToSchema)]
pub struct PageBody {
    pub(super) items: Vec<Value>,
    pub(super) next_cursor: Option<String>,
}

/// The B8 envelope (ADR-0049). Six fields, no more.
#[derive(Serialize, utoipa::ToSchema)]
pub struct Envelope<'a> {
    pub(super) upstream: &'a str,
    pub(super) endpoint: &'a str,
    pub(super) fetched_at: i64,
    pub(super) request_id: Option<&'a str>,
    pub(super) stability: &'static str,
    #[schema(value_type = UpstreamData)]
    pub(super) data: Value,
}

/// What the cache stores for a normalized resource.
///
/// `fetched_at` travels with the data so a cache hit can keep telling the truth
/// about when the upstream was actually read.
pub(super) struct CachedView {
    pub(super) fetched_at: i64,
    /// Upstream cursor for `upstream_cursor` resources.
    pub(super) next_cursor: Option<String>,
    /// The view-applied JSON, already encoded.
    ///
    /// Keeping bytes (rather than a `Value`) means a cache hit splices the data
    /// into the envelope instead of rebuilding the whole JSON tree.
    pub(super) data: bytes::Bytes,
}

impl CachedView {
    /// Parses the upstream body and applies the declared view.
    pub(super) fn from_body(
        body: &[u8],
        view: Option<&ViewSpec>,
        pagination: Option<&PaginationSpec>,
        fetched_at: i64,
    ) -> Result<Self, GatewayError> {
        let value: Value = serde_json::from_slice(body)
            .map_err(|error| GatewayError::ContractChanged(format!("invalid JSON: {error}")))?;
        let next_cursor = pagination
            .filter(|pagination| pagination.mode == PaginationMode::UpstreamCursor)
            .and_then(|pagination| pagination.next_cursor_path.as_ref())
            .and_then(|path| path.get(&value))
            .and_then(Value::as_str)
            .map(str::to_string);
        let data = match view {
            None => value,
            Some(view) => match view
                .apply(&value)
                .map_err(|error| GatewayError::ContractChanged(error.to_string()))?
            {
                ViewOutput::Single(value) => value,
                ViewOutput::Items(items) => Value::Array(items),
            },
        };
        let data =
            bytes::Bytes::from(serde_json::to_vec(&data).map_err(|_| GatewayError::Internal)?);
        Ok(Self {
            fetched_at,
            next_cursor,
            data,
        })
    }

    /// `[fetched_at: i64 BE][next_len: u32 BE][next][data JSON]`.
    ///
    /// A hand-rolled header rather than a JSON wrapper: the point is to avoid
    /// re-serialising the view on the way into the cache.
    pub(super) fn encode(&self) -> Result<bytes::Bytes, GatewayError> {
        let next = self.next_cursor.as_deref().unwrap_or_default();
        let next_len = u32::try_from(next.len()).map_err(|_| GatewayError::Internal)?;
        let mut out = bytes::BytesMut::with_capacity(12 + next.len() + self.data.len());
        out.extend_from_slice(&self.fetched_at.to_be_bytes());
        out.extend_from_slice(&next_len.to_be_bytes());
        out.extend_from_slice(next.as_bytes());
        out.extend_from_slice(&self.data);
        Ok(out.freeze())
    }

    pub(super) fn decode(body: bytes::Bytes) -> Result<Self, GatewayError> {
        if body.len() < 12 {
            return Err(GatewayError::Internal);
        }
        let fetched_at =
            i64::from_be_bytes(body[..8].try_into().map_err(|_| GatewayError::Internal)?);
        let next_len =
            u32::from_be_bytes(body[8..12].try_into().map_err(|_| GatewayError::Internal)?)
                as usize;
        let next_end = 12usize
            .checked_add(next_len)
            .ok_or(GatewayError::Internal)?;
        if body.len() < next_end {
            return Err(GatewayError::Internal);
        }
        let next_cursor = if next_len == 0 {
            None
        } else {
            Some(
                std::str::from_utf8(&body[12..next_end])
                    .map_err(|_| GatewayError::Internal)?
                    .to_string(),
            )
        };
        Ok(Self {
            fetched_at,
            next_cursor,
            data: body.slice(next_end..),
        })
    }
}

pub(super) fn page_body(
    pagination: &Pagination,
    spec: &PaginationSpec,
    items: &[Value],
    upstream_cursor: Option<String>,
) -> Result<PageBody, GatewayError> {
    match spec.mode {
        PaginationMode::UpstreamCursor => Ok(PageBody {
            items: items.to_vec(),
            next_cursor: upstream_cursor.map(|cursor| encode_cursor("u", &cursor)),
        }),
        PaginationMode::LocalOffset => {
            if items.len() > spec.max_local_items {
                return Err(GatewayError::ContractChanged(format!(
                    "local pagination list exceeds max_local_items ({})",
                    spec.max_local_items
                )));
            }
            let limit = usize::try_from(
                pagination
                    .limit
                    .unwrap_or(DEFAULT_PAGE_LIMIT)
                    .min(spec.max_limit),
            )
            .map_err(|_| GatewayError::Internal)?;
            let offset = match &pagination.cursor {
                None => 0,
                Some(raw) => decode_cursor(raw, "o")?
                    .parse::<usize>()
                    .map_err(|_| GatewayError::InvalidParameter("cursor is invalid"))?,
            };
            let start = offset.min(items.len());
            let end = start.saturating_add(limit).min(items.len());
            let next_cursor = (end < items.len()).then(|| encode_cursor("o", &end.to_string()));
            Ok(PageBody {
                items: items[start..end].to_vec(),
                next_cursor,
            })
        }
    }
}

pub(super) fn encode_cursor(mode: &str, value: &str) -> String {
    URL_SAFE_NO_PAD.encode(
        serde_json::json!({"v": 1, "m": mode, "c": value})
            .to_string()
            .as_bytes(),
    )
}

pub(super) fn decode_cursor(raw: &str, expected_mode: &str) -> Result<String, GatewayError> {
    let invalid = || GatewayError::InvalidParameter("cursor is invalid");
    let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| invalid())?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if value["v"] != 1 || value["m"] != expected_mode {
        return Err(invalid());
    }
    value["c"].as_str().map(str::to_string).ok_or_else(invalid)
}

/// Builds the envelope around already-encoded view bytes.
///
/// String fields go through `serde_json::to_string`; the data is valid JSON by
/// construction (it was serialised once on the way into the cache).
pub(super) fn envelope_raw(
    upstream: &str,
    endpoint: &str,
    fetched_at: i64,
    request_id: Option<&str>,
    data: &[u8],
) -> Result<Vec<u8>, GatewayError> {
    let upstream = serde_json::to_string(upstream).map_err(|_| GatewayError::Internal)?;
    let endpoint = serde_json::to_string(endpoint).map_err(|_| GatewayError::Internal)?;
    let request_id = match request_id {
        Some(id) => serde_json::to_string(id).map_err(|_| GatewayError::Internal)?,
        None => "null".to_string(),
    };
    let mut out = Vec::with_capacity(128 + data.len());
    out.extend_from_slice(
        format!(
            r#"{{"upstream":{upstream},"endpoint":{endpoint},"fetched_at":{fetched_at},"request_id":{request_id},"stability":"declared","data":"#
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.push(b'}');
    Ok(out)
}

#[cfg(test)]
mod pagination_tests {
    use super::*;
    use crate::gateway::{GatewayError, Pagination};

    #[test]
    fn local_cursor_is_versioned_and_bounded() {
        let spec = re0auth_api::connector::PaginationSpec {
            mode: re0auth_api::connector::PaginationMode::LocalOffset,
            cursor_param: "cursor".to_string(),
            limit_param: "limit".to_string(),
            next_cursor_path: None,
            total_path: None,
            max_limit: 100,
            max_local_items: 2,
        };
        let items = vec![
            serde_json::json!({"i": 0}),
            serde_json::json!({"i": 1}),
            serde_json::json!({"i": 2}),
        ];
        let error = page_body(&Pagination::default(), &spec, &items, None)
            .err()
            .expect("over local cap");
        assert!(matches!(error, GatewayError::ContractChanged(_)));
        let spec = re0auth_api::connector::PaginationSpec {
            max_local_items: 10,
            ..spec
        };
        let page = page_body(
            &Pagination {
                limit: Some(1),
                cursor: None,
            },
            &spec,
            &items,
            None,
        )
        .expect("page");
        let cursor = page.next_cursor.expect("next cursor");
        assert!(decode_cursor(&cursor, "o").is_ok());
        assert!(decode_cursor(&cursor, "u").is_err());
        assert!(decode_cursor("not-base64", "o").is_err());
    }

    #[test]
    fn upstream_cursor_passes_items_through_and_wraps_cursor() {
        let spec = re0auth_api::connector::PaginationSpec {
            mode: re0auth_api::connector::PaginationMode::UpstreamCursor,
            cursor_param: "page".to_string(),
            limit_param: "size".to_string(),
            next_cursor_path: Some(re0auth_api::view::JsonPath::parse("$.next").expect("path")),
            total_path: None,
            max_limit: 100,
            max_local_items: 10,
        };
        let items = vec![serde_json::json!({"i": 0}), serde_json::json!({"i": 1})];
        let page = page_body(
            &Pagination::default(),
            &spec,
            &items,
            Some("up-1".to_string()),
        )
        .expect("page");
        assert_eq!(page.items.len(), 2);
        let cursor = page.next_cursor.expect("cursor");
        assert_eq!(
            decode_cursor(&cursor, "u").expect("upstream cursor"),
            "up-1"
        );
    }

    #[test]
    fn p03_pagination_slices_without_cloning_the_whole_list() {
        let items: Vec<Value> = (0..50)
            .map(|index| serde_json::json!({ "index": index }))
            .collect();
        let spec = ResourceSpec::new("scores", "/scores").expect("spec");
        let page = page_body(
            &Pagination {
                limit: Some(10),
                cursor: None,
            },
            &pagination_spec(&spec),
            &items,
            None,
        )
        .expect("page");
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.items[0]["index"], 0);
        assert!(page.next_cursor.is_some());
    }
}
