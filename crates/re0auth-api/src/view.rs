//! 声明式视图：把上游 JSON 映射成我们声明的字段（ADR-0049）。
//!
//! 解析器只支持够用的子集：`$` 根、`.key` 字段、`[n]` 数组下标。
//! 不支持通配符、过滤与函数——需要更复杂的形态时先评估成熟库，不要在这里长语法。

use serde_json::Value;

/// 路径解析失败。配置错误，启动时就该拒绝。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathError {
    message: &'static str,
}

impl PathError {
    #[must_use]
    pub fn message(&self) -> &'static str {
        self.message
    }
}

impl std::fmt::Display for PathError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Segment {
    Key(String),
    Index(usize),
}

/// 一条已校验的 JSON 路径。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonPath {
    segments: Vec<Segment>,
}

impl JsonPath {
    /// 解析 `$`、`$.a.b`、`$.a[0].b` 这类路径。
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        let Some(rest) = raw.strip_prefix('$') else {
            return Err(PathError {
                message: "path must start with $",
            });
        };
        let bytes = rest.as_bytes();
        let mut segments = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'.' => {
                    index += 1;
                    let start = index;
                    while index < bytes.len()
                        && (bytes[index].is_ascii_alphanumeric()
                            || bytes[index] == b'_'
                            || bytes[index] == b'-')
                    {
                        index += 1;
                    }
                    if start == index {
                        return Err(PathError {
                            message: "empty field name after '.'",
                        });
                    }
                    segments.push(Segment::Key(rest[start..index].to_string()));
                }
                b'[' => {
                    index += 1;
                    let start = index;
                    while index < bytes.len() && bytes[index].is_ascii_digit() {
                        index += 1;
                    }
                    if start == index || index >= bytes.len() || bytes[index] != b']' {
                        return Err(PathError {
                            message: "index must be digits inside [ ]",
                        });
                    }
                    let parsed = rest[start..index].parse::<usize>().map_err(|_| PathError {
                        message: "index is too large",
                    })?;
                    index += 1;
                    segments.push(Segment::Index(parsed));
                }
                _ => {
                    return Err(PathError {
                        message: "unexpected character in path",
                    });
                }
            }
        }
        Ok(Self { segments })
    }

    /// 取路径指向的值；任一段缺失都返回 `None`。
    #[must_use]
    pub fn get<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        let mut current = value;
        for segment in &self.segments {
            current = match segment {
                Segment::Key(key) => current.get(key)?,
                Segment::Index(index) => current.get(*index)?,
            };
        }
        Some(current)
    }
}

/// 一个输出字段：我们的字段名，以及相对元素/数据根的取值路径。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldMapping {
    pub name: String,
    pub path: JsonPath,
    pub kind: FieldType,
    /// Missing fields are skipped instead of failing the view.
    pub optional: bool,
    /// JSON null is accepted for this field.
    pub nullable: bool,
}

/// A declared field type. `Any` keeps old configurations compatible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FieldType {
    Any,
    String,
    Integer,
    Number,
    Boolean,
    Object,
    Array,
    ArrayOf(Box<FieldType>),
}

impl FieldType {
    /// Parses the compact suffix used in `view.fields` values.
    ///
    /// Parses `string`, `integer?`, `number|null` and similar suffixes.
    #[must_use]
    pub fn parse_spec(raw: &str) -> Option<(Self, bool, bool)> {
        let mut kind = raw.trim();
        let nullable = kind.ends_with("|null");
        if nullable {
            kind = kind.trim_end_matches("|null");
        }
        let optional = kind.ends_with('?');
        if optional {
            kind = kind.trim_end_matches('?');
        }
        Self::parse(kind).map(|parsed| (parsed, optional, nullable))
    }

    /// Supported base types; see [`Self::parse_spec`] for annotations.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().to_ascii_lowercase();
        if let Some(inner) = raw
            .strip_prefix("array<")
            .and_then(|rest| rest.strip_suffix('>'))
        {
            return Self::parse(inner).map(|kind| Self::ArrayOf(Box::new(kind)));
        }
        match raw.as_str() {
            "any" => Some(Self::Any),
            "string" => Some(Self::String),
            "integer" | "int" => Some(Self::Integer),
            "number" => Some(Self::Number),
            "boolean" | "bool" => Some(Self::Boolean),
            "object" => Some(Self::Object),
            "array" => Some(Self::Array),
            _ => None,
        }
    }

    fn accepts(&self, value: &Value) -> bool {
        match self {
            Self::Any => true,
            Self::String => value.is_string(),
            Self::Integer => value.as_i64().is_some() || value.as_u64().is_some(),
            Self::Number => value.is_number(),
            Self::Boolean => value.is_boolean(),
            Self::Object => value.is_object(),
            Self::Array => value.is_array(),
            Self::ArrayOf(inner) => value
                .as_array()
                .is_some_and(|items| items.iter().all(|item| inner.accepts(item))),
        }
    }
}

/// 资源声明的视图。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ViewSpec {
    /// 非列表资源的数据根；默认 `$`。
    pub data_path: JsonPath,
    /// 列表资源的数组位置；与 `data_path` 互斥。
    pub items_path: Option<JsonPath>,
    /// 输出字段映射；为空时原样透出。
    pub fields: Vec<FieldMapping>,
}

/// 视图求值的输出。
#[derive(Clone, Debug, PartialEq)]
pub enum ViewOutput {
    Single(Value),
    Items(Vec<Value>),
}

/// 上游响应不满足声明。由网关翻译成 `upstream_contract_changed`。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ViewError {
    /// 声明的路径在上游响应里不存在。
    MissingPath,
    /// 期望对象，实际不是。
    NotAnObject,
    /// 期望数组，实际不是。
    NotAnArray,
    /// 某个字段路径取不到值。
    MissingField(String),
    /// 字段值不符合声明的类型。
    TypeMismatch {
        field: String,
        expected: FieldType,
        actual: &'static str,
    },
}

impl std::fmt::Display for FieldType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::String => f.write_str("string"),
            Self::Integer => f.write_str("integer"),
            Self::Number => f.write_str("number"),
            Self::Boolean => f.write_str("boolean"),
            Self::Object => f.write_str("object"),
            Self::Array => f.write_str("array"),
            Self::ArrayOf(inner) => write!(f, "array<{inner}>"),
        }
    }
}

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingPath => f.write_str("path not found"),
            Self::NotAnObject => f.write_str("expected an object"),
            Self::NotAnArray => f.write_str("expected an array"),
            Self::MissingField(name) => write!(f, "missing field {name}"),
            Self::TypeMismatch {
                field,
                expected,
                actual,
            } => write!(f, "field={field} expected={expected} actual={actual}"),
        }
    }
}

impl ViewSpec {
    /// 按声明求值。任一路径缺失都失败——不能拿 null 冒充成功。
    pub fn apply(&self, body: &Value) -> Result<ViewOutput, ViewError> {
        match &self.items_path {
            Some(path) => {
                let array = path
                    .get(body)
                    .ok_or(ViewError::MissingPath)?
                    .as_array()
                    .ok_or(ViewError::NotAnArray)?;
                let mut items = Vec::with_capacity(array.len());
                for item in array {
                    items.push(self.map(item)?);
                }
                Ok(ViewOutput::Items(items))
            }
            None => {
                let base = self.data_path.get(body).ok_or(ViewError::MissingPath)?;
                Ok(ViewOutput::Single(self.map(base)?))
            }
        }
    }

    fn map(&self, item: &Value) -> Result<Value, ViewError> {
        if self.fields.is_empty() {
            return Ok(item.clone());
        }
        item.as_object().ok_or(ViewError::NotAnObject)?;
        let mut mapped = serde_json::Map::with_capacity(self.fields.len());
        for field in &self.fields {
            let Some(value) = field.path.get(item) else {
                if field.optional {
                    continue;
                }
                return Err(ViewError::MissingField(field.name.clone()));
            };
            if value.is_null() && field.nullable {
                mapped.insert(field.name.clone(), Value::Null);
                continue;
            }
            if !field.kind.accepts(value) {
                return Err(ViewError::TypeMismatch {
                    field: field.name.clone(),
                    expected: field.kind.clone(),
                    actual: json_type_name(value),
                });
            }
            mapped.insert(field.name.clone(), value.clone());
        }
        Ok(Value::Object(mapped))
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn collect_golden_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("golden directory") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                collect_golden_files(&path, out);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                out.push(path);
            }
        }
    }

    fn root() -> JsonPath {
        JsonPath::parse("$").expect("root path")
    }

    #[test]
    fn paths_parse_the_documented_subset() {
        for raw in ["$", "$.a", "$.a.b", "$.a[0].b", "$.a-b_c"] {
            assert!(JsonPath::parse(raw).is_ok(), "{raw} must parse");
        }
        for raw in ["", "a", "$.", "$..a", "$[a]", "$[-1]", "$.a."] {
            assert!(JsonPath::parse(raw).is_err(), "{raw} must be rejected");
        }
    }

    #[test]
    fn get_walks_objects_and_arrays() {
        let value = json!({"a": {"b": [{"c": 1}]}});
        let path = JsonPath::parse("$.a.b[0].c").expect("path");
        assert_eq!(path.get(&value), Some(&json!(1)));
        assert_eq!(JsonPath::parse("$.a.x").expect("path").get(&value), None);
        assert_eq!(root().get(&value), Some(&value));
    }

    #[test]
    fn a_single_view_maps_declared_fields() {
        let spec = ViewSpec {
            data_path: JsonPath::parse("$.data").expect("path"),
            items_path: None,
            fields: vec![
                FieldMapping {
                    name: "player_id".to_string(),
                    path: JsonPath::parse("$.user.id").expect("path"),
                    kind: FieldType::Any,
                    optional: false,
                    nullable: false,
                },
                FieldMapping {
                    name: "score".to_string(),
                    path: JsonPath::parse("$.score").expect("path"),
                    kind: FieldType::Any,
                    optional: false,
                    nullable: false,
                },
            ],
        };
        let body = json!({"data": {"user": {"id": "42"}, "score": 7, "extra": true}});
        let output = spec.apply(&body).expect("view applies");
        assert_eq!(
            output,
            ViewOutput::Single(json!({"player_id": "42", "score": 7}))
        );
    }

    #[test]
    fn declared_types_reject_mismatched_values() {
        let spec = ViewSpec {
            data_path: root(),
            items_path: None,
            fields: vec![FieldMapping {
                name: "score".to_string(),
                path: JsonPath::parse("$.score").expect("path"),
                kind: FieldType::Integer,
                optional: false,
                nullable: false,
            }],
        };
        assert_eq!(
            spec.apply(&json!({"score": "100"})),
            Err(ViewError::TypeMismatch {
                field: "score".to_string(),
                expected: FieldType::Integer,
                actual: "string",
            })
        );
        assert!(spec.apply(&json!({"score": 100})).is_ok());
    }

    #[test]
    fn optional_fields_are_omitted_and_nullable_fields_keep_null() {
        let spec = ViewSpec {
            data_path: root(),
            items_path: None,
            fields: vec![
                FieldMapping {
                    name: "optional".to_string(),
                    path: JsonPath::parse("$.missing").expect("path"),
                    kind: FieldType::String,
                    optional: true,
                    nullable: false,
                },
                FieldMapping {
                    name: "nullable".to_string(),
                    path: JsonPath::parse("$.nil").expect("path"),
                    kind: FieldType::String,
                    optional: false,
                    nullable: true,
                },
            ],
        };
        assert_eq!(
            spec.apply(&json!({"nil": null})),
            Ok(ViewOutput::Single(json!({"nullable": null})))
        );
    }

    #[test]
    fn typed_arrays_validate_every_element() {
        let spec = ViewSpec {
            data_path: root(),
            items_path: None,
            fields: vec![FieldMapping {
                name: "scores".to_string(),
                path: JsonPath::parse("$.scores").expect("path"),
                kind: FieldType::ArrayOf(Box::new(FieldType::Integer)),
                optional: false,
                nullable: false,
            }],
        };
        assert!(spec.apply(&json!({"scores": [1, 2]})).is_ok());
        assert!(spec.apply(&json!({"scores": []})).is_ok());
        assert_eq!(
            spec.apply(&json!({"scores": [1, "2"]})),
            Err(ViewError::TypeMismatch {
                field: "scores".to_string(),
                expected: FieldType::ArrayOf(Box::new(FieldType::Integer)),
                actual: "array",
            })
        );
    }

    #[test]
    fn golden_views_match_all_four_connectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden");
        let mut files = Vec::new();
        collect_golden_files(&dir, &mut files);
        assert!(files.len() >= 4, "four connector goldens are required");
        for path in files {
            let raw = std::fs::read_to_string(&path).expect("read golden");
            let doc: Value = serde_json::from_str(&raw).expect("golden is JSON");
            let fields = doc["fields"]
                .as_object()
                .expect("fields object")
                .iter()
                .map(|(name, raw)| {
                    let raw = raw.as_str().expect("field path string");
                    let (path, kind, optional, nullable) = match raw.split_once('|') {
                        Some((path, kind)) => {
                            let (kind, optional, nullable) =
                                FieldType::parse_spec(kind).expect("known field type");
                            (path, kind, optional, nullable)
                        }
                        None => (raw, FieldType::Any, false, false),
                    };
                    FieldMapping {
                        name: name.clone(),
                        path: JsonPath::parse(path).expect("valid field path"),
                        kind,
                        optional,
                        nullable,
                    }
                })
                .collect();
            let spec = if let Some(items_path) = doc.get("items_path").and_then(Value::as_str) {
                ViewSpec {
                    data_path: root(),
                    items_path: Some(JsonPath::parse(items_path).expect("valid items path")),
                    fields,
                }
            } else {
                ViewSpec {
                    data_path: JsonPath::parse(
                        doc["data_path"].as_str().expect("data_path string"),
                    )
                    .expect("valid data path"),
                    items_path: None,
                    fields,
                }
            };
            let output = spec
                .apply(&doc["upstream_body"])
                .expect("golden body applies");
            let actual = match output {
                ViewOutput::Single(value) => value,
                ViewOutput::Items(items) => Value::Array(items),
            };
            assert_eq!(
                actual,
                doc["expected_view"],
                "{} output drifted",
                path.display()
            );
            assert!(
                doc["expected_error"].is_null(),
                "{} has an error expectation",
                path.display()
            );
        }
    }

    #[test]
    fn a_view_fails_instead_of_mapping_null() {
        let spec = ViewSpec {
            data_path: JsonPath::parse("$.data").expect("path"),
            items_path: None,
            fields: vec![FieldMapping {
                name: "missing".to_string(),
                path: JsonPath::parse("$.nope").expect("path"),
                kind: FieldType::Any,
                optional: false,
                nullable: false,
            }],
        };
        let body = json!({"data": {"user": {"id": "42"}}});
        assert_eq!(
            spec.apply(&body),
            Err(ViewError::MissingField("missing".to_string()))
        );

        let empty = ViewSpec {
            data_path: JsonPath::parse("$.absent").expect("path"),
            items_path: None,
            fields: Vec::new(),
        };
        assert_eq!(empty.apply(&body), Err(ViewError::MissingPath));
    }

    #[test]
    fn a_list_view_maps_each_item_and_rejects_non_arrays() {
        let spec = ViewSpec {
            data_path: root(),
            items_path: Some(JsonPath::parse("$.data.items").expect("path")),
            fields: vec![FieldMapping {
                name: "id".to_string(),
                path: JsonPath::parse("$.id").expect("path"),
                kind: FieldType::Any,
                optional: false,
                nullable: false,
            }],
        };
        let body = json!({"data": {"items": [{"id": "a", "x": 1}, {"id": "b"}]}});
        assert_eq!(
            spec.apply(&body),
            Ok(ViewOutput::Items(vec![
                json!({"id": "a"}),
                json!({"id": "b"})
            ]))
        );

        let object = json!({"data": {"items": {}}});
        assert_eq!(spec.apply(&object), Err(ViewError::NotAnArray));
    }

    #[test]
    fn an_empty_mapping_passes_the_subtree_through() {
        let spec = ViewSpec {
            data_path: JsonPath::parse("$.data").expect("path"),
            items_path: None,
            fields: Vec::new(),
        };
        let body = json!({"data": {"a": 1}});
        assert_eq!(spec.apply(&body), Ok(ViewOutput::Single(json!({"a": 1}))));
    }
}
