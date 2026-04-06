use crate::field::resolver::resolve;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;

/// The right-hand side of a predicate operator — either a JSON literal baked
/// into the rule, or a reference to another field in the document resolved at
/// eval time.
///
/// # JSON representation
///
/// Literals are any JSON value — unchanged from before:
/// ```json
/// { "field": "LogonType",   "eq":       3           }
/// { "field": "ip.address",  "contains": "192.168"   }
/// { "field": "result",      "eq":       "failure"   }
/// ```
///
/// Field references use a `{ "ref": "<path>" }` object:
/// ```json
/// { "field": "ip.address",   "eq":       { "ref": "src.ip.address" } }
/// { "field": "SourceCountry","neq":      { "ref": "baseline.country" } }
/// { "field": "ip.address",   "contains": { "ref": "network.prefix" } }
/// ```
///
/// The `{ "ref": "..." }` form is unambiguous — an object with any other
/// shape (extra keys, non-string value) is treated as a literal.
///
/// # Removal
///
/// This type is a self-contained, optional feature. To remove field-reference
/// support from the engine, delete this file and revert:
/// - `condition/leaf.rs`   — `eq`, `neq`, `gt`, `gte`, `lt`, `lte`,
///                           `contains`, `starts_with`, `ends_with`
///                           back to `Option<Value>` / `Option<String>`
/// - `predicate/types.rs`  — `Predicate::Comparison`, `Contains`,
///                           `StartsWith`, `EndsWith` back to `Value` / `String`
/// - `predicate/eval.rs`   — `eval_comparison`, `eval_contains`,
///                           `eval_starts_with`, `eval_ends_with`
///                           back to direct value parameters
#[derive(Debug, Clone)]
pub enum ValueSource {
    /// A JSON literal baked into the rule.
    Literal(Value),
    /// A field path resolved against the document at eval time.
    Field(String),
}

impl ValueSource {
    /// Resolve to a [`Value`].
    ///
    /// - `Literal` — returns a clone of the stored value.
    /// - `Field`   — looks up the path in `doc`. Returns `None` if absent.
    pub fn resolve(&self, doc: &Value) -> crate::error::Result<Option<Value>> {
        match self {
            ValueSource::Literal(v) => Ok(Some(v.clone())),
            ValueSource::Field(path) => Ok(resolve(doc, path)?.cloned()),
        }
    }

    /// Resolve and extract as a `String`.
    ///
    /// Returns `None` if the source is absent or not a JSON string.
    /// Used by string predicates: `contains`, `starts_with`, `ends_with`.
    pub fn resolve_str(&self, doc: &Value) -> crate::error::Result<Option<String>> {
        match self {
            ValueSource::Literal(Value::String(s)) => Ok(Some(s.clone())),
            ValueSource::Literal(_)                => Ok(None),
            ValueSource::Field(path) => {
                Ok(resolve(doc, path)?.and_then(|v| v.as_str()).map(String::from))
            }
        }
    }

    /// Return a JSON `Value` representation suitable for use in traces.
    ///
    /// Literals return their value directly. Field references return
    /// `{ "ref": "<path>" }` — the same form used in rules.
    pub fn to_trace_value(&self) -> Value {
        match self {
            ValueSource::Literal(v) => v.clone(),
            ValueSource::Field(path) => json!({ "ref": path }),
        }
    }
}

/// Display: literals use their JSON representation, field refs use `@path`.
///
/// Used in `format_expr` to produce human-readable trace expressions:
/// - `ip.address eq "10.0.0.1"`
/// - `ip.address eq @src.ip.address`
impl fmt::Display for ValueSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueSource::Literal(v) => write!(f, "{v}"),
            ValueSource::Field(path) => write!(f, "@{path}"),
        }
    }
}

/// `{ "ref": "path" }` → `Field`. Everything else → `Literal`.
impl<'de> Deserialize<'de> for ValueSource {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        if let Value::Object(ref map) = v {
            if map.len() == 1 {
                if let Some(Value::String(path)) = map.get("ref") {
                    return Ok(ValueSource::Field(path.clone()));
                }
            }
        }
        Ok(ValueSource::Literal(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::node::ConditionNode;
    use crate::condition::evaluator::eval_condition;
    use serde_json::json;

    // ── Deserialization ───────────────────────────────────────────────────────

    #[test]
    fn literal_number_deserializes() {
        let v: ValueSource = serde_json::from_value(json!(3)).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Number(_))));
    }

    #[test]
    fn literal_string_deserializes() {
        let v: ValueSource = serde_json::from_value(json!("failure")).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::String(_))));
    }

    #[test]
    fn literal_bool_deserializes() {
        let v: ValueSource = serde_json::from_value(json!(true)).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Bool(true))));
    }

    #[test]
    fn literal_null_deserializes() {
        let v: ValueSource = serde_json::from_value(json!(null)).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Null)));
    }

    #[test]
    fn field_ref_deserializes() {
        let v: ValueSource = serde_json::from_value(json!({ "ref": "src.ip.address" })).unwrap();
        match v {
            ValueSource::Field(path) => assert_eq!(path, "src.ip.address"),
            _ => panic!("expected Field variant"),
        }
    }

    #[test]
    fn object_without_ref_key_is_literal() {
        let v: ValueSource = serde_json::from_value(json!({ "other": "value" })).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Object(_))));
    }

    #[test]
    fn object_with_extra_keys_is_literal() {
        // Only a single-key { "ref": "..." } object is a field reference.
        let v: ValueSource =
            serde_json::from_value(json!({ "ref": "path", "extra": 1 })).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Object(_))));
    }

    #[test]
    fn ref_with_non_string_value_is_literal() {
        let v: ValueSource = serde_json::from_value(json!({ "ref": 42 })).unwrap();
        assert!(matches!(v, ValueSource::Literal(Value::Object(_))));
    }

    // ── resolve ───────────────────────────────────────────────────────────────

    #[test]
    fn literal_resolves_to_its_value() {
        let src = ValueSource::Literal(json!(42));
        assert_eq!(src.resolve(&json!({})).unwrap(), Some(json!(42)));
    }

    #[test]
    fn field_resolves_from_document() {
        let src = ValueSource::Field("src.ip".into());
        let doc = json!({ "src": { "ip": "10.0.0.1" } });
        assert_eq!(src.resolve(&doc).unwrap(), Some(json!("10.0.0.1")));
    }

    #[test]
    fn field_resolves_to_none_when_absent() {
        let src = ValueSource::Field("nonexistent".into());
        assert!(src.resolve(&json!({ "x": 1 })).unwrap().is_none());
    }

    // ── resolve_str ───────────────────────────────────────────────────────────

    #[test]
    fn literal_string_resolves_as_str() {
        let src = ValueSource::Literal(json!("192.168"));
        assert_eq!(src.resolve_str(&json!({})).unwrap(), Some("192.168".into()));
    }

    #[test]
    fn literal_non_string_resolves_str_to_none() {
        let src = ValueSource::Literal(json!(42));
        assert!(src.resolve_str(&json!({})).unwrap().is_none());
    }

    #[test]
    fn field_string_resolves_as_str() {
        let src = ValueSource::Field("network.prefix".into());
        let doc = json!({ "network": { "prefix": "192.168" } });
        assert_eq!(src.resolve_str(&doc).unwrap(), Some("192.168".into()));
    }

    #[test]
    fn field_non_string_resolves_str_to_none() {
        let src = ValueSource::Field("count".into());
        let doc = json!({ "count": 5 });
        assert!(src.resolve_str(&doc).unwrap().is_none());
    }

    // ── to_trace_value ────────────────────────────────────────────────────────

    #[test]
    fn literal_trace_value_is_the_value() {
        let src = ValueSource::Literal(json!("failure"));
        assert_eq!(src.to_trace_value(), json!("failure"));
    }

    #[test]
    fn field_trace_value_is_ref_object() {
        let src = ValueSource::Field("src.ip".into());
        assert_eq!(src.to_trace_value(), json!({ "ref": "src.ip" }));
    }

    // ── Display ───────────────────────────────────────────────────────────────

    #[test]
    fn display_literal_string() {
        let src = ValueSource::Literal(json!("failure"));
        assert_eq!(src.to_string(), "\"failure\"");
    }

    #[test]
    fn display_literal_number() {
        let src = ValueSource::Literal(json!(42));
        assert_eq!(src.to_string(), "42");
    }

    #[test]
    fn display_field_ref_uses_at_prefix() {
        let src = ValueSource::Field("src.ip.address".into());
        assert_eq!(src.to_string(), "@src.ip.address");
    }

    // ── End-to-end: field-to-field comparison via ConditionNode ──────────────

    #[test]
    fn field_eq_field_passes_when_values_match() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "login.ip",
            "eq": { "ref": "expected.ip" }
        })).unwrap();
        let doc = json!({ "login": { "ip": "10.0.0.1" }, "expected": { "ip": "10.0.0.1" } });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(matched);
    }

    #[test]
    fn field_eq_field_fails_when_values_differ() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "login.ip",
            "eq": { "ref": "expected.ip" }
        })).unwrap();
        let doc = json!({ "login": { "ip": "10.0.0.1" }, "expected": { "ip": "10.0.0.2" } });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(!matched);
    }

    #[test]
    fn field_neq_field_passes_when_values_differ() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "TargetUser",
            "neq": { "ref": "SubjectUser" }
        })).unwrap();
        let doc = json!({ "TargetUser": "alice", "SubjectUser": "bob" });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(matched);
    }

    #[test]
    fn field_neq_field_fails_when_values_match() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "TargetUser",
            "neq": { "ref": "SubjectUser" }
        })).unwrap();
        let doc = json!({ "TargetUser": "alice", "SubjectUser": "alice" });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(!matched);
    }

    #[test]
    fn field_contains_field_passes_when_ref_is_substring() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "ip.address",
            "contains": { "ref": "network.prefix" }
        })).unwrap();
        let doc = json!({ "ip": { "address": "192.168.1.100" }, "network": { "prefix": "192.168" } });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(matched);
    }

    #[test]
    fn field_contains_field_fails_when_ref_is_not_substring() {
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "ip.address",
            "contains": { "ref": "network.prefix" }
        })).unwrap();
        let doc = json!({ "ip": { "address": "10.0.0.1" }, "network": { "prefix": "192.168" } });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(!matched);
    }

    #[test]
    fn condition_fails_when_ref_field_is_absent() {
        // When the ref field doesn't exist in the doc, the condition must not match.
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "login.ip",
            "eq": { "ref": "nonexistent.field" }
        })).unwrap();
        let doc = json!({ "login": { "ip": "10.0.0.1" } });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(!matched);
    }

    #[test]
    fn literal_comparison_still_works_after_change() {
        // Regression: existing literal rules must be completely unaffected.
        let node: ConditionNode = serde_json::from_value(json!({
            "field": "EventID",
            "eq": 4625
        })).unwrap();
        let doc = json!({ "EventID": 4625 });
        let (matched, _) = eval_condition(&node, &doc).unwrap();
        assert!(matched);
    }
}
