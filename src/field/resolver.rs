use crate::error::{EngineError, Result};
use serde_json::Value;
use serde_json_path::JsonPath;

/// Resolve a single value from a document at the given JSONPath.
///
/// Returns `Ok(None)` when the field is absent — absence is never an error.
/// The caller is responsible for flagging absent fields in the trace.
///
/// Wildcards (`[*]`) are not permitted here — use `resolve_all` instead.
pub fn resolve<'a>(doc: &'a Value, path: &str) -> Result<Option<&'a Value>> {
    let json_path = parse_path(path)?;
    let mut nodes = json_path.query(doc).all();

    match nodes.len() {
        0 => Ok(None),
        1 => Ok(Some(nodes.remove(0))),
        _ => Err(EngineError::Internal(format!(
            "resolve() called with wildcard path '{}' — use resolve_all()",
            path
        ))),
    }
}

/// Resolve all values matched by a wildcard JSONPath.
///
/// Returns an empty vec when nothing matches. Used by array
/// aggregation predicates: any, all, count, sum, min, max, avg.
pub fn resolve_all<'a>(doc: &'a Value, path: &str) -> Result<Vec<&'a Value>> {
    let json_path = parse_path(path)?;
    Ok(json_path.query(doc).all())
}

fn parse_path(path: &str) -> Result<JsonPath> {
    // Paths in rules are written without the leading `$` (e.g. "login.result").
    // JSONPath requires it, so we prepend it if absent.
    let normalized = if path.starts_with("$.") || path == "$" {
        path.to_string()
    } else {
        format!("$.{}", path)
    };

    JsonPath::parse(&normalized).map_err(|e| EngineError::InvalidPathSegment {
        segment: path.to_string(),
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Value {
        json!({
            "login": {
                "result": "7106",
                "attempts": 3
            },
            "ip": {
                "address": "1.2.3.4",
                "threat": "malicious"
            },
            "logins": [
                { "result": "failure", "country": "CN" },
                { "result": "failure", "country": "RU" },
                { "result": "success", "country": "US" }
            ],
            "tags": ["tor_exit", "vpn"]
        })
    }

    #[test]
    fn resolves_nested_field() {
        let d = doc();
        let v = resolve(&d, "login.result").unwrap();
        assert_eq!(v, Some(&json!("7106")));
    }

    #[test]
    fn resolves_numeric_field() {
        let d = doc();
        let v = resolve(&d, "login.attempts").unwrap();
        assert_eq!(v, Some(&json!(3)));
    }

    #[test]
    fn returns_none_for_absent_field() {
        let d = doc();
        let v = resolve(&d, "user.risk_score").unwrap();
        assert_eq!(v, None);
    }

    #[test]
    fn resolve_all_expands_wildcard() {
        let d = doc();
        let values = resolve_all(&d, "logins[*].result").unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0], &json!("failure"));
        assert_eq!(values[2], &json!("success"));
    }

    #[test]
    fn resolve_all_returns_empty_for_absent_path() {
        let d = doc();
        let values = resolve_all(&d, "sessions[*].id").unwrap();
        assert!(values.is_empty());
    }

    #[test]
    fn resolves_array_element_by_index() {
        let d = doc();
        let v = resolve(&d, "logins[0].country").unwrap();
        assert_eq!(v, Some(&json!("CN")));
    }

    #[test]
    fn resolves_top_level_array() {
        let d = doc();
        let values = resolve_all(&d, "tags[*]").unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0], &json!("tor_exit"));
    }

    #[test]
    fn accepts_path_with_leading_dollar() {
        let d = doc();
        let v = resolve(&d, "$.login.result").unwrap();
        assert_eq!(v, Some(&json!("7106")));
    }
}
