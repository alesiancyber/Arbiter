use crate::condition::leaf::LeafPredicate;
use crate::condition::node::ConditionNode;

/// Context fields that are only valid inside determination conditions.
/// Signal conditions must not reference these — they do not exist in the
/// document at signal evaluation time.
const FORBIDDEN_IN_SIGNALS: &[&str] = &["_score", "_signals"];

/// Walk a [`ConditionNode`] tree and return the first forbidden field path
/// found, or `None` if the condition is clean.
///
/// Used to enforce that signal conditions do not reference `_score` or
/// `_signals`, which are synthetic fields injected only for determination
/// evaluation.
pub fn find_forbidden_field(node: &ConditionNode) -> Option<&str> {
    match node {
        ConditionNode::And { and } => and.iter().find_map(find_forbidden_field),
        ConditionNode::Or  { or  } => or.iter().find_map(find_forbidden_field),
        ConditionNode::Not { not } => find_forbidden_field(not),
        ConditionNode::Leaf(leaf) => find_forbidden_in_leaf(leaf),
    }
}

fn find_forbidden_in_leaf(leaf: &LeafPredicate) -> Option<&str> {
    // The field path to check is either `field` or `exists`.
    let path = leaf.field.as_deref().or(leaf.exists.as_deref())?;
    let root = root_segment(path);
    FORBIDDEN_IN_SIGNALS
        .iter()
        .find(|&&forbidden| root == forbidden)
        .copied()
}

/// Extract the root segment of a field path for prefix matching.
///
/// `"_score"` → `"_score"`
/// `"_signals[*]"` → `"_signals"`
/// `"login.result"` → `"login"`
fn root_segment(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: serde_json::Value) -> ConditionNode {
        serde_json::from_value(v).expect("deserialization failed")
    }

    // ── Clean conditions ─────────────────────────────────────────────────────

    #[test]
    fn clean_leaf_returns_none() {
        let node = parse(json!({ "field": "login.result", "eq": "failure" }));
        assert!(find_forbidden_field(&node).is_none());
    }

    #[test]
    fn clean_and_returns_none() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "field": "ip.threat",    "eq": "malicious" }
            ]
        }));
        assert!(find_forbidden_field(&node).is_none());
    }

    #[test]
    fn clean_nested_tree_returns_none() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "or": [
                    { "field": "ip.threat", "eq": "malicious" },
                    { "exists": "user.risk_score" }
                ]}
            ]
        }));
        assert!(find_forbidden_field(&node).is_none());
    }

    // ── Forbidden field detection ─────────────────────────────────────────────

    #[test]
    fn detects_score_at_leaf() {
        let node = parse(json!({ "field": "_score", "gte": 10.0 }));
        assert_eq!(find_forbidden_field(&node), Some("_score"));
    }

    #[test]
    fn detects_signals_bare() {
        let node = parse(json!({ "field": "_signals", "any": { "eq": "some_signal" } }));
        assert_eq!(find_forbidden_field(&node), Some("_signals"));
    }

    #[test]
    fn detects_signals_with_wildcard_path() {
        let node = parse(json!({ "field": "_signals[*]", "any": { "eq": "some_signal" } }));
        assert_eq!(find_forbidden_field(&node), Some("_signals"));
    }

    #[test]
    fn detects_forbidden_field_inside_and() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "field": "_score", "gte": 8.0 }
            ]
        }));
        assert_eq!(find_forbidden_field(&node), Some("_score"));
    }

    #[test]
    fn detects_forbidden_field_inside_or() {
        let node = parse(json!({
            "or": [
                { "field": "_signals[*]", "any": { "eq": "x" } },
                { "field": "login.result", "eq": "failure" }
            ]
        }));
        assert_eq!(find_forbidden_field(&node), Some("_signals"));
    }

    #[test]
    fn detects_forbidden_field_inside_not() {
        let node = parse(json!({ "not": { "field": "_score", "lt": 5.0 } }));
        assert_eq!(find_forbidden_field(&node), Some("_score"));
    }

    #[test]
    fn detects_forbidden_field_deep_in_nested_tree() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "or": [
                    { "field": "ip.threat", "eq": "malicious" },
                    { "not": { "field": "_score", "lt": 7.0 } }
                ]}
            ]
        }));
        assert_eq!(find_forbidden_field(&node), Some("_score"));
    }

    #[test]
    fn exists_predicate_with_forbidden_field_is_detected() {
        let node = parse(json!({ "exists": "_score" }));
        assert_eq!(find_forbidden_field(&node), Some("_score"));
    }

    // ── root_segment helper ───────────────────────────────────────────────────

    #[test]
    fn root_segment_bare_field() {
        assert_eq!(root_segment("_score"), "_score");
    }

    #[test]
    fn root_segment_dotted_path() {
        assert_eq!(root_segment("login.result"), "login");
    }

    #[test]
    fn root_segment_array_wildcard() {
        assert_eq!(root_segment("_signals[*]"), "_signals");
    }

    #[test]
    fn root_segment_array_index() {
        assert_eq!(root_segment("logins[0].country"), "logins");
    }
}
