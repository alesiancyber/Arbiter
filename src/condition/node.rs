use crate::condition::leaf::LeafPredicate;
use serde::Deserialize;

/// A condition node in the rule tree, deserializing directly from rule JSON.
///
/// Serde's `#[serde(untagged)]` dispatches on which key is present in the
/// JSON object. Variant order matters: logical nodes (And/Or/Not) must come
/// before Leaf so that `{ "and": [...] }` is never accidentally matched as a
/// leaf predicate.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ConditionNode {
    And  { and: Vec<ConditionNode> },
    Or   { or:  Vec<ConditionNode> },
    Not  { not: Box<ConditionNode> },
    Leaf(LeafPredicate),
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: serde_json::Value) -> ConditionNode {
        serde_json::from_value(v).expect("deserialization failed")
    }

    #[test]
    fn deserializes_and_node() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "field": "ip.threat", "eq": "malicious" }
            ]
        }));
        assert!(matches!(node, ConditionNode::And { .. }));
    }

    #[test]
    fn deserializes_or_node() {
        let node = parse(json!({
            "or": [
                { "field": "login.result", "eq": "failure" },
                { "field": "login.result", "eq": "locked" }
            ]
        }));
        assert!(matches!(node, ConditionNode::Or { .. }));
    }

    #[test]
    fn deserializes_not_node() {
        let node = parse(json!({ "not": { "field": "login.result", "eq": "success" } }));
        assert!(matches!(node, ConditionNode::Not { .. }));
    }

    #[test]
    fn deserializes_nested_and_or() {
        let node = parse(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "or": [
                    { "field": "ip.threat", "eq": "malicious" },
                    { "field": "user.status", "eq": "suspended" }
                ]}
            ]
        }));
        assert!(matches!(node, ConditionNode::And { .. }));
    }
}
