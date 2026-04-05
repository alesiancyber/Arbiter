use crate::error::{EngineError, Result};
use crate::predicate::types::{parse_go_duration, ComparisonOp, ElementTest, Predicate};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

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

/// A flat struct that captures every possible leaf predicate field.
/// All operator fields are `Option<T>` because any given leaf uses exactly one.
///
/// ## Known Rust keyword conflicts
/// - `in`    → `r#in`    with `#[serde(rename = "in")]`
///
/// ## `CountOp` design note
/// The `count` predicate separates filter from threshold via a `where` key:
///   `{ "count": { "where": { "eq": "failure" }, "gt": 5 } }`
/// This resolves the dual-role ambiguity where both `eq` and `gt` would
/// otherwise appear at the same level serving different purposes.
#[derive(Debug, Clone, Deserialize)]
pub struct LeafPredicate {
    // Field path (required for all predicates except `exists`)
    pub field: Option<String>,

    // Existence predicate: path is the value, not a separate operator
    pub exists: Option<String>,

    // Scalar comparison operators
    pub eq:  Option<Value>,
    pub neq: Option<Value>,
    pub gt:  Option<Value>,
    pub gte: Option<Value>,
    pub lt:  Option<Value>,
    pub lte: Option<Value>,

    // String predicates
    pub contains:    Option<String>,
    pub starts_with: Option<String>,
    pub ends_with:   Option<String>,
    pub matches:     Option<String>,

    // Value in literal list — `in` is a Rust keyword
    #[serde(rename = "in")]
    pub r#in: Option<Vec<Value>>,

    // Network (SIGMA)
    pub cidr: Option<String>,

    // Temporal (Go duration string: "5m", "24h", "1h30m")
    pub within: Option<String>,

    // Size — string length or array length
    pub size: Option<OpSpec>,

    // Array aggregations — any/all support string predicates via AggElementSpec
    pub any:            Option<AggElementSpec>,
    pub all:            Option<AggElementSpec>,
    pub count:          Option<CountOp>,
    pub count_distinct: Option<OpSpec>,
    pub sum:            Option<OpSpec>,
    pub min:            Option<OpSpec>,
    pub max:            Option<OpSpec>,
    pub avg:            Option<OpSpec>,
}

/// A comparison operator and value, used in nested predicate specs.
/// The first non-None field determines the operator and value.
///
/// Used by: `size`, `any`, `all`, `count_distinct`, `sum`, `min`, `max`, `avg`.
#[derive(Debug, Clone, Deserialize)]
pub struct OpSpec {
    pub eq:  Option<Value>,
    pub neq: Option<Value>,
    pub gt:  Option<Value>,
    pub gte: Option<Value>,
    pub lt:  Option<Value>,
    pub lte: Option<Value>,
}

impl OpSpec {
    /// Return the first operator/value pair defined in this spec.
    pub fn to_comparison(&self) -> Option<(ComparisonOp, Value)> {
        if let Some(v) = &self.eq  { return Some((ComparisonOp::Eq,  v.clone())); }
        if let Some(v) = &self.neq { return Some((ComparisonOp::Neq, v.clone())); }
        if let Some(v) = &self.gt  { return Some((ComparisonOp::Gt,  v.clone())); }
        if let Some(v) = &self.gte { return Some((ComparisonOp::Gte, v.clone())); }
        if let Some(v) = &self.lt  { return Some((ComparisonOp::Lt,  v.clone())); }
        if let Some(v) = &self.lte { return Some((ComparisonOp::Lte, v.clone())); }
        None
    }

    /// Extract as `(op, i64)` for use as an integer threshold.
    pub fn to_i64_threshold(&self) -> Option<(ComparisonOp, i64)> {
        let (op, val) = self.to_comparison()?;
        val.as_i64().map(|n| (op, n))
    }

    /// Extract as `(op, f64)` for use as a numeric threshold.
    pub fn to_f64_threshold(&self) -> Option<(ComparisonOp, f64)> {
        let (op, val) = self.to_comparison()?;
        val.as_f64().map(|n| (op, n))
    }
}

/// Element test spec for `any` and `all` array aggregations.
///
/// Supports all single-value predicate kinds: comparison operators and string
/// predicates. The first non-None field wins (string predicates take priority
/// over comparison ops to match the same ordering used in `LeafPredicate`).
///
/// Used only by `any` and `all` — numeric aggregations (`sum`, `min`, etc.)
/// use `OpSpec` which only holds comparison operators.
#[derive(Debug, Clone, Deserialize)]
pub struct AggElementSpec {
    // Comparison operators
    pub eq:  Option<Value>,
    pub neq: Option<Value>,
    pub gt:  Option<Value>,
    pub gte: Option<Value>,
    pub lt:  Option<Value>,
    pub lte: Option<Value>,
    // String predicates
    pub contains:    Option<String>,
    pub starts_with: Option<String>,
    pub ends_with:   Option<String>,
    pub matches:     Option<String>,
}

impl AggElementSpec {
    pub fn to_element_test(&self) -> Result<ElementTest> {
        // String predicates first — matches LeafPredicate operator precedence.
        if let Some(sub) = &self.contains {
            return Ok(ElementTest::Contains(sub.clone()));
        }
        if let Some(pfx) = &self.starts_with {
            return Ok(ElementTest::StartsWith(pfx.clone()));
        }
        if let Some(sfx) = &self.ends_with {
            return Ok(ElementTest::EndsWith(sfx.clone()));
        }
        if let Some(pat) = &self.matches {
            let compiled = Regex::new(pat).map_err(|e| EngineError::InvalidRegex {
                pattern: pat.clone(),
                reason: e.to_string(),
            })?;
            return Ok(ElementTest::Regex(compiled));
        }
        // Comparison operators
        if let Some(v) = &self.eq  { return Ok(ElementTest::Comparison { op: ComparisonOp::Eq,  value: v.clone() }); }
        if let Some(v) = &self.neq { return Ok(ElementTest::Comparison { op: ComparisonOp::Neq, value: v.clone() }); }
        if let Some(v) = &self.gt  { return Ok(ElementTest::Comparison { op: ComparisonOp::Gt,  value: v.clone() }); }
        if let Some(v) = &self.gte { return Ok(ElementTest::Comparison { op: ComparisonOp::Gte, value: v.clone() }); }
        if let Some(v) = &self.lt  { return Ok(ElementTest::Comparison { op: ComparisonOp::Lt,  value: v.clone() }); }
        if let Some(v) = &self.lte { return Ok(ElementTest::Comparison { op: ComparisonOp::Lte, value: v.clone() }); }

        Err(EngineError::Internal(
            "any/all element spec has no recognized operator".into(),
        ))
    }
}

/// Count predicate spec: optional `where` filter, plus a threshold comparison.
///
/// JSON form:
///   `{ "where": { "eq": "failure" }, "gt": 5 }`
///
/// - `where` is the filter applied to each element before counting
/// - the threshold comparison (`gt`, `lt`, etc.) is tested against the count
///
/// `where` is a Rust keyword → stored as `r#where` with `#[serde(rename)]`.
/// The threshold fields are flattened from the same JSON object via
/// `#[serde(flatten)]` so they sit at the top level alongside `where`.
#[derive(Debug, Clone, Deserialize)]
pub struct CountOp {
    #[serde(rename = "where")]
    pub r#where: Option<OpSpec>,

    #[serde(flatten)]
    pub threshold: OpSpec,
}

impl LeafPredicate {
    /// Convert this raw deserialized leaf into a typed [`Predicate`].
    ///
    /// Operator precedence (first match wins):
    /// `exists` → string predicates → `in` → `cidr` → `within` → `size` →
    /// array aggregations → scalar comparison (`eq`/`neq`/`gt`/`gte`/`lt`/`lte`)
    pub fn to_predicate(&self) -> Result<Predicate> {
        // Existence: { "exists": "path.to.field" }
        if let Some(path) = &self.exists {
            return Ok(Predicate::Exists { path: path.clone() });
        }

        let path = self.field.clone().ok_or_else(|| {
            EngineError::Internal("leaf predicate has neither 'field' nor 'exists'".into())
        })?;

        // String predicates
        if let Some(sub) = &self.contains {
            return Ok(Predicate::Contains { path, substring: sub.clone() });
        }
        if let Some(pfx) = &self.starts_with {
            return Ok(Predicate::StartsWith { path, prefix: pfx.clone() });
        }
        if let Some(sfx) = &self.ends_with {
            return Ok(Predicate::EndsWith { path, suffix: sfx.clone() });
        }
        if let Some(pat) = &self.matches {
            let compiled = Regex::new(pat).map_err(|e| EngineError::InvalidRegex {
                pattern: pat.clone(),
                reason: e.to_string(),
            })?;
            return Ok(Predicate::Regex { path, compiled });
        }

        // Value in literal list
        if let Some(values) = &self.r#in {
            return Ok(Predicate::In { path, values: values.clone() });
        }

        // Network
        if let Some(cidr) = &self.cidr {
            return Ok(Predicate::Cidr { path, cidr: cidr.clone() });
        }

        // Temporal
        if let Some(window_str) = &self.within {
            let window = parse_go_duration(window_str)?;
            return Ok(Predicate::Within { path, window });
        }

        // Size
        if let Some(spec) = &self.size {
            let (op, threshold) = spec.to_i64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("size on '{path}': missing integer threshold"))
            })?;
            return Ok(Predicate::Size { path, op, threshold });
        }

        // Array aggregations
        if let Some(spec) = &self.any {
            let test = spec.to_element_test()?;
            return Ok(Predicate::Any { path, test });
        }
        if let Some(spec) = &self.all {
            let test = spec.to_element_test()?;
            return Ok(Predicate::All { path, test });
        }
        if let Some(count_op) = &self.count {
            let filter = count_op.r#where.as_ref().and_then(|w| w.to_comparison());
            let (op, threshold) = count_op.threshold.to_i64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("count on '{path}': missing integer threshold"))
            })?;
            return Ok(Predicate::Count { path, filter, op, threshold });
        }
        if let Some(spec) = &self.count_distinct {
            let (op, threshold) = spec.to_i64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("count_distinct on '{path}': missing integer threshold"))
            })?;
            return Ok(Predicate::CountDistinct { path, op, threshold });
        }
        if let Some(spec) = &self.sum {
            let (op, threshold) = spec.to_f64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("sum on '{path}': missing numeric threshold"))
            })?;
            return Ok(Predicate::Sum { path, op, threshold });
        }
        if let Some(spec) = &self.min {
            let (op, threshold) = spec.to_f64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("min on '{path}': missing numeric threshold"))
            })?;
            return Ok(Predicate::Min { path, op, threshold });
        }
        if let Some(spec) = &self.max {
            let (op, threshold) = spec.to_f64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("max on '{path}': missing numeric threshold"))
            })?;
            return Ok(Predicate::Max { path, op, threshold });
        }
        if let Some(spec) = &self.avg {
            let (op, threshold) = spec.to_f64_threshold().ok_or_else(|| {
                EngineError::Internal(format!("avg on '{path}': missing numeric threshold"))
            })?;
            return Ok(Predicate::Avg { path, op, threshold });
        }

        // Scalar comparison — tried last so all named predicates above take priority
        if let Some(v) = &self.eq  { return Ok(Predicate::Comparison { path, op: ComparisonOp::Eq,  value: v.clone() }); }
        if let Some(v) = &self.neq { return Ok(Predicate::Comparison { path, op: ComparisonOp::Neq, value: v.clone() }); }
        if let Some(v) = &self.gt  { return Ok(Predicate::Comparison { path, op: ComparisonOp::Gt,  value: v.clone() }); }
        if let Some(v) = &self.gte { return Ok(Predicate::Comparison { path, op: ComparisonOp::Gte, value: v.clone() }); }
        if let Some(v) = &self.lt  { return Ok(Predicate::Comparison { path, op: ComparisonOp::Lt,  value: v.clone() }); }
        if let Some(v) = &self.lte { return Ok(Predicate::Comparison { path, op: ComparisonOp::Lte, value: v.clone() }); }

        Err(EngineError::Internal(format!(
            "leaf predicate on '{path}' has no recognized operator"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: Value) -> ConditionNode {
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
    fn deserializes_leaf_eq_to_comparison_predicate() {
        let node = parse(json!({ "field": "login.result", "eq": "failure" }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::Comparison { op: ComparisonOp::Eq, .. }));
    }

    #[test]
    fn deserializes_leaf_in() {
        let node = parse(json!({ "field": "login.country", "in": ["CN", "RU", "KP"] }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::In { .. }));
    }

    #[test]
    fn deserializes_leaf_exists() {
        let node = parse(json!({ "exists": "user.risk_score" }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::Exists { .. }));
    }

    #[test]
    fn deserializes_within_and_parses_duration() {
        let node = parse(json!({ "field": "event.time", "within": "5m" }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        let Predicate::Within { window, .. } = pred else { panic!("expected Within") };
        assert_eq!(window.as_secs(), 300);
    }

    #[test]
    fn deserializes_count_with_where_filter() {
        let node = parse(json!({
            "field": "logins[*].result",
            "count": { "where": { "eq": "failure" }, "gt": 5 }
        }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        let Predicate::Count { filter, threshold, op, .. } = pred else {
            panic!("expected Count")
        };
        assert!(filter.is_some());
        assert_eq!(threshold, 5);
        assert_eq!(op, ComparisonOp::Gt);
    }

    #[test]
    fn deserializes_count_without_filter() {
        let node = parse(json!({
            "field": "logins[*].result",
            "count": { "gt": 5 }
        }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        let Predicate::Count { filter, .. } = pred else { panic!("expected Count") };
        assert!(filter.is_none());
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

    #[test]
    fn deserializes_all_string_predicates() {
        let cases: &[(&str, Value)] = &[
            ("contains",    json!({ "field": "url.path", "contains": "admin" })),
            ("starts_with", json!({ "field": "url.path", "starts_with": "/admin" })),
            ("ends_with",   json!({ "field": "url.path", "ends_with": ".php" })),
            ("matches",     json!({ "field": "url.path", "matches": "^/admin" })),
        ];
        for (name, v) in cases {
            let node = parse(v.clone());
            let ConditionNode::Leaf(leaf) = node else { panic!("{name}: expected Leaf") };
            leaf.to_predicate().expect(name);
        }
    }

    #[test]
    fn any_supports_comparison_op() {
        let node = parse(json!({ "field": "logins[*].result", "any": { "eq": "failure" } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::Any { .. }));
    }

    #[test]
    fn any_supports_string_predicate() {
        let node = parse(json!({ "field": "events[*].user_agent", "any": { "contains": "sqlmap" } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::Any { .. }));
    }

    #[test]
    fn deserializes_size() {
        let node = parse(json!({ "field": "event.payload", "size": { "gt": 10000 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::Size { .. }));
    }

    #[test]
    fn deserializes_count_distinct() {
        let node = parse(json!({ "field": "logins[*].country", "count_distinct": { "gt": 3 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        let pred = leaf.to_predicate().unwrap();
        assert!(matches!(pred, Predicate::CountDistinct { .. }));
    }

    #[test]
    fn deserializes_sum() {
        let node = parse(json!({ "field": "transactions[*].amount", "sum": { "gt": 10000 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(matches!(leaf.to_predicate().unwrap(), Predicate::Sum { .. }));
    }

    #[test]
    fn deserializes_min() {
        let node = parse(json!({ "field": "risk[*].score", "min": { "lt": 20 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(matches!(leaf.to_predicate().unwrap(), Predicate::Min { .. }));
    }

    #[test]
    fn deserializes_max() {
        let node = parse(json!({ "field": "risk[*].score", "max": { "gt": 80 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(matches!(leaf.to_predicate().unwrap(), Predicate::Max { .. }));
    }

    #[test]
    fn deserializes_avg() {
        let node = parse(json!({ "field": "requests[*].size", "avg": { "gt": 500 } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(matches!(leaf.to_predicate().unwrap(), Predicate::Avg { .. }));
    }

    #[test]
    fn any_with_invalid_regex_fails_at_construction() {
        let node = parse(json!({ "field": "events[*].path", "any": { "matches": "[invalid" } }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(leaf.to_predicate().is_err());
    }

    #[test]
    fn matches_bad_pattern_fails_at_construction() {
        let node = parse(json!({ "field": "url.path", "matches": "[invalid" }));
        let ConditionNode::Leaf(leaf) = node else { panic!("expected Leaf") };
        assert!(leaf.to_predicate().is_err());
    }
}
