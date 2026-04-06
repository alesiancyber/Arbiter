use crate::condition::leaf::LeafPredicate;
use crate::condition::node::ConditionNode;
use crate::error::Result;
use crate::predicate::eval::eval_predicate;
use crate::predicate::types::{ElementTest, Predicate};
use crate::trace::node::TraceNode;
use crate::trace::status::EvalStatus;
use serde_json::Value;

/// Recursively evaluate a [`ConditionNode`] tree against a JSON document.
///
/// Returns `(matched, trace)`. Every node in the returned trace carries an
/// [`EvalStatus`]. Branches not reached due to short-circuit logic are marked
/// [`EvalStatus::Skip`] — they appear in the trace rather than being omitted,
/// keeping the full evaluation path auditable.
pub fn eval_condition(node: &ConditionNode, doc: &Value) -> Result<(bool, TraceNode)> {
    match node {
        ConditionNode::And  { and  } => eval_and(and, doc),
        ConditionNode::Or   { or   } => eval_or(or, doc),
        ConditionNode::Not  { not  } => eval_not(not, doc),
        ConditionNode::Leaf(leaf)    => eval_leaf(leaf, doc),
    }
}

fn eval_and(children: &[ConditionNode], doc: &Value) -> Result<(bool, TraceNode)> {
    let mut trace_children = Vec::with_capacity(children.len());
    let mut passed = true;
    let mut short_circuited = false;

    for child in children {
        if short_circuited {
            trace_children.push(skip_trace(child));
        } else {
            let (matched, child_trace) = eval_condition(child, doc)?;
            trace_children.push(child_trace);
            if !matched {
                passed = false;
                short_circuited = true;
            }
        }
    }

    let status = if passed { EvalStatus::Pass } else { EvalStatus::Fail };
    Ok((passed, TraceNode::And { status, children: trace_children }))
}

fn eval_or(children: &[ConditionNode], doc: &Value) -> Result<(bool, TraceNode)> {
    let mut trace_children = Vec::with_capacity(children.len());
    let mut passed = false;
    let mut short_circuited = false;

    for child in children {
        if short_circuited {
            trace_children.push(skip_trace(child));
        } else {
            let (matched, child_trace) = eval_condition(child, doc)?;
            trace_children.push(child_trace);
            if matched {
                passed = true;
                short_circuited = true;
            }
        }
    }

    let status = if passed { EvalStatus::Pass } else { EvalStatus::Fail };
    Ok((passed, TraceNode::Or { status, children: trace_children }))
}

fn eval_not(child: &ConditionNode, doc: &Value) -> Result<(bool, TraceNode)> {
    let (matched, child_trace) = eval_condition(child, doc)?;
    let passed = !matched;
    let status = if passed { EvalStatus::Pass } else { EvalStatus::Fail };
    Ok((passed, TraceNode::Not { status, child: Box::new(child_trace) }))
}

fn eval_leaf(leaf: &LeafPredicate, doc: &Value) -> Result<(bool, TraceNode)> {
    let predicate = leaf.to_predicate()?;
    let (matched, actual_value, field_absent) = eval_predicate(&predicate, doc)?;
    let status = if matched { EvalStatus::Pass } else { EvalStatus::Fail };
    Ok((matched, TraceNode::Leaf {
        expr: format_expr(&predicate),
        status,
        actual_value,
        expected_value: expected_for_trace(&predicate),
        field_absent,
    }))
}

/// Produce a complete `Skip` subtree for a node that was short-circuited.
/// Every descendant is also `Skip` — the tree shape is preserved.
fn skip_trace(node: &ConditionNode) -> TraceNode {
    match node {
        ConditionNode::And { and } => TraceNode::And {
            status: EvalStatus::Skip,
            children: and.iter().map(skip_trace).collect(),
        },
        ConditionNode::Or { or } => TraceNode::Or {
            status: EvalStatus::Skip,
            children: or.iter().map(skip_trace).collect(),
        },
        ConditionNode::Not { not } => TraceNode::Not {
            status: EvalStatus::Skip,
            child: Box::new(skip_trace(not)),
        },
        ConditionNode::Leaf(leaf) => TraceNode::Leaf {
            expr: leaf.field.as_deref()
                .or(leaf.exists.as_deref())
                .unwrap_or("(unknown)")
                .to_string(),
            status: EvalStatus::Skip,
            actual_value: None,
            expected_value: None,
            field_absent: false,
        },
    }
}

fn format_expr(pred: &Predicate) -> String {
    match pred {
        Predicate::Comparison { path, op, value }    => format!("{path} {} {value}", op.as_str()),
        Predicate::Contains   { path, substring }    => format!("{path} contains {substring}"),
        Predicate::StartsWith { path, prefix }       => format!("{path} starts_with {prefix}"),
        Predicate::EndsWith   { path, suffix }       => format!("{path} ends_with {suffix}"),
        Predicate::Regex      { path, compiled }      => format!("{path} matches {:?}", compiled.as_str()),
        Predicate::In         { path, values }       => format!("{path} in {values:?}"),
        Predicate::Size       { path, op, threshold }  => format!("size({path}) {} {threshold}", op.as_str()),
        Predicate::Cidr       { path, cidr }         => format!("{path} cidr {cidr}"),
        Predicate::Within     { path, window }       => format!("{path} within {}s", window.as_secs()),
        Predicate::Exists     { path }               => format!("exists({path})"),
        Predicate::Any  { path, test }               => format!("{path}[*] any({})", format_element_test(test)),
        Predicate::All  { path, test }               => format!("{path}[*] all({})", format_element_test(test)),
        Predicate::Count { path, filter, op, threshold } => match filter {
            Some((fop, fval)) => format!("{path}[*] count(where {} {fval}) {} {threshold}", fop.as_str(), op.as_str()),
            None              => format!("{path}[*] count {} {threshold}", op.as_str()),
        },
        Predicate::CountDistinct { path, op, threshold } => format!("{path}[*] count_distinct {} {threshold}", op.as_str()),
        Predicate::Sum { path, op, threshold } => format!("{path}[*] sum {} {threshold}", op.as_str()),
        Predicate::Min { path, op, threshold } => format!("{path}[*] min {} {threshold}", op.as_str()),
        Predicate::Max { path, op, threshold } => format!("{path}[*] max {} {threshold}", op.as_str()),
        Predicate::Avg { path, op, threshold } => format!("{path}[*] avg {} {threshold}", op.as_str()),
    }
}

fn format_element_test(test: &ElementTest) -> String {
    match test {
        ElementTest::Comparison { op, value } => format!("{} {value}", op.as_str()),
        ElementTest::Contains(sub)   => format!("contains {sub:?}"),
        ElementTest::StartsWith(pfx) => format!("starts_with {pfx:?}"),
        ElementTest::EndsWith(sfx)   => format!("ends_with {sfx:?}"),
        ElementTest::Regex(re)       => format!("matches {:?}", re.as_str()),
    }
}

fn expected_for_trace(pred: &Predicate) -> Option<Value> {
    match pred {
        Predicate::Comparison { value, .. }     => Some(value.to_trace_value()),
        Predicate::In { values, .. }            => Some(Value::Array(values.clone())),
        Predicate::Size { threshold, .. }       => Some(Value::Number((*threshold).into())),
        Predicate::Any { test, .. } | Predicate::All { test, .. } => match test {
            ElementTest::Comparison { value, .. } => Some(value.clone()),
            _ => None,
        },
        Predicate::Count { threshold, .. }      => Some(Value::Number((*threshold).into())),
        Predicate::CountDistinct { threshold, .. } => Some(Value::Number((*threshold).into())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Value {
        json!({
            "login": { "result": "failure", "attempts": 5 },
            "ip":    { "threat": "clean" }
        })
    }

    fn leaf_node(field: &str, op: &str, val: Value) -> ConditionNode {
        let mut map = serde_json::Map::new();
        map.insert("field".into(), json!(field));
        map.insert(op.into(), val);
        serde_json::from_value(Value::Object(map)).unwrap()
    }

    #[test]
    fn leaf_pass_produces_pass_status() {
        let node = leaf_node("login.result", "eq", json!("failure"));
        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(matched);
        assert_eq!(trace.status(), &EvalStatus::Pass);
    }

    #[test]
    fn leaf_fail_produces_fail_status() {
        let node = leaf_node("login.result", "eq", json!("success"));
        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(!matched);
        assert_eq!(trace.status(), &EvalStatus::Fail);
    }

    #[test]
    fn and_short_circuits_on_first_false() {
        let node: ConditionNode = serde_json::from_value(json!({
            "and": [
                { "field": "login.result", "eq": "success" }, // fails
                { "field": "login.attempts", "gt": 3 }        // should be Skip
            ]
        })).unwrap();

        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(!matched);

        let TraceNode::And { children, .. } = trace else { panic!("expected And trace") };
        assert_eq!(children[0].status(), &EvalStatus::Fail);
        assert_eq!(children[1].status(), &EvalStatus::Skip);
    }

    #[test]
    fn and_passes_when_all_children_pass() {
        let node: ConditionNode = serde_json::from_value(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "field": "login.attempts", "gt": 3 }
            ]
        })).unwrap();

        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(matched);
        assert_eq!(trace.status(), &EvalStatus::Pass);
    }

    #[test]
    fn or_short_circuits_on_first_true() {
        let node: ConditionNode = serde_json::from_value(json!({
            "or": [
                { "field": "login.result", "eq": "failure" },  // passes
                { "field": "ip.threat", "eq": "malicious" }    // should be Skip
            ]
        })).unwrap();

        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(matched);

        let TraceNode::Or { children, .. } = trace else { panic!("expected Or trace") };
        assert_eq!(children[0].status(), &EvalStatus::Pass);
        assert_eq!(children[1].status(), &EvalStatus::Skip);
    }

    #[test]
    fn not_inverts_result() {
        let node: ConditionNode = serde_json::from_value(json!({
            "not": { "field": "login.result", "eq": "success" }
        })).unwrap();

        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(matched); // result="failure" != "success" → NOT(false) = true
        assert_eq!(trace.status(), &EvalStatus::Pass);
    }

    #[test]
    fn nested_and_or_evaluates_correctly() {
        // (result == "failure") AND (threat == "malicious" OR attempts > 3)
        let node: ConditionNode = serde_json::from_value(json!({
            "and": [
                { "field": "login.result", "eq": "failure" },
                { "or": [
                    { "field": "ip.threat", "eq": "malicious" },
                    { "field": "login.attempts", "gt": 3 }
                ]}
            ]
        })).unwrap();

        let (matched, _) = eval_condition(&node, &doc()).unwrap();
        // result=failure ✓ AND (threat≠malicious ✗ OR attempts=5>3 ✓) ✓
        assert!(matched);
    }

    #[test]
    fn absent_field_produces_fail_with_field_absent_flag() {
        let node = leaf_node("user.risk_score", "eq", json!(5));
        let (matched, trace) = eval_condition(&node, &doc()).unwrap();
        assert!(!matched);
        assert_eq!(trace.status(), &EvalStatus::Fail);
        let TraceNode::Leaf { field_absent, .. } = trace else { panic!("expected Leaf") };
        assert!(field_absent);
    }

    #[test]
    fn skip_trace_preserves_tree_shape() {
        let node: ConditionNode = serde_json::from_value(json!({
            "and": [
                { "field": "login.result", "eq": "success" },   // fails → second is Skip
                { "or": [
                    { "field": "ip.threat", "eq": "malicious" },
                    { "field": "login.attempts", "gt": 3 }
                ]}
            ]
        })).unwrap();

        let (_, trace) = eval_condition(&node, &doc()).unwrap();
        let TraceNode::And { children, .. } = trace else { panic!("expected And") };

        // Second child (the Or) should be entirely Skip — shape preserved
        let TraceNode::Or { children: or_children, status } = &children[1] else {
            panic!("expected Or as second child")
        };
        assert_eq!(status, &EvalStatus::Skip);
        assert_eq!(or_children[0].status(), &EvalStatus::Skip);
        assert_eq!(or_children[1].status(), &EvalStatus::Skip);
    }

    #[test]
    fn skip_trace_exists_leaf_shows_path_not_unknown() {
        // An `exists` leaf has no `field` key. skip_trace must fall through to
        // `leaf.exists` so the skipped node shows the path, not "(unknown)".
        let node: ConditionNode = serde_json::from_value(json!({
            "and": [
                { "field": "login.result", "eq": "success" }, // fails → second skipped
                { "exists": "user.risk_score" }
            ]
        })).unwrap();

        let (_, trace) = eval_condition(&node, &doc()).unwrap();
        let TraceNode::And { children, .. } = trace else { panic!("expected And") };
        assert_eq!(children[1].status(), &EvalStatus::Skip);

        let TraceNode::Leaf { expr, .. } = &children[1] else { panic!("expected Leaf") };
        assert_eq!(expr, "user.risk_score", "skipped exists leaf must show path, not '(unknown)'");
    }
}
