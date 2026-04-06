use crate::trace::node::TraceNode;
use serde_json::{json, Value};

/// Controls how much detail the trace serializer emits.
pub enum TraceFormat {
    /// Compact tree — type and status only at each node, no predicate detail.
    /// Suitable for pipeline output and general logging.
    Pipeline,
    /// Full tree — every leaf includes `actual_value`, `expected_value`, and
    /// `field_absent` in addition to the expression and status.
    /// Suitable for AI analysis, signal debugging, and feedback loops.
    Diagnostic,
}

/// Serialize a [`TraceNode`] tree to a [`serde_json::Value`].
///
/// - [`TraceFormat::Diagnostic`] uses the derived `Serialize` impl on
///   `TraceNode` — all fields are present, `None` optionals are omitted.
/// - [`TraceFormat::Pipeline`] builds a reduced view: `type`, `expr` (leaves),
///   and `status` only. Predicate detail fields are dropped.
pub fn format_trace(node: &TraceNode, format: TraceFormat) -> Value {
    match format {
        TraceFormat::Diagnostic => {
            serde_json::to_value(node).expect("TraceNode serialization is infallible")
        }
        TraceFormat::Pipeline => pipeline_view(node),
    }
}

fn pipeline_view(node: &TraceNode) -> Value {
    match node {
        TraceNode::Leaf { expr, status, .. } => json!({
            "type": "leaf",
            "expr": expr,
            "status": status,
        }),
        TraceNode::And { status, children } => json!({
            "type": "and",
            "status": status,
            "children": children.iter().map(pipeline_view).collect::<Vec<_>>(),
        }),
        TraceNode::Or { status, children } => json!({
            "type": "or",
            "status": status,
            "children": children.iter().map(pipeline_view).collect::<Vec<_>>(),
        }),
        TraceNode::Not { status, child } => json!({
            "type": "not",
            "status": status,
            "child": pipeline_view(child),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::status::EvalStatus;
    use serde_json::json;

    fn pass_leaf(expr: &str) -> TraceNode {
        TraceNode::Leaf {
            expr: expr.into(),
            status: EvalStatus::Pass,
            actual_value: Some(json!("failure")),
            expected_value: Some(json!("failure")),
            field_absent: false,
        }
    }

    fn fail_leaf_with_mismatch() -> TraceNode {
        TraceNode::Leaf {
            expr: "login.result eq 7106".into(),
            status: EvalStatus::Fail,
            actual_value: Some(json!(5000)),
            expected_value: Some(json!(7106)),
            field_absent: false,
        }
    }

    fn absent_leaf() -> TraceNode {
        TraceNode::Leaf {
            expr: "user.risk_score eq 5".into(),
            status: EvalStatus::Fail,
            actual_value: None,
            expected_value: Some(json!(5)),
            field_absent: true,
        }
    }

    // ── Pipeline format ──────────────────────────────────────────────────────

    #[test]
    fn pipeline_leaf_has_type_expr_status_only() {
        let v = format_trace(&pass_leaf("login.result eq \"failure\""), TraceFormat::Pipeline);
        assert_eq!(v["type"], "leaf");
        assert_eq!(v["status"], "pass");
        assert!(v.get("actual_value").is_none());
        assert!(v.get("expected_value").is_none());
        assert!(v.get("field_absent").is_none());
    }

    #[test]
    fn pipeline_and_node_shape() {
        let node = TraceNode::And {
            status: EvalStatus::Fail,
            children: vec![pass_leaf("a eq 1"), pass_leaf("b eq 2")],
        };
        let v = format_trace(&node, TraceFormat::Pipeline);
        assert_eq!(v["type"], "and");
        assert_eq!(v["status"], "fail");
        assert_eq!(v["children"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn pipeline_not_node_shape() {
        let node = TraceNode::Not {
            status: EvalStatus::Pass,
            child: Box::new(pass_leaf("x eq y")),
        };
        let v = format_trace(&node, TraceFormat::Pipeline);
        assert_eq!(v["type"], "not");
        assert_eq!(v["child"]["type"], "leaf");
    }

    #[test]
    fn pipeline_skipped_leaf_shows_skip_status() {
        let node = TraceNode::Leaf {
            expr: "ip.threat eq \"malicious\"".into(),
            status: EvalStatus::Skip,
            actual_value: None,
            expected_value: None,
            field_absent: false,
        };
        let v = format_trace(&node, TraceFormat::Pipeline);
        assert_eq!(v["status"], "skip");
    }

    // ── Diagnostic format ────────────────────────────────────────────────────

    #[test]
    fn diagnostic_leaf_includes_predicate_detail() {
        let v = format_trace(&fail_leaf_with_mismatch(), TraceFormat::Diagnostic);
        assert_eq!(v["type"], "leaf");
        assert_eq!(v["status"], "fail");
        assert_eq!(v["actual_value"], json!(5000));
        assert_eq!(v["expected_value"], json!(7106));
        assert_eq!(v["field_absent"], false);
    }

    #[test]
    fn diagnostic_absent_field_omits_actual_value() {
        let v = format_trace(&absent_leaf(), TraceFormat::Diagnostic);
        assert!(v.get("actual_value").is_none(), "absent field: actual_value should be omitted");
        assert_eq!(v["field_absent"], true);
        assert_eq!(v["expected_value"], json!(5));
    }

    #[test]
    fn diagnostic_and_preserves_tree_shape() {
        let node = TraceNode::And {
            status: EvalStatus::Fail,
            children: vec![
                pass_leaf("login.result eq \"failure\""),
                fail_leaf_with_mismatch(),
            ],
        };
        let v = format_trace(&node, TraceFormat::Diagnostic);
        assert_eq!(v["type"], "and");
        let children = v["children"].as_array().unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[0]["status"], "pass");
        assert_eq!(children[1]["status"], "fail");
        assert_eq!(children[1]["actual_value"], json!(5000));
    }

    #[test]
    fn both_formats_include_expr_on_leaf() {
        let node = pass_leaf("login.result eq \"failure\"");
        let pipeline = format_trace(&node, TraceFormat::Pipeline);
        let diagnostic = format_trace(&node, TraceFormat::Diagnostic);
        assert_eq!(pipeline["expr"], "login.result eq \"failure\"");
        assert_eq!(diagnostic["expr"], "login.result eq \"failure\"");
    }

    #[test]
    fn pipeline_or_node_shape() {
        let node = TraceNode::Or {
            status: EvalStatus::Pass,
            children: vec![pass_leaf("a eq 1"), pass_leaf("b eq 2")],
        };
        let v = format_trace(&node, TraceFormat::Pipeline);
        assert_eq!(v["type"], "or");
        assert_eq!(v["status"], "pass");
        assert_eq!(v["children"].as_array().unwrap().len(), 2);
        // Or nodes must not leak predicate detail fields.
        assert!(v.get("actual_value").is_none());
        assert!(v.get("expected_value").is_none());
    }

    #[test]
    fn diagnostic_or_node_preserves_tree_shape_with_leaf_detail() {
        let node = TraceNode::Or {
            status: EvalStatus::Pass,
            children: vec![
                pass_leaf("a eq 1"),
                fail_leaf_with_mismatch(),
            ],
        };
        let v = format_trace(&node, TraceFormat::Diagnostic);
        assert_eq!(v["type"], "or");
        let children = v["children"].as_array().unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[0]["status"], "pass");
        // Second child is the fail-with-mismatch leaf — detail must be present.
        assert_eq!(children[1]["actual_value"], json!(5000));
        assert_eq!(children[1]["expected_value"], json!(7106));
    }

    #[test]
    fn diagnostic_not_node_preserves_child_detail() {
        let node = TraceNode::Not {
            status: EvalStatus::Pass,
            child: Box::new(fail_leaf_with_mismatch()),
        };
        let v = format_trace(&node, TraceFormat::Diagnostic);
        assert_eq!(v["type"], "not");
        assert_eq!(v["status"], "pass");
        assert_eq!(v["child"]["actual_value"], json!(5000));
        assert_eq!(v["child"]["expected_value"], json!(7106));
    }
}
