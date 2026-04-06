use crate::trace::status::EvalStatus;
use serde::Serialize;
use serde_json::Value;

/// A trace node mirroring the shape of the ConditionNode tree that produced it.
///
/// Every node in the tree always has an entry. Branches bypassed by
/// short-circuit logic carry [`EvalStatus::Skip`] rather than being omitted,
/// so the trace is fully auditable: an analyst sees what fired, what failed,
/// and what was never evaluated and why.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceNode {
    /// A single predicate evaluation at a leaf of the condition tree.
    Leaf {
        /// Human-readable expression, e.g. `"login.result eq 7106"`.
        expr: String,
        status: EvalStatus,
        /// The value actually found in the document at the evaluated path.
        /// `None` when the field was absent or the predicate aggregates multiple values.
        #[serde(skip_serializing_if = "Option::is_none")]
        actual_value: Option<Value>,
        /// The value the predicate expected (for display in analyst output).
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_value: Option<Value>,
        /// `true` when the field path resolved to nothing in the document.
        field_absent: bool,
    },
    And {
        status: EvalStatus,
        children: Vec<TraceNode>,
    },
    Or {
        status: EvalStatus,
        children: Vec<TraceNode>,
    },
    Not {
        status: EvalStatus,
        child: Box<TraceNode>,
    },
}

impl TraceNode {
    pub fn status(&self) -> &EvalStatus {
        match self {
            TraceNode::Leaf { status, .. } => status,
            TraceNode::And  { status, .. } => status,
            TraceNode::Or   { status, .. } => status,
            TraceNode::Not  { status, .. } => status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(status: EvalStatus) -> TraceNode {
        TraceNode::Leaf {
            expr: "x eq y".into(),
            status,
            actual_value: None,
            expected_value: None,
            field_absent: false,
        }
    }

    #[test]
    fn status_accessor_returns_correct_variant() {
        assert_eq!(leaf(EvalStatus::Pass).status(), &EvalStatus::Pass);
        assert_eq!(leaf(EvalStatus::Fail).status(), &EvalStatus::Fail);
        assert_eq!(leaf(EvalStatus::Skip).status(), &EvalStatus::Skip);

        let and = TraceNode::And { status: EvalStatus::Fail, children: vec![] };
        assert_eq!(and.status(), &EvalStatus::Fail);

        let or = TraceNode::Or { status: EvalStatus::Pass, children: vec![] };
        assert_eq!(or.status(), &EvalStatus::Pass);

        let not = TraceNode::Not {
            status: EvalStatus::Pass,
            child: Box::new(leaf(EvalStatus::Fail)),
        };
        assert_eq!(not.status(), &EvalStatus::Pass);
    }
}
