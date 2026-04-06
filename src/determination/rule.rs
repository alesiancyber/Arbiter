use crate::condition::node::ConditionNode;
use crate::types::Outcome;
use serde::Deserialize;

/// A determination rule file, deserializing directly from JSON.
///
/// File format:
/// ```json
/// {
///   "version": "1.0",
///   "determinations": [
///     {
///       "id": "high_risk_escalate",
///       "description": "Escalate when score is critically high",
///       "outcome": "escalate",
///       "when": { "field": "_score", "gte": 10.0 },
///       "actions": []
///     }
///   ]
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct DeterminationFile {
    pub version: String,
    pub determinations: Vec<DeterminationRule>,
}

/// A single determination rule.
///
/// Evaluated after all signals have been scored. The `when` condition may
/// reference `_score` (f64) and `_signals` (array of matched signal ID
/// strings), which are injected at evaluation time by
/// [`crate::engine::context::EvalContext::merged_doc`].
///
/// Signal conditions must **not** reference `_score` or `_signals` — that
/// constraint is enforced by the loader in Phase 2.
#[derive(Debug, Clone, Deserialize)]
pub struct DeterminationRule {
    pub id: String,
    pub description: String,
    pub outcome: Outcome,
    pub when: ConditionNode,
    /// Arbitrary user-defined action objects executed if this determination
    /// fires. Stored and passed through as-is; not interpreted by the engine.
    #[serde(default)]
    pub actions: Vec<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse_rule(v: serde_json::Value) -> DeterminationRule {
        serde_json::from_value(v).expect("deserialize failed")
    }

    #[test]
    fn deserializes_basic_rule() {
        let rule = parse_rule(json!({
            "id": "high_risk_escalate",
            "description": "Escalate when score is high",
            "outcome": "escalate",
            "when": { "field": "_score", "gte": 10.0 }
        }));
        assert_eq!(rule.id, "high_risk_escalate");
        assert_eq!(rule.outcome, Outcome::Escalate);
        assert!(rule.actions.is_empty());
    }

    #[test]
    fn actions_defaults_to_empty_vec() {
        let rule = parse_rule(json!({
            "id": "no_actions",
            "description": "Rule without actions field",
            "outcome": "close",
            "when": { "field": "_score", "lt": 3.0 }
        }));
        assert!(rule.actions.is_empty());
    }

    #[test]
    fn deserializes_actions_as_free_form_json() {
        let rule = parse_rule(json!({
            "id": "with_actions",
            "description": "Rule with actions",
            "outcome": "review",
            "when": { "field": "_score", "gte": 7.0 },
            "actions": [
                { "type": "add_label", "value": "needs-review" },
                { "type": "notify",    "channel": "soc-alerts" }
            ]
        }));
        assert_eq!(rule.actions.len(), 2);
        assert_eq!(rule.actions[0]["type"], "add_label");
        assert_eq!(rule.actions[1]["channel"], "soc-alerts");
    }

    #[test]
    fn deserializes_determination_file() {
        let file: DeterminationFile = serde_json::from_value(json!({
            "version": "1.0",
            "determinations": [
                {
                    "id": "escalate_high",
                    "description": "Escalate high scores",
                    "outcome": "escalate",
                    "when": { "field": "_score", "gte": 10.0 }
                },
                {
                    "id": "close_low",
                    "description": "Close low scores",
                    "outcome": "close",
                    "when": { "field": "_score", "lt": 4.0 }
                }
            ]
        })).unwrap();

        assert_eq!(file.version, "1.0");
        assert_eq!(file.determinations.len(), 2);
        assert_eq!(file.determinations[0].id, "escalate_high");
        assert_eq!(file.determinations[1].outcome, Outcome::Close);
    }

    #[test]
    fn condition_can_reference_signals_array() {
        // Verify that `_signals` is a valid field path in a when condition.
        let rule = parse_rule(json!({
            "id": "known_bad_signal",
            "description": "Fire when a specific signal matched",
            "outcome": "escalate",
            "when": { "field": "_signals[*]", "any": { "eq": "brute_force_detected" } }
        }));
        assert_eq!(rule.id, "known_bad_signal");
    }
}
