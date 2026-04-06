use crate::determination::rule::{DeterminationFile, DeterminationRule};
use crate::error::EngineError;

/// Validate a single [`DeterminationRule`].
///
/// Determination rules may reference `_score` and `_signals` — those are
/// intentionally available here. Validation only checks structural correctness.
pub fn validate_determination(rule: &DeterminationRule) -> Result<(), EngineError> {
    if rule.id.is_empty() {
        return Err(EngineError::Internal(
            "determination id must not be empty".into(),
        ));
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Outcome;
    use serde_json::json;

    fn rule(id: &str) -> DeterminationRule {
        serde_json::from_value(json!({
            "id": id,
            "description": "test determination",
            "outcome": "escalate",
            "when": { "field": "_score", "gte": 10.0 }
        })).unwrap()
    }

    // ── Happy path ───────────────────────────────────────────────────────────

    #[test]
    fn valid_determination_passes() {
        assert!(validate_determination(&rule("escalate_high")).is_ok());
    }

    #[test]
    fn determination_may_reference_score() {
        let r = serde_json::from_value::<DeterminationRule>(json!({
            "id": "score_based",
            "description": "uses _score",
            "outcome": "escalate",
            "when": { "field": "_score", "gte": 10.0 }
        })).unwrap();
        assert!(validate_determination(&r).is_ok());
    }

    #[test]
    fn determination_may_reference_signals() {
        let r = serde_json::from_value::<DeterminationRule>(json!({
            "id": "signal_based",
            "description": "uses _signals",
            "outcome": "review",
            "when": { "field": "_signals[*]", "any": { "eq": "brute_force" } }
        })).unwrap();
        assert!(validate_determination(&r).is_ok());
    }

    #[test]
    fn all_outcomes_accepted() {
        for outcome in ["escalate", "review", "close"] {
            let r = serde_json::from_value::<DeterminationRule>(json!({
                "id": format!("rule_{outcome}"),
                "description": "",
                "outcome": outcome,
                "when": { "field": "_score", "gte": 1.0 }
            })).unwrap();
            assert!(validate_determination(&r).is_ok(), "outcome={outcome}");
            assert_eq!(r.outcome, match outcome {
                "escalate" => Outcome::Escalate,
                "review"   => Outcome::Review,
                "close"    => Outcome::Close,
                _ => unreachable!(),
            });
        }
    }

    // ── Empty ID ─────────────────────────────────────────────────────────────

    #[test]
    fn empty_id_is_rejected() {
        let err = validate_determination(&rule("")).unwrap_err();
        assert!(matches!(err, EngineError::Internal(_)));
    }

    // ── DeterminationFile deserialization ─────────────────────────────────────

    #[test]
    fn determination_file_deserializes() {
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
}
