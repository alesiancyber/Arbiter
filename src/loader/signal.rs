use crate::condition::node::ConditionNode;
use crate::engine::pipeline::SignalEntry;
use crate::error::EngineError;
use crate::loader::validator::find_forbidden_field;
use crate::types::Signal;
use serde::Deserialize;

/// Raw signal file structure, deserializing directly from JSON.
///
/// File format (`signals/` directory, any filename):
/// ```json
/// {
///   "version": "1.0",
///   "signals": [
///     {
///       "id": "failed_login_malicious_ip",
///       "description": "Failed login from a known malicious IP",
///       "vote": 11,
///       "when": { "field": "login.result", "eq": "failure" }
///     }
///   ]
/// }
/// ```
#[derive(Debug, Deserialize)]
pub struct SignalFile {
    pub version: String,
    pub signals: Vec<RawSignal>,
}

/// A single signal as it appears in a rule file.
#[derive(Debug, Deserialize)]
pub struct RawSignal {
    pub id: String,
    pub description: String,
    pub vote: u8,
    pub when: ConditionNode,
}

/// Validate a single [`RawSignal`] and convert it to a [`SignalEntry`].
///
/// Errors returned are `EngineError` variants; the loader wraps them with
/// file/id context before collecting.
pub fn validate_signal(raw: RawSignal) -> Result<SignalEntry, EngineError> {
    if raw.id.is_empty() {
        return Err(EngineError::Internal("signal id must not be empty".into()));
    }

    if raw.vote > 14 {
        return Err(EngineError::Internal(format!(
            "signal '{}': vote {} is out of range (must be 0–14)",
            raw.id, raw.vote
        )));
    }

    if let Some(field) = find_forbidden_field(&raw.when) {
        return Err(EngineError::ForbiddenContextField {
            rule: raw.id.clone(),
            field: field.to_string(),
        });
    }

    Ok(SignalEntry {
        signal: Signal {
            id: raw.id,
            description: raw.description,
            vote: raw.vote,
        },
        condition: raw.when,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raw(id: &str, vote: u8, when: serde_json::Value) -> RawSignal {
        serde_json::from_value(json!({
            "id": id,
            "description": "test signal",
            "vote": vote,
            "when": when
        })).unwrap()
    }

    // ── Happy path ───────────────────────────────────────────────────────────

    #[test]
    fn valid_signal_produces_signal_entry() {
        let entry = validate_signal(raw(
            "failed_login", 11,
            json!({ "field": "login.result", "eq": "failure" }),
        )).unwrap();
        assert_eq!(entry.signal.id, "failed_login");
        assert_eq!(entry.signal.vote, 11);
    }

    #[test]
    fn vote_0_is_valid() {
        validate_signal(raw("certain_benign", 0, json!({ "field": "x", "eq": "y" }))).unwrap();
    }

    #[test]
    fn vote_14_is_valid() {
        validate_signal(raw("certain_malicious", 14, json!({ "field": "x", "eq": "y" }))).unwrap();
    }

    #[test]
    fn vote_7_neutral_is_valid() {
        validate_signal(raw("neutral_signal", 7, json!({ "field": "x", "eq": "y" }))).unwrap();
    }

    // ── Vote range ───────────────────────────────────────────────────────────

    #[test]
    fn vote_above_14_is_rejected() {
        let err = validate_signal(raw("bad_vote", 15, json!({ "field": "x", "eq": "y" }))).unwrap_err();
        assert!(matches!(err, EngineError::Internal(_)));
        assert!(err.to_string().contains("out of range"));
    }

    // ── Empty ID ─────────────────────────────────────────────────────────────

    #[test]
    fn empty_id_is_rejected() {
        let err = validate_signal(raw("", 8, json!({ "field": "x", "eq": "y" }))).unwrap_err();
        assert!(matches!(err, EngineError::Internal(_)));
    }

    // ── Forbidden context fields ──────────────────────────────────────────────

    #[test]
    fn signal_referencing_score_is_rejected() {
        let err = validate_signal(raw(
            "bad_signal", 10,
            json!({ "field": "_score", "gte": 8.0 }),
        )).unwrap_err();
        assert!(matches!(err, EngineError::ForbiddenContextField { .. }));
        assert!(err.to_string().contains("_score"));
    }

    #[test]
    fn signal_referencing_signals_is_rejected() {
        let err = validate_signal(raw(
            "bad_signal", 10,
            json!({ "field": "_signals[*]", "any": { "eq": "x" } }),
        )).unwrap_err();
        assert!(matches!(err, EngineError::ForbiddenContextField { .. }));
        assert!(err.to_string().contains("_signals"));
    }

    #[test]
    fn signal_with_forbidden_field_deep_in_tree_is_rejected() {
        let err = validate_signal(raw(
            "deep_bad", 10,
            json!({
                "and": [
                    { "field": "login.result", "eq": "failure" },
                    { "field": "_score", "gte": 8.0 }
                ]
            }),
        )).unwrap_err();
        assert!(matches!(err, EngineError::ForbiddenContextField { .. }));
    }

    // ── SignalFile deserialization ─────────────────────────────────────────────

    #[test]
    fn signal_file_deserializes() {
        let file: SignalFile = serde_json::from_value(json!({
            "version": "1.0",
            "signals": [
                {
                    "id": "sig_a",
                    "description": "Signal A",
                    "vote": 11,
                    "when": { "field": "login.result", "eq": "failure" }
                },
                {
                    "id": "sig_b",
                    "description": "Signal B",
                    "vote": 4,
                    "when": { "field": "login.result", "eq": "success" }
                }
            ]
        })).unwrap();
        assert_eq!(file.version, "1.0");
        assert_eq!(file.signals.len(), 2);
        assert_eq!(file.signals[0].id, "sig_a");
        assert_eq!(file.signals[1].vote, 4);
    }
}
