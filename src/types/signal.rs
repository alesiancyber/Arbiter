use serde::{Deserialize, Serialize};

/// A signal loaded from a rule file and used throughout the engine.
///
/// Vote range: 0–14 (pH scale).
/// - 0:    certain benign  — triggers forced close
/// - 1–6:  leaning benign
/// - 7:    neutral          — contributes zero weight to the score
/// - 8–13: leaning malicious
/// - 14:   certain malicious — triggers forced escalate
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    /// Unique identifier, e.g. "failed_login_malicious_ip"
    pub id: String,
    /// Human-readable description used in AI explanation prompts and analyst output.
    pub description: String,
    /// Directional vote on the 0–14 pH scale.
    pub vote: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_json_serialization() {
        let s = Signal {
            id: "failed_login_malicious_ip".into(),
            description: "Failed login from a known malicious IP".into(),
            vote: 11,
        };
        let json = serde_json::to_string(&s).unwrap();
        let decoded: Signal = serde_json::from_str(&json).unwrap();
        assert_eq!(s, decoded);
    }
}
