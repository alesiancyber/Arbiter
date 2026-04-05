use serde::{Deserialize, Serialize};
use std::fmt;

/// The action the engine recommends after evaluation.
/// Positive outcomes (Escalate, Review) beat negative outcomes
/// (Close) when forced determinations conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Escalate,
    Review,
    Close,
}

impl Outcome {
    /// Positive outcomes override negative ones in forced determination conflicts.
    pub fn is_positive(&self) -> bool {
        matches!(self, Outcome::Escalate | Outcome::Review)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Outcome::Escalate => "escalate",
            Outcome::Review => "review",
            Outcome::Close => "close",
        };
        write!(f, "{}", s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_outcomes_identified_correctly() {
        assert!(Outcome::Escalate.is_positive());
        assert!(Outcome::Review.is_positive());
        assert!(!Outcome::Close.is_positive());
    }

    #[test]
    fn roundtrip_json_serialization() {
        let outcomes = vec![Outcome::Escalate, Outcome::Review, Outcome::Close];
        for outcome in outcomes {
            let json = serde_json::to_string(&outcome).unwrap();
            let decoded: Outcome = serde_json::from_str(&json).unwrap();
            assert_eq!(outcome, decoded);
        }
    }

    #[test]
    fn deserializes_from_string() {
        let o: Outcome = serde_json::from_str("\"escalate\"").unwrap();
        assert_eq!(o, Outcome::Escalate);
        let o: Outcome = serde_json::from_str("\"close\"").unwrap();
        assert_eq!(o, Outcome::Close);
    }
}
