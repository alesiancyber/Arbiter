use serde::{Deserialize, Serialize};

/// A tag that matched during Stage 1 evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TagMatch {
    /// The tag identifier, e.g. "failed_login_malicious_ip"
    pub id: String,
    /// Score contribution after applying max_contribution cap
    pub contribution: i64,
}

/// Score contribution tracking per tag — used during accumulation.
#[derive(Debug, Clone)]
pub struct TagAccumulator {
    pub id: String,
    pub score_per_match: i64,
    pub max_contribution: i64,
    pub accumulated: i64,
}

impl TagAccumulator {
    pub fn new(id: String, score_per_match: i64, max_contribution: i64) -> Self {
        Self {
            id,
            score_per_match,
            max_contribution,
            accumulated: 0,
        }
    }

    /// Apply one match worth of score, respecting the cap.
    /// Returns the actual contribution added.
    pub fn apply(&mut self) -> i64 {
        let remaining_capacity = self.max_contribution.abs() - self.accumulated.abs();
        if remaining_capacity <= 0 {
            return 0;
        }
        let contribution = if self.score_per_match >= 0 {
            self.score_per_match.min(remaining_capacity)
        } else {
            -((-self.score_per_match).min(remaining_capacity))
        };
        self.accumulated += contribution;
        contribution
    }

    pub fn into_match(self) -> TagMatch {
        TagMatch {
            id: self.id,
            contribution: self.accumulated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulator_caps_at_max_contribution() {
        let mut acc = TagAccumulator::new("test".into(), 8, 16);
        assert_eq!(acc.apply(), 8);
        assert_eq!(acc.apply(), 8);
        // Third match: already at cap
        assert_eq!(acc.apply(), 0);
        assert_eq!(acc.accumulated, 16);
    }

    #[test]
    fn negative_score_caps_correctly() {
        let mut acc = TagAccumulator::new("mitigating".into(), -5, 10);
        assert_eq!(acc.apply(), -5);
        assert_eq!(acc.apply(), -5);
        assert_eq!(acc.apply(), 0);
        assert_eq!(acc.accumulated, -10);
    }

    #[test]
    fn partial_fill_on_final_match() {
        let mut acc = TagAccumulator::new("test".into(), 8, 12);
        assert_eq!(acc.apply(), 8);
        // Only 4 capacity remaining
        assert_eq!(acc.apply(), 4);
        assert_eq!(acc.apply(), 0);
        assert_eq!(acc.accumulated, 12);
    }

    #[test]
    fn into_match_preserves_values() {
        let mut acc = TagAccumulator::new("my_tag".into(), 6, 20);
        acc.apply();
        acc.apply();
        let m = acc.into_match();
        assert_eq!(m.id, "my_tag");
        assert_eq!(m.contribution, 12);
    }
}
