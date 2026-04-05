use crate::scoring::system::ScoringSystem;
use crate::types::{Outcome, Signal};

/// The default scoring system — a weighted average on the 0–14 pH scale.
///
/// ## Vote → Weight mapping
///
/// Distance from 7 determines exponential weight. Vote=7 is neutral (weight=0).
///
/// | Vote     | Distance | Weight |
/// |----------|----------|--------|
/// | 7        | 0        | 0      |
/// | 6, 8     | 1        | 1      |
/// | 5, 9     | 2        | 2      |
/// | 4, 10    | 3        | 4      |
/// | 3, 11    | 4        | 8      |
/// | 2, 12    | 5        | 16     |
/// | 1, 13    | 6        | 32     |
/// | 0, 14    | 7        | 64     |
///
/// ## Aggregation
///
/// `score = Σ(vote_i × weight_i) / Σ(weight_i)`
///
/// Only signals with weight > 0 participate. Defaults to 7.0 (neutral) when
/// no matched signal casts a vote.
///
/// ## Forced outcomes
///
/// Vote=0 → forced close. Vote=14 → forced escalate. These are handled by the
/// determination resolver, not the scoring pass.
pub struct WeightedVote;

impl ScoringSystem for WeightedVote {
    fn weight_for_vote(&self, vote: u8) -> u64 {
        let distance = (vote as i16 - 7).unsigned_abs() as u64;
        if distance == 0 {
            0
        } else {
            1u64 << (distance - 1)
        }
    }

    fn aggregate(&self, matched: &[Signal]) -> f64 {
        let mut weighted_sum = 0f64;
        let mut total_weight = 0f64;

        for signal in matched {
            let w = self.weight_for_vote(signal.vote) as f64;
            if w > 0.0 {
                weighted_sum += signal.vote as f64 * w;
                total_weight += w;
            }
        }

        if total_weight == 0.0 {
            7.0
        } else {
            weighted_sum / total_weight
        }
    }

    fn forced_outcome_for_vote(&self, vote: u8) -> Option<Outcome> {
        match vote {
            0  => Some(Outcome::Close),
            14 => Some(Outcome::Escalate),
            _  => None,
        }
    }

    fn native_scale(&self) -> (f64, f64) {
        (0.0, 14.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys() -> WeightedVote {
        WeightedVote
    }

    // ── weight_for_vote ──────────────────────────────────────────────────────

    #[test]
    fn vote_7_has_zero_weight() {
        assert_eq!(sys().weight_for_vote(7), 0);
    }

    #[test]
    fn symmetric_votes_have_equal_weight() {
        // Distance 1
        assert_eq!(sys().weight_for_vote(6), sys().weight_for_vote(8));
        assert_eq!(sys().weight_for_vote(6), 1);
        // Distance 4
        assert_eq!(sys().weight_for_vote(3), sys().weight_for_vote(11));
        assert_eq!(sys().weight_for_vote(3), 8);
    }

    #[test]
    fn extremes_have_max_weight() {
        assert_eq!(sys().weight_for_vote(0),  64);
        assert_eq!(sys().weight_for_vote(14), 64);
    }

    #[test]
    fn weight_table_is_correct() {
        let expected: &[(u8, u64)] = &[
            (0, 64), (1, 32), (2, 16), (3, 8), (4, 4), (5, 2), (6, 1),
            (7, 0),
            (8, 1), (9, 2), (10, 4), (11, 8), (12, 16), (13, 32), (14, 64),
        ];
        for &(vote, weight) in expected {
            assert_eq!(sys().weight_for_vote(vote), weight, "vote={vote}");
        }
    }

    // ── aggregate ───────────────────────────────────────────────────────────

    fn sig(id: &str, vote: u8) -> Signal {
        Signal { id: id.into(), description: String::new(), vote }
    }

    #[test]
    fn single_vote_14_scores_14() {
        let score = sys().aggregate(&[sig("a", 14)]);
        assert!((score - 14.0).abs() < f64::EPSILON, "score={score}");
    }

    #[test]
    fn single_vote_0_scores_0() {
        let score = sys().aggregate(&[sig("a", 0)]);
        assert!((score - 0.0).abs() < f64::EPSILON, "score={score}");
    }

    #[test]
    fn single_neutral_vote_returns_7() {
        let score = sys().aggregate(&[sig("a", 7)]);
        assert!((score - 7.0).abs() < f64::EPSILON, "score={score}");
    }

    #[test]
    fn empty_slice_returns_7() {
        let score = sys().aggregate(&[]);
        assert!((score - 7.0).abs() < f64::EPSILON, "score={score}");
    }

    #[test]
    fn two_symmetric_votes_cancel_to_neutral() {
        // vote=6 (w=1, benign) + vote=8 (w=1, malicious)
        // = (6×1 + 8×1) / (1+1) = 14/2 = 7.0
        let score = sys().aggregate(&[sig("a", 6), sig("b", 8)]);
        assert!((score - 7.0).abs() < f64::EPSILON, "score={score}");
    }

    #[test]
    fn strong_malicious_dominates_weak_benign() {
        // vote=14 (w=64) vs vote=6 (w=1)
        // = (14×64 + 6×1) / (64+1) = (896+6)/65 = 902/65 ≈ 13.877
        let score = sys().aggregate(&[sig("a", 14), sig("b", 6)]);
        let expected = (14.0_f64 * 64.0 + 6.0 * 1.0) / (64.0 + 1.0);
        assert!((score - expected).abs() < 1e-9, "score={score}");
        assert!(score > 13.0, "single extreme should dominate: score={score}");
    }

    #[test]
    fn score_stays_within_0_14_range_asymmetric() {
        // All malicious signals — should stay at or below 14.0.
        let all_malicious: Vec<Signal> = (8u8..=14).map(|v| sig("x", v)).collect();
        let score = sys().aggregate(&all_malicious);
        assert!(score >= 7.0 && score <= 14.0, "all-malicious score={score} out of range");

        // All benign signals — should stay at or above 0.0.
        let all_benign: Vec<Signal> = (0u8..=6).map(|v| sig("x", v)).collect();
        let score = sys().aggregate(&all_benign);
        assert!(score >= 0.0 && score <= 7.0, "all-benign score={score} out of range");
    }

    #[test]
    fn vote_8_and_11_weighted_average() {
        // vote=8 (w=1) + vote=11 (w=8) = (8+88)/(1+8) = 96/9 ≈ 10.667
        let score = sys().aggregate(&[sig("a", 8), sig("b", 11)]);
        let expected = (8.0 + 88.0) / 9.0;
        assert!((score - expected).abs() < 1e-9, "score={score}");
    }

    // ── forced_outcome_for_vote ──────────────────────────────────────────────

    #[test]
    fn vote_14_forces_escalate() {
        assert_eq!(sys().forced_outcome_for_vote(14), Some(Outcome::Escalate));
    }

    #[test]
    fn vote_0_forces_close() {
        assert_eq!(sys().forced_outcome_for_vote(0), Some(Outcome::Close));
    }

    #[test]
    fn all_other_votes_have_no_forced_outcome() {
        for vote in 1u8..=13 {
            assert_eq!(
                sys().forced_outcome_for_vote(vote),
                None,
                "vote={vote} should not be forced"
            );
        }
    }

    // ── native_scale ────────────────────────────────────────────────────────

    #[test]
    fn native_scale_is_0_to_14() {
        assert_eq!(sys().native_scale(), (0.0, 14.0));
    }
}
