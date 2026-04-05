use crate::types::{Outcome, Signal};

/// A pluggable scoring system for the rules engine.
///
/// The engine calls these methods during Stage 2 (Signal Evaluation) after all
/// signal conditions have been evaluated. The default implementation is
/// [`crate::scoring::WeightedVote`].
pub trait ScoringSystem: Send + Sync {
    /// The exponential weight assigned to a given vote value.
    ///
    /// Vote=7 → 0 (neutral, excluded from aggregation).
    /// All other votes: `1 << (distance - 1)` where `distance = |vote - 7|`.
    fn weight_for_vote(&self, vote: u8) -> u64;

    /// Aggregate a slice of matched signals into a final score on the native scale.
    ///
    /// Returns the score on the native 0.0–14.0 pH scale.
    /// Signals with weight=0 (vote=7) are excluded.
    /// Returns 7.0 (neutral) when no matched signal casts a vote.
    fn aggregate(&self, matched: &[Signal]) -> f64;

    /// If this vote value triggers an automatic forced outcome, return it.
    ///
    /// - vote=0  → `Some(Outcome::Close)`    (certain benign)
    /// - vote=14 → `Some(Outcome::Escalate)` (certain malicious)
    /// - all other votes → `None`
    fn forced_outcome_for_vote(&self, vote: u8) -> Option<Outcome>;

    /// The native scale bounds `(min, max)`.
    ///
    /// For `weighted_vote`: `(0.0, 14.0)`.
    fn native_scale(&self) -> (f64, f64);
}
