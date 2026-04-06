use crate::condition::evaluator::eval_condition;
use crate::determination::rule::DeterminationRule;
use crate::engine::context::EvalContext;
use crate::error::Result;
use crate::scoring::ScoringSystem;
use crate::trace::node::TraceNode;
use crate::types::{Outcome, Signal};

/// Record of a single determination rule's evaluation.
pub struct DeterminationTrace {
    pub rule_id: String,
    /// Whether the rule's `when` condition matched and it contributed to the outcome.
    pub fired: bool,
    pub trace: TraceNode,
}

/// Identifies which resolution tier produced the final outcome.
pub enum OutcomeSource {
    /// A matched signal with `vote=0` or `vote=14` forced the outcome.
    /// Determination rules are not evaluated when forced.
    Forced,
    /// One or more scored determination rules fired.
    /// Holds the IDs of every rule that matched.
    Scored(Vec<String>),
    /// No forced signal and no scored determination matched.
    /// Outcome defaults to [`Outcome::Review`].
    Default,
}

pub struct ResolverResult {
    pub outcome: Outcome,
    pub source: OutcomeSource,
    /// Trace entries for every determination rule evaluated in the scored tier.
    /// Empty when the outcome came from the forced or default tier.
    pub determination_traces: Vec<DeterminationTrace>,
}

/// Resolve a final outcome through three ordered tiers.
///
/// 1. **Forced** — any matched signal with `vote=0` (close) or `vote=14`
///    (escalate) bypasses all other logic. If both extremes are present,
///    the more positive outcome (`Escalate`) wins.
/// 2. **Scored** — each [`DeterminationRule`] is evaluated against the merged
///    document (which includes `_score` and `_signals`). All rules that fire
///    are recorded; the most positive outcome among them is returned.
/// 3. **Default** — if nothing fired, return [`Outcome::Review`].
pub fn resolve(
    ctx: &EvalContext,
    matched_signals: &[&Signal],
    rules: &[DeterminationRule],
    scoring: &dyn ScoringSystem,
) -> Result<ResolverResult> {
    // Tier 1: Forced.
    if let Some(outcome) = forced_outcome(matched_signals, scoring) {
        return Ok(ResolverResult {
            outcome,
            source: OutcomeSource::Forced,
            determination_traces: vec![],
        });
    }

    // Tier 2: Scored.
    let merged = ctx.merged_doc();
    let mut det_traces: Vec<DeterminationTrace> = Vec::with_capacity(rules.len());
    let mut fired_ids: Vec<String> = Vec::new();
    let mut fired_outcomes: Vec<Outcome> = Vec::new();

    for rule in rules {
        let (matched, trace) = eval_condition(&rule.when, &merged)?;
        if matched {
            fired_ids.push(rule.id.clone());
            fired_outcomes.push(rule.outcome.clone());
        }
        det_traces.push(DeterminationTrace {
            rule_id: rule.id.clone(),
            fired: matched,
            trace,
        });
    }

    if !fired_ids.is_empty() {
        return Ok(ResolverResult {
            outcome: highest_outcome(fired_outcomes),
            source: OutcomeSource::Scored(fired_ids),
            determination_traces: det_traces,
        });
    }

    // Tier 3: Default.
    Ok(ResolverResult {
        outcome: Outcome::Review,
        source: OutcomeSource::Default,
        determination_traces: det_traces,
    })
}

/// Return the forced outcome if any matched signal carries `vote=0` or
/// `vote=14`. When both extremes are present, the more positive outcome wins.
fn forced_outcome(matched: &[&Signal], scoring: &dyn ScoringSystem) -> Option<Outcome> {
    let mut best: Option<Outcome> = None;
    for signal in matched {
        if let Some(forced) = scoring.forced_outcome_for_vote(signal.vote) {
            best = Some(match best.take() {
                None => forced,
                Some(current) => higher_outcome(current, forced),
            });
        }
    }
    best
}

/// Return the most positive outcome from a non-empty list.
fn highest_outcome(outcomes: Vec<Outcome>) -> Outcome {
    outcomes.into_iter().fold(Outcome::Close, higher_outcome)
}

/// Return the outcome with higher priority (Escalate > Review > Close).
fn higher_outcome(a: Outcome, b: Outcome) -> Outcome {
    if outcome_priority(&b) > outcome_priority(&a) {
        b
    } else {
        a
    }
}

fn outcome_priority(o: &Outcome) -> u8 {
    match o {
        Outcome::Escalate => 2,
        Outcome::Review   => 1,
        Outcome::Close    => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::context::EvalContext;
    use crate::scoring::WeightedVote;
    use serde_json::json;

    fn scoring() -> WeightedVote {
        WeightedVote
    }

    fn sig(id: &str, vote: u8) -> Signal {
        Signal { id: id.into(), description: String::new(), vote }
    }

    fn ctx(score: f64, matched_ids: Vec<&str>) -> EvalContext {
        let mut c = EvalContext::new(json!({}));
        c.score = score;
        c.matched_signals = matched_ids.into_iter().map(String::from).collect();
        c
    }

    fn rule(id: &str, outcome: Outcome, condition: serde_json::Value) -> DeterminationRule {
        serde_json::from_value(json!({
            "id": id,
            "description": "",
            "outcome": outcome,
            "when": condition
        })).unwrap()
    }

    // ── Forced tier ──────────────────────────────────────────────────────────

    #[test]
    fn forced_vote_14_escalates() {
        let signals = [sig("a", 14)];
        let refs: Vec<&Signal> = signals.iter().collect();
        let result = resolve(&ctx(14.0, vec!["a"]), &refs, &[], &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
        assert!(matches!(result.source, OutcomeSource::Forced));
        assert!(result.determination_traces.is_empty());
    }

    #[test]
    fn forced_vote_0_closes() {
        let signals = [sig("b", 0)];
        let refs: Vec<&Signal> = signals.iter().collect();
        let result = resolve(&ctx(0.0, vec!["b"]), &refs, &[], &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Close));
        assert!(matches!(result.source, OutcomeSource::Forced));
    }

    #[test]
    fn forced_escalate_beats_close_when_both_present() {
        let signals = [sig("bad", 14), sig("good", 0)];
        let refs: Vec<&Signal> = signals.iter().collect();
        let result = resolve(&ctx(7.0, vec![]), &refs, &[], &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
    }

    #[test]
    fn non_extreme_votes_do_not_force() {
        let signals = [sig("mid", 11)];
        let refs: Vec<&Signal> = signals.iter().collect();
        let rules = vec![rule("r", Outcome::Review, json!({ "field": "_score", "gte": 10.0 }))];
        let result = resolve(&ctx(11.0, vec!["mid"]), &refs, &rules, &scoring()).unwrap();
        // Scored tier should fire, not forced.
        assert!(matches!(result.source, OutcomeSource::Scored(_)));
    }

    // ── Scored tier ──────────────────────────────────────────────────────────

    #[test]
    fn scored_rule_fires_when_condition_matches() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![rule("escalate_high", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 }))];
        let result = resolve(&ctx(11.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
        assert!(matches!(&result.source, OutcomeSource::Scored(ids) if ids[0] == "escalate_high"));
    }

    #[test]
    fn scored_rule_does_not_fire_when_condition_fails() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![rule("escalate_high", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 }))];
        // Score is 5.0 — below the 10.0 threshold.
        let result = resolve(&ctx(5.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.source, OutcomeSource::Default));
    }

    #[test]
    fn all_rules_traced_even_when_only_some_fire() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![
            rule("r1", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 })),
            rule("r2", Outcome::Close,    json!({ "field": "_score", "lt":  4.0  })),
        ];
        let result = resolve(&ctx(11.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert_eq!(result.determination_traces.len(), 2);
        assert!(result.determination_traces[0].fired);
        assert!(!result.determination_traces[1].fired);
    }

    #[test]
    fn escalate_beats_review_when_multiple_rules_fire() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![
            rule("r_review",  Outcome::Review,   json!({ "field": "_score", "gte": 7.0  })),
            rule("r_escalate",Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 })),
        ];
        let result = resolve(&ctx(11.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
        if let OutcomeSource::Scored(ids) = &result.source {
            assert_eq!(ids.len(), 2);
        } else {
            panic!("expected Scored source");
        }
    }

    #[test]
    fn signals_array_accessible_in_determination_condition() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![rule(
            "known_signal",
            Outcome::Escalate,
            json!({ "field": "_signals[*]", "any": { "eq": "brute_force" } }),
        )];
        let result = resolve(&ctx(9.0, vec!["brute_force"]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
    }

    #[test]
    fn review_beats_close_when_multiple_rules_fire() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![
            rule("r_close",  Outcome::Close,  json!({ "field": "_score", "gte": 5.0 })),
            rule("r_review", Outcome::Review, json!({ "field": "_score", "gte": 5.0 })),
        ];
        let result = resolve(&ctx(7.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Review));
        if let OutcomeSource::Scored(ids) = &result.source {
            assert_eq!(ids.len(), 2);
        } else {
            panic!("expected Scored source");
        }
    }

    // ── Default tier ─────────────────────────────────────────────────────────

    #[test]
    fn default_review_when_no_rules_present() {
        let refs: Vec<&Signal> = vec![];
        let result = resolve(&ctx(7.0, vec![]), &refs, &[], &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Review));
        assert!(matches!(result.source, OutcomeSource::Default));
    }

    #[test]
    fn default_review_when_no_rules_fire() {
        let refs: Vec<&Signal> = vec![];
        let rules = vec![rule("r", Outcome::Escalate, json!({ "field": "_score", "gte": 12.0 }))];
        let result = resolve(&ctx(5.0, vec![]), &refs, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Review));
        assert!(matches!(result.source, OutcomeSource::Default));
        // The non-firing rule is still traced.
        assert_eq!(result.determination_traces.len(), 1);
        assert!(!result.determination_traces[0].fired);
    }
}
