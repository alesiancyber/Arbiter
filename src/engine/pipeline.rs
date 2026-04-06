use crate::condition::evaluator::eval_condition;
use crate::condition::node::ConditionNode;
use crate::determination::resolver::{self, DeterminationTrace, OutcomeSource};
use crate::determination::rule::DeterminationRule;
use crate::engine::context::EvalContext;
use crate::error::Result;
use crate::scoring::ScoringSystem;
use crate::trace::node::TraceNode;
use crate::types::{Outcome, Signal};

/// A signal paired with its evaluated condition, ready to be run by the pipeline.
///
/// The [`Signal`] carries `id`, `description`, and `vote` for the scoring layer.
/// The [`ConditionNode`] is the `when` predicate that must match for the signal
/// to count as fired.
///
/// The loader (Phase 2) will construct these from signal rule files. In tests
/// they can be built directly.
#[derive(Debug)]
pub struct SignalEntry {
    pub signal: Signal,
    pub condition: ConditionNode,
}

/// Per-signal evaluation record produced by the pipeline.
#[derive(Debug)]
pub struct SignalTrace {
    pub signal_id: String,
    /// Whether the signal's `when` condition matched the document.
    pub fired: bool,
    pub trace: TraceNode,
}

/// The complete result of a single pipeline run.
pub struct EvalResult {
    /// Score on the 0.0–14.0 pH scale computed by the scoring system.
    pub score: f64,
    /// The final recommended outcome.
    pub outcome: Outcome,
    /// Which resolution tier produced the outcome and what fired.
    pub outcome_source: OutcomeSource,
    /// IDs of signals whose conditions matched.
    pub matched_signal_ids: Vec<String>,
    /// Trace for every signal evaluated, whether it fired or not.
    pub signal_traces: Vec<SignalTrace>,
    /// Trace for every determination rule evaluated in the scored tier.
    /// Empty when the outcome came from the forced or default tier.
    pub determination_traces: Vec<DeterminationTrace>,
}

/// Run the full evaluation pipeline against a document.
///
/// # Stages
///
/// 1. **Signal evaluation** — each signal's `when` condition is evaluated
///    against `doc`. Matched signals are collected.
/// 2. **Scoring** — matched signals are aggregated by the scoring system into a
///    single score on the 0.0–14.0 scale.
/// 3. **Context assembly** — an [`EvalContext`] is built with the score and
///    matched signal IDs, ready for determination evaluation.
/// 4. **Determination resolution** — forced → scored → default (see
///    [`crate::determination::resolver::resolve`]).
///
/// # Constraints
///
/// Signal conditions must not reference `_score` or `_signals`. That constraint
/// is enforced by the loader in Phase 2; the pipeline does not re-validate it.
pub fn run(
    doc: serde_json::Value,
    signals: &[SignalEntry],
    det_rules: &[DeterminationRule],
    scoring: &dyn ScoringSystem,
) -> Result<EvalResult> {
    // Stage 1: Evaluate signal conditions.
    let mut signal_traces: Vec<SignalTrace> = Vec::with_capacity(signals.len());
    let mut matched: Vec<&Signal> = Vec::new();

    for entry in signals {
        let (fired, trace) = eval_condition(&entry.condition, &doc)?;
        if fired {
            matched.push(&entry.signal);
        }
        signal_traces.push(SignalTrace {
            signal_id: entry.signal.id.clone(),
            fired,
            trace,
        });
    }

    // Stage 2: Score matched signals.
    let matched_owned: Vec<Signal> = matched.iter().map(|s| (*s).clone()).collect();
    let score = scoring.aggregate(&matched_owned);
    let matched_signal_ids: Vec<String> = matched.iter().map(|s| s.id.clone()).collect();

    // Stage 3: Assemble evaluation context.
    let mut ctx = EvalContext::new(doc);
    ctx.score = score;
    ctx.matched_signals = matched_signal_ids.clone();

    // Stage 4: Resolve determination.
    let resolved = resolver::resolve(&ctx, &matched, det_rules, scoring)?;

    Ok(EvalResult {
        score,
        outcome: resolved.outcome,
        outcome_source: resolved.source,
        matched_signal_ids,
        signal_traces,
        determination_traces: resolved.determination_traces,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoring::WeightedVote;
    use serde_json::json;

    fn scoring() -> WeightedVote {
        WeightedVote
    }

    fn signal_entry(id: &str, vote: u8, condition: serde_json::Value) -> SignalEntry {
        SignalEntry {
            signal: Signal { id: id.into(), description: String::new(), vote },
            condition: serde_json::from_value(condition).unwrap(),
        }
    }

    fn det_rule(id: &str, outcome: Outcome, condition: serde_json::Value) -> DeterminationRule {
        serde_json::from_value(json!({
            "id": id,
            "description": "",
            "outcome": outcome,
            "when": condition
        })).unwrap()
    }

    // ── End-to-end happy path ─────────────────────────────────────────────────

    #[test]
    fn matched_signal_contributes_to_score_and_determination() {
        let doc = json!({ "login": { "result": "failure" } });
        let signals = vec![
            signal_entry("fail_login", 11, json!({ "field": "login.result", "eq": "failure" })),
        ];
        let rules = vec![
            det_rule("escalate_high", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 })),
        ];

        let result = run(doc, &signals, &rules, &scoring()).unwrap();

        assert_eq!(result.matched_signal_ids, vec!["fail_login"]);
        // vote=11 alone → score=11.0
        assert!((result.score - 11.0).abs() < f64::EPSILON);
        assert!(matches!(result.outcome, Outcome::Escalate));
        assert!(matches!(result.outcome_source, OutcomeSource::Scored(_)));
    }

    #[test]
    fn unmatched_signal_does_not_affect_score() {
        let doc = json!({ "login": { "result": "success" } });
        let signals = vec![
            signal_entry("fail_login", 11, json!({ "field": "login.result", "eq": "failure" })),
        ];

        let result = run(doc, &signals, &[], &scoring()).unwrap();

        assert!(result.matched_signal_ids.is_empty());
        // No votes cast → neutral score.
        assert!((result.score - 7.0).abs() < f64::EPSILON);
        assert!(matches!(result.outcome, Outcome::Review)); // default
    }

    #[test]
    fn all_signals_traced_regardless_of_match() {
        let doc = json!({ "login": { "result": "failure" } });
        let signals = vec![
            signal_entry("matches",     11, json!({ "field": "login.result", "eq": "failure" })),
            signal_entry("no_match",    11, json!({ "field": "login.result", "eq": "success" })),
        ];

        let result = run(doc, &signals, &[], &scoring()).unwrap();

        assert_eq!(result.signal_traces.len(), 2);
        assert!(result.signal_traces[0].fired);
        assert!(!result.signal_traces[1].fired);
    }

    #[test]
    fn forced_vote_14_bypasses_determination_rules() {
        let doc = json!({ "event": { "type": "certain_malicious" } });
        let signals = vec![
            signal_entry("certain_bad", 14, json!({ "field": "event.type", "eq": "certain_malicious" })),
        ];
        // Determination rule would normally close — forced should override it.
        let rules = vec![
            det_rule("close_all", Outcome::Close, json!({ "field": "_score", "gte": 0.0 })),
        ];

        let result = run(doc, &signals, &rules, &scoring()).unwrap();

        assert!(matches!(result.outcome, Outcome::Escalate));
        assert!(matches!(result.outcome_source, OutcomeSource::Forced));
        assert!(result.determination_traces.is_empty());
    }

    #[test]
    fn default_review_with_no_rules() {
        let doc = json!({ "x": 1 });
        let result = run(doc, &[], &[], &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Review));
        assert!(matches!(result.outcome_source, OutcomeSource::Default));
    }

    #[test]
    fn forced_vote_0_closes_bypassing_determination_rules() {
        let doc = json!({ "event": { "type": "certain_benign" } });
        let signals = vec![
            signal_entry("certain_good", 0, json!({ "field": "event.type", "eq": "certain_benign" })),
        ];
        // Determination rule would normally escalate — forced close should override it.
        let rules = vec![
            det_rule("escalate_all", Outcome::Escalate, json!({ "field": "_score", "lte": 14.0 })),
        ];

        let result = run(doc, &signals, &rules, &scoring()).unwrap();

        assert!(matches!(result.outcome, Outcome::Close));
        assert!(matches!(result.outcome_source, OutcomeSource::Forced));
        assert!(result.determination_traces.is_empty());
    }

    #[test]
    fn multiple_matched_signals_aggregate_score_correctly() {
        // vote=11 (w=8) + vote=8 (w=1) → (88 + 8) / 9 = 96/9 ≈ 10.667
        let doc = json!({ "login": { "result": "failure" }, "ip": { "threat": "malicious" } });
        let signals = vec![
            signal_entry("high_vote",  11, json!({ "field": "login.result", "eq": "failure" })),
            signal_entry("low_vote",    8, json!({ "field": "ip.threat",    "eq": "malicious" })),
        ];

        let result = run(doc, &signals, &[], &scoring()).unwrap();

        assert_eq!(result.matched_signal_ids.len(), 2);
        let expected = (11.0_f64 * 8.0 + 8.0 * 1.0) / (8.0 + 1.0);
        assert!((result.score - expected).abs() < 1e-9, "score={}", result.score);
    }

    #[test]
    fn matched_signal_ids_appear_in_determination_context() {
        // Determination rule checks `_signals` — verifies EvalContext wires correctly.
        let doc = json!({ "event": { "severity": "high" } });
        let signals = vec![
            signal_entry("high_severity", 10, json!({ "field": "event.severity", "eq": "high" })),
        ];
        let rules = vec![
            det_rule(
                "signal_based",
                Outcome::Escalate,
                json!({ "field": "_signals[*]", "any": { "eq": "high_severity" } }),
            ),
        ];

        let result = run(doc, &signals, &rules, &scoring()).unwrap();
        assert!(matches!(result.outcome, Outcome::Escalate));
    }
}
