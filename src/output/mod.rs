use crate::determination::resolver::OutcomeSource;
use crate::engine::pipeline::{EvalResult, SignalEntry};
use crate::scoring::ScoringSystem;
use crate::trace::formatter::{format_trace, TraceFormat};
use serde_json::{json, Value};

/// Enrich the original document with evaluation metadata.
///
/// All injected keys use a `_` prefix to avoid collisions with document fields.
/// The document is consumed and returned with the new keys added.
///
/// # Injected fields
///
/// | Key                     | Type                   | Description                                           |
/// |-------------------------|------------------------|-------------------------------------------------------|
/// | `_score`                | `f64`                  | Aggregate score on the 0.0–14.0 pH scale.             |
/// | `_outcome`              | `string`               | `"escalate"`, `"review"`, or `"close"`.               |
/// | `_outcome_source`       | `string`               | `"forced"`, `"scored"`, or `"default"`.               |
/// | `_signals_matched`      | `[string]`             | IDs of signals whose conditions matched.              |
/// | `_signals_evaluated`    | `[string]`             | IDs of all signals evaluated, matched and unmatched.  |
/// | `_signal_contributions` | `[object]`             | `{ id, vote, weight }` for each matched signal.       |
/// | `_determination`        | `null\|string\|[string]` | Scored rule ID(s), or `null` for forced/default.    |
/// | `_trace`                | `object`               | Pipeline-format evaluation trace for all signals and  |
/// |                         |                        | determination rules.                                  |
///
/// # Panics
///
/// Panics if `doc` is not a JSON object. All documents entering the pipeline
/// must be JSON objects; this is an internal invariant.
pub fn assemble(
    mut doc: Value,
    result: &EvalResult,
    signals: &[SignalEntry],
    scoring: &dyn ScoringSystem,
) -> Value {
    let obj = doc
        .as_object_mut()
        .expect("assemble: document must be a JSON object");

    // ── Score ─────────────────────────────────────────────────────────────────
    obj.insert("_score".into(), json!(result.score));

    // ── Outcome ───────────────────────────────────────────────────────────────
    // Outcome has #[derive(Serialize)] with snake_case rename, so to_value is safe.
    obj.insert(
        "_outcome".into(),
        serde_json::to_value(&result.outcome).expect("Outcome serialization is infallible"),
    );

    // ── Outcome source ────────────────────────────────────────────────────────
    let source_str = match &result.outcome_source {
        OutcomeSource::Forced    => "forced",
        OutcomeSource::Scored(_) => "scored",
        OutcomeSource::Default   => "default",
    };
    obj.insert("_outcome_source".into(), json!(source_str));

    // ── Signal lists ──────────────────────────────────────────────────────────
    obj.insert("_signals_matched".into(), json!(result.matched_signal_ids));

    let evaluated: Vec<&str> = result
        .signal_traces
        .iter()
        .map(|t| t.signal_id.as_str())
        .collect();
    obj.insert("_signals_evaluated".into(), json!(evaluated));

    // ── Signal contributions (matched only, with vote and weight) ─────────────
    let contributions: Vec<Value> = result
        .matched_signal_ids
        .iter()
        .filter_map(|id| {
            signals.iter().find(|e| &e.signal.id == id).map(|entry| {
                let weight = scoring.weight_for_vote(entry.signal.vote);
                json!({ "id": id, "vote": entry.signal.vote, "weight": weight })
            })
        })
        .collect();
    obj.insert("_signal_contributions".into(), json!(contributions));

    // ── Determination ─────────────────────────────────────────────────────────
    let determination = match &result.outcome_source {
        OutcomeSource::Forced | OutcomeSource::Default => Value::Null,
        OutcomeSource::Scored(ids) => {
            if ids.len() == 1 {
                json!(ids[0])
            } else {
                json!(ids)
            }
        }
    };
    obj.insert("_determination".into(), determination);

    // ── Trace ─────────────────────────────────────────────────────────────────
    let signal_traces: Vec<Value> = result
        .signal_traces
        .iter()
        .map(|t| {
            json!({
                "signal_id": t.signal_id,
                "fired": t.fired,
                "trace": format_trace(&t.trace, TraceFormat::Pipeline),
            })
        })
        .collect();

    let det_traces: Vec<Value> = result
        .determination_traces
        .iter()
        .map(|t| {
            json!({
                "rule_id": t.rule_id,
                "fired": t.fired,
                "trace": format_trace(&t.trace, TraceFormat::Pipeline),
            })
        })
        .collect();

    obj.insert(
        "_trace".into(),
        json!({
            "signals": signal_traces,
            "determinations": det_traces,
        }),
    );

    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::node::ConditionNode;
    use crate::engine::pipeline::{self, SignalEntry};
    use crate::scoring::WeightedVote;
    use crate::types::{Outcome, Signal};
    use serde_json::json;

    fn scoring() -> WeightedVote {
        WeightedVote
    }

    fn signal_entry(id: &str, vote: u8, condition: serde_json::Value) -> SignalEntry {
        SignalEntry {
            signal: Signal {
                id: id.into(),
                description: String::new(),
                vote,
            },
            condition: serde_json::from_value::<ConditionNode>(condition).unwrap(),
        }
    }

    fn det_rule(
        id: &str,
        outcome: Outcome,
        condition: serde_json::Value,
    ) -> crate::determination::rule::DeterminationRule {
        serde_json::from_value(json!({
            "id": id,
            "description": "",
            "outcome": outcome,
            "when": condition
        }))
        .unwrap()
    }

    /// Run the full pipeline and assemble the output in one step.
    fn run_and_assemble(
        doc: serde_json::Value,
        signals: &[SignalEntry],
        rules: &[crate::determination::rule::DeterminationRule],
    ) -> Value {
        let result = pipeline::run(doc.clone(), signals, rules, &scoring()).unwrap();
        assemble(doc, &result, signals, &scoring())
    }

    // ── All keys present ──────────────────────────────────────────────────────

    #[test]
    fn all_underscore_keys_present_in_output() {
        let doc = json!({ "x": 1 });
        let out = run_and_assemble(doc, &[], &[]);

        assert!(out.get("_score").is_some(),                  "_score missing");
        assert!(out.get("_outcome").is_some(),                "_outcome missing");
        assert!(out.get("_outcome_source").is_some(),         "_outcome_source missing");
        assert!(out.get("_signals_matched").is_some(),        "_signals_matched missing");
        assert!(out.get("_signals_evaluated").is_some(),      "_signals_evaluated missing");
        assert!(out.get("_signal_contributions").is_some(),   "_signal_contributions missing");
        assert!(out.get("_determination").is_some(),          "_determination missing");
        assert!(out.get("_trace").is_some(),                  "_trace missing");
    }

    // ── Original document fields preserved ────────────────────────────────────

    #[test]
    fn original_document_fields_are_preserved() {
        let doc = json!({ "user": "alice", "risk": 3 });
        let out = run_and_assemble(doc, &[], &[]);

        assert_eq!(out["user"], "alice");
        assert_eq!(out["risk"], 3);
    }

    // ── _score ────────────────────────────────────────────────────────────────

    #[test]
    fn score_is_neutral_when_no_signals_fire() {
        let doc = json!({ "x": 1 });
        let out = run_and_assemble(doc, &[], &[]);
        assert!((out["_score"].as_f64().unwrap() - 7.0).abs() < f64::EPSILON);
    }

    #[test]
    fn score_reflects_matched_signal_vote() {
        let doc = json!({ "event": "login_failure" });
        let signals = vec![signal_entry(
            "fail",
            11,
            json!({ "field": "event", "eq": "login_failure" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert!((out["_score"].as_f64().unwrap() - 11.0).abs() < f64::EPSILON);
    }

    // ── _outcome ──────────────────────────────────────────────────────────────

    #[test]
    fn outcome_default_review() {
        let doc = json!({ "x": 1 });
        let out = run_and_assemble(doc, &[], &[]);
        assert_eq!(out["_outcome"], "review");
    }

    #[test]
    fn outcome_escalate_from_scored_rule() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high_sev",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![det_rule(
            "esc",
            Outcome::Escalate,
            json!({ "field": "_score", "gte": 10.0 }),
        )];
        let out = run_and_assemble(doc, &signals, &rules);
        assert_eq!(out["_outcome"], "escalate");
    }

    #[test]
    fn outcome_close_from_forced_vote_0() {
        let doc = json!({ "event": "benign" });
        let signals = vec![signal_entry(
            "certain_benign",
            0,
            json!({ "field": "event", "eq": "benign" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert_eq!(out["_outcome"], "close");
    }

    #[test]
    fn outcome_escalate_from_forced_vote_14() {
        let doc = json!({ "event": "malicious" });
        let signals = vec![signal_entry(
            "certain_malicious",
            14,
            json!({ "field": "event", "eq": "malicious" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert_eq!(out["_outcome"], "escalate");
    }

    // ── _outcome_source ───────────────────────────────────────────────────────

    #[test]
    fn outcome_source_default() {
        let doc = json!({});
        let out = run_and_assemble(doc, &[], &[]);
        assert_eq!(out["_outcome_source"], "default");
    }

    #[test]
    fn outcome_source_forced() {
        let doc = json!({ "event": "malicious" });
        let signals = vec![signal_entry(
            "certain",
            14,
            json!({ "field": "event", "eq": "malicious" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert_eq!(out["_outcome_source"], "forced");
    }

    #[test]
    fn outcome_source_scored() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high_sev",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![det_rule(
            "esc",
            Outcome::Escalate,
            json!({ "field": "_score", "gte": 10.0 }),
        )];
        let out = run_and_assemble(doc, &signals, &rules);
        assert_eq!(out["_outcome_source"], "scored");
    }

    // ── _signals_matched / _signals_evaluated ─────────────────────────────────

    #[test]
    fn signals_matched_contains_only_fired_signals() {
        let doc = json!({ "login": "failure" });
        let signals = vec![
            signal_entry("fires",     11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("no_fire",   11, json!({ "field": "login", "eq": "success" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let matched = out["_signals_matched"].as_array().unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0], "fires");
    }

    #[test]
    fn signals_evaluated_contains_all_signals() {
        let doc = json!({ "login": "failure" });
        let signals = vec![
            signal_entry("fires",   11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("no_fire", 11, json!({ "field": "login", "eq": "success" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let evaluated = out["_signals_evaluated"].as_array().unwrap();
        assert_eq!(evaluated.len(), 2);
    }

    #[test]
    fn signals_matched_empty_when_nothing_fires() {
        let doc = json!({ "x": 1 });
        let signals = vec![signal_entry(
            "no_fire",
            11,
            json!({ "field": "x", "eq": 99 }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert_eq!(out["_signals_matched"].as_array().unwrap().len(), 0);
        assert_eq!(out["_signals_evaluated"].as_array().unwrap().len(), 1);
    }

    // ── _signal_contributions ─────────────────────────────────────────────────

    #[test]
    fn signal_contributions_empty_when_no_matches() {
        let doc = json!({ "x": 1 });
        let out = run_and_assemble(doc, &[], &[]);
        assert_eq!(out["_signal_contributions"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn signal_contributions_has_vote_and_weight_for_matched() {
        let doc = json!({ "login": "failure" });
        let signals = vec![signal_entry(
            "fail",
            11,
            json!({ "field": "login", "eq": "failure" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        let contribs = out["_signal_contributions"].as_array().unwrap();
        assert_eq!(contribs.len(), 1);
        assert_eq!(contribs[0]["id"],     "fail");
        assert_eq!(contribs[0]["vote"],   11);
        assert_eq!(contribs[0]["weight"], 8);  // vote=11 → distance=4 → weight=8
    }

    #[test]
    fn signal_contributions_only_for_matched_not_all_evaluated() {
        let doc = json!({ "login": "failure" });
        let signals = vec![
            signal_entry("fires",   11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("no_fire", 11, json!({ "field": "login", "eq": "success" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let contribs = out["_signal_contributions"].as_array().unwrap();
        assert_eq!(contribs.len(), 1);
        assert_eq!(contribs[0]["id"], "fires");
    }

    #[test]
    fn signal_contributions_correct_weight_for_extreme_votes() {
        // vote=14 → distance=7 → weight=64
        let doc = json!({ "event": "certain" });
        let signals = vec![signal_entry(
            "certain_bad",
            14,
            json!({ "field": "event", "eq": "certain" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        let contribs = out["_signal_contributions"].as_array().unwrap();
        assert_eq!(contribs[0]["vote"],   14);
        assert_eq!(contribs[0]["weight"], 64);
    }

    #[test]
    fn signal_contributions_multiple_matched_signals() {
        let doc = json!({ "login": "failure", "ip": "bad" });
        let signals = vec![
            signal_entry("a", 11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("b",  8, json!({ "field": "ip",    "eq": "bad" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let contribs = out["_signal_contributions"].as_array().unwrap();
        assert_eq!(contribs.len(), 2);
        // vote=8 → distance=1 → weight=1
        let b = contribs.iter().find(|c| c["id"] == "b").unwrap();
        assert_eq!(b["weight"], 1);
    }

    // ── _determination ────────────────────────────────────────────────────────

    #[test]
    fn determination_null_for_default_outcome() {
        let doc = json!({});
        let out = run_and_assemble(doc, &[], &[]);
        assert!(out["_determination"].is_null());
    }

    #[test]
    fn determination_null_for_forced_outcome() {
        let doc = json!({ "event": "malicious" });
        let signals = vec![signal_entry(
            "certain",
            14,
            json!({ "field": "event", "eq": "malicious" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        assert!(out["_determination"].is_null());
    }

    #[test]
    fn determination_single_string_when_one_rule_fires() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![det_rule(
            "escalate_high",
            Outcome::Escalate,
            json!({ "field": "_score", "gte": 10.0 }),
        )];
        let out = run_and_assemble(doc, &signals, &rules);
        assert_eq!(out["_determination"], "escalate_high");
        assert!(out["_determination"].is_string());
    }

    #[test]
    fn determination_array_when_multiple_rules_fire() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![
            det_rule("r1", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 })),
            det_rule("r2", Outcome::Review,   json!({ "field": "_score", "gte": 8.0  })),
        ];
        let out = run_and_assemble(doc, &signals, &rules);
        let det = out["_determination"].as_array().unwrap();
        assert_eq!(det.len(), 2);
        assert!(det.iter().any(|v| v == "r1"));
        assert!(det.iter().any(|v| v == "r2"));
    }

    // ── _trace ────────────────────────────────────────────────────────────────

    #[test]
    fn trace_has_signals_and_determinations_keys() {
        let doc = json!({});
        let out = run_and_assemble(doc, &[], &[]);
        assert!(out["_trace"]["signals"].is_array());
        assert!(out["_trace"]["determinations"].is_array());
    }

    #[test]
    fn trace_signals_count_matches_all_evaluated() {
        let doc = json!({ "login": "failure" });
        let signals = vec![
            signal_entry("a", 11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("b", 11, json!({ "field": "login", "eq": "success" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let traces = out["_trace"]["signals"].as_array().unwrap();
        assert_eq!(traces.len(), 2);
    }

    #[test]
    fn trace_signal_entries_have_required_fields() {
        let doc = json!({ "login": "failure" });
        let signals = vec![signal_entry(
            "fail",
            11,
            json!({ "field": "login", "eq": "failure" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        let entry = &out["_trace"]["signals"][0];
        assert_eq!(entry["signal_id"], "fail");
        assert_eq!(entry["fired"], true);
        assert!(entry["trace"].is_object());
    }

    #[test]
    fn trace_signal_fired_flag_correct_for_unmatched() {
        let doc = json!({ "login": "failure" });
        let signals = vec![
            signal_entry("fires",   11, json!({ "field": "login", "eq": "failure" })),
            signal_entry("no_fire", 11, json!({ "field": "login", "eq": "success" })),
        ];
        let out = run_and_assemble(doc, &signals, &[]);
        let traces = out["_trace"]["signals"].as_array().unwrap();
        let fires_entry   = traces.iter().find(|t| t["signal_id"] == "fires").unwrap();
        let no_fire_entry = traces.iter().find(|t| t["signal_id"] == "no_fire").unwrap();
        assert_eq!(fires_entry["fired"],   true);
        assert_eq!(no_fire_entry["fired"], false);
    }

    #[test]
    fn trace_determinations_count_matches_evaluated_rules() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![
            det_rule("r1", Outcome::Escalate, json!({ "field": "_score", "gte": 10.0 })),
            det_rule("r2", Outcome::Close,    json!({ "field": "_score", "lt":   4.0 })),
        ];
        let out = run_and_assemble(doc, &signals, &rules);
        let det_traces = out["_trace"]["determinations"].as_array().unwrap();
        assert_eq!(det_traces.len(), 2);
    }

    #[test]
    fn trace_determination_entries_have_required_fields() {
        let doc = json!({ "severity": "high" });
        let signals = vec![signal_entry(
            "high",
            11,
            json!({ "field": "severity", "eq": "high" }),
        )];
        let rules = vec![det_rule(
            "escalate_high",
            Outcome::Escalate,
            json!({ "field": "_score", "gte": 10.0 }),
        )];
        let out = run_and_assemble(doc, &signals, &rules);
        let entry = &out["_trace"]["determinations"][0];
        assert_eq!(entry["rule_id"], "escalate_high");
        assert_eq!(entry["fired"], true);
        assert!(entry["trace"].is_object());
    }

    #[test]
    fn trace_uses_pipeline_format_no_predicate_detail() {
        // Pipeline format must not include actual_value / expected_value / field_absent.
        let doc = json!({ "login": "failure" });
        let signals = vec![signal_entry(
            "fail",
            11,
            json!({ "field": "login", "eq": "failure" }),
        )];
        let out = run_and_assemble(doc, &signals, &[]);
        let trace = &out["_trace"]["signals"][0]["trace"];
        assert!(trace.get("actual_value").is_none(), "pipeline trace must not include actual_value");
        assert!(trace.get("expected_value").is_none(), "pipeline trace must not include expected_value");
        assert!(trace.get("field_absent").is_none(), "pipeline trace must not include field_absent");
        // But type, expr, and status must be present.
        assert!(trace.get("type").is_some());
        assert!(trace.get("expr").is_some());
        assert!(trace.get("status").is_some());
    }

    #[test]
    fn trace_determinations_empty_when_forced_outcome() {
        // Forced outcomes skip determination evaluation entirely.
        let doc = json!({ "event": "malicious" });
        let signals = vec![signal_entry(
            "certain",
            14,
            json!({ "field": "event", "eq": "malicious" }),
        )];
        let rules = vec![det_rule(
            "would_close",
            Outcome::Close,
            json!({ "field": "_score", "gte": 0.0 }),
        )];
        let out = run_and_assemble(doc, &signals, &rules);
        assert_eq!(out["_trace"]["determinations"].as_array().unwrap().len(), 0);
    }
}
