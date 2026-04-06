use crate::error::{EngineError, Result};
use crate::field::resolver::{resolve, resolve_all};
use crate::predicate::types::{ComparisonOp, ElementTest, Predicate};
use crate::predicate::value_source::ValueSource;
use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;

/// Evaluate a predicate against a JSON document.
///
/// Returns `(matched, actual_value_for_trace, field_absent)`.
///
/// Absent fields are never an error — the engine continues on incomplete
/// documents and the confidence layer degrades instead of crashing.
/// `Err` is returned only for genuinely malformed rule inputs (invalid regex,
/// unparseable CIDR) that should not have passed rule loading.
pub fn eval_predicate(pred: &Predicate, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match pred {
        Predicate::Comparison { path, op, value }   => eval_comparison(path, op, value, doc),
        Predicate::Contains   { path, substring }   => eval_contains(path, substring, doc),
        Predicate::StartsWith { path, prefix }      => eval_starts_with(path, prefix, doc),
        Predicate::EndsWith   { path, suffix }      => eval_ends_with(path, suffix, doc),
        Predicate::Regex      { path, compiled }     => eval_regex(path, compiled, doc),
        Predicate::In         { path, values }      => eval_in(path, values, doc),
        Predicate::Size       { path, op, threshold } => eval_size(path, op, *threshold, doc),
        Predicate::Cidr       { path, cidr }        => eval_cidr(path, cidr, doc),
        Predicate::Within     { path, window }      => eval_within(path, window.as_secs(), doc),
        Predicate::Exists     { path }              => eval_exists(path, doc),
        Predicate::Any        { path, test }         => eval_any(path, test, doc),
        Predicate::All        { path, test }         => eval_all(path, test, doc),
        Predicate::Count      { path, filter, op, threshold } => {
            eval_count(path, filter.as_ref(), op, *threshold, doc)
        }
        Predicate::CountDistinct { path, op, threshold } => {
            eval_count_distinct(path, op, *threshold, doc)
        }
        Predicate::Sum { path, op, threshold } => {
            eval_numeric_agg(path, op, *threshold, NumericAgg::Sum, doc)
        }
        Predicate::Min { path, op, threshold } => {
            eval_numeric_agg(path, op, *threshold, NumericAgg::Min, doc)
        }
        Predicate::Max { path, op, threshold } => {
            eval_numeric_agg(path, op, *threshold, NumericAgg::Max, doc)
        }
        Predicate::Avg { path, op, threshold } => {
            eval_numeric_agg(path, op, *threshold, NumericAgg::Avg, doc)
        }
    }
}

// ─── Scalar ───────────────────────────────────────────────────────────────────

fn eval_comparison(
    path: &str,
    op: &ComparisonOp,
    expected: &ValueSource,
    doc: &Value,
) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let rhs = match expected.resolve(doc)? {
                Some(v) => v,
                None    => return Ok((false, Some(actual.clone()), false)),
            };
            Ok((compare_values(actual, op, &rhs), Some(actual.clone()), false))
        }
    }
}

fn eval_contains(path: &str, source: &ValueSource, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = match source.resolve_str(doc)? {
                Some(sub) => actual.as_str().is_some_and(|s| s.contains(sub.as_str())),
                None      => false,
            };
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_starts_with(path: &str, source: &ValueSource, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = match source.resolve_str(doc)? {
                Some(pfx) => actual.as_str().is_some_and(|s| s.starts_with(pfx.as_str())),
                None      => false,
            };
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_ends_with(path: &str, source: &ValueSource, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = match source.resolve_str(doc)? {
                Some(sfx) => actual.as_str().is_some_and(|s| s.ends_with(sfx.as_str())),
                None      => false,
            };
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_regex(path: &str, compiled: &Regex, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = actual.as_str().is_some_and(|s| compiled.is_match(s));
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_in(path: &str, values: &[Value], doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = values.iter().any(|v| value_eq(actual, v));
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_size(
    path: &str,
    op: &ComparisonOp,
    threshold: i64,
    doc: &Value,
) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let size: i64 = match actual {
                Value::String(s) => s.len() as i64,
                Value::Array(a)  => a.len() as i64,
                // Wrong type: field is present but not measurable — not an error
                _ => return Ok((false, Some(actual.clone()), false)),
            };
            let matched = compare_i64(size, op, threshold);
            // Return the measured size, not the raw value — more useful in trace
            Ok((matched, Some(Value::Number(size.into())), false))
        }
    }
}

fn eval_cidr(path: &str, cidr: &str, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    let network: IpNet = cidr.parse().map_err(|e| EngineError::InvalidCidr {
        cidr: cidr.to_string(),
        reason: format!("{e}"),
    })?;
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            let matched = actual
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .is_some_and(|ip| network.contains(&ip));
            Ok((matched, Some(actual.clone()), false))
        }
    }
}

fn eval_within(path: &str, window_secs: u64, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => {
            // Accept Unix timestamps as i64 or f64
            let ts: i64 = if let Some(i) = actual.as_i64() {
                i
            } else if let Some(f) = actual.as_f64() {
                f as i64
            } else {
                // Field present but not a numeric timestamp — not an error
                return Ok((false, Some(actual.clone()), false));
            };
            let cutoff = chrono::Utc::now().timestamp() - window_secs as i64;
            Ok((ts >= cutoff, Some(actual.clone()), false))
        }
    }
}

fn eval_exists(path: &str, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    match resolve(doc, path)? {
        None         => Ok((false, None, true)),
        Some(actual) => Ok((true, Some(actual.clone()), false)),
    }
}

// ─── Array aggregations ───────────────────────────────────────────────────────

fn apply_element_test(test: &ElementTest, value: &Value) -> bool {
    match test {
        ElementTest::Comparison { op, value: expected } => compare_values(value, op, expected),
        ElementTest::Contains(sub)    => value.as_str().is_some_and(|s| s.contains(sub.as_str())),
        ElementTest::StartsWith(pfx)  => value.as_str().is_some_and(|s| s.starts_with(pfx.as_str())),
        ElementTest::EndsWith(sfx)    => value.as_str().is_some_and(|s| s.ends_with(sfx.as_str())),
        ElementTest::Regex(re)        => value.as_str().is_some_and(|s| re.is_match(s)),
    }
}

fn eval_any(path: &str, test: &ElementTest, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    let values = resolve_all(doc, path)?;
    let matched = !values.is_empty() && values.iter().any(|v| apply_element_test(test, v));
    Ok((matched, None, false))
}

fn eval_all(path: &str, test: &ElementTest, doc: &Value) -> Result<(bool, Option<Value>, bool)> {
    let values = resolve_all(doc, path)?;
    // Conservative: empty array → false. Vacuous truth is misleading in a security context.
    if values.is_empty() {
        return Ok((false, None, false));
    }
    let matched = values.iter().all(|v| apply_element_test(test, v));
    Ok((matched, None, false))
}

fn eval_count(
    path: &str,
    filter: Option<&(ComparisonOp, Value)>,
    op: &ComparisonOp,
    threshold: i64,
    doc: &Value,
) -> Result<(bool, Option<Value>, bool)> {
    let values = resolve_all(doc, path)?;
    let count = match filter {
        Some((fop, fval)) => values.iter().filter(|v| compare_values(v, fop, fval)).count() as i64,
        None              => values.len() as i64,
    };
    let matched = compare_i64(count, op, threshold);
    Ok((matched, Some(Value::Number(count.into())), false))
}

fn eval_count_distinct(
    path: &str,
    op: &ComparisonOp,
    threshold: i64,
    doc: &Value,
) -> Result<(bool, Option<Value>, bool)> {
    let values = resolve_all(doc, path)?;
    // Use JSON-canonical string representation for identity — reliable for strings,
    // booleans, and integers; adequate for Phase 1.
    let distinct: HashSet<String> = values.iter().map(|v| v.to_string()).collect();
    let count = distinct.len() as i64;
    let matched = compare_i64(count, op, threshold);
    Ok((matched, Some(Value::Number(count.into())), false))
}

enum NumericAgg {
    Sum,
    Min,
    Max,
    Avg,
}

fn eval_numeric_agg(
    path: &str,
    op: &ComparisonOp,
    threshold: f64,
    agg: NumericAgg,
    doc: &Value,
) -> Result<(bool, Option<Value>, bool)> {
    let values = resolve_all(doc, path)?;
    let nums: Vec<f64> = values.iter().filter_map(|v| v.as_f64()).collect();

    if nums.is_empty() {
        return Ok((false, None, false));
    }

    let computed = match agg {
        NumericAgg::Sum => nums.iter().sum::<f64>(),
        NumericAgg::Min => nums.iter().cloned().fold(f64::INFINITY, f64::min),
        NumericAgg::Max => nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max),
        NumericAgg::Avg => nums.iter().sum::<f64>() / nums.len() as f64,
    };

    let matched = compare_f64(computed, op, threshold);
    let actual = serde_json::Number::from_f64(computed).map(Value::Number);
    Ok((matched, actual, false))
}

// ─── Comparison helpers ───────────────────────────────────────────────────────

/// Numeric-aware equality. Compares JSON Numbers by their f64 value so that
/// `json!(1)` (stored as i64) and `json!(1.0)` (stored as f64) compare equal.
fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(an), Value::Number(bn)) => {
            an.as_f64().zip(bn.as_f64()).map_or(false, |(af, bf)| af == bf)
        }
        _ => a == b,
    }
}

pub(crate) fn compare_values(actual: &Value, op: &ComparisonOp, expected: &Value) -> bool {
    match op {
        ComparisonOp::Eq  => value_eq(actual, expected),
        ComparisonOp::Neq => !value_eq(actual, expected),
        _ => {
            let Some(a) = actual.as_f64()   else { return false };
            let Some(b) = expected.as_f64() else { return false };
            match op {
                ComparisonOp::Gt  => a > b,
                ComparisonOp::Gte => a >= b,
                ComparisonOp::Lt  => a < b,
                ComparisonOp::Lte => a <= b,
                _ => unreachable!(),
            }
        }
    }
}

fn compare_i64(actual: i64, op: &ComparisonOp, expected: i64) -> bool {
    match op {
        ComparisonOp::Eq  => actual == expected,
        ComparisonOp::Neq => actual != expected,
        ComparisonOp::Gt  => actual > expected,
        ComparisonOp::Gte => actual >= expected,
        ComparisonOp::Lt  => actual < expected,
        ComparisonOp::Lte => actual <= expected,
    }
}

fn compare_f64(actual: f64, op: &ComparisonOp, expected: f64) -> bool {
    match op {
        ComparisonOp::Eq  => actual == expected,
        ComparisonOp::Neq => actual != expected,
        ComparisonOp::Gt  => actual > expected,
        ComparisonOp::Gte => actual >= expected,
        ComparisonOp::Lt  => actual < expected,
        ComparisonOp::Lte => actual <= expected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::predicate::types::ElementTest;
    use serde_json::json;
    use std::time::Duration;

    fn doc() -> Value {
        json!({
            "login": { "result": "failure", "attempts": 3 },
            "ip": { "address": "192.168.1.100" },
            "url": { "path": "/admin/login.php" },
            "logins": [
                { "result": "failure", "country": "CN" },
                { "result": "failure", "country": "RU" },
                { "result": "success", "country": "US" }
            ],
            "transactions": [
                { "amount": 1000.0 },
                { "amount": 5000.0 },
                { "amount": 2500.0 }
            ]
        })
    }

    fn lit(v: serde_json::Value) -> ValueSource { ValueSource::Literal(v) }
    fn lit_str(s: &str) -> ValueSource { ValueSource::Literal(json!(s)) }

    #[test]
    fn comparison_eq_string_matches() {
        let pred = Predicate::Comparison {
            path: "login.result".into(),
            op: ComparisonOp::Eq,
            value: lit(json!("failure")),
        };
        let (matched, actual, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!("failure")));
        assert!(!absent);
    }

    #[test]
    fn comparison_absent_field_returns_false_not_error() {
        let pred = Predicate::Comparison {
            path: "user.risk_score".into(),
            op: ComparisonOp::Eq,
            value: lit(json!(5)),
        };
        let (matched, actual, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
        assert!(actual.is_none());
        assert!(absent);
    }

    #[test]
    fn comparison_gt_numeric() {
        let pred = Predicate::Comparison {
            path: "login.attempts".into(),
            op: ComparisonOp::Gt,
            value: lit(json!(2)),
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn contains_matches_substring() {
        let pred = Predicate::Contains { path: "url.path".into(), substring: lit_str("admin") };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn starts_with_matches() {
        let pred = Predicate::StartsWith { path: "url.path".into(), prefix: lit_str("/admin") };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn ends_with_matches() {
        let pred = Predicate::EndsWith { path: "url.path".into(), suffix: lit_str(".php") };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn regex_matches_pattern() {
        let pred = Predicate::Regex {
            path: "url.path".into(),
            compiled: regex::Regex::new(r"^/admin/.*\.php$").unwrap(),
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn regex_bad_pattern_is_error_via_to_predicate() {
        use crate::condition::node::ConditionNode;
        let node: ConditionNode = serde_json::from_value(
            json!({ "field": "url.path", "matches": "[invalid" })
        ).unwrap();
        let crate::condition::node::ConditionNode::Leaf(leaf) = node else { panic!() };
        assert!(leaf.to_predicate().is_err());
    }

    #[test]
    fn in_matches_member_of_list() {
        let pred = Predicate::In {
            path: "login.result".into(),
            values: vec![json!("success"), json!("failure")],
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn in_misses_non_member() {
        let pred = Predicate::In {
            path: "login.result".into(),
            values: vec![json!("locked"), json!("disabled")],
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
    }

    #[test]
    fn size_reports_array_length() {
        let pred = Predicate::Size { path: "logins".into(), op: ComparisonOp::Gt, threshold: 2 };
        let (matched, actual, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!(3)));
    }

    #[test]
    fn cidr_matches_ip_in_range() {
        let pred = Predicate::Cidr { path: "ip.address".into(), cidr: "192.168.0.0/16".into() };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn cidr_rejects_ip_outside_range() {
        let pred = Predicate::Cidr { path: "ip.address".into(), cidr: "10.0.0.0/8".into() };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
    }

    #[test]
    fn exists_present_field() {
        let pred = Predicate::Exists { path: "login.result".into() };
        let (matched, _, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
        assert!(!absent);
    }

    #[test]
    fn exists_absent_field() {
        let pred = Predicate::Exists { path: "user.risk_score".into() };
        let (matched, _, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
        assert!(absent);
    }

    #[test]
    fn any_matches_when_one_element_satisfies() {
        let pred = Predicate::Any {
            path: "logins[*].result".into(),
            test: ElementTest::Comparison { op: ComparisonOp::Eq, value: json!("success") },
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn any_matches_with_string_contains() {
        let pred = Predicate::Any {
            path: "logins[*].country".into(),
            test: ElementTest::Contains("N".into()),
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // "CN" contains "N"
    }

    #[test]
    fn any_matches_with_regex() {
        let pred = Predicate::Any {
            path: "logins[*].country".into(),
            test: ElementTest::Regex(regex::Regex::new("^C").unwrap()),
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // "CN" matches ^C
    }

    #[test]
    fn all_fails_when_not_every_element_matches() {
        let pred = Predicate::All {
            path: "logins[*].result".into(),
            test: ElementTest::Comparison { op: ComparisonOp::Eq, value: json!("failure") },
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched); // one element is "success"
    }

    #[test]
    fn all_passes_with_string_predicate() {
        let pred = Predicate::All {
            path: "logins[*].result".into(),
            test: ElementTest::Contains("".into()), // every string contains ""
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
    }

    #[test]
    fn count_total_elements() {
        let pred = Predicate::Count {
            path: "logins[*].result".into(),
            filter: None,
            op: ComparisonOp::Eq,
            threshold: 3,
        };
        let (matched, actual, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!(3)));
    }

    #[test]
    fn count_with_filter() {
        let pred = Predicate::Count {
            path: "logins[*].result".into(),
            filter: Some((ComparisonOp::Eq, json!("failure"))),
            op: ComparisonOp::Gt,
            threshold: 1,
        };
        let (matched, actual, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // 2 failures > 1
        assert_eq!(actual, Some(json!(2)));
    }

    #[test]
    fn count_distinct_countries() {
        let pred = Predicate::CountDistinct {
            path: "logins[*].country".into(),
            op: ComparisonOp::Eq,
            threshold: 3,
        };
        let (matched, actual, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!(3)));
    }

    #[test]
    fn sum_aggregation() {
        let pred = Predicate::Sum {
            path: "transactions[*].amount".into(),
            op: ComparisonOp::Gt,
            threshold: 8000.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // 1000 + 5000 + 2500 = 8500 > 8000
    }

    #[test]
    fn min_aggregation() {
        let pred = Predicate::Min {
            path: "transactions[*].amount".into(),
            op: ComparisonOp::Lt,
            threshold: 2000.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // min = 1000 < 2000
    }

    #[test]
    fn max_aggregation() {
        let pred = Predicate::Max {
            path: "transactions[*].amount".into(),
            op: ComparisonOp::Gt,
            threshold: 4000.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // max = 5000 > 4000
    }

    #[test]
    fn avg_aggregation() {
        let pred = Predicate::Avg {
            path: "transactions[*].amount".into(),
            op: ComparisonOp::Gt,
            threshold: 2000.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched); // (1000 + 5000 + 2500) / 3 ≈ 2833 > 2000
    }

    #[test]
    fn within_recent_timestamp_matches() {
        let d = json!({ "event": { "time": chrono::Utc::now().timestamp() } });
        let pred = Predicate::Within {
            path: "event.time".into(),
            window: Duration::from_secs(300),
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(matched);
    }

    #[test]
    fn within_old_timestamp_fails() {
        let d = json!({ "event": { "time": 0_i64 } }); // Unix epoch is not within any recent window
        let pred = Predicate::Within {
            path: "event.time".into(),
            window: Duration::from_secs(300),
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    // ── value_eq cross-type ───────────────────────────────────────────────────

    #[test]
    fn eq_integer_and_float_compare_equal() {
        // json!(1) is stored as i64, json!(1.0) as f64 — value_eq must treat them as equal.
        let pred = Predicate::Comparison {
            path: "login.attempts".into(),
            op: ComparisonOp::Eq,
            value: lit(json!(3.0)), // doc has integer 3
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched, "integer 3 and float 3.0 should compare equal");
    }

    #[test]
    fn in_integer_matches_float_equivalent() {
        // value_eq is used inside eval_in — cross-type should work there too.
        let pred = Predicate::In {
            path: "login.attempts".into(),
            values: vec![json!(3.0)], // doc has integer 3
        };
        let (matched, _, _) = eval_predicate(&pred, &doc()).unwrap();
        assert!(matched, "in: integer 3 should match float 3.0 in list");
    }

    // ── any / all on empty array ──────────────────────────────────────────────

    #[test]
    fn any_on_empty_array_is_false() {
        let d = json!({ "events": [] });
        let pred = Predicate::Any {
            path: "events[*].type".into(),
            test: ElementTest::Comparison { op: ComparisonOp::Eq, value: json!("login") },
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    #[test]
    fn all_on_empty_array_is_false() {
        // Conservative: vacuous truth is misleading in a security context.
        let d = json!({ "devices": [] });
        let pred = Predicate::All {
            path: "devices[*].trusted".into(),
            test: ElementTest::Comparison { op: ComparisonOp::Eq, value: json!(true) },
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched, "all on empty array must be false, not vacuously true");
    }

    // ── size on string ────────────────────────────────────────────────────────

    #[test]
    fn size_reports_string_length() {
        let d = json!({ "token": "abcde" });
        let pred = Predicate::Size {
            path: "token".into(),
            op: ComparisonOp::Eq,
            threshold: 5,
        };
        let (matched, actual, _) = eval_predicate(&pred, &d).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!(5)));
    }

    // ── numeric aggregations on empty array ───────────────────────────────────

    #[test]
    fn sum_on_empty_array_is_false() {
        let d = json!({ "transactions": [] });
        let pred = Predicate::Sum {
            path: "transactions[*].amount".into(),
            op: ComparisonOp::Gt,
            threshold: 0.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    #[test]
    fn min_on_empty_array_is_false() {
        let d = json!({ "scores": [] });
        let pred = Predicate::Min {
            path: "scores[*]".into(),
            op: ComparisonOp::Lt,
            threshold: 100.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    #[test]
    fn max_on_empty_array_is_false() {
        let d = json!({ "scores": [] });
        let pred = Predicate::Max {
            path: "scores[*]".into(),
            op: ComparisonOp::Gt,
            threshold: 0.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    #[test]
    fn avg_on_empty_array_is_false() {
        let d = json!({ "scores": [] });
        let pred = Predicate::Avg {
            path: "scores[*]".into(),
            op: ComparisonOp::Gt,
            threshold: 0.0,
        };
        let (matched, _, _) = eval_predicate(&pred, &d).unwrap();
        assert!(!matched);
    }

    #[test]
    fn count_on_empty_array_is_zero() {
        let d = json!({ "events": [] });
        let pred = Predicate::Count {
            path: "events[*]".into(),
            filter: None,
            op: ComparisonOp::Eq,
            threshold: 0,
        };
        let (matched, actual, _) = eval_predicate(&pred, &d).unwrap();
        assert!(matched);
        assert_eq!(actual, Some(json!(0)));
    }

    // ── string predicates on non-string field ─────────────────────────────────

    #[test]
    fn contains_on_numeric_field_is_false_not_error() {
        let pred = Predicate::Contains {
            path: "login.attempts".into(), // integer, not a string
            substring: lit_str("3"),
        };
        let (matched, _, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
        assert!(!absent); // field is present — just not a string
    }

    #[test]
    fn starts_with_on_numeric_field_is_false_not_error() {
        let pred = Predicate::StartsWith {
            path: "login.attempts".into(),
            prefix: lit_str("3"),
        };
        let (matched, _, absent) = eval_predicate(&pred, &doc()).unwrap();
        assert!(!matched);
        assert!(!absent);
    }
}
