use crate::error::{EngineError, Result};
use crate::predicate::value_source::ValueSource;
use regex::Regex;
use serde_json::Value;
use std::time::Duration;

/// Comparison operators in SIGMA word form, mapping to CEL semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComparisonOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl ComparisonOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            ComparisonOp::Eq  => "eq",
            ComparisonOp::Neq => "neq",
            ComparisonOp::Gt  => "gt",
            ComparisonOp::Gte => "gte",
            ComparisonOp::Lt  => "lt",
            ComparisonOp::Lte => "lte",
        }
    }
}

/// A single-element test used by `any` and `all` array aggregations.
///
/// Covers the same predicate kinds as top-level leaf predicates, but operates
/// on each array element directly rather than on a document field path.
/// Regex variants are compiled at construction time.
#[derive(Debug, Clone)]
pub enum ElementTest {
    Comparison { op: ComparisonOp, value: Value },
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Regex(Regex),
}

/// A fully typed, validated predicate ready for evaluation.
///
/// Constructed from `LeafPredicate` (the raw deserialized JSON form) via
/// `condition::node::LeafPredicate::to_predicate()`.
#[derive(Debug, Clone)]
pub enum Predicate {
    // Scalar
    Comparison { path: String, op: ComparisonOp, value: ValueSource },

    // String (CEL + SIGMA)
    Contains   { path: String, substring: ValueSource },
    StartsWith { path: String, prefix: ValueSource },
    EndsWith   { path: String, suffix: ValueSource },
    // Compiled at construction time — no allocation at eval time.
    Regex      { path: String, compiled: Regex },

    // Membership
    In { path: String, values: Vec<Value> },

    // Size — string length or array length (CEL size())
    Size { path: String, op: ComparisonOp, threshold: i64 },

    // Network (SIGMA)
    Cidr { path: String, cidr: String },

    // Temporal — window in Go duration format
    Within { path: String, window: Duration },

    // Existence (CEL)
    Exists { path: String },

    // Array aggregations (Rust Iterator / SQL / SIGMA)
    Any { path: String, test: ElementTest },
    All { path: String, test: ElementTest },
    Count         { path: String, filter: Option<(ComparisonOp, Value)>, op: ComparisonOp, threshold: i64 },
    CountDistinct { path: String, op: ComparisonOp, threshold: i64 },
    Sum           { path: String, op: ComparisonOp, threshold: f64 },
    Min           { path: String, op: ComparisonOp, threshold: f64 },
    Max           { path: String, op: ComparisonOp, threshold: f64 },
    Avg           { path: String, op: ComparisonOp, threshold: f64 },
}

/// Parse a Go-style duration string into a [`Duration`].
///
/// Supported units: `h`, `m`, `s`, `ms`, `us` (or `µs`), `ns`.
/// Compound durations are supported: `"1h30m"`, `"2h45m30s"`.
pub fn parse_go_duration(s: &str) -> Result<Duration> {
    if s.is_empty() {
        return Err(EngineError::InvalidDuration { input: s.to_string() });
    }

    let mut total_nanos: u128 = 0;
    let mut remaining = s;

    while !remaining.is_empty() {
        // Consume leading digits
        let digit_end = remaining
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(remaining.len());

        if digit_end == 0 {
            return Err(EngineError::InvalidDuration { input: s.to_string() });
        }

        let quantity: u64 = remaining[..digit_end]
            .parse()
            .map_err(|_| EngineError::InvalidDuration { input: s.to_string() })?;
        remaining = &remaining[digit_end..];

        // Consume unit: non-digit chars up to next digit or end of string
        let unit_end = remaining
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(remaining.len());

        if unit_end == 0 {
            return Err(EngineError::InvalidDuration { input: s.to_string() });
        }

        let unit = &remaining[..unit_end];
        remaining = &remaining[unit_end..];

        let nanos_per_unit: u128 = match unit {
            "ns"        =>                 1,
            "us" | "µs" =>             1_000,
            "ms"        =>         1_000_000,
            "s"         =>     1_000_000_000,
            "m"         =>    60_000_000_000,
            "h"         => 3_600_000_000_000,
            _ => return Err(EngineError::InvalidDuration { input: s.to_string() }),
        };

        total_nanos = total_nanos
            .checked_add(quantity as u128 * nanos_per_unit)
            .ok_or_else(|| EngineError::InvalidDuration { input: s.to_string() })?;
    }

    let nanos_u64 = u64::try_from(total_nanos)
        .map_err(|_| EngineError::InvalidDuration { input: s.to_string() })?;

    Ok(Duration::from_nanos(nanos_u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seconds() {
        assert_eq!(parse_go_duration("30s").unwrap(), Duration::from_secs(30));
    }

    #[test]
    fn parse_minutes() {
        assert_eq!(parse_go_duration("5m").unwrap(), Duration::from_secs(300));
    }

    #[test]
    fn parse_hours() {
        assert_eq!(parse_go_duration("24h").unwrap(), Duration::from_secs(86400));
    }

    #[test]
    fn parse_compound_hour_minute() {
        assert_eq!(parse_go_duration("1h30m").unwrap(), Duration::from_secs(5400));
    }

    #[test]
    fn parse_compound_hour_minute_second() {
        assert_eq!(parse_go_duration("2h45m30s").unwrap(), Duration::from_secs(9930));
    }

    #[test]
    fn parse_milliseconds() {
        assert_eq!(parse_go_duration("500ms").unwrap(), Duration::from_millis(500));
    }

    #[test]
    fn parse_nanoseconds() {
        assert_eq!(parse_go_duration("100ns").unwrap(), Duration::from_nanos(100));
    }

    #[test]
    fn empty_string_is_error() {
        assert!(parse_go_duration("").is_err());
    }

    #[test]
    fn unknown_unit_is_error() {
        assert!(parse_go_duration("5d").is_err());
    }

    #[test]
    fn missing_unit_is_error() {
        assert!(parse_go_duration("300").is_err());
    }

    #[test]
    fn bare_number_no_unit_is_error() {
        assert!(parse_go_duration("60").is_err());
    }
}
