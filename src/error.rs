use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    // Field resolution
    #[error("Field path is empty")]
    EmptyFieldPath,

    #[error("Invalid field path segment '{segment}': {reason}")]
    InvalidPathSegment { segment: String, reason: String },

    #[error("Array index {index} out of bounds (length {length}) at path '{path}'")]
    IndexOutOfBounds { index: usize, length: usize, path: String },

    #[error("Expected array at '{path}', found {actual_type}")]
    NotAnArray { path: String, actual_type: String },

    // Predicate evaluation
    #[error("Type mismatch in predicate: expected {expected}, found {actual} at '{path}'")]
    TypeMismatch { expected: String, actual: String, path: String },

    #[error("Invalid regex pattern '{pattern}': {reason}")]
    InvalidRegex { pattern: String, reason: String },

    #[error("Invalid CIDR '{cidr}': {reason}")]
    InvalidCidr { cidr: String, reason: String },

    #[error("Invalid duration '{input}': expected format like 30s, 5m, 24h")]
    InvalidDuration { input: String },

    #[error("Field '{path}' is not a valid timestamp: {reason}")]
    InvalidTimestamp { path: String, reason: String },

    // Scoring
    #[error("Tag '{tag}' score overflows i64")]
    ScoreOverflow { tag: String },

    // Validation
    #[error("Rule '{rule}': '{field}' may not be referenced inside a tag condition")]
    ForbiddenContextField { rule: String, field: String },

    // Internal
    #[error("Internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_are_readable() {
        let e = EngineError::InvalidPathSegment {
            segment: "foo bar".into(),
            reason: "segments may not contain spaces".into(),
        };
        assert!(e.to_string().contains("foo bar"));

        let e = EngineError::IndexOutOfBounds {
            index: 5,
            length: 3,
            path: "logins[5]".into(),
        };
        assert!(e.to_string().contains("out of bounds"));

        let e = EngineError::ForbiddenContextField {
            rule: "my_tag".into(),
            field: "_score".into(),
        };
        assert!(e.to_string().contains("_score"));
        assert!(e.to_string().contains("my_tag"));
    }
}
