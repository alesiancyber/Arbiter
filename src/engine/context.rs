use serde_json::{json, Value};

/// Evaluation context for a single pipeline run.
///
/// Holds the original document and the mutable state that accumulates as
/// the pipeline progresses through signal evaluation and scoring.
///
/// [`merged_doc`] injects `_score` and `_signals` at the document root so
/// that determination conditions can reference them as ordinary fields.
pub struct EvalContext {
    /// The original input document. Never mutated.
    pub doc: Value,
    /// Score computed by the scoring system after signal evaluation.
    /// Initialised to 7.0 (neutral) and updated once signals are evaluated.
    pub score: f64,
    /// IDs of signals whose conditions matched. Injected as `_signals` into
    /// the merged document for use in determination conditions.
    pub matched_signals: Vec<String>,
}

impl EvalContext {
    /// Create a fresh context for a document. Score defaults to 7.0 (neutral).
    pub fn new(doc: Value) -> Self {
        Self {
            doc,
            score: 7.0,
            matched_signals: Vec::new(),
        }
    }

    /// Return a copy of the document with `_score` and `_signals` injected at
    /// the root level for determination condition evaluation.
    ///
    /// If the document root is not a JSON object the synthetic fields cannot be
    /// inserted; the original document clone is returned unchanged.
    pub fn merged_doc(&self) -> Value {
        let mut merged = self.doc.clone();
        if let Some(obj) = merged.as_object_mut() {
            obj.insert("_score".into(), json!(self.score));
            obj.insert("_signals".into(), json!(self.matched_signals));
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_doc() -> Value {
        json!({ "login": { "result": "failure" } })
    }

    #[test]
    fn merged_doc_injects_score_and_signals() {
        let mut ctx = EvalContext::new(base_doc());
        ctx.score = 11.5;
        ctx.matched_signals = vec!["sig_a".into(), "sig_b".into()];

        let merged = ctx.merged_doc();
        assert_eq!(merged["_score"], json!(11.5));
        assert_eq!(merged["_signals"], json!(["sig_a", "sig_b"]));
    }

    #[test]
    fn merged_doc_preserves_original_fields() {
        let ctx = EvalContext::new(base_doc());
        let merged = ctx.merged_doc();
        assert_eq!(merged["login"]["result"], json!("failure"));
    }

    #[test]
    fn merged_doc_does_not_mutate_original() {
        let mut ctx = EvalContext::new(base_doc());
        ctx.score = 12.0;
        let _ = ctx.merged_doc();
        // original doc must not have _score injected
        assert!(ctx.doc.get("_score").is_none());
    }

    #[test]
    fn merged_doc_defaults_to_neutral_score_and_empty_signals() {
        let ctx = EvalContext::new(base_doc());
        let merged = ctx.merged_doc();
        assert_eq!(merged["_score"], json!(7.0));
        assert_eq!(merged["_signals"], json!([]));
    }

    #[test]
    fn merged_doc_non_object_root_returns_unchanged() {
        // A JSON array root cannot receive injected fields.
        let ctx = EvalContext::new(json!([1, 2, 3]));
        let merged = ctx.merged_doc();
        assert_eq!(merged, json!([1, 2, 3]));
    }
}
