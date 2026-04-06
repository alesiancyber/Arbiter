pub mod determination;
pub mod signal;
pub mod validator;

use crate::determination::rule::{DeterminationFile, DeterminationRule};
use crate::engine::pipeline::SignalEntry;
use crate::error::EngineError;
use crate::loader::determination::validate_determination;
use crate::loader::signal::{validate_signal, SignalFile};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// A load-time error with file and rule context.
///
/// Multiple errors are collected before returning so that all broken rules in
/// all files are reported at once.
#[derive(Debug)]
pub struct LoadError {
    /// The file that produced the error.
    pub file: PathBuf,
    /// The rule ID, if the error is rule-level rather than file-level.
    pub rule_id: Option<String>,
    /// The underlying engine error.
    pub kind: EngineError,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let file = self.file.display();
        match &self.rule_id {
            Some(id) => write!(f, "{file} [{id}]: {}", self.kind),
            None     => write!(f, "{file}: {}", self.kind),
        }
    }
}

/// Rules loaded from disk and ready to pass to [`crate::engine::pipeline::run`].
#[derive(Debug)]
pub struct LoadedRules {
    pub signals: Vec<SignalEntry>,
    pub determinations: Vec<DeterminationRule>,
}

/// Load all signal and determination rules from the given directories.
///
/// Every `.json` file in `signals_dir` is parsed as a [`SignalFile`].
/// Every `.json` file in `determinations_dir` is parsed as a [`DeterminationFile`].
///
/// All errors across all files are collected before returning. If any errors
/// are found, `Err(Vec<LoadError>)` is returned with every problem listed.
///
/// # Validation
/// - Signal votes must be 0–14
/// - Signal and determination IDs must be non-empty
/// - Signal and determination IDs must be unique within their respective sets
/// - Signal conditions must not reference `_score` or `_signals`
pub fn load(
    signals_dir: &Path,
    determinations_dir: &Path,
) -> Result<LoadedRules, Vec<LoadError>> {
    let mut errors: Vec<LoadError> = Vec::new();
    let mut signals: Vec<SignalEntry> = Vec::new();
    let mut determinations: Vec<DeterminationRule> = Vec::new();

    // ── Load signals ─────────────────────────────────────────────────────────
    let signal_files = collect_json_files(signals_dir, &mut errors);
    let mut seen_signal_ids: HashSet<String> = HashSet::new();

    for path in signal_files {
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(LoadError {
                    file: path,
                    rule_id: None,
                    kind: EngineError::Internal(format!("could not read file: {e}")),
                });
                continue;
            }
        };

        let file: SignalFile = match serde_json::from_str(&content) {
            Ok(f) => f,
            Err(e) => {
                errors.push(LoadError {
                    file: path,
                    rule_id: None,
                    kind: EngineError::Internal(format!("invalid JSON: {e}")),
                });
                continue;
            }
        };

        for raw in file.signals {
            let id = raw.id.clone();

            // Duplicate ID check before per-signal validation so both errors
            // surface on the same pass.
            if !id.is_empty() && !seen_signal_ids.insert(id.clone()) {
                errors.push(LoadError {
                    file: path.clone(),
                    rule_id: Some(id.clone()),
                    kind: EngineError::Internal(format!(
                        "duplicate signal id '{id}'"
                    )),
                });
            }

            match validate_signal(raw) {
                Ok(entry) => signals.push(entry),
                Err(kind) => errors.push(LoadError {
                    file: path.clone(),
                    rule_id: Some(id),
                    kind,
                }),
            }
        }
    }

    // ── Load determinations ───────────────────────────────────────────────────
    let det_files = collect_json_files(determinations_dir, &mut errors);
    let mut seen_det_ids: HashSet<String> = HashSet::new();

    for path in det_files {
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(LoadError {
                    file: path,
                    rule_id: None,
                    kind: EngineError::Internal(format!("could not read file: {e}")),
                });
                continue;
            }
        };

        let file: DeterminationFile = match serde_json::from_str(&content) {
            Ok(f) => f,
            Err(e) => {
                errors.push(LoadError {
                    file: path,
                    rule_id: None,
                    kind: EngineError::Internal(format!("invalid JSON: {e}")),
                });
                continue;
            }
        };

        for rule in file.determinations {
            let id = rule.id.clone();

            if !id.is_empty() && !seen_det_ids.insert(id.clone()) {
                errors.push(LoadError {
                    file: path.clone(),
                    rule_id: Some(id.clone()),
                    kind: EngineError::Internal(format!(
                        "duplicate determination id '{id}'"
                    )),
                });
            }

            match validate_determination(&rule) {
                Ok(()) => determinations.push(rule),
                Err(kind) => errors.push(LoadError {
                    file: path.clone(),
                    rule_id: Some(id),
                    kind,
                }),
            }
        }
    }

    if errors.is_empty() {
        Ok(LoadedRules { signals, determinations })
    } else {
        Err(errors)
    }
}

/// Return all `.json` files in a directory, sorted for deterministic ordering.
/// Non-fatal directory read errors are pushed into `errors`.
fn collect_json_files(dir: &Path, errors: &mut Vec<LoadError>) -> Vec<PathBuf> {
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            errors.push(LoadError {
                file: dir.to_path_buf(),
                rule_id: None,
                kind: EngineError::Internal(format!("could not read directory: {e}")),
            });
            return vec![];
        }
    };

    let mut paths: Vec<PathBuf> = read_dir
        .filter_map(|entry| entry.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();

    paths.sort();
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn write(dir: &Path, name: &str, content: &str) {
        fs::write(dir.join(name), content).unwrap();
    }

    fn signal_file(signals: &[(&str, u8)]) -> String {
        let entries: Vec<String> = signals.iter().map(|(id, vote)| {
            format!(r#"{{ "id": "{id}", "description": "test", "vote": {vote}, "when": {{ "field": "x", "eq": "y" }} }}"#)
        }).collect();
        format!(r#"{{ "version": "1.0", "signals": [{}] }}"#, entries.join(","))
    }

    fn det_file(rules: &[(&str, &str)]) -> String {
        let entries: Vec<String> = rules.iter().map(|(id, outcome)| {
            format!(r#"{{ "id": "{id}", "description": "test", "outcome": "{outcome}", "when": {{ "field": "_score", "gte": 7.0 }} }}"#)
        }).collect();
        format!(r#"{{ "version": "1.0", "determinations": [{}] }}"#, entries.join(","))
    }

    // ── Happy path ────────────────────────────────────────────────────────────

    #[test]
    fn loads_valid_signals_and_determinations() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "auth.json", &signal_file(&[("sig_a", 11), ("sig_b", 4)]));
        write(det_dir.path(), "rules.json", &det_file(&[("escalate_high", "escalate")]));

        let result = load(sig_dir.path(), det_dir.path()).unwrap();
        assert_eq!(result.signals.len(), 2);
        assert_eq!(result.determinations.len(), 1);
        assert_eq!(result.signals[0].signal.id, "sig_a");
        assert_eq!(result.determinations[0].id, "escalate_high");
    }

    #[test]
    fn loads_from_multiple_files_in_each_directory() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "file1.json", &signal_file(&[("sig_a", 11)]));
        write(sig_dir.path(), "file2.json", &signal_file(&[("sig_b", 4)]));
        write(det_dir.path(), "det1.json", &det_file(&[("rule_a", "escalate")]));
        write(det_dir.path(), "det2.json", &det_file(&[("rule_b", "close")]));

        let result = load(sig_dir.path(), det_dir.path()).unwrap();
        assert_eq!(result.signals.len(), 2);
        assert_eq!(result.determinations.len(), 2);
    }

    #[test]
    fn ignores_non_json_files() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "signals.json", &signal_file(&[("sig_a", 11)]));
        write(sig_dir.path(), "README.md", "# signals");
        write(sig_dir.path(), "notes.txt", "some notes");

        let result = load(sig_dir.path(), det_dir.path()).unwrap();
        assert_eq!(result.signals.len(), 1);
    }

    #[test]
    fn empty_directories_produce_empty_rules() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        let result = load(sig_dir.path(), det_dir.path()).unwrap();
        assert!(result.signals.is_empty());
        assert!(result.determinations.is_empty());
    }

    // ── Error collection ──────────────────────────────────────────────────────

    #[test]
    fn collects_all_errors_from_all_files() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        // Two files each with one bad signal — both errors must be reported.
        write(sig_dir.path(), "file1.json", &signal_file(&[("bad_vote_1", 15)]));
        write(sig_dir.path(), "file2.json", &signal_file(&[("bad_vote_2", 20)]));

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        assert_eq!(errs.len(), 2, "expected 2 errors, got {}", errs.len());
    }

    #[test]
    fn continues_loading_valid_signals_after_invalid_one() {
        // The valid signal should still appear in errors list context — but
        // since we return Err when any errors exist, we just check error count.
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        // One file with a bad signal followed by a good one.
        write(sig_dir.path(), "mixed.json", r#"{
            "version": "1.0",
            "signals": [
                { "id": "bad", "description": "bad", "vote": 99, "when": { "field": "x", "eq": "y" } },
                { "id": "good", "description": "good", "vote": 8, "when": { "field": "x", "eq": "y" } }
            ]
        }"#);

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        // Only 1 error (the bad vote); the good signal would be loaded if not for the error.
        assert_eq!(errs.len(), 1);
        assert!(errs[0].rule_id.as_deref() == Some("bad"));
    }

    #[test]
    fn invalid_json_file_is_reported_as_file_level_error() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "broken.json", "{ this is not json }");

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].rule_id.is_none(), "file-level error must not have a rule_id");
        assert!(errs[0].to_string().contains("invalid JSON"));
    }

    #[test]
    fn duplicate_signal_id_across_files_is_reported() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "a.json", &signal_file(&[("dup_id", 8)]));
        write(sig_dir.path(), "b.json", &signal_file(&[("dup_id", 10)]));

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        assert!(errs.iter().any(|e| e.to_string().contains("duplicate signal id")));
    }

    #[test]
    fn duplicate_determination_id_across_files_is_reported() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(det_dir.path(), "a.json", &det_file(&[("dup_det", "escalate")]));
        write(det_dir.path(), "b.json", &det_file(&[("dup_det", "close")]));

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        assert!(errs.iter().any(|e| e.to_string().contains("duplicate determination id")));
    }

    #[test]
    fn signal_using_forbidden_field_is_reported() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "bad.json", r#"{
            "version": "1.0",
            "signals": [{
                "id": "forbidden",
                "description": "uses _score",
                "vote": 10,
                "when": { "field": "_score", "gte": 8.0 }
            }]
        }"#);

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].to_string().contains("_score"));
    }

    #[test]
    fn load_error_display_includes_file_and_rule_id() {
        let sig_dir = TempDir::new().unwrap();
        let det_dir = TempDir::new().unwrap();

        write(sig_dir.path(), "signals.json", &signal_file(&[("bad_vote", 15)]));

        let errs = load(sig_dir.path(), det_dir.path()).unwrap_err();
        let msg = errs[0].to_string();
        assert!(msg.contains("signals.json"), "expected filename in error: {msg}");
        assert!(msg.contains("bad_vote"), "expected rule_id in error: {msg}");
    }

    #[test]
    fn nonexistent_directory_is_reported_as_error() {
        let sig_dir = TempDir::new().unwrap();
        let fake_det_dir = Path::new("/nonexistent/path/that/does/not/exist");

        let errs = load(sig_dir.path(), fake_det_dir).unwrap_err();
        assert!(!errs.is_empty());
        assert!(errs[0].to_string().contains("could not read directory"));
    }
}
