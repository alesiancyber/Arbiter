# Rules Engine — Build Checklist

## Phase 1 — Engine Core

- [x] `error.rs` — crate-wide error enum
- [x] `types/outcome.rs` — Outcome enum (Escalate/Review/Close)
- [x] `types/tag.rs` — TagMatch, TagAccumulator (accumulator scoring only — will gain ScoringSystem trait peer)
- [x] `field/resolver.rs` — JSONPath adapter (serde_json_path, RFC 9535)
- [x] `predicate/types.rs` — Predicate enum, ComparisonOp, parse_go_duration
- [x] `predicate/eval.rs` — all predicate evaluation logic
- [x] `condition/node.rs` — ConditionNode enum (serde JSON deserialization), LeafPredicate, CountOp with `where`
- [x] `condition/evaluator.rs` — AND/OR/NOT tree walker → (bool, TraceNode)
- [x] `trace/status.rs` + `trace/node.rs` — EvalStatus (Pass/Fail/Skip), TraceNode types
- [ ] `scoring/system.rs` — ScoringSystem trait (score_signal, aggregate, normalize → 0.0–1.0)
- [ ] `scoring/weighted_vote.rs` — 1-14 pH scale, weighted average, default system
- [ ] `scoring/accumulator.rs` — v1 signed integer with max_contribution cap (named impl, not default)
- [ ] `engine/context.rs` — EvalContext (document + mutable _score, _tags, missing_fields)
- [ ] `determination/rule.rs` — DeterminationRule struct (serde-deserializable, includes actions)
- [ ] `determination/resolver.rs` — forced → scored → default; records all fired determinations
- [ ] `engine/pipeline.rs` — end-to-end orchestration
- [ ] `trace/formatter.rs` — human-readable trace output

## Phase 2 — Rule Loading

- [ ] `loader/file_loader.rs` — load + deserialize `.json`/`.yaml` rule files from directory tree
- [ ] `loader/sigma.rs` — Sigma `.yml` detection, translation to internal AST
- [ ] `loader/hot_reload.rs` — `Arc<RwLock<RuleSet>>` hot swap, zero downtime
- [ ] Load-time semantic validation (forbidden `_score`/`_tags` in signal `when` blocks, path syntax)
- [ ] Load-time scoring system compatibility check (warn if signal fields don't match active system)
- [ ] Load-time Sigma warning for unsupported constructs (`near`, `by` grouping) — never silent
- [ ] Rule versioning — hash of loaded rule set → `_rule_version`

## Phase 3 — Trace & Output

- [ ] `output/confidence.rs` — degrade on missing fields, stale timestamps, threshold proximity
- [ ] `output/assembler.rs` — assemble all `_` fields into enriched output document
  - `_score`, `_outcome`, `_determination`, `_determinations_fired`
  - `_tags_matched`, `_tags_evaluated`, `_tag_contributions`
  - `_actions`, `_actions_source`, `_rule_version`, `_confidence`
  - `_trace`, `_explanation`, `_missing_fields`

## Phase 4 — Explanation Worker

- [ ] `explanation/client.rs` — Ollama HTTP client (reqwest)
- [ ] `explanation/prompt.rs` — structured prompt builder stub (contract defined even before model wired)
- [ ] `explanation/worker.rs` — async tokio task pool
- [ ] Thinking mode toggle — non-thinking routine / thinking high-severity
- [ ] Template fallback formatter — synchronous, deterministic, default-on

## Phase 5 — Hardening & Performance

- [ ] YAML-based test harness (describe/it/expect, Mocha-style)
- [ ] Reference test suites for default signal groups
- [ ] Benchmark throughput (target: 10k–50k events/sec single core, <1ms p99)
- [ ] Evaluate `simd-json` if `serde_json` is bottleneck
- [ ] Rule set regression tests — known document → known outcome assertions
- [ ] Fuzz loader inputs
- [ ] Load test hot reload under traffic

## Phase 6 — Knowledge Distillation

- [ ] Synthetic document generator — parameterised threat scenarios
- [ ] Teacher model integration — Qwen3-32B local or cloud API
- [ ] Output filter — completeness, hallucination, style
- [ ] QLoRA fine-tune pipeline (Axolotl or LLaMA-Factory)
- [ ] Evaluation harness — student vs teacher on held-out set
- [ ] Ollama model swap — deploy fine-tuned adapter
