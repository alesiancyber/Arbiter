# Risk-Based Rules Engine — Design Document

> A pure, embeddable, AI-first security rules engine written in Rust.
> Local-first. Auditable. Analyst-ready.

---

## Vision

A lightweight, high-throughput rules engine for security automation that ingests enriched JSON documents, extracts risk signals, scores them, and produces determinations with full condition traces and AI-generated analyst notes — all without external dependencies or cloud data egress.

---

## Core Principles

- **Pure engine** — document in, enriched document out. No enrichment, no external calls, no state between evaluations.
- **Local-first AI** — all model inference runs on-premises. Security data never leaves the network.
- **Auditable by design** — every condition evaluation is traced, every score is explainable.
- **AI-first authoring** — rules are written in JSON, designed for LLM generation against a formal JSON Schema.
- **Horizontally scalable** — stateless evaluation enables embarrassingly parallel deployment.

---

## Architecture Overview

```
Enriched JSON Document
        ↓
┌─────────────────────┐
│       Stage 1       │
│  Signal Extraction  │ → Evaluate all tag conditions against document
│                     │ → Append matched tags + scores to context
└────────┬────────────┘
         ↓
┌─────────────────────┐
│       Stage 2       │
│  Signal Evaluation  │ → Accumulate _score with per-tag contribution caps
│                     │ → Write _score, _tags[], _tag_contributions
└────────┬────────────┘
         ↓
┌─────────────────────┐
│       Stage 3       │
│    Determination    │ → Forced pass (positive beats negative)
│                     │ → Scored pass (threshold evaluation)
│                     │ → Default outcome
└────────┬────────────┘
         ↓
┌─────────────────────┐
│    Explanation      │
│   Worker (async)    │ → Structured trace → analyst notes
│                     │ → Qwen3 local inference via Ollama
└────────┬────────────┘
         ↓
Enriched Document + Trace + Outcome + Analyst Notes
```

---

## Rule File Format

Rules are authored in `.json` or `.yaml` files — structured, machine-readable, with a formal JSON Schema. Designed for LLM generation and human review. No custom parser required — serde handles deserialization directly. Sigma `.yml` files are also accepted and translated transparently at load time.

### Signal File Structure

Signals are grouped by domain into collection files. The loader flattens groups at load time — the engine receives a flat `Vec<Signal>`. Positive/negative grouping is for human authoring clarity only; the engine only sees vote values.

```json
{
  "group": "authentication",
  "version": "1.0",
  "signals": {
    "positive": [
      {
        "id": "failed_login_malicious_ip",
        "description": "Failed login attempt from a known malicious IP address",
        "vote": 11,
        "weight": 2,
        "when": {
          "and": [
            { "field": "login.result", "eq": "7106" },
            { "field": "ip.address.threat", "eq": "malicious" }
          ]
        }
      }
    ],
    "negative": [
      {
        "id": "mfa_verified",
        "description": "Successful MFA verification reduces risk",
        "vote": 2,
        "weight": 3,
        "when": {
          "field": "auth.mfa.result", "eq": "success"
        }
      }
    ]
  }
}
```

> **Terminology:** Rule files use "signals". Internal Rust types and output document use "tags" (`_tags_matched`, `_tag_contributions`, `_tags_evaluated`) — the output vocabulary was locked in early and the internal naming follows it.

### Signal Schema by Scoring System

Signal fields depend on the active scoring system. The engine warns at load time if signal fields don't match.

```json
// weighted_vote (default)
{ "id": "failed_login_malicious_ip", "vote": 11, "weight": 2, ... }

// accumulator
{ "id": "failed_login_malicious_ip", "score": 8, "max_contribution": 16, ... }
```

### Determination File Structure

```json
{
  "group": "escalation",
  "version": "1.0",
  "determinations": [
    {
      "id": "block_known_bad",
      "description": "Immediately escalate requests from terminated users or known malicious IPs",
      "kind": "forced",
      "outcome": "escalate",
      "when": {
        "or": [
          { "field": "ip.reputation", "eq": "known_malicious" },
          { "field": "user.status", "eq": "terminated" }
        ]
      },
      "actions": {
        "priority": "P0",
        "queue": "security-leadership",
        "sla_hours": 0
      }
    },
    {
      "id": "review_high_risk",
      "description": "Flag for review on elevated risk score with failed login signal",
      "kind": "scored",
      "outcome": "review",
      "when": {
        "and": [
          { "field": "_score", "gt": 9.5 },
          { "field": "_tags", "in": ["failed_login_malicious_ip"] }
        ]
      }
    }
  ]
}
```

### Engine Config

```json
{
  "scoring_system": "weighted_vote",
  "thresholds": {
    "true_positive": 10.5,
    "false_positive": 3.5
  },
  "default_outcome": "close",
  "outcome_actions": {
    "escalate": {
      "priority": "P1",
      "queue": "tier2-analysts",
      "sla_hours": 1
    },
    "review": {
      "priority": "P2",
      "queue": "tier1-analysts",
      "sla_hours": 4
    },
    "close": {
      "case.status": "closed"
    }
  }
}
```

---

## Outcomes

Three outcomes only:

| Outcome | Type | Meaning |
|---|---|---|
| `escalate` | Positive | Escalate to higher-tier analyst |
| `review` | Positive | Flag for analyst review |
| `close` | Negative | Dismiss / close the case |

Positive outcomes (`escalate`, `review`) beat negative outcomes (`close`) when forced determinations conflict.

---

## Condition Expression Language

Conditions are structured JSON objects — no string expressions to parse. The condition tree deserializes directly into typed Rust enums via serde.

### Logical Operators

```json
{ "and": [ ...conditions... ] }
{ "or":  [ ...conditions... ] }
{ "not": { ...condition... } }
```

### Comparison Predicates (SIGMA word operators → CEL semantics)

```json
{ "field": "login.result",   "eq":  "7106" }
{ "field": "login.attempts", "neq": 0 }
{ "field": "_score",         "gt":  60 }
{ "field": "login.attempts", "gte": 3 }
{ "field": "risk.score",     "lt":  20 }
{ "field": "risk.score",     "lte": 25 }
```

### Membership (CEL)

```json
{ "field": "login.country", "in": ["CN", "RU", "KP"] }
{ "field": "_tags",         "in": ["failed_login_malicious_ip"] }
```

### String Predicates (CEL + SIGMA)

```json
{ "field": "user.agent",  "contains":    "sqlmap" }
{ "field": "url.path",    "starts_with": "/admin" }
{ "field": "url.path",    "ends_with":   ".php" }
{ "field": "login.result","matches":     "^71\\d{2}$" }
```

> Regex dialect: RE2 (implemented by the Rust `regex` crate). No backtracking — immune to ReDoS.

### Size (CEL `size()`)

```json
{ "field": "event.payload", "size": { "gt": 10000 } }
```

### CIDR (SIGMA)

```json
{ "field": "ip.address", "cidr": "10.0.0.0/8" }
```

### Temporal

```json
{ "field": "event.time", "within": "5m" }
{ "field": "event.time", "within": "24h" }
```

> Duration format: Go `time.ParseDuration` convention — units `s`, `m`, `h` (e.g. `30s`, `5m`, `24h`, `1h30m`).

### Existence (CEL)

```json
{ "exists": "user.risk_score" }
```

### Array Aggregation (Rust Iterator / Python builtins / SQL+SIGMA)

```json
{ "field": "logins[*].result",       "any":            { "eq": "failure" } }
{ "field": "devices[*].trusted",     "all":            { "eq": true } }
{ "field": "logins[*].result",       "count":          { "gt": 5 } }
{ "field": "logins[*].result",       "count":          { "where": { "eq": "failure" }, "gt": 5 } }
{ "field": "logins[*].country",      "count_distinct": { "gt": 3 } }
{ "field": "transactions[*].amount", "sum":            { "gt": 10000 } }
{ "field": "risk[*].score",          "min":            { "lt": 20 } }
{ "field": "risk[*].score",          "max":            { "gt": 80 } }
{ "field": "requests[*].size",       "avg":            { "gt": 500 } }
```

> `count` with a filter uses `where` to separate the filter predicate from the threshold — maps directly to SQL `COUNT(*) WHERE ... HAVING count > N`. The `where` value is the same `AggregationOp` shape used by `any`/`all`.

### Sequence (Elastic EQL)

Ordered event sequence within a time window. Always timestamp-ordered, always windowed.

```json
{
  "field": "events[*]",
  "sequence": [
    { "type": { "eq": "login_failure" } },
    { "type": { "eq": "login_success" } }
  ],
  "within": "5m",
  "timestamp_field": "time"
}
```

Unordered co-occurrence uses `count`/`any`/`all` array predicates instead.

### Synthetic Context Fields

Written into the evaluation context after Stage 1. Available in determination conditions only — the validator rejects them inside tag `when` blocks.

```json
{ "field": "_score", "gt": 60 }
{ "field": "_tags",  "in": ["tag_name"] }
```

`has_tag` predicate dropped — use `{ "field": "_tags", "in": ["tag_name"] }` instead.

---

## Convention Source Map

Every predicate traces to a documented standard. Nothing invented without a reference.

| Predicate | Standard |
|---|---|
| `eq` `neq` `gt` `gte` `lt` `lte` | SIGMA operators → CEL semantics |
| `matches` | CEL |
| `in` (list) | CEL |
| `contains` `starts_with` `ends_with` | CEL + SIGMA (Rust `snake_case`) |
| `size` | CEL `size()` |
| `cidr` | SIGMA |
| `within` + duration format | keyword ours; duration format from Go `time.ParseDuration` |
| `any` `all` | Rust `Iterator` + Python builtins |
| `count` `count_distinct` `sum` `min` `max` `avg` | SQL + SIGMA aggregations |
| `count.where` + threshold | SQL `WHERE` + `HAVING` |
| `sequence` | Elastic EQL |
| `exists` | CEL `has()` — `exists` preferred for JSON clarity |

---

## Scoring Model

Scoring is a named, swappable component defined in engine config. The engine always normalizes to a `0.0–1.0` internal float. Thresholds in config are expressed in the native scale of the active system.

### `ScoringSystem` Trait

```rust
pub trait ScoringSystem {
    fn score_signal(&self, signal: &Signal, matched: bool) -> Option<f64>;
    fn aggregate(&self, votes: &[f64]) -> f64;
    fn normalize(&self, raw: f64) -> f64;        // → 0.0–1.0
    fn native_scale(&self) -> (f64, f64);        // (min, max) for threshold context
}
```

### Built-in Systems

| Name | Description |
|---|---|
| `weighted_vote` | **Default.** 1-14 pH scale. Weighted average of matched signal votes. |
| `accumulator` | v1 model. Signed integer accumulation with `max_contribution` caps. |
| `percentile` | 0-100. Percentage of maximum possible score. |
| `onnx` | Adopter-supplied ONNX model. Engine runs local inference via `ort`. |
| `custom` | Config-defined scale and aggregation function. |

### `weighted_vote` — Default

Modeled on the pH scale. Distance from 7 determines vote weight exponentially, preventing floods of weak signals from overpowering a single critical one. Average of all matched signal votes produces the final score.

| Range | Meaning |
|---|---|
| 1–3 | Confident benign — known good behavior |
| 4–6 | Leaning benign — soft indicators of good |
| 7 | Neutral — present but non-directional |
| 8–10 | Leaning malicious — soft risk indicators |
| 11–13 | Confident malicious — strong risk indicators |
| 14 | Certain malicious — maps to forced determination |

Signal schema: `{ "vote": 11, "weight": 2 }` — vote is the directional value, weight multiplies its influence in the average.

### `accumulator` — v1 Model

| Property | Behaviour |
|---|---|
| `score` | Raw signed integer — positive adds, negative subtracts |
| `max_contribution` | Absolute cap on total contribution from one signal |
| `_score` | Sum of all matched contributions, capped per signal |

Signals that match multiple times accumulate up to `max_contribution` and no further.

---

## Determination Resolution

**Forced** — evaluated first, independent of score.
- All forced determinations are evaluated
- Positive outcome (`escalate`, `review`) beats negative (`close`)
- First positive forced match wins

**Scored** — evaluated only if no forced determination fires.
- All scored determinations evaluated against `_score` and their conditions
- Multiple matches may fire (all outcomes emitted)
- Score must exceed determination threshold AND condition must match

**Default** — if neither fires, engine emits `default_outcome` from config.

---

## Condition Trace

Every condition node records its evaluation result. Built automatically as the AST walks.

```
tag "failed_login_malicious_ip" → MATCHED (score: 8, contribution: 8)
  login.result == "7106"          → PASS  (actual: "7106")
  ip.address.threat == "malicious"→ PASS  (actual: "malicious")

tag "burst_failures" → NOT MATCHED
  logins[*].result count(eq "failure") gt 5 → FAIL (actual: 3)

determination "block_known_bad" → FIRED
  ip.reputation eq "known_malicious" → PASS (actual: "known_malicious")
  user.status eq "terminated"        → SKIP (short-circuited)
```

### Trace Metadata per Node

- Expression (human-readable)
- Result: `PASS`, `FAIL`, `SKIP` (short-circuited)
- Actual value (what the field contained)
- Expected value (what the predicate checked for)
- Field absent flag (field missing from document — affects confidence)

---

## Output Document Fields

The engine enriches the input document in place — same document returned with `_`-prefixed fields appended.

```json
{
  "_score": 10.8,
  "_outcome": "escalate",
  "_determination": {
    "id": "block_known_bad",
    "kind": "forced",
    "description": "Immediately escalate requests from terminated users or known malicious IPs"
  },
  "_determinations_fired": [
    { "id": "block_known_bad", "kind": "forced" },
    { "id": "review_high_risk", "kind": "scored", "score_at_evaluation": 10.8 }
  ],
  "_tags_matched": ["failed_login_malicious_ip", "tor_exit_auth_failure"],
  "_tags_evaluated": 12,
  "_tag_contributions": {
    "failed_login_malicious_ip": 11,
    "tor_exit_auth_failure": 9
  },
  "_actions": {
    "priority": "P1",
    "queue": "tier2-analysts",
    "sla_hours": 1
  },
  "_actions_source": "config",
  "_rule_version": "abc123",
  "_confidence": "high",
  "_trace": { "...": "..." },
  "_explanation": "Escalated due to failed login from malicious IP...",
  "_missing_fields": ["user.risk_score"]
}
```

- `_determination` — the winning determination (forced positive beats forced negative; first positive wins)
- `_determinations_fired` — all that fired; scored determinations include `score_at_evaluation`
- `_actions_source` — `"rule"` if the determination defined `actions`, `"config"` if outcome defaults were used
- `_score` — normalized 0.0–1.0 expressed in the native scale of the active scoring system

---

## AI Explanation Layer

### Architecture
- Runs asynchronously in a separate thread pool — never touches engine latency
- Ollama sidecar exposes OpenAI-compatible API at `localhost:11434`
- Rust async worker posts structured trace, receives analyst notes

### Model
- **Qwen3-8B** (Q4 or Q6 quantization) running on local GPU via Ollama
- Non-thinking mode for routine notes (fast)
- Thinking mode available for high-severity determinations
- Target: ~40–60 tokens/sec on RTX 3080, 4–12 seconds per note

### Template Fallback

A deterministic template-based formatter runs synchronously as a fallback when the model is unavailable or for low-latency paths:

```
Outcome: escalate
Reason:
  ✓ Failed login attempt from a known malicious IP address (score: 8)
  ✓ Authentication failure from tor exit node (score: 6)
  ✗ Burst failures — only 3 failures detected, threshold is 5
  Total score: 14
  Forced match: ip.reputation == "known_malicious"
```

### Confidence Scoring

The score value and `_missing_fields` list together are the confidence signal — no separate confidence scale. Confidence is degraded when:
- Fields referenced in matched conditions were absent from the document
- Matched tag conditions relied on stale timestamp data
- Score is near a threshold boundary

---

## Module Structure

11 modules, strictly one-way dependencies — nothing circular.

```
src/
├── error.rs                    ← crate-wide error enum (thiserror)
├── main.rs                     ← binary entry point
├── types/
│   ├── outcome.rs              ← Outcome enum: Escalate/Review/Close
│   └── tag.rs                  ← TagMatch, TagAccumulator structs
├── field/
│   └── resolver.rs             ← resolve() + resolve_all() via serde_json_path (RFC 9535)
├── predicate/
│   ├── mod.rs
│   └── eval.rs                 ← eval_predicate(predicate, doc, context) -> Result<bool>
├── condition/
│   ├── mod.rs
│   ├── node.rs                 ← ConditionNode enum (serde-deserializable from JSON)
│   └── evaluator.rs            ← eval_condition(node, ctx) -> (bool, TraceNode)
├── trace/
│   ├── mod.rs
│   ├── node.rs                 ← TraceNode enum: Leaf/And/Or/Not/ShortCircuited
│   ├── status.rs               ← EvalStatus: Pass/Fail/Skip
│   └── formatter.rs            ← format trace to human-readable string
├── scoring/
│   ├── mod.rs
│   ├── system.rs               ← ScoringSystem trait
│   ├── weighted_vote.rs        ← 1-14 pH scale, weighted average (default)
│   └── accumulator.rs          ← v1 signed integer with max_contribution cap
├── determination/
│   ├── mod.rs
│   ├── rule.rs                 ← DeterminationRule struct (serde-deserializable)
│   └── resolver.rs             ← forced → scored → default resolution
├── engine/
│   ├── mod.rs
│   ├── context.rs              ← EvalContext: document + mutable state (_score, _tags)
│   └── pipeline.rs             ← run_pipeline(doc, ruleset) -> EngineResult
├── output/
│   ├── mod.rs
│   ├── confidence.rs           ← compute_confidence(trace, score) -> ConfidenceLevel
│   └── assembler.rs            ← assemble output document with all _ fields
├── loader/
│   ├── mod.rs
│   ├── file_loader.rs          ← load .json/.yaml rule files from directory tree
│   ├── sigma.rs                ← Sigma .yml detection + translation to internal AST
│   └── hot_reload.rs           ← Arc<RwLock<RuleSet>> watcher, reload on change
└── explanation/
    ├── mod.rs
    ├── client.rs               ← OllamaClient: HTTP wrapper (reqwest)
    ├── prompt.rs               ← build_prompt(engine_result) -> String
    └── worker.rs               ← tokio task pool, ExplanationRequest/Response
```

> `parser/` eliminated — JSON + serde replaces the pest grammar entirely.

---

## Technology Stack

| Component | Technology |
|---|---|
| Engine | Rust |
| JSON handling | `serde_json` |
| Field path resolution | `serde_json_path` (RFC 9535 JSONPath) |
| Async runtime | `tokio` |
| Local inference | Ollama + Qwen3-8B |
| Fine-tuning | QLoRA via Axolotl or LLaMA-Factory |
| Rule store (future) | SQLite + `sqlite-vec` for embeddings |

---

## Build Order

### Phase 1 — Engine Core
- `error.rs` ✓
- `types/outcome.rs`, `types/tag.rs` ✓
- `field/resolver.rs` ✓
- `predicate/types.rs`, `predicate/eval.rs` ✓
- `condition/node.rs`, `condition/evaluator.rs` ✓
- `trace/status.rs`, `trace/node.rs` ✓
- `scoring/system.rs` — ScoringSystem trait
- `scoring/weighted_vote.rs` — default implementation
- `scoring/accumulator.rs` — v1 implementation
- `engine/context.rs` — EvalContext
- `determination/rule.rs` + `determination/resolver.rs`
- `engine/pipeline.rs` — end-to-end orchestration
- `trace/formatter.rs` — readable output

### Phase 2 — Rule Loading
- `loader/file_loader.rs` — load + deserialize `.json`/`.yaml` rule files from directory tree
- `loader/sigma.rs` — Sigma detection + translation (warn on unsupported constructs)
- `loader/hot_reload.rs` — `Arc<RwLock<RuleSet>>` hot swap
- Rule versioning — hash of loaded rule set written to `_rule_version`
- Load-time semantic validation (forbidden `_score`/`_tags` in signal `when` blocks)
- Load-time scoring system compatibility check

### Phase 3 — Trace & Output
- `trace/formatter.rs` — deterministic, synchronous, no model required
- `output/confidence.rs` — degrade on missing fields, stale timestamps, threshold proximity
- `output/assembler.rs` — all `_` fields written to enriched document

### Phase 4 — Explanation Worker
- `explanation/client.rs` — Ollama HTTP client
- `explanation/prompt.rs` — structured prompt builder
- `explanation/worker.rs` — async tokio task pool
- Thinking mode toggle — non-thinking for routine, thinking for high-severity
- Fallback to template formatter when model unavailable

### Phase 5 — Hardening & Performance
- Benchmark throughput against target (10k–50k events/sec)
- `simd-json` evaluation if `serde_json` is bottleneck
- Rule set regression tests — known document → known outcome assertions
- Fuzz loader inputs
- Load test hot reload under traffic

### Phase 6 — Knowledge Distillation
- Synthetic document generator — parameterised threat scenarios
- Teacher model integration — Qwen3-32B local or cloud API
- Output filter — completeness checker, hallucination detector, style filter
- QLoRA fine-tune pipeline (Axolotl)
- Evaluation harness — student vs teacher on held-out set
- Ollama model swap — deploy fine-tuned adapter

---

## Non-Functional Requirements

| Requirement | Target |
|---|---|
| Throughput (single instance, medium rule set) | 10,000–50,000 events/sec |
| Latency (engine only, p99) | < 1ms |
| Explanation generation | Async, 4–12 sec, does not block engine |
| Rule reload | Hot reload via `Arc<RwLock<RuleSet>>`, zero downtime |
| Horizontal scaling | Stateless — add instances freely, no coordination |
| Data egress | Zero — all inference local |
| Rule versioning | Every output document stamped with `_rule_version` |

---

## Success Criteria for V1

- Engine processes a medium rule set (50–200 tags) at >10,000 events/sec on a single core
- All condition predicates produce correct trace output including actual values and SKIP nodes
- Forced positive determination correctly overrides forced negative on conflict
- Score accumulation respects per-tag `max_contribution` caps
- Async explanation worker produces coherent analyst notes without blocking engine throughput
- Hot reload swaps rule set with zero evaluation errors on in-flight documents
- Output document is self-contained — trace, score, outcome, explanation, missing fields, rule version all present

---

## Out of Scope for V1

- NL → rule generation (engineer authoring assistant)
- Rule gap / coverage detection
- Rule similarity / deduplication via embeddings
- Analyst feedback capture and retraining flywheel
- Determination output as input to subsequent evaluation pass
- Multi-tenant rule isolation
- Rules-as-a-service hosted explanation API
