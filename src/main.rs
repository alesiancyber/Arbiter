mod condition;
mod determination;
mod engine;
mod error;
mod field;
mod loader;
mod output;
mod predicate;
mod scoring;
mod trace;
mod types;

use crate::engine::pipeline;
use crate::output::assemble;
use crate::scoring::WeightedVote;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() != 4 {
        eprintln!("Usage: arbiter <signals_dir> <determinations_dir> <doc.json|->");
        eprintln!();
        eprintln!("  signals_dir          Directory containing signal rule .json files");
        eprintln!("  determinations_dir   Directory containing determination rule .json files");
        eprintln!("  doc.json             Path to the JSON document to evaluate, or - for stdin");
        process::exit(1);
    }

    let signals_dir     = Path::new(&args[1]);
    let det_dir         = Path::new(&args[2]);
    let doc_arg         = &args[3];

    // ── Load rules ────────────────────────────────────────────────────────────
    let rules = loader::load(signals_dir, det_dir).unwrap_or_else(|errors| {
        eprintln!("error: failed to load rules ({} error(s)):", errors.len());
        for e in &errors {
            eprintln!("  {e}");
        }
        process::exit(1);
    });

    // ── Read document ─────────────────────────────────────────────────────────
    let doc_text = if doc_arg == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).unwrap_or_else(|e| {
            eprintln!("error: could not read stdin: {e}");
            process::exit(1);
        });
        buf
    } else {
        std::fs::read_to_string(doc_arg).unwrap_or_else(|e| {
            eprintln!("error: could not read {doc_arg}: {e}");
            process::exit(1);
        })
    };

    let doc: serde_json::Value = serde_json::from_str(&doc_text).unwrap_or_else(|e| {
        eprintln!("error: invalid JSON in document: {e}");
        process::exit(1);
    });

    if !doc.is_object() {
        eprintln!("error: document must be a JSON object, got {}", doc_type(&doc));
        process::exit(1);
    }

    // ── Run pipeline ──────────────────────────────────────────────────────────
    let scoring = WeightedVote;
    let result = pipeline::run(doc.clone(), &rules.signals, &rules.determinations, &scoring)
        .unwrap_or_else(|e| {
            eprintln!("error: pipeline failed: {e}");
            process::exit(1);
        });

    // ── Assemble and print output ─────────────────────────────────────────────
    let enriched = assemble(doc, &result, &rules.signals, &scoring);
    println!("{}", serde_json::to_string_pretty(&enriched).unwrap());
}

fn doc_type(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Array(_)  => "array",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::Bool(_)   => "bool",
        serde_json::Value::Null      => "null",
        serde_json::Value::Object(_) => "object",
    }
}
