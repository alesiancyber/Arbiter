pub mod context;
pub mod pipeline;

pub use context::EvalContext;
pub use pipeline::{run, EvalResult, SignalEntry, SignalTrace};
