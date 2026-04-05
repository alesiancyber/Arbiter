/// The evaluation status of a condition node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalStatus {
    /// The condition evaluated to true.
    Pass,
    /// The condition evaluated to false.
    Fail,
    /// The condition was never evaluated — short-circuit logic made the
    /// result determined before this branch was reached.
    /// (false && X kills X in AND; true || X kills X in OR)
    Skip,
}
