#![forbid(unsafe_code)]

pub mod circuit;
pub mod correlator;
pub mod executor;
pub mod forensics;
pub mod state_machine;

pub use circuit::{CircuitBreaker, CircuitDecision};
pub use correlator::{CorrelatorOutcome, IncidentCorrelator};
pub use executor::{ActionExecutor, ExecutionResult, LiveActionExecutor, MockActionExecutor};
pub use forensics::{ForensicReceipt, LogRingBuffer, capture_and_persist};
pub use state_machine::{ApprovalActionResult, ApprovalDecision, HealEngine, HealEvent};
