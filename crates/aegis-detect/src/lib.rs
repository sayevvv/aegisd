#![forbid(unsafe_code)]

pub mod ewma;
pub mod forecaster;
pub mod isolation;
pub mod log_detector;
pub mod markov;

pub use ewma::{BurstObservation, EwmaBurstDetector, EwmaState};
pub use forecaster::{ForecastResult, MetricAnomalyDetector, ResourceForecaster};
pub use isolation::{IsolationForest, OnlineIsolationDetector};
pub use log_detector::LogAnomalyDetector;
pub use markov::{MarkovObservation, MarkovSequenceDetector};
