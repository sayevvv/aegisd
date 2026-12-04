#![forbid(unsafe_code)]

pub mod ewma;
pub mod forecaster;
pub mod log_detector;

pub use ewma::{BurstObservation, EwmaBurstDetector, EwmaState};
pub use forecaster::{ForecastResult, MetricAnomalyDetector, ResourceForecaster};
pub use log_detector::LogAnomalyDetector;
