#![forbid(unsafe_code)]

pub mod backpressure;
pub mod docker;
pub mod file_tailer;
pub mod heartbeat;
pub mod host_metrics;
pub mod parser;
pub mod redactor;

pub use backpressure::{
    BackpressureStats, DEFAULT_CHANNEL_CAPACITY, PriorityReceiver, PrioritySender, SendOutcome,
    priority_channel,
};
pub use docker::{DockerIngestor, should_monitor_container};
pub use file_tailer::FileTailer;
pub use heartbeat::{HeartbeatRunner, send_heartbeat_once};
pub use host_metrics::{
    HostMetricsCollector, HttpHealthProber, HttpProbeResult, current_process_rss_bytes,
    host_uptime_secs,
};
pub use parser::LogParser;
pub use redactor::SecretRedactor;
