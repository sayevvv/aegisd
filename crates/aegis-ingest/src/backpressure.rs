use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_core::IngestEvent;
use tokio::sync::mpsc;

pub const DEFAULT_CHANNEL_CAPACITY: usize = 4096;
const LOW_PRIORITY_SHED_PERCENT: usize = 80;

#[derive(Debug, Default)]
pub struct BackpressureCounters {
    accepted_total: AtomicU64,
    dropped_low_priority_total: AtomicU64,
    dropped_high_priority_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackpressureStats {
    pub accepted_total: u64,
    pub dropped_low_priority_total: u64,
    pub dropped_high_priority_total: u64,
    pub capacity: usize,
    pub in_flight: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Accepted,
    ShedLowPriority,
    FullHighPriority,
    Closed,
}

/// Bounded ingestion sender that sheds `TRACE`/`DEBUG`/`INFO` events once buffer
/// occupancy reaches 80%, preserving headroom for `WARN`/`ERROR`/`FATAL` logs and
/// all metric samples.
#[derive(Clone, Debug)]
pub struct PrioritySender {
    tx: mpsc::Sender<IngestEvent>,
    max_capacity: usize,
    shed_threshold: usize,
    counters: Arc<BackpressureCounters>,
}

pub struct PriorityReceiver {
    rx: mpsc::Receiver<IngestEvent>,
    max_capacity: usize,
    counters: Arc<BackpressureCounters>,
}

pub fn priority_channel(capacity: usize) -> (PrioritySender, PriorityReceiver) {
    let cap = capacity.max(16);
    let shed_threshold = ((cap * LOW_PRIORITY_SHED_PERCENT) / 100).max(1);
    let (tx, rx) = mpsc::channel(cap);
    let counters = Arc::new(BackpressureCounters::default());
    (
        PrioritySender {
            tx,
            max_capacity: cap,
            shed_threshold,
            counters: Arc::clone(&counters),
        },
        PriorityReceiver {
            rx,
            max_capacity: cap,
            counters,
        },
    )
}

impl PrioritySender {
    pub fn in_flight(&self) -> usize {
        self.max_capacity.saturating_sub(self.tx.capacity())
    }

    pub fn stats(&self) -> BackpressureStats {
        BackpressureStats {
            accepted_total: self.counters.accepted_total.load(Ordering::Relaxed),
            dropped_low_priority_total: self
                .counters
                .dropped_low_priority_total
                .load(Ordering::Relaxed),
            dropped_high_priority_total: self
                .counters
                .dropped_high_priority_total
                .load(Ordering::Relaxed),
            capacity: self.max_capacity,
            in_flight: self.in_flight(),
        }
    }

    /// Non-blocking enqueue with priority load-shedding.
    pub fn try_send(&self, event: IngestEvent) -> SendOutcome {
        let is_high = event.is_high_priority();
        if !is_high && self.in_flight() >= self.shed_threshold {
            self.counters
                .dropped_low_priority_total
                .fetch_add(1, Ordering::Relaxed);
            return SendOutcome::ShedLowPriority;
        }

        match self.tx.try_send(event) {
            Ok(()) => {
                self.counters.accepted_total.fetch_add(1, Ordering::Relaxed);
                SendOutcome::Accepted
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if is_high {
                    self.counters
                        .dropped_high_priority_total
                        .fetch_add(1, Ordering::Relaxed);
                    SendOutcome::FullHighPriority
                } else {
                    self.counters
                        .dropped_low_priority_total
                        .fetch_add(1, Ordering::Relaxed);
                    SendOutcome::ShedLowPriority
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => SendOutcome::Closed,
        }
    }

    /// Async enqueue: sheds low-priority logs immediately when occupancy >= 80%,
    /// while awaiting space for high-priority events (`WARN`/`ERROR`/`FATAL` and metrics).
    pub async fn send(&self, event: IngestEvent) -> SendOutcome {
        if !event.is_high_priority() {
            return self.try_send(event);
        }

        match self.tx.send(event).await {
            Ok(()) => {
                self.counters.accepted_total.fetch_add(1, Ordering::Relaxed);
                SendOutcome::Accepted
            }
            Err(_) => SendOutcome::Closed,
        }
    }
}

impl PriorityReceiver {
    pub async fn recv(&mut self) -> Option<IngestEvent> {
        self.rx.recv().await
    }

    pub fn try_recv(&mut self) -> std::result::Result<IngestEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    pub fn stats(&self) -> BackpressureStats {
        BackpressureStats {
            accepted_total: self.counters.accepted_total.load(Ordering::Relaxed),
            dropped_low_priority_total: self
                .counters
                .dropped_low_priority_total
                .load(Ordering::Relaxed),
            dropped_high_priority_total: self
                .counters
                .dropped_high_priority_total
                .load(Ordering::Relaxed),
            capacity: self.max_capacity,
            in_flight: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aegis_core::{LogEvent, LogSourceKind, Severity};

    use super::*;

    fn make_log(severity: Severity, msg: &str) -> IngestEvent {
        IngestEvent::Log(LogEvent {
            timestamp_ms: 1_700_000_000_000,
            source: "flood".into(),
            target: "app".into(),
            source_kind: LogSourceKind::Docker,
            severity,
            message: msg.into(),
            fields: BTreeMap::new(),
        })
    }

    #[tokio::test]
    async fn flood_100k_info_sheds_low_priority_and_preserves_error() {
        let (tx, mut rx) = priority_channel(DEFAULT_CHANNEL_CAPACITY);

        // Blast 100,000 INFO lines without draining the receiver first.
        for i in 0..100_000usize {
            let _ = tx.try_send(make_log(Severity::Info, &format!("noise line {i}")));
        }

        // Inject 1 ERROR and 1 FATAL while channel is saturated with INFO.
        let err_outcome = tx.try_send(make_log(Severity::Error, "critical db outage"));
        let fatal_outcome = tx.try_send(make_log(Severity::Fatal, "panic: null pointer"));
        assert_eq!(err_outcome, SendOutcome::Accepted);
        assert_eq!(fatal_outcome, SendOutcome::Accepted);

        let stats = tx.stats();
        assert!(
            stats.dropped_low_priority_total > 95_000,
            "expected >95k shed INFO logs, got {}",
            stats.dropped_low_priority_total
        );
        assert_eq!(stats.dropped_high_priority_total, 0);
        assert!(stats.in_flight <= DEFAULT_CHANNEL_CAPACITY);

        let mut saw_error = false;
        let mut saw_fatal = false;
        while let Ok(ev) = rx.try_recv() {
            if let IngestEvent::Log(log) = ev {
                if log.severity == Severity::Error && log.message == "critical db outage" {
                    saw_error = true;
                }
                if log.severity == Severity::Fatal && log.message == "panic: null pointer" {
                    saw_fatal = true;
                }
            }
        }

        assert!(saw_error, "ERROR log must survive 100k INFO flood");
        assert!(saw_fatal, "FATAL log must survive 100k INFO flood");
    }
}
