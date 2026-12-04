use std::fs::{File, Metadata};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::config::{FileFormat, FileSourceConfig};
use aegis_core::{Clock, IngestEvent, LogSourceKind, Result};
use aegis_store::AegisStore;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::backpressure::PrioritySender;
use crate::parser::LogParser;

#[cfg(unix)]
fn file_inode(meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &Metadata) -> u64 {
    0
}

/// Logrotate- and copytruncate-safe file tailer backed by SQLite offset checkpoints.
pub struct FileTailer {
    name: String,
    target: String,
    path: PathBuf,
    format: FileFormat,
    store: AegisStore,
    tx: PrioritySender,
    clock: Arc<dyn Clock>,
    parser: LogParser,
    tracked_inode: u64,
    offset: u64,
    open_file: Option<File>,
    pending_bytes: Vec<u8>,
}

impl FileTailer {
    pub fn new(
        cfg: &FileSourceConfig,
        store: AegisStore,
        tx: PrioritySender,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let path_str = cfg.path.to_string_lossy().to_string();
        let saved = store.get_file_offset(&path_str)?;
        let (tracked_inode, offset) = match saved {
            Some(off) => (off.inode, off.byte_offset),
            None => (0, 0),
        };
        let target = cfg.target.clone().unwrap_or_else(|| cfg.name.clone());

        Ok(Self {
            name: cfg.name.clone(),
            target,
            path: cfg.path.clone(),
            format: cfg.format,
            store,
            tx,
            clock,
            parser: LogParser::default(),
            tracked_inode,
            offset,
            open_file: None,
            pending_bytes: Vec::new(),
        })
    }

    /// Reads newly appended lines from the configured file, handling rename-based
    /// rotation and copytruncate resets, and persists the new byte offset checkpoint.
    /// Returns the number of complete log lines processed.
    pub fn poll_once(&mut self) -> Result<usize> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };

        let current_inode = file_inode(&meta);
        let current_len = meta.len();
        let mut emitted = 0usize;

        // Detect rename/recreate rotation: drain any unread tail from the previous file descriptor first.
        if self.tracked_inode != 0 && current_inode != self.tracked_inode {
            if let Some(mut old_file) = self.open_file.take() {
                emitted += self.drain_file_handle(&mut old_file)?;
            }
            debug!(
                source = %self.name,
                old_inode = self.tracked_inode,
                new_inode = current_inode,
                "detected log file rotation by inode change"
            );
            self.tracked_inode = current_inode;
            self.offset = 0;
            self.pending_bytes.clear();
        } else if self.tracked_inode == 0 {
            self.tracked_inode = current_inode;
        } else if current_len < self.offset {
            // Detect copytruncate: same inode, smaller file length than last checkpoint.
            debug!(
                source = %self.name,
                prev_offset = self.offset,
                new_len = current_len,
                "detected file truncation (copytruncate); resetting offset to 0"
            );
            self.offset = 0;
            self.pending_bytes.clear();
            self.open_file = None;
        }

        if self.open_file.is_none() {
            let file = File::open(&self.path)?;
            self.open_file = Some(file);
        }

        if let Some(mut file) = self.open_file.take() {
            let count = self.drain_file_handle(&mut file)?;
            emitted += count;
            self.open_file = Some(file);
        }

        let path_str = self.path.to_string_lossy();
        self.store.upsert_file_offset(
            &path_str,
            self.tracked_inode,
            self.offset,
            self.clock.now_unix_secs(),
        )?;

        Ok(emitted)
    }

    fn drain_file_handle(&mut self, file: &mut File) -> Result<usize> {
        let seek_pos = self.offset + self.pending_bytes.len() as u64;
        file.seek(SeekFrom::Start(seek_pos))?;

        let mut reader = BufReader::new(file);
        let mut chunk = Vec::new();
        reader.read_to_end(&mut chunk)?;
        if chunk.is_empty() {
            return Ok(0);
        }

        self.pending_bytes.extend_from_slice(&chunk);

        let mut emitted = 0usize;
        let mut consumed = 0usize;
        while let Some(rel_nl) = self.pending_bytes[consumed..]
            .iter()
            .position(|&b| b == b'\n')
        {
            let line_end = consumed + rel_nl + 1;
            let raw_slice = &self.pending_bytes[consumed..line_end];
            let line_str = String::from_utf8_lossy(raw_slice);
            if !line_str.trim().is_empty() {
                let event = self.parser.parse_line(
                    &line_str,
                    &self.name,
                    &self.target,
                    LogSourceKind::File,
                    self.format,
                    self.clock.as_ref(),
                );
                let _ = self.tx.try_send(IngestEvent::Log(event));
                emitted += 1;
            }
            consumed = line_end;
        }

        if consumed > 0 {
            self.pending_bytes.drain(..consumed);
            self.offset += consumed as u64;
        }

        Ok(emitted)
    }

    pub async fn run_loop(mut self, poll_interval: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(poll_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = self.poll_once() {
                        warn!(source = %self.name, path = %self.path.display(), error = %err, "file tailer poll error");
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        let _ = self.poll_once();
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;

    use aegis_core::MockClock;
    use tempfile::tempdir;

    use crate::backpressure::priority_channel;

    use super::*;

    #[test]
    fn handles_rename_rotation_copytruncate_and_restart_with_zero_line_loss() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("app.log");
        let rotated_path = dir.path().join("app.log.1");
        let store = AegisStore::open_in_memory().unwrap();
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let (tx, mut rx) = priority_channel(1024);

        let cfg = FileSourceConfig {
            name: "app-log".into(),
            path: log_path.clone(),
            format: FileFormat::Raw,
            target: Some("my-api".into()),
        };

        // 1. Initial writes + partial line write.
        {
            let mut f = File::create(&log_path).unwrap();
            writeln!(f, "INFO line-1").unwrap();
            write!(f, "WARN line-2-part").unwrap();
            f.flush().unwrap();
        }

        let mut tailer = FileTailer::new(&cfg, store.clone(), tx.clone(), clock.clone()).unwrap();
        assert_eq!(tailer.poll_once().unwrap(), 1);

        // Complete the partial line.
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(f, "-completed").unwrap();
            f.flush().unwrap();
        }
        assert_eq!(tailer.poll_once().unwrap(), 1);

        // 2. Rename-based logrotate: write a final line to old file, rename it, write new file.
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(f, "ERROR final-before-rotate").unwrap();
            f.flush().unwrap();
        }
        std::fs::rename(&log_path, &rotated_path).unwrap();
        {
            let mut f = File::create(&log_path).unwrap();
            writeln!(f, "INFO first-after-rotate").unwrap();
            f.flush().unwrap();
        }
        assert_eq!(tailer.poll_once().unwrap(), 2);

        // 3. Simulated daemon restart: new FileTailer loads checkpoint from SQLite without re-reading.
        drop(tailer);
        let mut tailer2 = FileTailer::new(&cfg, store.clone(), tx.clone(), clock.clone()).unwrap();
        assert_eq!(tailer2.poll_once().unwrap(), 0);

        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(f, "INFO after-restart").unwrap();
            f.flush().unwrap();
        }
        assert_eq!(tailer2.poll_once().unwrap(), 1);

        // 4. Copytruncate: truncate file in-place and write a shorter line.
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            writeln!(f, "WARN after-trunc").unwrap();
            f.flush().unwrap();
        }
        assert_eq!(tailer2.poll_once().unwrap(), 1);

        // Collect all emitted messages and verify exact sequence with 0 drops and 0 duplicates.
        let mut messages = Vec::new();
        while let Ok(IngestEvent::Log(ev)) = rx.try_recv() {
            messages.push(ev.message);
        }
        assert_eq!(
            messages,
            vec![
                "INFO line-1",
                "WARN line-2-part-completed",
                "ERROR final-before-rotate",
                "INFO first-after-rotate",
                "INFO after-restart",
                "WARN after-trunc",
            ]
        );
    }
}
