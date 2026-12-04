use aegis_core::Result;
use aegis_store::{AegisStore, LogTemplateRecord};

use crate::tree::DrainMiner;

/// Saves all active Drain clusters for `source` into SQLite so template state
/// survives daemon restarts.
pub fn save_to_store(
    miner: &DrainMiner,
    store: &AegisStore,
    source: &str,
    now_secs: i64,
) -> Result<usize> {
    let clusters = miner.snapshot_clusters();
    for c in &clusters {
        store.upsert_log_template(&LogTemplateRecord {
            id: 0,
            source: source.to_string(),
            template_hash: c.template_hash.clone(),
            template_text: c.template.clone(),
            first_seen: now_secs,
            last_seen: now_secs,
            total_count: c.count,
            ewma_rate: 0.0,
            ewma_var: 0.0,
        })?;
    }
    Ok(clusters.len())
}

/// Reloads previously learned templates for `source` from SQLite into `miner`.
pub fn load_from_store(miner: &mut DrainMiner, store: &AegisStore, source: &str) -> Result<usize> {
    let all = store.load_all_log_templates()?;
    let mut loaded = 0usize;
    for rec in all {
        if rec.source == source {
            miner.seed_template(&rec.template_text, rec.total_count);
            loaded += 1;
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use aegis_core::config::DrainConfig;

    use super::*;

    #[test]
    fn persists_and_reloads_templates_across_restarts() {
        let store = AegisStore::open_in_memory().unwrap();
        let mut miner = DrainMiner::new(DrainConfig::default());
        for i in 0..5 {
            miner.ingest(&format!("INFO request completed status=200 latency={i}ms"));
        }
        let saved = save_to_store(&miner, &store, "api", 1_700_000_000).unwrap();
        assert_eq!(saved, 1);

        let mut restored = DrainMiner::new(DrainConfig::default());
        let loaded = load_from_store(&mut restored, &store, "api").unwrap();
        assert_eq!(loaded, 1);

        let m = restored.ingest("INFO request completed status=200 latency=99ms");
        assert!(
            !m.is_new,
            "reloaded template must not trigger novelty again"
        );
        assert!(m.count >= 6);
    }
}
