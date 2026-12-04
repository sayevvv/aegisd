use std::borrow::Cow;
use std::collections::HashMap;

use aegis_core::config::DrainConfig;
use serde::{Deserialize, Serialize};

use crate::masking::{WILDCARD, is_masked_or_has_digit, tokenize_and_mask_into};

/// Computes a deterministic 64-bit FNV-1a hex digest for a log template string.
pub fn template_hash_hex(template: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in template.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainMatch {
    pub cluster_id: u64,
    pub template_hash: String,
    pub template: String,
    pub is_new: bool,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainMatchRef<'a> {
    pub cluster_id: u64,
    pub template_hash: &'a str,
    pub template: &'a str,
    pub is_new: bool,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogClusterSnapshot {
    pub template: String,
    pub template_hash: String,
    pub count: u64,
}

#[derive(Debug, Default)]
struct TreeNode {
    children: HashMap<String, TreeNode>,
    clusters: Vec<usize>,
}

#[derive(Debug)]
struct ClusterSlot {
    cluster_id: u64,
    tokens: Vec<String>,
    template_text: String,
    template_hash: String,
    count: u64,
    leaf_len: usize,
    leaf_keys: Vec<String>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Pure-Rust Drain online log template miner with fixed-depth prefix tree and
/// O(1) arena-backed LRU cluster eviction.
pub struct DrainMiner {
    config: DrainConfig,
    root: HashMap<usize, TreeNode>,
    slots: Vec<Option<ClusterSlot>>,
    free_slots: Vec<usize>,
    active_count: usize,
    next_cluster_id: u64,
    lru_head: Option<usize>,
    lru_tail: Option<usize>,
}

impl DrainMiner {
    pub fn new(config: DrainConfig) -> Self {
        Self {
            config,
            root: HashMap::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            active_count: 0,
            next_cluster_id: 1,
            lru_head: None,
            lru_tail: None,
        }
    }

    pub fn config(&self) -> &DrainConfig {
        &self.config
    }

    pub fn cluster_count(&self) -> usize {
        self.active_count
    }

    /// Zero-copy match API for high-throughput callers.
    pub fn ingest_ref(&mut self, line: &str) -> DrainMatchRef<'_> {
        let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(16);
        tokenize_and_mask_into(line, &mut tokens);
        let (slot_idx, is_new) = self.ingest_tokens(&tokens);
        let slot = self.slots[slot_idx]
            .as_ref()
            .expect("ingested slot must exist");
        DrainMatchRef {
            cluster_id: slot.cluster_id,
            template_hash: &slot.template_hash,
            template: &slot.template_text,
            is_new,
            count: slot.count,
        }
    }

    /// Convenience owned match API.
    pub fn ingest(&mut self, line: &str) -> DrainMatch {
        let m = self.ingest_ref(line);
        DrainMatch {
            cluster_id: m.cluster_id,
            template_hash: m.template_hash.to_string(),
            template: m.template.to_string(),
            is_new: m.is_new,
            count: m.count,
        }
    }

    /// Re-seeds a persisted template directly into the prefix tree without
    /// treating subsequent matching lines as novel.
    pub fn seed_template(&mut self, template_text: &str, initial_count: u64) {
        let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(16);
        for tok in template_text.split_ascii_whitespace() {
            if !tok.is_empty() {
                tokens.push(Cow::Borrowed(tok));
            }
        }
        let (slot_idx, _) = self.ingest_tokens(&tokens);
        if let Some(slot) = self.slots[slot_idx].as_mut() {
            slot.count = slot.count.max(initial_count.max(1));
        }
    }

    /// Exports all active clusters ordered from most-recently-used to least-recently-used.
    pub fn snapshot_clusters(&self) -> Vec<LogClusterSnapshot> {
        let mut out = Vec::with_capacity(self.active_count);
        let mut cursor = self.lru_head;
        while let Some(idx) = cursor {
            if let Some(slot) = self.slots[idx].as_ref() {
                out.push(LogClusterSnapshot {
                    template: slot.template_text.clone(),
                    template_hash: slot.template_hash.clone(),
                    count: slot.count,
                });
                cursor = slot.next;
            } else {
                break;
            }
        }
        out
    }

    fn ingest_tokens(&mut self, tokens: &[Cow<'_, str>]) -> (usize, bool) {
        let token_len = tokens.len();
        let max_prefix_depth = self.config.depth.saturating_sub(2).min(token_len);

        // Step 1: Traverse existing prefix tree (read-only lookup first for zero-alloc hits).
        if let Some(leaf) = self.find_leaf(token_len, tokens, max_prefix_depth)
            && let Some(matched_slot) = find_best_cluster(
                &self.slots,
                self.config.sim_threshold,
                &leaf.clusters,
                tokens,
            )
        {
            self.update_cluster(matched_slot, tokens);
            self.move_to_front(matched_slot);
            return (matched_slot, false);
        }

        // Step 2: Evict LRU cluster if at capacity before inserting a new cluster.
        if self.active_count >= self.config.max_clusters {
            self.evict_lru();
        }

        // Step 3: Navigate/create prefix path and attach new cluster.
        let mut leaf_keys = Vec::with_capacity(max_prefix_depth);
        let node = self.root.entry(token_len).or_default();
        let mut cur = node;

        for tok in tokens.iter().take(max_prefix_depth) {
            let raw_key = if is_masked_or_has_digit(tok.as_ref()) {
                WILDCARD
            } else {
                tok.as_ref()
            };

            let chosen_key = if cur.children.contains_key(raw_key)
                || cur.children.len() < self.config.max_children
            {
                raw_key
            } else {
                WILDCARD
            };

            leaf_keys.push(chosen_key.to_string());
            if !cur.children.contains_key(chosen_key) {
                cur.children
                    .insert(chosen_key.to_string(), TreeNode::default());
            }
            cur = cur
                .children
                .get_mut(chosen_key)
                .expect("inserted child must exist");
        }

        // Check leaf again in case max_children wildcard routing collided with an existing cluster.
        if let Some(matched_slot) = find_best_cluster(
            &self.slots,
            self.config.sim_threshold,
            &cur.clusters,
            tokens,
        ) {
            self.update_cluster(matched_slot, tokens);
            self.move_to_front(matched_slot);
            return (matched_slot, false);
        }

        let owned_tokens: Vec<String> = tokens.iter().map(|t| t.as_ref().to_string()).collect();
        let template_text = owned_tokens.join(" ");
        let template_hash = template_hash_hex(&template_text);
        let cluster_id = self.next_cluster_id;
        self.next_cluster_id += 1;

        let slot = ClusterSlot {
            cluster_id,
            tokens: owned_tokens,
            template_text,
            template_hash,
            count: 1,
            leaf_len: token_len,
            leaf_keys,
            prev: None,
            next: None,
        };

        let slot_idx = if let Some(free) = self.free_slots.pop() {
            self.slots[free] = Some(slot);
            free
        } else {
            self.slots.push(Some(slot));
            self.slots.len() - 1
        };

        cur.clusters.push(slot_idx);
        self.active_count += 1;
        self.push_front(slot_idx);
        (slot_idx, true)
    }

    #[inline]
    fn find_leaf<'a>(
        &'a self,
        token_len: usize,
        tokens: &[Cow<'_, str>],
        max_prefix_depth: usize,
    ) -> Option<&'a TreeNode> {
        let mut cur = self.root.get(&token_len)?;
        for tok in tokens.iter().take(max_prefix_depth) {
            let key = if is_masked_or_has_digit(tok.as_ref()) {
                WILDCARD
            } else {
                tok.as_ref()
            };
            cur = match cur.children.get(key) {
                Some(child) => child,
                None => cur.children.get(WILDCARD)?,
            };
        }
        Some(cur)
    }

    #[inline]
    fn update_cluster(&mut self, slot_idx: usize, tokens: &[Cow<'_, str>]) {
        let slot = self.slots[slot_idx]
            .as_mut()
            .expect("matched slot must exist");
        slot.count += 1;

        let mut changed = false;
        for (tmpl_tok, input_tok) in slot.tokens.iter_mut().zip(tokens.iter()) {
            if tmpl_tok != WILDCARD && tmpl_tok.as_str() != input_tok.as_ref() {
                tmpl_tok.clear();
                tmpl_tok.push_str(WILDCARD);
                changed = true;
            }
        }

        if changed {
            slot.template_text = slot.tokens.join(" ");
            slot.template_hash = template_hash_hex(&slot.template_text);
        }
    }

    #[inline]
    fn push_front(&mut self, idx: usize) {
        let old_head = self.lru_head;
        if let Some(slot) = self.slots[idx].as_mut() {
            slot.prev = None;
            slot.next = old_head;
        }
        if let Some(head_idx) = old_head
            && let Some(head_slot) = self.slots[head_idx].as_mut()
        {
            head_slot.prev = Some(idx);
        } else {
            self.lru_tail = Some(idx);
        }
        self.lru_head = Some(idx);
    }

    #[inline]
    fn move_to_front(&mut self, idx: usize) {
        if self.lru_head == Some(idx) {
            return;
        }
        let (prev, next) = match self.slots[idx].as_ref() {
            Some(s) => (s.prev, s.next),
            None => return,
        };
        if let Some(p) = prev
            && let Some(ps) = self.slots[p].as_mut()
        {
            ps.next = next;
        }
        if let Some(n) = next
            && let Some(ns) = self.slots[n].as_mut()
        {
            ns.prev = prev;
        } else {
            self.lru_tail = prev;
        }
        self.push_front(idx);
    }

    fn evict_lru(&mut self) {
        let Some(tail_idx) = self.lru_tail else {
            return;
        };
        let Some(evicted) = self.slots[tail_idx].take() else {
            return;
        };

        // Unlink tail from doubly-linked LRU list.
        self.lru_tail = evicted.prev;
        if let Some(new_tail) = evicted.prev {
            if let Some(slot) = self.slots[new_tail].as_mut() {
                slot.next = None;
            }
        } else {
            self.lru_head = None;
        }

        // Remove slot index from its leaf node in the prefix tree.
        if let Some(mut cur) = self.root.get_mut(&evicted.leaf_len) {
            let mut valid = true;
            for key in &evicted.leaf_keys {
                if let Some(child) = cur.children.get_mut(key) {
                    cur = child;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid {
                cur.clusters.retain(|&id| id != tail_idx);
            }
        }

        self.free_slots.push(tail_idx);
        self.active_count = self.active_count.saturating_sub(1);
    }
}

#[inline]
fn find_best_cluster(
    slots: &[Option<ClusterSlot>],
    sim_threshold: f64,
    cluster_indices: &[usize],
    tokens: &[Cow<'_, str>],
) -> Option<usize> {
    if cluster_indices.is_empty() {
        return None;
    }
    let len = tokens.len();
    let mut best_slot: Option<usize> = None;
    let mut best_sim: f64 = -1.0;
    let mut best_exact: usize = 0;

    for &slot_idx in cluster_indices {
        let Some(slot) = slots.get(slot_idx).and_then(|s| s.as_ref()) else {
            continue;
        };
        if slot.tokens.len() != len {
            continue;
        }
        if len == 0 {
            return Some(slot_idx);
        }

        let mut exact = 0usize;
        let mut wildcards = 0usize;
        for (tmpl_tok, input_tok) in slot.tokens.iter().zip(tokens.iter()) {
            if tmpl_tok == WILDCARD {
                wildcards += 1;
            } else if tmpl_tok.as_str() == input_tok.as_ref() {
                exact += 1;
            }
        }

        let sim = (exact + wildcards) as f64 / len as f64;
        if sim >= sim_threshold
            && (sim > best_sim || ((sim - best_sim).abs() < f64::EPSILON && exact > best_exact))
        {
            best_sim = sim;
            best_exact = exact;
            best_slot = Some(slot_idx);
        }
    }

    best_slot
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn groups_similar_logs_and_generalizes_variable_tokens() {
        let mut miner = DrainMiner::new(DrainConfig::default());

        let m1 = miner
            .ingest("2026-12-04T10:00:01Z ERROR failed connecting to 10.0.0.1:5432 user alice");
        assert!(m1.is_new);
        assert_eq!(m1.count, 1);

        let m2 =
            miner.ingest("2026-12-04T10:00:02Z ERROR failed connecting to 10.0.0.2:5432 user bob");
        assert!(!m2.is_new);
        assert_eq!(m2.cluster_id, m1.cluster_id);
        assert_eq!(m2.count, 2);
        assert_eq!(m2.template, "<TS> ERROR failed connecting to <IP> user <*>");
    }

    #[test]
    fn lru_eviction_keeps_cluster_count_strictly_bounded() {
        let cfg = DrainConfig {
            depth: 4,
            sim_threshold: 0.5,
            max_children: 100,
            max_clusters: 5,
        };
        let mut miner = DrainMiner::new(cfg);

        for i in 0..20 {
            let line = format!("alpha{i} beta{i} gamma{i} delta{i}");
            // Use distinct alphabetic-only words so each forms a new cluster.
            let word = (b'a' + (i % 26) as u8) as char;
            let _ = miner.ingest(&format!("{word}{word}{word} unique_{i} msg_{word}"));
            let _ = line;
            assert!(miner.cluster_count() <= 5);
        }
        assert_eq!(miner.cluster_count(), 5);
    }

    proptest! {
        #[test]
        fn drain_never_panics_and_never_exceeds_max_clusters(
            lines in prop::collection::vec(".{0,200}", 1..150),
            max_clusters in 1usize..25,
        ) {
            let cfg = DrainConfig {
                depth: 4,
                sim_threshold: 0.4,
                max_children: 10,
                max_clusters,
            };
            let mut miner = DrainMiner::new(cfg);
            for line in &lines {
                let m = miner.ingest_ref(line);
                prop_assert!(m.count >= 1);
                prop_assert!(miner.cluster_count() <= max_clusters);
            }
        }
    }
}
