//! Pure fewest-snapshots freed-space optimizer.
//!
//! Given an [`Index`] and a target number of bytes, this module selects the
//! smallest set of snapshot root ids whose deletion would free at least that
//! many bytes according to [`Index::freed_bytes`]. It performs no filesystem
//! or I/O work and has no dependencies beyond the standard library and the
//! pure model types.
//!
//! # Selection semantics
//!
//! Only snapshots that appear in at least one positive-byte, potentially
//! freeable group are candidates. A group is potentially freeable when it has
//! a non-empty owner set and every owner is a known snapshot root id; live
//! roots, unknown owner ids, and groups owned by any of them are never freed
//! and are ignored for optimization. Zero-byte freeable groups cannot help
//! reach a positive target (and `target_bytes == 0` returns an empty selection
//! before candidate construction), so their owners are not candidates either.
//! This matches [`Index::freed_bytes`] for all byte totals.
//!
//! Results are deterministic:
//!
//! 1. prefer the fewest selected snapshots,
//! 2. among equal cardinality, prefer the selection freeing the most bytes,
//! 3. among ties, prefer the lexicographically smaller sorted root-id list.
//!
//! The exact solver is branch-and-bound with iterative deepening on the
//! selection cardinality and safe admissible pruning. If the configured node
//! budget is exhausted before optimality is proven, the optimizer falls back
//! to a deterministic greedy selection and sets [`SelectionSuggestion::exact`]
//! to `false`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::model::Index;

/// Default maximum number of branch-and-bound nodes searched by the exact
/// solver before falling back to greedy selection.
pub const DEFAULT_MAX_SEARCH_NODES: usize = 1_000_000;

/// Options controlling the exact optimizer search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptimizeOptions {
    /// Maximum number of branch-and-bound search nodes to visit.
    ///
    /// When the budget is exhausted before the exact optimum is proven, the
    /// optimizer falls back to deterministic greedy selection and reports
    /// `exact: false`. A budget of `0` always uses the greedy fallback for
    /// non-zero targets.
    pub max_search_nodes: usize,
}

impl Default for OptimizeOptions {
    fn default() -> Self {
        Self {
            max_search_nodes: DEFAULT_MAX_SEARCH_NODES,
        }
    }
}

/// A selection of snapshots that reaches the requested freed-space target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionSuggestion {
    /// Selected snapshot root ids, sorted in ascending order.
    pub snapshot_root_ids: Vec<u64>,
    /// Bytes freed by this selection, matching [`Index::freed_bytes`].
    pub freed_bytes: u64,
    /// `true` when the solver proved this selection is optimal according to
    /// the documented ordering (minimum cardinality, then maximum freed bytes,
    /// then lexicographically smallest sorted root-id list).
    ///
    /// `false` means the search node budget was exhausted and the selection
    /// came from the deterministic greedy fallback. It still reaches the
    /// target whenever the target is reachable, and is deterministic, but it
    /// may not be optimal.
    pub exact: bool,
}

/// Error returned when no selection can reach the requested target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptimizeError {
    /// Even selecting every snapshot frees less than the requested target.
    Unreachable {
        /// The most bytes any snapshot selection can free.
        max_freeable_bytes: u64,
    },
}

impl fmt::Display for OptimizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { max_freeable_bytes } => write!(
                f,
                "target cannot be reached: at most {max_freeable_bytes} bytes can be freed by deleting all snapshots"
            ),
        }
    }
}

impl std::error::Error for OptimizeError {}

/// Find a selection of snapshots with the fewest snapshots that frees at least
/// `target_bytes`, using default [`OptimizeOptions`].
///
/// See [`fewest_snapshots_to_free_with_options`] for full semantics.
pub fn fewest_snapshots_to_free(
    index: &Index,
    target_bytes: u64,
) -> Result<SelectionSuggestion, OptimizeError> {
    fewest_snapshots_to_free_with_options(index, target_bytes, &OptimizeOptions::default())
}

/// Find a selection of snapshots with the fewest snapshots that frees at least
/// `target_bytes`.
///
/// The result is deterministic. For equal cardinality the selection freeing
/// the most bytes wins, and remaining ties are broken by the lexicographically
/// smaller sorted root-id list.
///
/// Live roots and unknown owner ids are never selectable, matching
/// [`Index::freed_bytes`]. A `target_bytes` of `0` returns an empty selection
/// with `freed_bytes == 0` and `exact == true`.
///
/// If even selecting every snapshot frees less than `target_bytes`, returns
/// [`OptimizeError::Unreachable`] with the maximum freeable bytes.
pub fn fewest_snapshots_to_free_with_options(
    index: &Index,
    target_bytes: u64,
    options: &OptimizeOptions,
) -> Result<SelectionSuggestion, OptimizeError> {
    if target_bytes == 0 {
        return Ok(SelectionSuggestion {
            snapshot_root_ids: Vec::new(),
            freed_bytes: 0,
            exact: true,
        });
    }

    let all_snapshot_roots = index.snapshot_root_ids();
    let max_freeable_bytes = index.freed_bytes(all_snapshot_roots);
    if target_bytes > max_freeable_bytes {
        return Err(OptimizeError::Unreachable { max_freeable_bytes });
    }

    let prepared = Prepared::new(index);
    if prepared.candidates.is_empty() {
        // Reachability above guarantees this is only possible when the target
        // cannot actually be reached; keep the error explicit and panic-free.
        return Err(OptimizeError::Unreachable { max_freeable_bytes });
    }

    let target = u128::from(target_bytes);
    let (indices, exact) = match solve_exact(&prepared, target, options.max_search_nodes) {
        ExactOutcome::Solved(indices) => (indices, true),
        ExactOutcome::BudgetExhausted => (greedy(&prepared, target), false),
    };

    let snapshot_root_ids: Vec<u64> = indices
        .iter()
        .map(|&candidate| prepared.candidates[candidate])
        .collect();
    let freed_bytes = index.freed_bytes(&snapshot_root_ids);
    Ok(SelectionSuggestion {
        snapshot_root_ids,
        freed_bytes,
        exact,
    })
}

/// Internal representation of potentially freeable groups over candidate
/// indices.
struct Prepared {
    /// Sorted snapshot root ids appearing in at least one positive-byte,
    /// potentially freeable group.
    candidates: Vec<u64>,
    /// Bytes per positive-byte potentially freeable group.
    group_bytes: Vec<u64>,
    /// Initial number of unselected owners per group.
    initial_remaining: Vec<usize>,
    /// Group indices containing each candidate.
    adj: Vec<Vec<usize>>,
    /// Maximum owner count across all groups.
    max_owners: usize,
}

impl Prepared {
    fn new(index: &Index) -> Self {
        let snapshot_roots = index.snapshot_root_ids();
        let mut raw_groups: Vec<(Vec<u64>, u64)> = Vec::new();
        let mut candidate_set: BTreeSet<u64> = BTreeSet::new();

        for group in &index.groups {
            if group.owners.is_empty() || group.bytes == 0 {
                continue;
            }
            let mut owners: BTreeSet<u64> = BTreeSet::new();
            let mut freeable = true;
            for &owner in &group.owners {
                if !snapshot_roots.contains(&owner) {
                    freeable = false;
                    break;
                }
                owners.insert(owner);
            }
            if !freeable || owners.is_empty() {
                continue;
            }
            for &owner in &owners {
                candidate_set.insert(owner);
            }
            raw_groups.push((owners.into_iter().collect(), group.bytes));
        }

        let candidates: Vec<u64> = candidate_set.into_iter().collect();
        let index_by_root: BTreeMap<u64, usize> = candidates
            .iter()
            .enumerate()
            .map(|(candidate, &root_id)| (root_id, candidate))
            .collect();

        let mut group_bytes = Vec::with_capacity(raw_groups.len());
        let mut initial_remaining = Vec::with_capacity(raw_groups.len());
        let mut adj = vec![Vec::new(); candidates.len()];
        let mut max_owners = 0usize;

        for (owners, bytes) in raw_groups {
            let group_index = group_bytes.len();
            let mapped: Vec<usize> = owners
                .into_iter()
                .map(|owner| index_by_root[&owner])
                .collect();
            max_owners = max_owners.max(mapped.len());
            for &candidate in &mapped {
                adj[candidate].push(group_index);
            }
            group_bytes.push(bytes);
            initial_remaining.push(mapped.len());
        }

        Self {
            candidates,
            group_bytes,
            initial_remaining,
            adj,
            max_owners,
        }
    }
}

enum ExactOutcome {
    Solved(Vec<usize>),
    BudgetExhausted,
}

struct Search<'a> {
    prepared: &'a Prepared,
    remaining: Vec<usize>,
    /// `bucket[r]` is the sum of bytes of unfreed groups with `r` unselected
    /// owners. Bucket 0 is unused because freed groups are accumulated in
    /// `freed` and removed from the buckets.
    bucket: Vec<u128>,
    freed: u128,
    chosen: Vec<usize>,
    best_selection: Option<Vec<usize>>,
    best_freed: u128,
    target: u128,
    nodes: usize,
    max_nodes: usize,
    exhausted: bool,
}

impl<'a> Search<'a> {
    fn new(prepared: &'a Prepared, target: u128, max_nodes: usize) -> Self {
        Self {
            prepared,
            remaining: vec![0; prepared.initial_remaining.len()],
            bucket: vec![0; prepared.max_owners + 1],
            freed: 0,
            chosen: Vec::new(),
            best_selection: None,
            best_freed: 0,
            target,
            nodes: 0,
            max_nodes,
            exhausted: false,
        }
    }

    fn reset_for_cardinality(&mut self) {
        let prepared = self.prepared;
        self.remaining.clone_from(&prepared.initial_remaining);
        self.bucket.fill(0);
        for (group, &bytes) in prepared.group_bytes.iter().enumerate() {
            let remaining = self.remaining[group];
            self.bucket[remaining] += u128::from(bytes);
        }
        self.freed = 0;
        self.chosen.clear();
        self.best_selection = None;
        self.best_freed = 0;
    }

    fn add(&mut self, candidate: usize) {
        let prepared = self.prepared;
        for &group in &prepared.adj[candidate] {
            let bytes = u128::from(prepared.group_bytes[group]);
            let remaining = self.remaining[group];
            self.bucket[remaining] -= bytes;
            let new_remaining = remaining - 1;
            self.remaining[group] = new_remaining;
            if new_remaining == 0 {
                self.freed += bytes;
            } else {
                self.bucket[new_remaining] += bytes;
            }
        }
    }

    fn remove(&mut self, candidate: usize) {
        let prepared = self.prepared;
        for &group in &prepared.adj[candidate] {
            let bytes = u128::from(prepared.group_bytes[group]);
            let remaining = self.remaining[group];
            if remaining == 0 {
                self.freed -= bytes;
            } else {
                self.bucket[remaining] -= bytes;
            }
            let new_remaining = remaining + 1;
            self.remaining[group] = new_remaining;
            self.bucket[new_remaining] += bytes;
        }
    }

    /// Upper bound on freed bytes after adding at most `slots` more
    /// candidates. Any unfreed group needing more than `slots` remaining
    /// owners cannot be freed, so summing the rest is admissible.
    fn upper_bound(&self, slots: usize) -> u128 {
        let mut bound = self.freed;
        let limit = slots.min(self.bucket.len().saturating_sub(1));
        for &bucket_bytes in &self.bucket[1..=limit] {
            bound = bound.saturating_add(bucket_bytes);
        }
        bound
    }

    /// Whether the lexicographically smallest possible completion from this
    /// node is greater than or equal to `best`.
    fn min_completion_ge_best(&self, start: usize, slots: usize, best: &[usize]) -> bool {
        let completion = self.chosen.iter().copied().chain(start..start + slots);
        for (candidate, &best_candidate) in completion.zip(best.iter()) {
            match candidate.cmp(&best_candidate) {
                Ordering::Less => return false,
                Ordering::Greater => return true,
                Ordering::Equal => {}
            }
        }
        true
    }

    fn search(&mut self, start: usize, slots: usize) {
        if self.exhausted {
            return;
        }
        if self.nodes >= self.max_nodes {
            self.exhausted = true;
            return;
        }
        self.nodes += 1;

        let candidate_count = self.prepared.candidates.len();
        if slots > candidate_count.saturating_sub(start) {
            return;
        }

        let upper = self.upper_bound(slots);
        if upper < self.target {
            return;
        }
        if let Some(best) = self.best_selection.as_ref() {
            if upper < self.best_freed {
                return;
            }
            if upper == self.best_freed && self.min_completion_ge_best(start, slots, best) {
                return;
            }
        }

        if slots == 0 {
            if self.freed >= self.target {
                let improves = match self.best_selection.as_ref() {
                    None => true,
                    Some(best) => {
                        self.freed > self.best_freed
                            || (self.freed == self.best_freed && self.chosen < *best)
                    }
                };
                if improves {
                    self.best_freed = self.freed;
                    self.best_selection = Some(self.chosen.clone());
                }
            }
            return;
        }

        let last = candidate_count - slots;
        for candidate in start..=last {
            if self.exhausted {
                return;
            }
            self.chosen.push(candidate);
            self.add(candidate);
            self.search(candidate + 1, slots - 1);
            self.remove(candidate);
            self.chosen.pop();
            if self.exhausted {
                return;
            }
        }
    }
}

fn solve_exact(prepared: &Prepared, target: u128, max_nodes: usize) -> ExactOutcome {
    let mut search = Search::new(prepared, target, max_nodes);
    let candidate_count = prepared.candidates.len();

    for cardinality in 1..=candidate_count {
        search.reset_for_cardinality();
        search.search(0, cardinality);
        if search.exhausted {
            return ExactOutcome::BudgetExhausted;
        }
        if let Some(best) = search.best_selection.take() {
            return ExactOutcome::Solved(best);
        }
    }

    // Reachability is checked by the caller, so this should be unreachable in
    // practice. Treat it as a budget fallback rather than panicking; greedy
    // over all candidates still returns a selection that reaches the target.
    ExactOutcome::BudgetExhausted
}

/// Deterministic greedy fallback: repeatedly add the unselected snapshot with
/// the largest marginal freed bytes, breaking ties by smaller root id. If all
/// remaining snapshots have zero marginal gain, the smallest remaining root id
/// is still added so the loop always makes progress and eventually frees the
/// maximum reachable bytes.
fn greedy(prepared: &Prepared, target: u128) -> Vec<usize> {
    let candidate_count = prepared.candidates.len();
    let mut remaining = prepared.initial_remaining.clone();
    let mut selected = vec![false; candidate_count];
    let mut freed: u128 = 0;
    let mut selected_count = 0usize;

    while freed < target && selected_count < candidate_count {
        let mut best: Option<(usize, u128)> = None;
        for candidate in 0..candidate_count {
            if selected[candidate] {
                continue;
            }
            let mut marginal: u128 = 0;
            for &group in &prepared.adj[candidate] {
                if remaining[group] == 1 {
                    marginal += u128::from(prepared.group_bytes[group]);
                }
            }
            match best {
                None => best = Some((candidate, marginal)),
                Some((_, best_marginal)) if marginal > best_marginal => {
                    best = Some((candidate, marginal));
                }
                Some(_) => {}
            }
        }

        let Some((candidate, marginal)) = best else {
            break;
        };
        selected[candidate] = true;
        selected_count += 1;
        for &group in &prepared.adj[candidate] {
            remaining[group] -= 1;
        }
        freed += marginal;
    }

    (0..candidate_count)
        .filter(|&candidate| selected[candidate])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Filesystem, Group, LiveRoot, Snapshot, Totals};

    fn snapshot(root_id: u64) -> Snapshot {
        Snapshot {
            id: format!("snapper:{root_id}"),
            root_id,
            parent_root_id: None,
            source_root_id: None,
            parent_uuid: None,
            path: format!("/.snapshots/{root_id}/snapshot"),
            manager: "snapper".to_string(),
            config: Some("root".to_string()),
            display_name: root_id.to_string(),
            timestamp: None,
            description: None,
        }
    }

    fn live(root_id: u64) -> LiveRoot {
        LiveRoot {
            root_id,
            path: format!("/live/{root_id}"),
        }
    }

    fn group(owners: &[u64], bytes: u64) -> Group {
        Group {
            owners: owners.to_vec(),
            bytes,
        }
    }

    fn make_index(snapshot_ids: &[u64], live_ids: &[u64], groups: Vec<Group>) -> Index {
        let accounted = groups
            .iter()
            .fold(0u64, |total, group| total.saturating_add(group.bytes));
        Index {
            scanned_at: "2026-12-29T12:00:00Z".to_string(),
            filesystem: Filesystem {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mountpoint: "/".to_string(),
                generation_start: 42,
                generation_end: 42,
                stale: false,
            },
            snapshots: snapshot_ids.iter().copied().map(snapshot).collect(),
            live_roots: live_ids.iter().copied().map(live).collect(),
            totals: Totals {
                accounted_data_bytes: accounted,
                unexplained_data_bytes: 0,
                data_used_bytes: accounted,
                metadata_used_bytes: 0,
                system_used_bytes: 0,
                accounted_metadata_bytes: 0,
                unexplained_metadata_bytes: 0,
            },
            groups,
            metadata_groups: Vec::new(),
            files: Vec::new(),
        }
    }

    fn assert_suggestion_consistent(index: &Index, target: u64, suggestion: &SelectionSuggestion) {
        assert!(
            suggestion.freed_bytes >= target,
            "selection {:?} frees {} < target {target}",
            suggestion.snapshot_root_ids,
            suggestion.freed_bytes
        );
        assert_eq!(
            suggestion.freed_bytes,
            index.freed_bytes(&suggestion.snapshot_root_ids)
        );
        let mut sorted = suggestion.snapshot_root_ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(suggestion.snapshot_root_ids, sorted);
        let snapshots = index.snapshot_root_ids();
        assert!(
            suggestion
                .snapshot_root_ids
                .iter()
                .all(|root_id| snapshots.contains(root_id)),
            "selection contains non-snapshot ids: {:?}",
            suggestion.snapshot_root_ids
        );
    }

    #[test]
    fn zero_target_returns_empty_exact_selection() {
        let index = make_index(
            &[101, 102],
            &[100],
            vec![group(&[101], 100), group(&[101, 102], 500)],
        );
        for options in [
            OptimizeOptions::default(),
            OptimizeOptions {
                max_search_nodes: 0,
            },
        ] {
            let suggestion = fewest_snapshots_to_free_with_options(&index, 0, &options).unwrap();
            assert_eq!(
                suggestion,
                SelectionSuggestion {
                    snapshot_root_ids: Vec::new(),
                    freed_bytes: 0,
                    exact: true,
                }
            );
        }
        assert_eq!(
            fewest_snapshots_to_free(&index, 0).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: Vec::new(),
                freed_bytes: 0,
                exact: true,
            }
        );
    }

    #[test]
    fn unreachable_targets_report_max_freeable_bytes() {
        let empty = make_index(&[], &[], vec![]);
        assert_eq!(
            fewest_snapshots_to_free(&empty, 1).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 0
            }
        );

        let live_only = make_index(
            &[101, 102],
            &[100],
            vec![group(&[100], 1000), group(&[100, 101], 2000)],
        );
        let error = fewest_snapshots_to_free(&live_only, 1).unwrap_err();
        assert_eq!(
            error,
            OptimizeError::Unreachable {
                max_freeable_bytes: 0
            }
        );
        assert!(error.to_string().contains("at most 0 bytes"));

        let low_target = make_index(
            &[101, 102],
            &[100],
            vec![group(&[101], 3), group(&[101, 102], 2)],
        );
        // All snapshots free 3 + 2 = 5 bytes.
        assert_eq!(low_target.freed_bytes([101, 102]), 5);
        assert_eq!(
            fewest_snapshots_to_free(&low_target, 6).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 5
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&low_target, 5).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 5,
                exact: true,
            }
        );
    }

    #[test]
    fn exact_target_boundaries_and_single_candidate_choice() {
        let index = make_index(
            &[101, 102],
            &[100],
            vec![group(&[101], 100), group(&[102], 50)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 100).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101],
                freed_bytes: 100,
                exact: true,
            }
        );
        // 101 alone is insufficient; the pair crosses the boundary.
        assert_eq!(
            fewest_snapshots_to_free(&index, 101).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 150,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 150).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 150,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 151).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 150
            }
        );

        // Among equal-cardinality selections, greater freed bytes wins even
        // when the target is an exact boundary of the smaller selection.
        let greater_freed = make_index(
            &[101, 102],
            &[],
            vec![group(&[101], 100), group(&[102], 200)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&greater_freed, 100).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![102],
                freed_bytes: 200,
                exact: true,
            }
        );
    }

    #[test]
    fn shared_group_requires_synergy_pair() {
        let index = make_index(&[101, 102], &[100], vec![group(&[101, 102], 1000)]);
        assert_eq!(index.freed_bytes([101]), 0);
        assert_eq!(index.freed_bytes([102]), 0);
        assert_eq!(
            fewest_snapshots_to_free(&index, 1000).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 1000,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 1001).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 1000
            }
        );
    }

    #[test]
    fn live_and_unknown_owner_groups_are_not_freeable() {
        let index = make_index(
            &[101, 102],
            &[100],
            vec![
                group(&[100, 101], 10_000),
                group(&[999], 20_000),
                group(&[101, 102], 500),
            ],
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 501).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 500
            }
        );
        let suggestion = fewest_snapshots_to_free(&index, 500).unwrap();
        assert_eq!(
            suggestion,
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 500,
                exact: true,
            }
        );
        assert_suggestion_consistent(&index, 500, &suggestion);
    }

    #[test]
    fn tie_break_prefers_greater_freed_bytes_then_lexicographic_ids() {
        // Same cardinality and same freed bytes -> lexicographically smaller.
        let lex_tie = make_index(
            &[102, 101],
            &[],
            vec![group(&[101], 100), group(&[102], 100)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&lex_tie, 100).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101],
                freed_bytes: 100,
                exact: true,
            }
        );

        // Same cardinality, different freed -> prefer greater freed.
        let freed_tie = make_index(
            &[102, 101],
            &[],
            vec![group(&[101], 100), group(&[102], 200)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&freed_tie, 50).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![102],
                freed_bytes: 200,
                exact: true,
            }
        );

        // Two-element lexicographic tie: [101, 104] beats [102, 103].
        let pair_lex_tie = make_index(
            &[103, 102, 104, 101],
            &[],
            vec![group(&[101, 104], 100), group(&[102, 103], 100)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&pair_lex_tie, 100).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 104],
                freed_bytes: 100,
                exact: true,
            }
        );

        // Two-element max-freed tie: [103, 104] frees more than [101, 102].
        let pair_freed_tie = make_index(
            &[101, 102, 103, 104],
            &[],
            vec![group(&[101, 102], 100), group(&[103, 104], 200)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&pair_freed_tie, 100).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![103, 104],
                freed_bytes: 200,
                exact: true,
            }
        );

        // Same for every cardinality, max freed beats lexicographic order even
        // when a lexicographically smaller selection also reaches the target.
        let three_way = make_index(
            &[101, 102, 103],
            &[],
            vec![group(&[101], 300), group(&[102], 400), group(&[103], 400)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&three_way, 300).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![102],
                freed_bytes: 400,
                exact: true,
            }
        );
    }

    #[test]
    fn unsorted_duplicate_and_zero_groups_are_handled_consistently() {
        let index = make_index(
            &[102, 101, 103],
            &[100],
            vec![
                group(&[102, 101, 101], 1000),
                group(&[101], 200),
                group(&[103], 0),
                group(&[100, 102], 5000),
            ],
        );
        // snapshots 101 + 102 free the shared group plus 101's own group.
        let suggestion = fewest_snapshots_to_free(&index, 1200).unwrap();
        assert_eq!(
            suggestion,
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 1200,
                exact: true,
            }
        );
        assert_suggestion_consistent(&index, 1200, &suggestion);

        // Candidate 103 only appears in a zero-byte group and must not be
        // selected when another candidate reaches the target.
        let zero_target_candidate =
            make_index(&[101, 102], &[], vec![group(&[101], 0), group(&[102], 500)]);
        assert_eq!(
            fewest_snapshots_to_free(&zero_target_candidate, 500).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![102],
                freed_bytes: 500,
                exact: true,
            }
        );
    }

    #[test]
    fn zero_byte_group_low_root_id_is_not_a_greedy_fallback_candidate() {
        // 101 only appears in a zero-byte group and has a smaller root id than
        // the needed positive-group snapshot 102. It must not be picked by
        // greedy's root-id tie-break, and must not appear in the fallback.
        let index = make_index(&[102, 101], &[], vec![group(&[101], 0), group(&[102], 500)]);
        let fallback = fewest_snapshots_to_free_with_options(
            &index,
            500,
            &OptimizeOptions {
                max_search_nodes: 0,
            },
        )
        .unwrap();
        assert_eq!(
            fallback,
            SelectionSuggestion {
                snapshot_root_ids: vec![102],
                freed_bytes: 500,
                exact: false,
            }
        );
        assert_suggestion_consistent(&index, 500, &fallback);

        // Reachability and max freeable bytes remain unchanged by zero-byte
        // groups.
        assert_eq!(index.freed_bytes([101, 102]), 500);
        assert_eq!(
            fewest_snapshots_to_free(&index, 501).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 500
            }
        );
    }

    #[test]
    fn all_snapshots_needed_for_maximum_target() {
        let index = make_index(
            &[103, 101, 102],
            &[100],
            vec![group(&[101, 102, 103], 900), group(&[100], 10_000)],
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 900).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102, 103],
                freed_bytes: 900,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 901).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 900
            }
        );
    }

    #[test]
    fn node_budget_exhaustion_falls_back_to_deterministic_greedy() {
        // Exact optimum is the pair {102, 103}. Snapshot 101 participates in
        // a freeable pair with 102, so all marginals start at zero; greedy
        // tie-breaks to the smallest root id and still progresses until the
        // target is reached.
        let index = make_index(
            &[101, 102, 103],
            &[100],
            vec![
                group(&[102, 103], 1000),
                group(&[101, 102], 500),
                group(&[100, 101], 9999),
            ],
        );
        let exact = fewest_snapshots_to_free(&index, 1000).unwrap();
        assert_eq!(
            exact,
            SelectionSuggestion {
                snapshot_root_ids: vec![102, 103],
                freed_bytes: 1000,
                exact: true,
            }
        );

        let options = OptimizeOptions {
            max_search_nodes: 0,
        };
        let fallback = fewest_snapshots_to_free_with_options(&index, 1000, &options).unwrap();
        assert!(!fallback.exact);
        assert_eq!(
            fallback.snapshot_root_ids,
            vec![101, 102, 103],
            "greedy should add zero-marginal 101 first, then 102, then 103"
        );
        assert_eq!(fallback.freed_bytes, 1500);
        assert_suggestion_consistent(&index, 1000, &fallback);

        // Deterministic across repeated calls and small positive budgets.
        for budget in [0usize, 1, 2, 3] {
            let opts = OptimizeOptions {
                max_search_nodes: budget,
            };
            let first = fewest_snapshots_to_free_with_options(&index, 1000, &opts).unwrap();
            let second = fewest_snapshots_to_free_with_options(&index, 1000, &opts).unwrap();
            assert_eq!(first, second);
            assert_suggestion_consistent(&index, 1000, &first);
        }

        // Synergy pair without extra candidates: greedy adds the smaller root
        // id first (zero marginal), then the second one frees the target.
        let synergy = make_index(&[101, 102], &[], vec![group(&[101, 102], 777)]);
        let fallback = fewest_snapshots_to_free_with_options(&synergy, 777, &options).unwrap();
        assert_eq!(
            fallback,
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: 777,
                exact: false,
            }
        );

        // Greedy with a budget that exhausts during a larger index still
        // reaches the target by adding candidates until done.
        let chain = make_index(
            &[101, 102, 103, 104],
            &[],
            vec![
                group(&[101], 10),
                group(&[102], 20),
                group(&[103], 30),
                group(&[104], 40),
            ],
        );
        let fallback = fewest_snapshots_to_free_with_options(
            &chain,
            100,
            &OptimizeOptions {
                max_search_nodes: 0,
            },
        )
        .unwrap();
        assert_eq!(fallback.snapshot_root_ids, vec![101, 102, 103, 104]);
        assert_eq!(fallback.freed_bytes, 100);
        assert!(!fallback.exact);
    }

    #[test]
    fn saturated_large_byte_counts_match_freed_bytes() {
        let big = u64::MAX - 10;
        let index = make_index(
            &[101, 102],
            &[],
            // True total exceeds u64::MAX and saturates in freed_bytes.
            vec![group(&[101], big), group(&[102], 20)],
        );
        assert_eq!(index.freed_bytes([101, 102]), u64::MAX);

        assert_eq!(
            fewest_snapshots_to_free(&index, u64::MAX - 10).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101],
                freed_bytes: big,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, u64::MAX - 9).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: u64::MAX,
                exact: true,
            }
        );
        let saturating = fewest_snapshots_to_free(&index, u64::MAX).unwrap();
        assert_eq!(
            saturating,
            SelectionSuggestion {
                snapshot_root_ids: vec![101, 102],
                freed_bytes: u64::MAX,
                exact: true,
            }
        );
        assert_suggestion_consistent(&index, u64::MAX, &saturating);

        // Greedy fallback also handles saturation without overflow.
        let fallback = fewest_snapshots_to_free_with_options(
            &index,
            u64::MAX,
            &OptimizeOptions {
                max_search_nodes: 0,
            },
        )
        .unwrap();
        assert_eq!(fallback.freed_bytes, u64::MAX);
        assert_suggestion_consistent(&index, u64::MAX, &fallback);
    }

    #[test]
    fn fixture_optimizer_results_match_documented_selection_math() {
        let fixture = include_str!("../tests/fixtures/index-v1.jsonl");
        let index = crate::index::read_index_str(fixture).unwrap();
        assert_eq!(
            fewest_snapshots_to_free(&index, 2048).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![257],
                freed_bytes: 2048,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 4096).unwrap(),
            SelectionSuggestion {
                snapshot_root_ids: vec![257, 258],
                freed_bytes: 6144,
                exact: true,
            }
        );
        assert_eq!(
            fewest_snapshots_to_free(&index, 6145).unwrap_err(),
            OptimizeError::Unreachable {
                max_freeable_bytes: 6144
            }
        );
    }

    #[test]
    fn typical_medium_index_is_solved_exactly_within_default_budget() {
        let snapshot_ids: Vec<u64> = (0..50u64).map(|i| 101 + i).collect();
        let mut groups = Vec::new();
        for (i, &root_id) in snapshot_ids.iter().enumerate() {
            groups.push(group(&[root_id], (i as u64 + 1) * 100));
        }
        for (i, &root_id) in snapshot_ids.iter().enumerate() {
            let next = snapshot_ids[(i + 1) % snapshot_ids.len()];
            if root_id < next {
                groups.push(group(&[root_id, next], 50));
            }
        }
        let index = make_index(&snapshot_ids, &[100], groups);

        // Top three exclusive groups free 4800 + 4900 + 5000 = 14700 before
        // the two adjacent shared groups add another 100.
        let target = 14_700;
        let suggestion = fewest_snapshots_to_free(&index, target).unwrap();
        assert_eq!(
            suggestion,
            SelectionSuggestion {
                snapshot_root_ids: vec![148, 149, 150],
                freed_bytes: 14_800,
                exact: true,
            }
        );
        assert_suggestion_consistent(&index, target, &suggestion);
    }

    #[test]
    fn deterministic_repeated_calls_produce_identical_results() {
        let index = make_index(
            &[105, 102, 104, 101, 103],
            &[100],
            vec![
                group(&[101, 102], 120),
                group(&[102, 103], 80),
                group(&[103, 104], 300),
                group(&[104, 105], 50),
                group(&[101], 40),
                group(&[100, 105], 999),
            ],
        );
        for target in [0u64, 1, 50, 160, 300, 430, 450] {
            let expected = fewest_snapshots_to_free(&index, target);
            for _ in 0..10 {
                assert_eq!(fewest_snapshots_to_free(&index, target), expected);
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    fn brute_force(index: &Index, target: u64) -> Result<SelectionSuggestion, OptimizeError> {
        // Candidate universe is all snapshot root ids; enumerating them is fine
        // for small randomized cases.
        let snapshot_roots: Vec<u64> = index.snapshot_root_ids().into_iter().collect();
        let all_snapshots = &snapshot_roots;
        let max_freeable_bytes = index.freed_bytes(all_snapshots);
        if target > max_freeable_bytes {
            return Err(OptimizeError::Unreachable { max_freeable_bytes });
        }

        let mut best: Option<(usize, u64, Vec<u64>)> = None;
        for mask in 0..(1u32 << snapshot_roots.len()) {
            let selection: Vec<u64> = snapshot_roots
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, &root_id)| root_id)
                .collect();
            let freed = index.freed_bytes(&selection);
            if freed < target {
                continue;
            }
            let cardinality = selection.len();
            let better = match &best {
                None => true,
                Some((best_cardinality, best_freed, best_selection)) => {
                    cardinality < *best_cardinality
                        || (cardinality == *best_cardinality
                            && (freed > *best_freed
                                || (freed == *best_freed && selection < *best_selection)))
                }
            };
            if better {
                best = Some((cardinality, freed, selection));
            }
        }

        match best {
            None => Err(OptimizeError::Unreachable { max_freeable_bytes }),
            Some((_, freed_bytes, snapshot_root_ids)) => Ok(SelectionSuggestion {
                snapshot_root_ids,
                freed_bytes,
                exact: true,
            }),
        }
    }

    #[test]
    fn randomized_small_indexes_match_exhaustive_brute_force() {
        let mut rng = Rng(0x243f_6a88_85a3_08d3);
        let mut visited = 0usize;

        for case in 0..120 {
            let snapshot_count = 1 + rng.below(8) as usize;
            let live_count = rng.below(3) as usize;

            let mut root_ids: Vec<u64> = (0..snapshot_count as u64).map(|i| 101 + i).collect();
            // Shuffle snapshot metadata order; candidate ordering must still be
            // deterministic sorted root ids.
            for i in (1..root_ids.len()).rev() {
                let j = rng.below((i + 1) as u64) as usize;
                root_ids.swap(i, j);
            }
            let live_ids: Vec<u64> = (0..live_count as u64).map(|i| 200 + i).collect();
            let all_ids: Vec<u64> = root_ids.iter().chain(live_ids.iter()).copied().collect();

            let group_count = rng.below(14) as usize;
            let mut groups = Vec::with_capacity(group_count);
            for _ in 0..group_count {
                let mut owners = Vec::new();
                for &id in &all_ids {
                    if rng.below(3) == 0 {
                        owners.push(id);
                    }
                }
                if owners.is_empty() {
                    if all_ids.is_empty() {
                        continue;
                    }
                    let index = rng.below(all_ids.len() as u64) as usize;
                    owners.push(all_ids[index]);
                }
                // Mostly valid sorted/deduplicated groups; occasionally inject
                // unsorted/duplicate owners to exercise robustness.
                if rng.below(6) == 0 {
                    owners.sort_unstable();
                    owners.dedup();
                    owners.reverse();
                    if let Some(&first) = owners.first() {
                        owners.push(first);
                    }
                } else {
                    owners.sort_unstable();
                    owners.dedup();
                }
                let bytes = if rng.below(8) == 0 {
                    0
                } else {
                    1 + rng.below(5000)
                };
                groups.push(group(&owners, bytes));
            }

            let index = make_index(&root_ids, &live_ids, groups);
            let max_freeable = index.freed_bytes(index.snapshot_root_ids());
            let mut targets = vec![
                0,
                max_freeable,
                max_freeable.saturating_add(1),
                rng.below(max_freeable.saturating_add(2)),
            ];
            if max_freeable > 0 {
                targets.push(1 + rng.below(max_freeable));
            }

            for target in targets {
                let expected = brute_force(&index, target);
                let actual = fewest_snapshots_to_free(&index, target);
                assert_eq!(
                    actual, expected,
                    "case {case}, target {target}, groups {:?}",
                    index.groups
                );
                if let Ok(suggestion) = &actual {
                    assert_suggestion_consistent(&index, target, suggestion);
                    visited += 1;
                }
            }
        }
        assert!(visited > 100, "expected many reachable randomized cases");
    }
}
