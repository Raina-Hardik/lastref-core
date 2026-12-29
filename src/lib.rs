//! Core scanner and extent-sharing engine for lastref.
//!
//! The crate provides:
//!
//! - [`model`]: owners, groups, metadata groups, file detail, and freed-space
//!   selection math
//! - [`optimize`]: fewest-snapshots freed-space selection optimizer
//! - [`index`]: versioned JSONL v2 index read/write and validation (reads v1
//!   for backward compatibility)
//! - [`btrfs`]: read-only Btrfs ioctls, tree search, root metadata, extent scan
//! - [`snapshot`]: layout-independent Snapper and Timeshift config/metadata
//!   discovery
//! - [`scan`]: end-to-end scan orchestration into an [`model::Index`]
//! - [`cli`]: `lastref` command-line parsing, output policy, and `--dry-run`
//! - [`xdg`]: XDG Base Directory path resolution helpers

pub mod btrfs;
pub mod cli;
pub mod index;
pub mod model;
pub mod optimize;
pub mod scan;
pub mod snapshot;
pub mod xdg;

pub use index::{
    INDEX_FORMAT, INDEX_VERSION, IndexError, read_index, read_index_file, read_index_str,
    to_jsonl_compact, to_jsonl_pretty, validate_index, write_index_compact,
    write_index_file_atomic, write_index_pretty,
};
pub use model::{
    Extent, FileDetail, Filesystem, Group, GroupingError, Index, LiveRoot, Snapshot, Totals,
    group_extents,
};
pub use optimize::{
    DEFAULT_MAX_SEARCH_NODES, OptimizeError, OptimizeOptions, SelectionSuggestion,
    fewest_snapshots_to_free, fewest_snapshots_to_free_with_options,
};
