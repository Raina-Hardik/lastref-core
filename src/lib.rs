//! Core scanner and extent-sharing engine for lastref.
//!
//! This crate currently provides the pure M1 data model (`model`) and the
//! versioned JSONL index format (`index`). Scanner and CLI layers build on
//! these APIs.

pub mod btrfs;
pub mod cli;
pub mod index;
pub mod model;
pub mod scan;
pub mod snapshot;
pub mod xdg;

pub use index::{
    INDEX_FORMAT, INDEX_VERSION, IndexError, read_index, read_index_file, read_index_str,
    to_jsonl_compact, to_jsonl_pretty, validate_index, write_index_compact,
    write_index_file_atomic, write_index_pretty,
};
pub use model::{
    Extent, Filesystem, Group, GroupingError, Index, LiveRoot, Snapshot, Totals, group_extents,
};
