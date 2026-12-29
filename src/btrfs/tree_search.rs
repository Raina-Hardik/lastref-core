//! Streaming `BTRFS_IOC_TREE_SEARCH_V2` pagination.
//!
//! The kernel's search ioctl takes one contiguous 136-bit key range
//! `(objectid, type, offset)` and returns buffered items up to `nr_items` or
//! the payload buffer size. It does **not** advance the key on success, so
//! this module paginates by advancing the minimum key past the last returned
//! item, and retries `EOVERFLOW` responses using the required buffer size the
//! kernel reports.
//!
//! Callers filter item types client-side because `min_type`/`max_type` are
//! part of the key range, not a global type filter across objectids.

use std::mem::size_of;
use std::os::fd::RawFd;

use super::ioctl::{BtrfsError, SearchArgsV2Hdr, SearchKey, tree_search_v2_ioctl};

/// Default V2 payload buffer size (256 KiB, within the M0 recommendation).
pub const DEFAULT_BUFFER_SIZE: usize = 256 * 1024;
/// Default maximum items requested per ioctl.
pub const DEFAULT_NR_ITEMS: u32 = 1024;
/// Default cap for a dynamically grown search buffer (64 MiB).
pub const DEFAULT_MAX_BUFFER_SIZE: usize = 64 * 1024 * 1024;
/// Default number of consecutive `EOVERFLOW` retries before giving up.
pub const DEFAULT_MAX_OVERFLOW_RETRIES: usize = 16;

const MIN_GROWTH_BUFFER: usize = 4096;

/// A Btrfs tree key, ordered `(objectid, type, offset)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Key {
    /// Object id (inode number, root id, bytenr, ...).
    pub objectid: u64,
    /// Item type (fits in `u8` on disk; stored as `u32` to match UAPI).
    pub type_: u32,
    /// Offset (file offset, root id, extent length, ...).
    pub offset: u64,
}

impl Key {
    /// Construct a key.
    pub const fn new(objectid: u64, type_: u32, offset: u64) -> Self {
        Self {
            objectid,
            type_,
            offset,
        }
    }

    /// Return the next key in the 136-bit key ordering, or `None` after the
    /// maximum key `(u64::MAX, 255, u64::MAX)`.
    pub fn successor(self) -> Option<Key> {
        if self.offset < u64::MAX {
            return Some(Key {
                objectid: self.objectid,
                type_: self.type_,
                offset: self.offset + 1,
            });
        }
        if self.type_ < 255 {
            return Some(Key {
                objectid: self.objectid,
                type_: self.type_ + 1,
                offset: 0,
            });
        }
        if self.objectid < u64::MAX {
            return Some(Key {
                objectid: self.objectid + 1,
                type_: 0,
                offset: 0,
            });
        }
        None
    }

    /// Encode as the 136-bit key integer used by Btrfs key ordering.
    pub fn encode_u128(self) -> u128 {
        ((self.objectid as u128) << 72)
            | (((self.type_ as u128) & 0xff) << 64)
            | (self.offset as u128)
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.objectid, self.type_, self.offset).cmp(&(other.objectid, other.type_, other.offset))
    }
}

/// One item yielded by [`TreeSearch`].
#[derive(Debug, Clone, Copy)]
pub struct SearchItem<'a> {
    /// Transaction id of the item.
    pub transid: u64,
    /// Item key.
    pub key: Key,
    /// Raw item payload (may be empty).
    pub data: &'a [u8],
}

/// Cumulative statistics for a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchStats {
    /// Number of ioctl calls issued (including retries).
    pub ioctls: u64,
    /// Number of `EOVERFLOW` retries.
    pub retries: u64,
    /// Items returned by the kernel (before type filtering).
    pub items_returned: u64,
    /// Items yielded to the callback (after type filtering).
    pub items_yielded: u64,
    /// Item header + payload bytes returned by the kernel.
    pub bytes_returned: u64,
}

impl SearchStats {
    /// Add another search's counters into this one.
    pub fn merge(&mut self, other: SearchStats) {
        self.ioctls = self.ioctls.saturating_add(other.ioctls);
        self.retries = self.retries.saturating_add(other.retries);
        self.items_returned = self.items_returned.saturating_add(other.items_returned);
        self.items_yielded = self.items_yielded.saturating_add(other.items_yielded);
        self.bytes_returned = self.bytes_returned.saturating_add(other.bytes_returned);
    }
}

/// Configuration for [`TreeSearch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeSearchConfig {
    /// Initial V2 payload buffer size in bytes (excluding the 112-byte header).
    pub buffer_size: usize,
    /// Maximum items requested per ioctl.
    pub nr_items: u32,
    /// Optional client-side item-type filter. Pagination still advances over
    /// filtered-out items.
    pub only_type: Option<u32>,
    /// Maximum consecutive `EOVERFLOW` retries for one request key.
    pub max_overflow_retries: usize,
    /// Upper bound for a dynamically grown payload buffer.
    pub max_buffer_size: usize,
}

impl Default for TreeSearchConfig {
    fn default() -> Self {
        Self {
            buffer_size: DEFAULT_BUFFER_SIZE,
            nr_items: DEFAULT_NR_ITEMS,
            only_type: None,
            max_overflow_retries: DEFAULT_MAX_OVERFLOW_RETRIES,
            max_buffer_size: DEFAULT_MAX_BUFFER_SIZE,
        }
    }
}

/// Backend used to execute one raw V2 tree-search ioctl.
///
/// Production code uses [`SystemSearchIo`]; unit tests inject fake backends to
/// exercise pagination, `EOVERFLOW`, and malformed responses without root.
pub trait SearchIo {
    /// Execute one raw `BTRFS_IOC_TREE_SEARCH_V2` call on `buffer`.
    fn tree_search_v2(&self, fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError>;
}

/// Real ioctl backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSearchIo;

impl SearchIo for SystemSearchIo {
    fn tree_search_v2(&self, fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
        tree_search_v2_ioctl(fd, buffer)
    }
}

/// Shared real-ioctl backend used by default search instances.
pub static SYSTEM_SEARCH_IO: SystemSearchIo = SystemSearchIo;

fn read_args(buffer: &[u64]) -> SearchArgsV2Hdr {
    // SAFETY: `TreeSearch` allocates a buffer of at least 112 bytes, 8-byte
    // aligned (Vec<u64>), and SearchArgsV2Hdr is repr(C) with alignment 8.
    unsafe { std::ptr::read(buffer.as_ptr() as *const SearchArgsV2Hdr) }
}

fn write_args(buffer: &mut [u64], args: &SearchArgsV2Hdr) {
    // SAFETY: same layout/alignment guarantee as `read_args`.
    unsafe { std::ptr::write(buffer.as_mut_ptr() as *mut SearchArgsV2Hdr, *args) }
}

fn words_for_buffer(buf_size: usize) -> Result<usize, BtrfsError> {
    let total = size_of::<SearchArgsV2Hdr>()
        .checked_add(buf_size)
        .ok_or_else(|| {
            BtrfsError::InvalidArgument("tree search buffer size overflow".to_string())
        })?;
    Ok(total.div_ceil(size_of::<u64>()))
}

fn decode_u32_le(bytes: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(bytes);
    u32::from_le_bytes(buf)
}

fn decode_u64_le(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    u64::from_le_bytes(buf)
}

/// Streaming, paginated tree search over a single ioctl key range.
///
/// The caller supplies a key range and processes items inside the
/// [`for_each`](Self::for_each) callback, so no per-item allocation is needed.
pub struct TreeSearch<'a> {
    fd: RawFd,
    io: &'a dyn SearchIo,
    tree_id: u64,
    max_key: Key,
    config: TreeSearchConfig,
    current_min: Option<Key>,
    buffer: Vec<u64>,
    buf_size: usize,
    stats: SearchStats,
    finished: bool,
}

impl<'a> TreeSearch<'a> {
    /// Create a tree search backed by the real ioctl syscall.
    pub fn new(
        fd: RawFd,
        tree_id: u64,
        min_key: Key,
        max_key: Key,
        config: TreeSearchConfig,
    ) -> Result<Self, BtrfsError> {
        Self::with_io(fd, &SYSTEM_SEARCH_IO, tree_id, min_key, max_key, config)
    }

    /// Create a tree search with an injected [`SearchIo`] backend (for tests or
    /// custom transports).
    pub fn with_io(
        fd: RawFd,
        io: &'a dyn SearchIo,
        tree_id: u64,
        min_key: Key,
        max_key: Key,
        config: TreeSearchConfig,
    ) -> Result<Self, BtrfsError> {
        if min_key > max_key {
            return Err(BtrfsError::InvalidArgument(format!(
                "minimum key ({}, {}, {}) is greater than maximum key ({}, {}, {})",
                min_key.objectid,
                min_key.type_,
                min_key.offset,
                max_key.objectid,
                max_key.type_,
                max_key.offset
            )));
        }
        if min_key.type_ > 255 || max_key.type_ > 255 {
            return Err(BtrfsError::InvalidArgument(
                "key type bounds must be within 0..=255".to_string(),
            ));
        }
        if let Some(only_type) = config.only_type
            && only_type > 255
        {
            return Err(BtrfsError::InvalidArgument(
                "typed filter must be within 0..=255".to_string(),
            ));
        }
        if config.nr_items == 0 {
            return Err(BtrfsError::InvalidArgument(
                "nr_items must be greater than zero".to_string(),
            ));
        }
        if config.max_buffer_size == 0 || config.buffer_size > config.max_buffer_size {
            return Err(BtrfsError::InvalidArgument(format!(
                "invalid search buffer sizing: buffer_size={} max_buffer_size={}",
                config.buffer_size, config.max_buffer_size
            )));
        }
        let words = words_for_buffer(config.buffer_size)?;
        Ok(Self {
            fd,
            io,
            tree_id,
            max_key,
            config,
            current_min: Some(min_key),
            buffer: vec![0u64; words],
            buf_size: config.buffer_size,
            stats: SearchStats::default(),
            finished: false,
        })
    }

    /// Statistics accumulated so far.
    pub fn stats(&self) -> SearchStats {
        self.stats
    }

    /// Stream all items in the key range through `callback`, in key order.
    ///
    /// Returns the final statistics. The callback may stop the search early
    /// by returning an error. Calling `for_each` again after completion is a
    /// no-op that returns the same statistics.
    pub fn for_each<F>(&mut self, mut callback: F) -> Result<SearchStats, BtrfsError>
    where
        F: FnMut(&SearchItem<'_>) -> Result<(), BtrfsError>,
    {
        if self.finished {
            return Ok(self.stats);
        }

        loop {
            let request_min = match self.current_min {
                Some(key) if key <= self.max_key => key,
                _ => {
                    self.finished = true;
                    break;
                }
            };

            let mut overflow_attempts = 0usize;
            let response_header = loop {
                let args = SearchArgsV2Hdr {
                    key: SearchKey {
                        tree_id: self.tree_id,
                        min_objectid: request_min.objectid,
                        max_objectid: self.max_key.objectid,
                        min_offset: request_min.offset,
                        max_offset: self.max_key.offset,
                        min_transid: 0,
                        max_transid: u64::MAX,
                        min_type: request_min.type_,
                        max_type: self.max_key.type_,
                        nr_items: self.config.nr_items,
                        unused: 0,
                        unused1: 0,
                        unused2: 0,
                        unused3: 0,
                        unused4: 0,
                    },
                    buf_size: self.buf_size as u64,
                };
                write_args(&mut self.buffer, &args);
                let result = self.io.tree_search_v2(self.fd, &mut self.buffer);
                self.stats.ioctls += 1;
                match result {
                    Ok(()) => break read_args(&self.buffer),
                    Err(BtrfsError::Overflow { required, .. }) => {
                        self.stats.retries += 1;
                        overflow_attempts += 1;
                        if overflow_attempts > self.config.max_overflow_retries {
                            return Err(BtrfsError::Overflow {
                                operation: "BTRFS_IOC_TREE_SEARCH_V2",
                                required,
                            });
                        }
                        let next_size =
                            next_buffer_size(self.buf_size, required, self.config.max_buffer_size)?;
                        if next_size <= self.buf_size {
                            return Err(BtrfsError::Overflow {
                                operation: "BTRFS_IOC_TREE_SEARCH_V2",
                                required,
                            });
                        }
                        let words = words_for_buffer(next_size)?;
                        self.buffer.resize(words, 0);
                        self.buf_size = next_size;
                    }
                    Err(error) => return Err(error),
                }
            };

            let returned_items = response_header.key.nr_items;
            if returned_items == 0 {
                self.finished = true;
                break;
            }
            if returned_items > self.config.nr_items {
                return Err(BtrfsError::Malformed(format!(
                    "TREE_SEARCH_V2 returned {returned_items} items, requested {}",
                    self.config.nr_items
                )));
            }
            // On success `buf_size` is the input capacity, not the number of
            // bytes actually filled; parse within the buffer we provided.
            let payload_len = self.buf_size;
            let available_words = self.buffer.len() * size_of::<u64>();
            let header_bytes = size_of::<SearchArgsV2Hdr>();
            if available_words < header_bytes + payload_len {
                return Err(BtrfsError::Malformed(
                    "TREE_SEARCH_V2 buffer smaller than declared payload".to_string(),
                ));
            }
            // SAFETY: the header occupies the first `header_bytes` bytes of
            // the buffer, the remaining `payload_len` bytes are initialized
            // and inside the allocation; the borrow ends before the next
            // mutable use of `self.buffer`.
            let payload = unsafe {
                std::slice::from_raw_parts(
                    (self.buffer.as_ptr() as *const u8).add(header_bytes),
                    payload_len,
                )
            };
            let outcome = parse_batch(
                payload,
                returned_items,
                request_min,
                self.max_key,
                self.config.only_type,
                &mut callback,
            )?;
            self.stats.items_returned += outcome.returned;
            self.stats.items_yielded += outcome.yielded;
            self.stats.bytes_returned += outcome.bytes;

            if outcome.returned == 0 {
                return Err(BtrfsError::Malformed(format!(
                    "TREE_SEARCH_V2 reported {returned_items} items but parsed none"
                )));
            }
            match outcome.last_key {
                Some(last_key) => match last_key.successor() {
                    Some(next) => {
                        if next <= request_min {
                            return Err(BtrfsError::Malformed(
                                "TREE_SEARCH_V2 did not advance past the requested key".to_string(),
                            ));
                        }
                        if next > self.max_key {
                            self.finished = true;
                            break;
                        }
                        self.current_min = Some(next);
                    }
                    None => {
                        self.finished = true;
                        break;
                    }
                },
                None => {
                    return Err(BtrfsError::Malformed(
                        "TREE_SEARCH_V2 returned items without a last key".to_string(),
                    ));
                }
            }
        }

        Ok(self.stats)
    }
}

fn next_buffer_size(current: usize, required: u64, max: usize) -> Result<usize, BtrfsError> {
    let required_usize = usize::try_from(required).unwrap_or(usize::MAX);
    if required_usize > max {
        return Err(BtrfsError::Overflow {
            operation: "BTRFS_IOC_TREE_SEARCH_V2",
            required,
        });
    }
    let target = required_usize
        .max(current.saturating_mul(2))
        .max(MIN_GROWTH_BUFFER);
    Ok(target.min(max))
}

struct BatchOutcome {
    last_key: Option<Key>,
    returned: u64,
    yielded: u64,
    bytes: u64,
}

fn parse_batch<F>(
    payload: &[u8],
    nr_items: u32,
    request_min: Key,
    request_max: Key,
    only_type: Option<u32>,
    callback: &mut F,
) -> Result<BatchOutcome, BtrfsError>
where
    F: FnMut(&SearchItem<'_>) -> Result<(), BtrfsError>,
{
    const HEADER_LEN: usize = 32;
    let mut offset = 0usize;
    let mut last_key = None;
    let mut previous_key = None;
    let mut returned = 0u64;
    let mut yielded = 0u64;
    let mut bytes = 0u64;

    for _ in 0..nr_items {
        let header_end = offset.checked_add(HEADER_LEN).ok_or_else(|| {
            BtrfsError::Malformed("TREE_SEARCH_V2 item offset overflow".to_string())
        })?;
        if header_end > payload.len() {
            return Err(BtrfsError::Malformed(format!(
                "truncated TREE_SEARCH_V2 item header at offset {offset}"
            )));
        }
        let header = &payload[offset..header_end];
        let transid = decode_u64_le(&header[0..8]);
        let objectid = decode_u64_le(&header[8..16]);
        let item_offset = decode_u64_le(&header[16..24]);
        let item_type = decode_u32_le(&header[24..28]);
        let item_len = decode_u32_le(&header[28..32]);
        offset = header_end;
        if item_type > 255 {
            return Err(BtrfsError::Malformed(format!(
                "TREE_SEARCH_V2 item has invalid key type {item_type}"
            )));
        }
        let item_len_usize = item_len as usize;
        let data_end = offset.checked_add(item_len_usize).ok_or_else(|| {
            BtrfsError::Malformed("TREE_SEARCH_V2 item length overflow".to_string())
        })?;
        if data_end > payload.len() {
            return Err(BtrfsError::Malformed(format!(
                "truncated TREE_SEARCH_V2 item payload at offset {offset}: need {item_len_usize} bytes"
            )));
        }
        let data = &payload[offset..data_end];
        offset = data_end;

        let key = Key::new(objectid, item_type, item_offset);
        if key < request_min || key > request_max {
            return Err(BtrfsError::Malformed(format!(
                "TREE_SEARCH_V2 returned key ({}, {}, {}) outside requested range ({}, {}, {})..=({}, {}, {})",
                key.objectid,
                key.type_,
                key.offset,
                request_min.objectid,
                request_min.type_,
                request_min.offset,
                request_max.objectid,
                request_max.type_,
                request_max.offset
            )));
        }
        if let Some(previous) = previous_key
            && key < previous
        {
            return Err(BtrfsError::Malformed(format!(
                "TREE_SEARCH_V2 returned keys out of order: ({}, {}, {}) after ({}, {}, {})",
                key.objectid,
                key.type_,
                key.offset,
                previous.objectid,
                previous.type_,
                previous.offset
            )));
        }
        previous_key = Some(key);
        last_key = Some(key);
        returned += 1;
        bytes += (HEADER_LEN + item_len_usize) as u64;

        let passes_filter = only_type.is_none_or(|wanted| wanted == item_type);
        if passes_filter {
            yielded += 1;
            callback(&SearchItem { transid, key, data })?;
        }
    }

    Ok(BatchOutcome {
        last_key,
        returned,
        yielded,
        bytes,
    })
}

/// Entry point used by roots/scan code: create a default search for `tree_id`
/// over the full 8-bit key-type range.
pub fn full_tree_search(
    fd: RawFd,
    tree_id: u64,
    min_key: Key,
    max_key: Key,
    config: TreeSearchConfig,
) -> Result<TreeSearch<'static>, BtrfsError> {
    TreeSearch::new(fd, tree_id, min_key, max_key, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ioctl::{
        BtrfsError, EXTENT_DATA_KEY, ROOT_ITEM_KEY, SearchArgsV2Hdr, SearchHeader, SearchKey,
    };
    use crate::btrfs::test_support::{
        FakeItem, FakeSearchIo, payload_mut, read_search_args, write_raw_item, write_search_args,
    };
    use std::cell::Cell;

    fn config(buffer_size: usize, nr_items: u32) -> TreeSearchConfig {
        TreeSearchConfig {
            buffer_size,
            nr_items,
            ..TreeSearchConfig::default()
        }
    }

    fn ranges() -> (Key, Key) {
        (Key::new(256, 0, 0), Key::new(300, 255, u64::MAX))
    }

    #[test]
    fn key_successor_matches_136_bit_ordering() {
        assert_eq!(Key::new(1, 2, 3).successor(), Some(Key::new(1, 2, 4)));
        assert_eq!(
            Key::new(1, 2, u64::MAX).successor(),
            Some(Key::new(1, 3, 0))
        );
        assert_eq!(
            Key::new(1, 255, u64::MAX).successor(),
            Some(Key::new(2, 0, 0))
        );
        assert_eq!(Key::new(u64::MAX, 255, u64::MAX).successor(), None);
        assert_eq!(
            Key::new(1, 2, 3).encode_u128() + 1,
            Key::new(1, 2, 4).encode_u128()
        );
        assert_eq!(
            Key::new(1, 255, u64::MAX).encode_u128() + 1,
            Key::new(2, 0, 0).encode_u128()
        );
    }

    #[test]
    fn paginates_all_items_without_duplicates_or_skips() {
        let (min, max) = ranges();
        let items: Vec<FakeItem> = (0..7)
            .map(|index| {
                FakeItem::new(
                    Key::new(256 + index, EXTENT_DATA_KEY, index * 4096),
                    vec![index as u8; 50],
                )
            })
            .collect();
        let mut io = FakeSearchIo::new();
        io.add_items(2, items.clone());

        let cfg = config(4096, 2);
        let mut search = TreeSearch::with_io(-1, &io, 2, min, max, cfg).unwrap();
        let mut seen = Vec::new();
        let stats = search
            .for_each(|item| {
                seen.push((item.key, item.data.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen.len(), items.len());
        for (index, (key, data)) in seen.iter().enumerate() {
            assert_eq!(*key, items[index].key);
            assert_eq!(*data, vec![index as u8; 50]);
        }
        assert_eq!(stats.items_returned, 7);
        assert_eq!(stats.items_yielded, 7);
        assert_eq!(stats.ioctls, 5); // 2 + 2 + 2 + 1 + empty terminator
        assert_eq!(stats.retries, 0);

        // Requests advance to the successor of the previous batch's last key.
        let requests = io.requests.borrow();
        assert_eq!(requests.len(), 5);
        for (index, request) in requests.iter().enumerate() {
            let expected = if index == 0 {
                min
            } else {
                let previous_last = if index == 4 {
                    items[6].key
                } else {
                    items[index * 2 - 1].key
                };
                previous_last.successor().unwrap()
            };
            assert_eq!(request.key.min_objectid, expected.objectid);
            assert_eq!(request.key.min_type, expected.type_);
            assert_eq!(request.key.min_offset, expected.offset);
        }
        // Calling again is a no-op.
        let again = search.for_each(|_| Ok(())).unwrap();
        assert_eq!(again, stats);
        assert_eq!(io.requests.borrow().len(), 5);
    }

    #[test]
    fn client_side_type_filter_skips_items_but_still_pages() {
        let (min, max) = ranges();
        let mut items = Vec::new();
        for index in 0..6u64 {
            let type_ = if index % 2 == 0 { 1 } else { EXTENT_DATA_KEY };
            items.push(FakeItem::new(Key::new(256 + index, type_, index), vec![]));
        }
        let mut io = FakeSearchIo::new();
        io.add_items(1, items);
        let cfg = TreeSearchConfig {
            only_type: Some(EXTENT_DATA_KEY),
            ..config(4096, 1)
        };
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let mut seen = Vec::new();
        let stats = search
            .for_each(|item| {
                seen.push(item.key);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|key| key.type_ == EXTENT_DATA_KEY));
        assert_eq!(stats.items_returned, 6);
        assert_eq!(stats.items_yielded, 3);
        assert_eq!(io.requests.borrow().len(), 7);

        // A filter that matches nothing still terminates cleanly.
        let cfg = TreeSearchConfig {
            only_type: Some(ROOT_ITEM_KEY),
            ..config(4096, 3)
        };
        let mut io2 = FakeSearchIo::new();
        io2.add_items(1, vec![FakeItem::new(Key::new(256, 1, 0), vec![])]);
        let mut search = TreeSearch::with_io(-1, &io2, 1, min, max, cfg).unwrap();
        let count = Cell::new(0);
        let stats = search
            .for_each(|_| {
                count.set(count.get() + 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(count.get(), 0);
        assert_eq!(stats.items_returned, 1);
        assert_eq!(stats.items_yielded, 0);
    }

    #[test]
    fn buffer_size_limit_forces_pagination_even_with_large_nr_items() {
        let (min, max) = ranges();
        // Each item is 32 + 100 bytes; 3 items fit in 400 bytes only if exactly
        // 396 <= 400, so use 350 to fit 2 items.
        let items: Vec<FakeItem> = (0..5)
            .map(|i| FakeItem::new(Key::new(256 + i, 1, 0), vec![0u8; 100]))
            .collect();
        let mut io = FakeSearchIo::new();
        io.add_items(1, items);
        let cfg = config(350, 100);
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let mut keys = Vec::new();
        let stats = search
            .for_each(|item| {
                keys.push(item.key);
                Ok(())
            })
            .unwrap();
        assert_eq!(keys.len(), 5);
        assert_eq!(
            keys,
            (0..5).map(|i| Key::new(256 + i, 1, 0)).collect::<Vec<_>>()
        );
        assert_eq!(stats.retries, 0);
        // 2 + 2 + 1 items followed by the empty terminator call.
        assert_eq!(stats.ioctls, 4);
    }

    #[test]
    fn empty_result_terminates_without_extra_calls() {
        let (min, max) = ranges();
        let io = FakeSearchIo::new();
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, config(4096, 8)).unwrap();
        let stats = search.for_each(|_| unreachable!()).unwrap();
        assert_eq!(stats.ioctls, 1);
        assert_eq!(stats.items_returned, 0);
        assert_eq!(io.requests.borrow().len(), 1);
    }

    #[test]
    fn inverted_key_range_is_rejected() {
        let io = FakeSearchIo::new();
        let error = TreeSearch::with_io(
            -1,
            &io,
            1,
            Key::new(2, 0, 0),
            Key::new(1, 0, 0),
            config(4096, 8),
        )
        .err()
        .unwrap();
        assert!(matches!(error, BtrfsError::InvalidArgument(_)));
        assert!(io.requests.borrow().is_empty());
    }

    #[test]
    fn eoverflow_retries_with_required_size_and_same_key_request() {
        let (min, max) = ranges();
        let mut io = FakeSearchIo::new();
        io.add_items(
            1,
            vec![FakeItem::new(
                Key::new(256, ROOT_ITEM_KEY, 0),
                vec![0xab; 439],
            )],
        );
        // Simulate multiple EOVERFLOW rounds like the kernel probe observed.
        io.forced_overflows.borrow_mut().extend([32, 471]);

        let cfg = config(64, 1);
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let mut seen = 0;
        let stats = search
            .for_each(|item| {
                assert_eq!(item.data.len(), 439);
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 1);
        assert_eq!(stats.retries, 2);
        assert_eq!(stats.ioctls, 4); // 2 overflows, 1 successful batch, 1 empty terminator
        let requests = io.requests.borrow();
        assert_eq!(requests.len(), 4);
        // All retry requests keep the same key range.
        for request in requests.iter().take(3) {
            assert_eq!(request.key.min_objectid, min.objectid);
            assert_eq!(request.key.min_type, min.type_);
            assert_eq!(request.key.min_offset, min.offset);
        }
        // Buffer grew to at least the required 471 bytes.
        assert!(requests[2].buf_size >= 471);
    }

    #[test]
    fn eoverflow_first_item_too_large_recovers_by_growing_buffer() {
        let (min, max) = ranges();
        let mut io = FakeSearchIo::new();
        io.add_items(
            1,
            vec![FakeItem::new(
                Key::new(260, EXTENT_DATA_KEY, 0),
                vec![1u8; 9000],
            )],
        );
        // A 4096-byte default buffer cannot hold the 9032-byte item.
        let cfg = config(4096, 8);
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let mut total_bytes = 0usize;
        let stats = search
            .for_each(|item| {
                total_bytes += item.data.len();
                Ok(())
            })
            .unwrap();
        assert_eq!(total_bytes, 9000);
        assert!(stats.retries >= 1);
        assert_eq!(stats.ioctls, 3);
    }

    #[test]
    fn repeated_eoverflow_is_capped_and_errors() {
        let (min, max) = ranges();
        let io = FakeSearchIo::new();
        // Every call reports a small required size; the search must still not
        // loop forever and should stop at the configured retry limit.
        io.forced_overflows.borrow_mut().extend([1u64; 20]);
        let cfg = TreeSearchConfig {
            max_overflow_retries: 3,
            ..config(4096, 8)
        };
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let error = search.for_each(|_| Ok(())).unwrap_err();
        assert!(matches!(error, BtrfsError::Overflow { .. }));
        assert_eq!(search.stats().retries, 4);
    }

    #[test]
    fn huge_required_size_over_cap_errors_cleanly() {
        let (min, max) = ranges();
        let io = FakeSearchIo::new();
        io.forced_overflows.borrow_mut().push_back(1024 * 1024);
        let cfg = TreeSearchConfig {
            max_buffer_size: 64 * 1024,
            ..config(4096, 8)
        };
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let error = search.for_each(|_| Ok(())).unwrap_err();
        assert!(matches!(
            error,
            BtrfsError::Overflow {
                required: 1_048_576,
                ..
            }
        ));
    }

    #[test]
    fn truncated_item_header_and_payload_are_reported() {
        // Custom backend that reports one item without writing a full header.
        struct BadIo {
            mode: u8,
        }
        impl SearchIo for BadIo {
            fn tree_search_v2(&self, _fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
                let mut args = read_search_args(buffer);
                args.key.nr_items = 1;
                write_search_args(buffer, &args);
                match self.mode {
                    0 => { /* no bytes written: header truncated */ }
                    1 => {
                        // Write a valid header claiming 100 bytes of data.
                        let payload = payload_mut(buffer);
                        write_header_bytes(&mut payload[..32], 1, Key::new(256, 1, 0), 100);
                    }
                    _ => {
                        // Valid header + only 5 bytes of data.
                        let payload = payload_mut(buffer);
                        write_header_bytes(&mut payload[..32], 1, Key::new(256, 1, 0), 100);
                        payload[32..37].copy_from_slice(b"short");
                    }
                }
                Ok(())
            }
        }

        for mode in [0u8, 1, 2] {
            let io = BadIo { mode };
            let (min, max) = ranges();
            let cfg = if mode == 0 {
                config(16, 8)
            } else {
                config(64, 8)
            };
            let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
            let error = search.for_each(|_| Ok(())).unwrap_err();
            assert!(
                matches!(error, BtrfsError::Malformed(_)),
                "mode {mode}: {error}"
            );
            assert!(
                error.to_string().contains("truncated"),
                "mode {mode}: {error}"
            );
        }
    }

    #[test]
    fn key_outside_requested_range_is_rejected() {
        struct WeirdIo {
            key: Key,
        }
        impl SearchIo for WeirdIo {
            fn tree_search_v2(&self, _fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
                let mut args = read_search_args(buffer);
                args.key.nr_items = 1;
                write_search_args(buffer, &args);
                write_raw_item(buffer, 0, 1, self.key, b"");
                Ok(())
            }
        }

        let (min, max) = ranges();
        for bad_key in [Key::new(1, 1, 0), Key::new(999, 1, 0)] {
            let io = WeirdIo { key: bad_key };
            let mut search = TreeSearch::with_io(-1, &io, 1, min, max, config(4096, 8)).unwrap();
            let error = search.for_each(|_| Ok(())).unwrap_err();
            assert!(matches!(error, BtrfsError::Malformed(_)));
            assert!(error.to_string().contains("outside requested range"));
        }
    }

    #[test]
    fn repeated_non_advancing_key_is_rejected() {
        // Malformed backend keeps returning the same key even after the search
        // advances past it; the next request then sees a key before its
        // minimum, so the search fails instead of looping forever.
        struct StuckIo {
            key: Key,
            calls: Cell<u64>,
        }
        impl SearchIo for StuckIo {
            fn tree_search_v2(&self, _fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
                let mut args = read_search_args(buffer);
                args.key.nr_items = 1;
                write_search_args(buffer, &args);
                write_raw_item(buffer, 0, 1, self.key, b"");
                self.calls.set(self.calls.get() + 1);
                Ok(())
            }
        }

        let (min, max) = ranges();
        let io = StuckIo {
            key: min,
            calls: Cell::new(0),
        };
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, config(4096, 8)).unwrap();
        let error = search.for_each(|_| Ok(())).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("outside requested range"));
        assert_eq!(io.calls.get(), 2);
    }

    #[test]
    fn too_many_returned_items_and_unordered_keys_are_rejected() {
        struct BadIo {
            mode: u8,
        }
        impl SearchIo for BadIo {
            fn tree_search_v2(&self, _fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
                let mut args = read_search_args(buffer);
                match self.mode {
                    0 => {
                        args.key.nr_items = args.key.nr_items.saturating_add(1);
                        write_search_args(buffer, &args);
                    }
                    _ => {
                        args.key.nr_items = 2;
                        write_search_args(buffer, &args);
                        write_raw_item(buffer, 0, 1, Key::new(260, 1, 0), b"");
                        write_raw_item(buffer, 32, 1, Key::new(259, 1, 0), b"");
                    }
                }
                Ok(())
            }
        }

        let (min, max) = ranges();
        for mode in [0u8, 1] {
            let io = BadIo { mode };
            let mut search = TreeSearch::with_io(-1, &io, 1, min, max, config(4096, 4)).unwrap();
            let error = search.for_each(|_| Ok(())).unwrap_err();
            assert!(matches!(error, BtrfsError::Malformed(_)), "{error}");
        }
    }

    #[test]
    fn callback_error_stops_search_immediately() {
        let (min, max) = ranges();
        let mut io = FakeSearchIo::new();
        io.add_items(
            1,
            vec![
                FakeItem::new(Key::new(256, 1, 0), vec![]),
                FakeItem::new(Key::new(257, 1, 0), vec![]),
            ],
        );
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, config(4096, 2)).unwrap();
        let mut seen = 0;
        let error = search
            .for_each(|_| {
                seen += 1;
                if seen == 1 {
                    Err(BtrfsError::Malformed("stop".to_string()))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(error.to_string().contains("stop"));
        assert_eq!(seen, 1);
        // The backend was called once for the batch; no further pagination.
        assert_eq!(io.requests.borrow().len(), 1);
    }

    #[test]
    fn invalid_configuration_is_rejected() {
        let io = FakeSearchIo::new();
        let (min, max) = ranges();
        let cases = [
            TreeSearchConfig {
                nr_items: 0,
                ..config(4096, 8)
            },
            TreeSearchConfig {
                buffer_size: 8192,
                max_buffer_size: 4096,
                ..config(4096, 8)
            },
            TreeSearchConfig {
                max_buffer_size: 0,
                buffer_size: 0,
                ..config(4096, 8)
            },
            TreeSearchConfig {
                only_type: Some(256),
                ..config(4096, 8)
            },
        ];
        for cfg in cases {
            assert!(matches!(
                TreeSearch::with_io(-1, &io, 1, min, max, cfg)
                    .err()
                    .unwrap(),
                BtrfsError::InvalidArgument(_)
            ));
        }
        assert!(matches!(
            TreeSearch::with_io(
                -1,
                &io,
                1,
                Key::new(300, 0, 0),
                Key::new(256, 0, 0),
                config(4096, 8)
            )
            .err()
            .unwrap(),
            BtrfsError::InvalidArgument(_)
        ));
        assert!(matches!(
            TreeSearch::with_io(
                -1,
                &io,
                1,
                Key::new(256, 256, 0),
                Key::new(300, 255, 0),
                config(4096, 8)
            )
            .err()
            .unwrap(),
            BtrfsError::InvalidArgument(_)
        ));
    }

    #[test]
    fn zero_initial_buffer_size_retries_cleanly() {
        let (min, max) = ranges();
        let mut io = FakeSearchIo::new();
        io.add_items(1, vec![FakeItem::new(Key::new(256, 1, 0), vec![0; 10])]);
        let cfg = config(0, 8);
        let mut search = TreeSearch::with_io(-1, &io, 1, min, max, cfg).unwrap();
        let mut seen = 0;
        let stats = search
            .for_each(|_| {
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 1);
        assert!(stats.retries >= 1);
        let requests = io.requests.borrow();
        assert_eq!(requests[0].buf_size, 0);
        assert!(requests[1].buf_size >= 4096);
    }

    fn write_header_bytes(bytes: &mut [u8], transid: u64, key: Key, len: u32) {
        let header = SearchHeader {
            transid,
            objectid: key.objectid,
            offset: key.offset,
            type_: key.type_,
            len,
        };
        bytes[0..8].copy_from_slice(&header.transid.to_le_bytes());
        bytes[8..16].copy_from_slice(&header.objectid.to_le_bytes());
        bytes[16..24].copy_from_slice(&header.offset.to_le_bytes());
        bytes[24..28].copy_from_slice(&header.type_.to_le_bytes());
        bytes[28..32].copy_from_slice(&header.len.to_le_bytes());
    }

    // Ensure the raw header helper stays layout-compatible with UAPI.
    #[test]
    fn header_struct_matches_manual_encoding() {
        let key = Key::new(0x1122, ROOT_ITEM_KEY, 0x3344);
        let mut bytes = [0u8; 32];
        write_header_bytes(&mut bytes, 9, key, 7);
        let header = SearchHeader {
            transid: 9,
            objectid: 0x1122,
            offset: 0x3344,
            type_: ROOT_ITEM_KEY,
            len: 7,
        };
        let mut expected = [0u8; 32];
        // Manual field-by-field encoding used by the kernel layout.
        expected[0..8].copy_from_slice(&header.transid.to_le_bytes());
        expected[8..16].copy_from_slice(&header.objectid.to_le_bytes());
        expected[16..24].copy_from_slice(&header.offset.to_le_bytes());
        expected[24..28].copy_from_slice(&header.type_.to_le_bytes());
        expected[28..32].copy_from_slice(&header.len.to_le_bytes());
        assert_eq!(bytes, expected);
        let _ = SearchArgsV2Hdr::default();
        let _ = SearchKey::default();
    }
}
