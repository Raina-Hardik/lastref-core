//! Shared unprivileged test fakes/helpers for the Btrfs layer.
//!
//! Compiled only for `cfg(test)`; nothing here ships in the library.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::mem::size_of;
use std::os::fd::RawFd;

use super::ioctl::{BtrfsError, SearchArgsV2Hdr, SearchHeader};
use super::tree_search::{Key, SearchIo};

/// A synthetic tree-search item stored by [`FakeSearchIo`].
#[derive(Debug, Clone)]
pub struct FakeItem {
    pub transid: u64,
    pub key: Key,
    pub data: Vec<u8>,
}

impl FakeItem {
    pub fn new(key: Key, data: Vec<u8>) -> Self {
        Self {
            transid: 1,
            key,
            data,
        }
    }

    pub fn with_transid(mut self, transid: u64) -> Self {
        self.transid = transid;
        self
    }
}

/// In-memory backend implementing realistic V2 tree-search semantics:
/// key-range filtering, `nr_items`/buffer-size limits, and `EOVERFLOW` when the
/// first item does not fit.
#[derive(Default)]
pub struct FakeSearchIo {
    pub trees: BTreeMap<u64, Vec<FakeItem>>,
    pub requests: RefCell<Vec<SearchArgsV2Hdr>>,
    pub forced_overflows: RefCell<VecDeque<u64>>,
}

impl FakeSearchIo {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_items(&mut self, tree_id: u64, mut items: Vec<FakeItem>) {
        items.sort_by_key(|item| item.key);
        self.trees.entry(tree_id).or_default().extend(items);
        self.trees
            .get_mut(&tree_id)
            .unwrap()
            .sort_by_key(|item| item.key);
    }
}

impl SearchIo for FakeSearchIo {
    fn tree_search_v2(&self, _fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
        let mut args = read_search_args(buffer);
        self.requests.borrow_mut().push(args);

        if let Some(required) = self.forced_overflows.borrow_mut().pop_front() {
            args.buf_size = required;
            write_search_args(buffer, &args);
            return Err(BtrfsError::Overflow {
                operation: "fake",
                required,
            });
        }

        let min = Key::new(
            args.key.min_objectid,
            args.key.min_type,
            args.key.min_offset,
        );
        let max = Key::new(
            args.key.max_objectid,
            args.key.max_type,
            args.key.max_offset,
        );
        let mut items: Vec<FakeItem> = self
            .trees
            .get(&args.key.tree_id)
            .map(|tree| {
                tree.iter()
                    .filter(|item| item.key >= min && item.key <= max)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by_key(|item| item.key);

        let buf_size = args.buf_size as usize;
        let capacity = size_of_val(buffer) - size_of::<SearchArgsV2Hdr>();
        let available = buf_size.min(capacity);
        let mut used = 0usize;
        let mut written = 0u32;

        for item in &items {
            if written >= args.key.nr_items {
                break;
            }
            let total = 32 + item.data.len();
            if used.saturating_add(total) > available {
                if written == 0 {
                    let required = total as u64;
                    args.buf_size = required;
                    write_search_args(buffer, &args);
                    return Err(BtrfsError::Overflow {
                        operation: "fake",
                        required,
                    });
                }
                break;
            }
            write_raw_item(buffer, used, item.transid, item.key, &item.data);
            used += total;
            written += 1;
        }

        args.key.nr_items = written;
        write_search_args(buffer, &args);
        Ok(())
    }
}

pub fn read_search_args(buffer: &[u64]) -> SearchArgsV2Hdr {
    // SAFETY: test buffers are Vec<u64> (8-byte aligned) and big enough for
    // the 112-byte header.
    unsafe { std::ptr::read(buffer.as_ptr() as *const SearchArgsV2Hdr) }
}

pub fn write_search_args(buffer: &mut [u64], args: &SearchArgsV2Hdr) {
    // SAFETY: same requirement as `read_search_args`.
    unsafe { std::ptr::write(buffer.as_mut_ptr() as *mut SearchArgsV2Hdr, *args) }
}

/// Mutable view of the payload bytes after the 112-byte V2 header.
pub fn payload_mut(buffer: &mut [u64]) -> &mut [u8] {
    let header = size_of::<SearchArgsV2Hdr>();
    let bytes = size_of_val(buffer);
    assert!(bytes >= header);
    // SAFETY: buffer is 8-byte aligned and the payload lies inside it.
    unsafe {
        std::slice::from_raw_parts_mut((buffer.as_mut_ptr() as *mut u8).add(header), bytes - header)
    }
}

/// Write one search item (32-byte little-endian header + payload) at `offset`
/// relative to the payload start of `buffer`.
pub fn write_raw_item(buffer: &mut [u64], offset: usize, transid: u64, key: Key, data: &[u8]) {
    let header_bytes = size_of::<SearchArgsV2Hdr>();
    let total = size_of_val(buffer);
    let end = header_bytes + offset + 32 + data.len();
    assert!(end <= total, "test response item exceeds buffer");
    let header = SearchHeader {
        transid,
        objectid: key.objectid,
        offset: key.offset,
        type_: key.type_,
        len: data.len() as u32,
    };
    // SAFETY: bounds checked above; writes little-endian fields directly.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (buffer.as_mut_ptr() as *mut u8).add(header_bytes + offset),
            32 + data.len(),
        )
    };
    bytes[0..8].copy_from_slice(&header.transid.to_le_bytes());
    bytes[8..16].copy_from_slice(&header.objectid.to_le_bytes());
    bytes[16..24].copy_from_slice(&header.offset.to_le_bytes());
    bytes[24..28].copy_from_slice(&header.type_.to_le_bytes());
    bytes[28..32].copy_from_slice(&header.len.to_le_bytes());
    bytes[32..32 + data.len()].copy_from_slice(data);
}

pub fn root_item_payload(
    generation: u64,
    flags: u64,
    bytes_used: u64,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
) -> Vec<u8> {
    let mut data = vec![0u8; super::decode::ROOT_ITEM_SIZE];
    data[160..168].copy_from_slice(&generation.to_le_bytes());
    data[168..176].copy_from_slice(&256u64.to_le_bytes());
    data[192..200].copy_from_slice(&bytes_used.to_le_bytes());
    data[208..216].copy_from_slice(&flags.to_le_bytes());
    data[216..220].copy_from_slice(&1u32.to_le_bytes());
    data[239..247].copy_from_slice(&generation.to_le_bytes());
    data[247..263].copy_from_slice(&uuid);
    data[263..279].copy_from_slice(&parent_uuid);
    data[295..303].copy_from_slice(&generation.to_le_bytes());
    data[303..311].copy_from_slice(&generation.to_le_bytes());
    data
}

pub fn root_ref_payload(dirid: u64, sequence: u64, name: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&dirid.to_le_bytes());
    data.extend_from_slice(&sequence.to_le_bytes());
    data.extend_from_slice(&(name.len() as u16).to_le_bytes());
    data.extend_from_slice(name);
    data
}

pub fn file_extent_inline_payload(ram_bytes: u64, inline_data: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&ram_bytes.to_le_bytes());
    data.push(0); // compression none
    data.push(0); // encryption
    data.extend_from_slice(&0u16.to_le_bytes());
    data.push(0); // FILE_EXTENT_INLINE
    data.extend_from_slice(inline_data);
    data
}

pub fn file_extent_payload(
    extent_type: u8,
    compression: u8,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    offset: u64,
    num_bytes: u64,
    ram_bytes: u64,
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&ram_bytes.to_le_bytes());
    data.push(compression);
    data.push(0);
    data.extend_from_slice(&0u16.to_le_bytes());
    data.push(extent_type);
    data.extend_from_slice(&disk_bytenr.to_le_bytes());
    data.extend_from_slice(&disk_num_bytes.to_le_bytes());
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&num_bytes.to_le_bytes());
    data
}

pub fn extent_item_payload(refs: u64, generation: u64, flags: u64) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&refs.to_le_bytes());
    data.extend_from_slice(&generation.to_le_bytes());
    data.extend_from_slice(&flags.to_le_bytes());
    data
}
