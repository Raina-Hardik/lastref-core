//! Pure, bounds-checked decoders for Btrfs on-disk metadata items.
//!
//! All decoders take raw item value bytes (without the 32-byte tree-search
//! header) and return clean [`DecodeError`]s for truncated or malformed data.
//! They never panic on attacker/filesystem-controlled input.

use std::fmt;

use super::ioctl::{
    BtrfsError, COMPRESSION_LZO, COMPRESSION_NONE, COMPRESSION_ZLIB, COMPRESSION_ZSTD,
    EXTENT_DATA_REF_KEY, EXTENT_FLAG_DATA, EXTENT_FLAG_TREE_BLOCK, FILE_EXTENT_INLINE,
    FILE_EXTENT_PREALLOC, FILE_EXTENT_REG, ROOT_SUBVOL_RDONLY, SHARED_BLOCK_REF_KEY,
    SHARED_DATA_REF_KEY, TREE_BLOCK_REF_KEY,
};

/// On-disk `btrfs_root_item` size in bytes (verified in M0).
pub const ROOT_ITEM_SIZE: usize = 439;
/// Minimum `btrfs_root_item` size needed for the legacy/base fields.
pub const ROOT_ITEM_BASE_LEN: usize = 239;
/// Minimum `btrfs_root_item` size needed for the generation_v2/UUID fields.
pub const ROOT_ITEM_V2_LEN: usize = 327;

/// Fixed header size of `btrfs_root_ref`.
pub const ROOT_REF_HEADER_LEN: usize = 18;

/// Fixed header size of `btrfs_file_extent_item`.
pub const FILE_EXTENT_HEADER_LEN: usize = 21;
/// Size of a non-inline `btrfs_file_extent_item`.
pub const FILE_EXTENT_REGULAR_LEN: usize = 53;
/// Offset where inline file data begins.
pub const FILE_EXTENT_INLINE_DATA_OFFSET: usize = 21;

/// Fixed header size of `btrfs_extent_item`.
pub const EXTENT_ITEM_HEADER_LEN: usize = 24;

/// Size of inline `TREE_BLOCK_REF` / `SHARED_BLOCK_REF` records.
pub const INLINE_BLOCK_REF_LEN: usize = 9;
/// Size of an inline `EXTENT_DATA_REF` record.
pub const INLINE_DATA_REF_LEN: usize = 29;
/// Size of an inline `SHARED_DATA_REF` record.
pub const INLINE_SHARED_DATA_REF_LEN: usize = 13;

/// Error returned by a metadata decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    /// Name of the item being decoded.
    pub item: &'static str,
    /// Human-readable reason.
    pub message: String,
}

impl DecodeError {
    fn truncated(item: &'static str, needed: usize, available: usize) -> Self {
        Self {
            item,
            message: format!("truncated: need at least {needed} bytes, have {available}"),
        }
    }

    fn malformed(item: &'static str, message: impl Into<String>) -> Self {
        Self {
            item,
            message: message.into(),
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.item, self.message)
    }
}

impl std::error::Error for DecodeError {}

impl From<DecodeError> for BtrfsError {
    fn from(error: DecodeError) -> Self {
        BtrfsError::Malformed(error.to_string())
    }
}

fn read_bytes<const N: usize>(
    data: &[u8],
    offset: usize,
    item: &'static str,
) -> Result<[u8; N], DecodeError> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| DecodeError::truncated(item, usize::MAX, data.len()))?;
    if data.len() < end {
        return Err(DecodeError::truncated(item, end, data.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&data[offset..end]);
    Ok(out)
}

fn read_u8(data: &[u8], offset: usize, item: &'static str) -> Result<u8, DecodeError> {
    let end = offset
        .checked_add(1)
        .ok_or_else(|| DecodeError::truncated(item, usize::MAX, data.len()))?;
    if data.len() < end {
        return Err(DecodeError::truncated(item, end, data.len()));
    }
    Ok(data[offset])
}

fn read_u16(data: &[u8], offset: usize, item: &'static str) -> Result<u16, DecodeError> {
    Ok(u16::from_le_bytes(read_bytes::<2>(data, offset, item)?))
}

fn read_u32(data: &[u8], offset: usize, item: &'static str) -> Result<u32, DecodeError> {
    Ok(u32::from_le_bytes(read_bytes::<4>(data, offset, item)?))
}

fn read_u64(data: &[u8], offset: usize, item: &'static str) -> Result<u64, DecodeError> {
    Ok(u64::from_le_bytes(read_bytes::<8>(data, offset, item)?))
}

/// Format a 16-byte Btrfs UUID as lowercase hyphenated text.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// True when all 16 UUID bytes are zero.
pub fn uuid_is_zero(bytes: &[u8; 16]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

/// Format a UUID unless it is all-zero (used for optional parent/received
/// UUIDs on live roots).
pub fn optional_uuid(bytes: &[u8; 16]) -> Option<String> {
    if uuid_is_zero(bytes) {
        None
    } else {
        Some(format_uuid(bytes))
    }
}

/// Decoded `btrfs_root_item` fields needed by the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootItem {
    /// Item generation (`generation` field, offset 160).
    pub generation: u64,
    /// Root directory inode (`root_dirid`).
    pub root_dirid: u64,
    /// Logical bytenr of the root node.
    pub bytenr: u64,
    /// Byte limit (unused in modern Btrfs).
    pub byte_limit: u64,
    /// Sum of bytes used by this root's tree.
    pub bytes_used: u64,
    /// Last snapshot transid.
    pub last_snapshot: u64,
    /// Root flags; bit 0 is `ROOT_SUBVOL_RDONLY`.
    pub flags: u64,
    /// Reference count.
    pub refs: u32,
    /// Drop level.
    pub drop_level: u8,
    /// B-tree level.
    pub level: u8,
    /// Generation v2.
    pub generation_v2: u64,
    /// Subvolume UUID, raw bytes.
    pub uuid: [u8; 16],
    /// Parent subvolume UUID, raw bytes (all-zero for live roots).
    pub parent_uuid: [u8; 16],
    /// Received subvolume UUID, raw bytes.
    pub received_uuid: [u8; 16],
    /// Creation transaction id.
    pub ctransid: u64,
    /// Original transaction id (snapshot source generation).
    pub otransid: u64,
    /// Send transaction id.
    pub stransid: u64,
    /// Receive transaction id.
    pub rtransid: u64,
}

impl RootItem {
    /// True when `ROOT_SUBVOL_RDONLY` is set.
    pub fn is_readonly(&self) -> bool {
        self.flags & ROOT_SUBVOL_RDONLY != 0
    }
}

/// Decode a `btrfs_root_item` value.
///
/// Requires at least [`ROOT_ITEM_V2_LEN`] bytes (the fields through
/// `rtransid`); modern Btrfs items are [`ROOT_ITEM_SIZE`] bytes.
pub fn decode_root_item(data: &[u8]) -> Result<RootItem, DecodeError> {
    const ITEM: &str = "root_item";
    if data.len() < ROOT_ITEM_BASE_LEN {
        return Err(DecodeError::truncated(ITEM, ROOT_ITEM_BASE_LEN, data.len()));
    }
    if data.len() < ROOT_ITEM_V2_LEN {
        return Err(DecodeError::truncated(ITEM, ROOT_ITEM_V2_LEN, data.len()));
    }
    Ok(RootItem {
        generation: read_u64(data, 160, ITEM)?,
        root_dirid: read_u64(data, 168, ITEM)?,
        bytenr: read_u64(data, 176, ITEM)?,
        byte_limit: read_u64(data, 184, ITEM)?,
        bytes_used: read_u64(data, 192, ITEM)?,
        last_snapshot: read_u64(data, 200, ITEM)?,
        flags: read_u64(data, 208, ITEM)?,
        refs: read_u32(data, 216, ITEM)?,
        drop_level: read_u8(data, 237, ITEM)?,
        level: read_u8(data, 238, ITEM)?,
        generation_v2: read_u64(data, 239, ITEM)?,
        uuid: read_bytes::<16>(data, 247, ITEM)?,
        parent_uuid: read_bytes::<16>(data, 263, ITEM)?,
        received_uuid: read_bytes::<16>(data, 279, ITEM)?,
        ctransid: read_u64(data, 295, ITEM)?,
        otransid: read_u64(data, 303, ITEM)?,
        stransid: read_u64(data, 311, ITEM)?,
        rtransid: read_u64(data, 319, ITEM)?,
    })
}

/// Decoded `btrfs_root_ref` value (used by both `ROOT_BACKREF` and
/// `ROOT_REF` items).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRef {
    /// Inode of the directory containing the subvolume in the parent root.
    pub dirid: u64,
    /// Sequence number.
    pub sequence: u64,
    /// Subvolume name (lossy UTF-8).
    pub name: String,
}

/// Decode a `btrfs_root_ref` value.
pub fn decode_root_ref(data: &[u8]) -> Result<RootRef, DecodeError> {
    const ITEM: &str = "root_ref";
    if data.len() < ROOT_REF_HEADER_LEN {
        return Err(DecodeError::truncated(
            ITEM,
            ROOT_REF_HEADER_LEN,
            data.len(),
        ));
    }
    let dirid = read_u64(data, 0, ITEM)?;
    let sequence = read_u64(data, 8, ITEM)?;
    let name_len = read_u16(data, 16, ITEM)? as usize;
    let name_end = ROOT_REF_HEADER_LEN
        .checked_add(name_len)
        .ok_or_else(|| DecodeError::truncated(ITEM, usize::MAX, data.len()))?;
    if name_end > data.len() {
        return Err(DecodeError::truncated(ITEM, name_end, data.len()));
    }
    let name = String::from_utf8_lossy(&data[ROOT_REF_HEADER_LEN..name_end]).into_owned();
    Ok(RootRef {
        dirid,
        sequence,
        name,
    })
}

/// Kind of a `btrfs_file_extent_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileExtentKind {
    /// Inline/resident data stored in metadata after the 21-byte header.
    Inline {
        /// Length in bytes of the inline payload.
        inline_len: usize,
    },
    /// Regular extent.
    Regular,
    /// Prealloc/unwritten extent.
    Prealloc,
}

/// Decoded `btrfs_file_extent_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileExtent {
    /// Transaction/generation of the extent item.
    pub generation: u64,
    /// Uncompressed (RAM) length; never use this for allocated bytes.
    pub ram_bytes: u64,
    /// Compression type (0 none, 1 zlib, 2 lzo, 3 zstd).
    pub compression: u8,
    /// Encryption type.
    pub encryption: u8,
    /// Other encoding bits.
    pub other_encoding: u16,
    /// Extent kind and inline length.
    pub kind: FileExtentKind,
    /// Logical address of the data extent (zero for inline/holes).
    pub disk_bytenr: u64,
    /// On-disk allocated length of the extent (compressed length for
    /// compressed extents); never `ram_bytes`.
    pub disk_num_bytes: u64,
    /// Offset within the extent for this file reference.
    pub offset: u64,
    /// Logical length referenced by this file extent.
    pub num_bytes: u64,
}

impl FileExtent {
    /// True for inline extents.
    pub fn is_inline(&self) -> bool {
        matches!(self.kind, FileExtentKind::Inline { .. })
    }

    /// True for regular (non-inline) extents.
    pub fn is_regular(&self) -> bool {
        matches!(self.kind, FileExtentKind::Regular)
    }

    /// True for prealloc/unwritten extents.
    pub fn is_prealloc(&self) -> bool {
        matches!(self.kind, FileExtentKind::Prealloc)
    }

    /// True for a hole or zero-length extent reference.
    pub fn is_hole(&self) -> bool {
        !self.is_inline() && (self.disk_bytenr == 0 || self.disk_num_bytes == 0)
    }

    /// Human-readable compression name.
    pub fn compression_name(&self) -> &'static str {
        match self.compression {
            COMPRESSION_NONE => "none",
            COMPRESSION_ZLIB => "zlib",
            COMPRESSION_LZO => "lzo",
            COMPRESSION_ZSTD => "zstd",
            _ => "unknown",
        }
    }
}

/// Decode a `btrfs_file_extent_item` value.
pub fn decode_file_extent(data: &[u8]) -> Result<FileExtent, DecodeError> {
    const ITEM: &str = "file_extent";
    if data.len() < FILE_EXTENT_HEADER_LEN {
        return Err(DecodeError::truncated(
            ITEM,
            FILE_EXTENT_HEADER_LEN,
            data.len(),
        ));
    }
    let generation = read_u64(data, 0, ITEM)?;
    let ram_bytes = read_u64(data, 8, ITEM)?;
    let compression = read_u8(data, 16, ITEM)?;
    let encryption = read_u8(data, 17, ITEM)?;
    let other_encoding = read_u16(data, 18, ITEM)?;
    let extent_type = read_u8(data, 20, ITEM)?;

    match extent_type {
        FILE_EXTENT_INLINE => Ok(FileExtent {
            generation,
            ram_bytes,
            compression,
            encryption,
            other_encoding,
            kind: FileExtentKind::Inline {
                inline_len: data.len() - FILE_EXTENT_HEADER_LEN,
            },
            disk_bytenr: 0,
            disk_num_bytes: 0,
            offset: 0,
            num_bytes: 0,
        }),
        FILE_EXTENT_REG | FILE_EXTENT_PREALLOC => {
            if data.len() < FILE_EXTENT_REGULAR_LEN {
                return Err(DecodeError::truncated(
                    ITEM,
                    FILE_EXTENT_REGULAR_LEN,
                    data.len(),
                ));
            }
            let disk_bytenr = read_u64(data, 21, ITEM)?;
            let disk_num_bytes = read_u64(data, 29, ITEM)?;
            let offset = read_u64(data, 37, ITEM)?;
            let num_bytes = read_u64(data, 45, ITEM)?;
            Ok(FileExtent {
                generation,
                ram_bytes,
                compression,
                encryption,
                other_encoding,
                kind: if extent_type == FILE_EXTENT_REG {
                    FileExtentKind::Regular
                } else {
                    FileExtentKind::Prealloc
                },
                disk_bytenr,
                disk_num_bytes,
                offset,
                num_bytes,
            })
        }
        other => Err(DecodeError::malformed(
            ITEM,
            format!("unsupported file extent type {other}"),
        )),
    }
}

/// Fixed header of a `btrfs_extent_item` / skinny `METADATA_ITEM` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentItem {
    /// Total reference count.
    pub refs: u64,
    /// Generation.
    pub generation: u64,
    /// Extent flags (bit 0 DATA, bit 1 TREE_BLOCK).
    pub flags: u64,
}

impl ExtentItem {
    /// True when the DATA flag is set.
    pub fn is_data(&self) -> bool {
        self.flags & EXTENT_FLAG_DATA != 0
    }

    /// True when the TREE_BLOCK flag is set.
    pub fn is_tree_block(&self) -> bool {
        self.flags & EXTENT_FLAG_TREE_BLOCK != 0
    }
}

/// Decode the fixed header of an `EXTENT_ITEM` or `METADATA_ITEM` value.
pub fn decode_extent_item_header(data: &[u8]) -> Result<ExtentItem, DecodeError> {
    const ITEM: &str = "extent_item";
    if data.len() < EXTENT_ITEM_HEADER_LEN {
        return Err(DecodeError::truncated(
            ITEM,
            EXTENT_ITEM_HEADER_LEN,
            data.len(),
        ));
    }
    Ok(ExtentItem {
        refs: read_u64(data, 0, ITEM)?,
        generation: read_u64(data, 8, ITEM)?,
        flags: read_u64(data, 16, ITEM)?,
    })
}

/// One inline reference following the 24-byte extent item header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineRef {
    /// `TREE_BLOCK_REF` (type 176): reference from a tree block in a root.
    TreeBlockRef {
        /// Root id owning the tree block.
        root: u64,
    },
    /// `SHARED_BLOCK_REF` (type 182): reference from a shared tree block.
    SharedBlockRef {
        /// Parent tree block bytenr.
        parent: u64,
    },
    /// `EXTENT_DATA_REF` (type 178): direct file data reference.
    ExtentDataRef {
        root: u64,
        objectid: u64,
        offset: u64,
        count: u32,
    },
    /// `SHARED_DATA_REF` (type 184): reference from a shared data node.
    SharedDataRef {
        /// Parent tree block bytenr.
        parent: u64,
        count: u32,
    },
}

/// Decode all inline references in an `EXTENT_ITEM`/`METADATA_ITEM` value.
///
/// Unknown inline reference types or truncated records return a clean error.
pub fn decode_inline_refs(data: &[u8]) -> Result<Vec<InlineRef>, DecodeError> {
    const ITEM: &str = "extent_inline_ref";
    if data.len() < EXTENT_ITEM_HEADER_LEN {
        return Err(DecodeError::truncated(
            ITEM,
            EXTENT_ITEM_HEADER_LEN,
            data.len(),
        ));
    }
    let mut refs = Vec::new();
    let mut offset = EXTENT_ITEM_HEADER_LEN;
    while offset < data.len() {
        let ref_type = read_u8(data, offset, ITEM)?;
        let (ref_value, size) = if ref_type == TREE_BLOCK_REF_KEY as u8 {
            (
                InlineRef::TreeBlockRef {
                    root: read_u64(data, offset + 1, ITEM)?,
                },
                INLINE_BLOCK_REF_LEN,
            )
        } else if ref_type == SHARED_BLOCK_REF_KEY as u8 {
            (
                InlineRef::SharedBlockRef {
                    parent: read_u64(data, offset + 1, ITEM)?,
                },
                INLINE_BLOCK_REF_LEN,
            )
        } else if ref_type == EXTENT_DATA_REF_KEY as u8 {
            (
                InlineRef::ExtentDataRef {
                    root: read_u64(data, offset + 1, ITEM)?,
                    objectid: read_u64(data, offset + 9, ITEM)?,
                    offset: read_u64(data, offset + 17, ITEM)?,
                    count: read_u32(data, offset + 25, ITEM)?,
                },
                INLINE_DATA_REF_LEN,
            )
        } else if ref_type == SHARED_DATA_REF_KEY as u8 {
            (
                InlineRef::SharedDataRef {
                    parent: read_u64(data, offset + 1, ITEM)?,
                    count: read_u32(data, offset + 9, ITEM)?,
                },
                INLINE_SHARED_DATA_REF_LEN,
            )
        } else {
            return Err(DecodeError::malformed(
                ITEM,
                format!("unknown inline ref type {ref_type} at offset {offset}"),
            ));
        };
        let end = offset
            .checked_add(size)
            .ok_or_else(|| DecodeError::truncated(ITEM, usize::MAX, data.len()))?;
        if end > data.len() {
            return Err(DecodeError::truncated(ITEM, end, data.len()));
        }
        refs.push(ref_value);
        offset = end;
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ioctl::{EXTENT_OWNER_REF_KEY, ROOT_SUBVOL_RDONLY};

    fn root_item_bytes() -> Vec<u8> {
        let mut data = vec![0u8; ROOT_ITEM_SIZE];
        data[160..168].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        data[168..176].copy_from_slice(&256u64.to_le_bytes());
        data[176..184].copy_from_slice(&0xdead_beefu64.to_le_bytes());
        data[184..192].copy_from_slice(&7u64.to_le_bytes());
        data[192..200].copy_from_slice(&4096u64.to_le_bytes());
        data[200..208].copy_from_slice(&99u64.to_le_bytes());
        data[208..216].copy_from_slice(&ROOT_SUBVOL_RDONLY.to_le_bytes());
        data[216..220].copy_from_slice(&3u32.to_le_bytes());
        data[237] = 2;
        data[238] = 3;
        data[239..247].copy_from_slice(&0x1020_3040_5060_7080u64.to_le_bytes());
        data[247..263].copy_from_slice(&[0x11; 16]);
        data[263..279].copy_from_slice(&[0x22; 16]);
        data[279..295].copy_from_slice(&[0x33; 16]);
        data[295..303].copy_from_slice(&10u64.to_le_bytes());
        data[303..311].copy_from_slice(&9u64.to_le_bytes());
        data[311..319].copy_from_slice(&8u64.to_le_bytes());
        data[319..327].copy_from_slice(&7u64.to_le_bytes());
        data
    }

    #[test]
    fn root_item_decodes_verified_offsets() {
        let item = decode_root_item(&root_item_bytes()).unwrap();
        assert_eq!(item.generation, 0x1122_3344_5566_7788);
        assert_eq!(item.root_dirid, 256);
        assert_eq!(item.bytenr, 0xdead_beef);
        assert_eq!(item.byte_limit, 7);
        assert_eq!(item.bytes_used, 4096);
        assert_eq!(item.last_snapshot, 99);
        assert_eq!(item.flags, ROOT_SUBVOL_RDONLY);
        assert!(item.is_readonly());
        assert_eq!(item.refs, 3);
        assert_eq!(item.drop_level, 2);
        assert_eq!(item.level, 3);
        assert_eq!(item.generation_v2, 0x1020_3040_5060_7080);
        assert_eq!(item.uuid, [0x11; 16]);
        assert_eq!(item.parent_uuid, [0x22; 16]);
        assert_eq!(item.received_uuid, [0x33; 16]);
        assert_eq!(item.ctransid, 10);
        assert_eq!(item.otransid, 9);
        assert_eq!(item.stransid, 8);
        assert_eq!(item.rtransid, 7);
        assert!(uuid_is_zero(&[0u8; 16]));
    }

    #[test]
    fn root_item_rejects_every_truncation() {
        let data = root_item_bytes();
        for len in [
            0,
            1,
            100,
            ROOT_ITEM_BASE_LEN - 1,
            ROOT_ITEM_BASE_LEN,
            ROOT_ITEM_V2_LEN - 1,
        ] {
            let error = decode_root_item(&data[..len]).unwrap_err();
            assert_eq!(error.item, "root_item");
            assert!(error.to_string().contains("truncated"));
        }
        assert!(decode_root_item(&data[..ROOT_ITEM_V2_LEN]).is_ok());
        assert!(decode_root_item(&data[..ROOT_ITEM_SIZE]).is_ok());
    }

    fn root_ref_bytes(dirid: u64, sequence: u64, name: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&dirid.to_le_bytes());
        data.extend_from_slice(&sequence.to_le_bytes());
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(name);
        data
    }

    #[test]
    fn root_ref_decodes_and_checks_name_bounds() {
        let data = root_ref_bytes(257, 4, b"snapshot");
        let decoded = decode_root_ref(&data).unwrap();
        assert_eq!(decoded.dirid, 257);
        assert_eq!(decoded.sequence, 4);
        assert_eq!(decoded.name, "snapshot");

        let empty = decode_root_ref(&root_ref_bytes(1, 2, b"")).unwrap();
        assert_eq!(empty.name, "");

        let error = decode_root_ref(&data[..ROOT_REF_HEADER_LEN - 1]).unwrap_err();
        assert!(error.to_string().contains("truncated"));

        // Declared name length longer than available payload.
        let mut truncated_name = root_ref_bytes(1, 1, b"abc");
        truncated_name.pop();
        let error = decode_root_ref(&truncated_name).unwrap_err();
        assert!(error.to_string().contains("truncated"));

        // Lossy decode of non-UTF-8 names does not panic.
        let weird = root_ref_bytes(1, 1, &[0xff, b'a']);
        assert!(decode_root_ref(&weird).is_ok());
    }

    fn file_extent_prefix(extent_type: u8, compression: u8) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&11u64.to_le_bytes()); // generation
        data.extend_from_slice(&131_072u64.to_le_bytes()); // ram_bytes
        data.push(compression);
        data.push(0); // encryption
        data.extend_from_slice(&0u16.to_le_bytes()); // other_encoding
        data.push(extent_type);
        data
    }

    #[test]
    fn file_extent_inline_decodes_payload_length() {
        let mut data = file_extent_prefix(FILE_EXTENT_INLINE, 0);
        assert_eq!(data.len(), FILE_EXTENT_INLINE_DATA_OFFSET);
        data.extend_from_slice(b"hello inline\n");
        let extent = decode_file_extent(&data).unwrap();
        assert_eq!(extent.generation, 11);
        assert_eq!(extent.ram_bytes, 131_072);
        assert_eq!(extent.compression, 0);
        assert_eq!(extent.compression_name(), "none");
        assert_eq!(extent.kind, FileExtentKind::Inline { inline_len: 13 });
        assert!(extent.is_inline());
        assert!(!extent.is_hole());
        assert_eq!(extent.disk_bytenr, 0);
        assert_eq!(extent.disk_num_bytes, 0);
    }

    #[test]
    fn file_extent_regular_and_prealloc_decode_allocated_lengths() {
        for (extent_type, prealloc) in [(FILE_EXTENT_REG, false), (FILE_EXTENT_PREALLOC, true)] {
            let mut data = file_extent_prefix(extent_type, COMPRESSION_ZSTD);
            data.extend_from_slice(&0xabcd_0000u64.to_le_bytes());
            data.extend_from_slice(&4096u64.to_le_bytes());
            data.extend_from_slice(&8192u64.to_le_bytes());
            data.extend_from_slice(&122_880u64.to_le_bytes());
            assert_eq!(data.len(), FILE_EXTENT_REGULAR_LEN);
            let extent = decode_file_extent(&data).unwrap();
            assert_eq!(
                extent.kind,
                if prealloc {
                    FileExtentKind::Prealloc
                } else {
                    FileExtentKind::Regular
                }
            );
            assert_eq!(extent.is_prealloc(), prealloc);
            assert_eq!(extent.is_regular(), !prealloc);
            assert_eq!(extent.compression, COMPRESSION_ZSTD);
            assert_eq!(extent.compression_name(), "zstd");
            assert_eq!(extent.disk_bytenr, 0xabcd_0000);
            assert_eq!(extent.disk_num_bytes, 4096);
            assert_eq!(extent.offset, 8192);
            assert_eq!(extent.num_bytes, 122_880);
            assert_eq!(extent.ram_bytes, 131_072);
            assert!(!extent.is_hole());
        }
    }

    #[test]
    fn file_extent_rejects_truncation_and_unknown_type() {
        for len in 0..FILE_EXTENT_HEADER_LEN {
            let data = vec![0u8; len];
            let error = decode_file_extent(&data).unwrap_err();
            assert!(error.to_string().contains("truncated"));
        }
        let mut regular = file_extent_prefix(FILE_EXTENT_REG, 0);
        regular.resize(FILE_EXTENT_REGULAR_LEN - 1, 0);
        assert!(decode_file_extent(&regular).is_err());

        let unknown = file_extent_prefix(3, COMPRESSION_NONE);
        let error = decode_file_extent(&unknown).unwrap_err();
        assert!(error.to_string().contains("unsupported file extent type 3"));

        let mut inline_empty = file_extent_prefix(FILE_EXTENT_INLINE, COMPRESSION_ZLIB);
        inline_empty.truncate(FILE_EXTENT_INLINE_DATA_OFFSET);
        let extent = decode_file_extent(&inline_empty).unwrap();
        assert_eq!(extent.kind, FileExtentKind::Inline { inline_len: 0 });
        assert_eq!(extent.compression_name(), "zlib");
    }

    #[test]
    fn file_extent_hole_detection_covers_zero_bytenr_and_length() {
        let mut data = file_extent_prefix(FILE_EXTENT_REG, COMPRESSION_NONE);
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&4096u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&4096u64.to_le_bytes());
        assert!(decode_file_extent(&data).unwrap().is_hole());

        let mut data = file_extent_prefix(FILE_EXTENT_PREALLOC, COMPRESSION_NONE);
        data.extend_from_slice(&1234u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        assert!(decode_file_extent(&data).unwrap().is_hole());
    }

    fn extent_item_bytes(refs: u64, generation: u64, flags: u64) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&refs.to_le_bytes());
        data.extend_from_slice(&generation.to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        data
    }

    #[test]
    fn extent_item_header_decodes_flags() {
        let data = extent_item_bytes(15, 42, EXTENT_FLAG_DATA);
        let item = decode_extent_item_header(&data).unwrap();
        assert_eq!(item.refs, 15);
        assert_eq!(item.generation, 42);
        assert!(item.is_data());
        assert!(!item.is_tree_block());

        let metadata =
            decode_extent_item_header(&extent_item_bytes(1, 2, EXTENT_FLAG_TREE_BLOCK | 0x100))
                .unwrap();
        assert!(!metadata.is_data());
        assert!(metadata.is_tree_block());

        let both = decode_extent_item_header(&extent_item_bytes(1, 2, 3)).unwrap();
        assert!(both.is_data());
        assert!(both.is_tree_block());

        for len in 0..EXTENT_ITEM_HEADER_LEN {
            assert!(decode_extent_item_header(&vec![0u8; len]).is_err());
        }
    }

    #[test]
    fn inline_refs_decode_all_known_layouts_and_sizes() {
        let mut data = extent_item_bytes(5, 1, EXTENT_FLAG_DATA);
        data.push(TREE_BLOCK_REF_KEY as u8);
        data.extend_from_slice(&256u64.to_le_bytes());
        assert_eq!(data.len(), 24 + INLINE_BLOCK_REF_LEN);

        data.push(SHARED_BLOCK_REF_KEY as u8);
        data.extend_from_slice(&0x9000u64.to_le_bytes());
        data.push(EXTENT_DATA_REF_KEY as u8);
        data.extend_from_slice(&259u64.to_le_bytes());
        data.extend_from_slice(&300u64.to_le_bytes());
        data.extend_from_slice(&4096u64.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        data.push(SHARED_DATA_REF_KEY as u8);
        data.extend_from_slice(&0x8000u64.to_le_bytes());
        data.extend_from_slice(&7u32.to_le_bytes());

        let refs = decode_inline_refs(&data).unwrap();
        assert_eq!(
            refs,
            vec![
                InlineRef::TreeBlockRef { root: 256 },
                InlineRef::SharedBlockRef { parent: 0x9000 },
                InlineRef::ExtentDataRef {
                    root: 259,
                    objectid: 300,
                    offset: 4096,
                    count: 2
                },
                InlineRef::SharedDataRef {
                    parent: 0x8000,
                    count: 7
                },
            ]
        );

        // Exactly the header decodes to zero refs.
        assert!(
            decode_inline_refs(&data[..EXTENT_ITEM_HEADER_LEN])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn inline_refs_reject_truncation_and_unknown_types() {
        let header = extent_item_bytes(1, 1, EXTENT_FLAG_DATA);

        for len in 0..EXTENT_ITEM_HEADER_LEN {
            assert!(decode_inline_refs(&header[..len]).is_err());
        }

        for (ref_type, size) in [
            (TREE_BLOCK_REF_KEY, INLINE_BLOCK_REF_LEN),
            (SHARED_BLOCK_REF_KEY, INLINE_BLOCK_REF_LEN),
            (EXTENT_DATA_REF_KEY, INLINE_DATA_REF_LEN),
            (SHARED_DATA_REF_KEY, INLINE_SHARED_DATA_REF_LEN),
        ] {
            let mut data = header.clone();
            data.push(ref_type as u8);
            data.extend(std::iter::repeat_n(0u8, size - 1));
            assert_eq!(data.len(), EXTENT_ITEM_HEADER_LEN + size);
            assert!(decode_inline_refs(&data).is_ok());
            for cut in 1..size {
                let truncated = &data[..data.len() - cut];
                let error = decode_inline_refs(truncated).unwrap_err();
                assert!(
                    error.to_string().contains("truncated"),
                    "type {ref_type} cut {cut}: {error}"
                );
            }
        }

        for unknown_type in [0u8, 1, 100, EXTENT_OWNER_REF_KEY as u8, 255] {
            let mut data = header.clone();
            data.push(unknown_type);
            data.extend_from_slice(&[0u8; 16]);
            let error = decode_inline_refs(&data).unwrap_err();
            assert!(error.to_string().contains("unknown inline ref type"));
        }
    }

    #[test]
    fn uuid_formatting_and_optional_helpers() {
        assert_eq!(
            format_uuid(&[0u8; 16]),
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(
            format_uuid(&[
                0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55,
                0x55, 0x55
            ]),
            "11111111-2222-3333-4444-555555555555"
        );
        let mut bytes = [0u8; 16];
        assert_eq!(optional_uuid(&bytes), None);
        bytes[15] = 0xab;
        assert_eq!(
            optional_uuid(&bytes).as_deref(),
            Some("00000000-0000-0000-0000-0000000000ab")
        );
    }
}
