//! Subvolume root enumeration, path/subvolume resolution, mountinfo parsing,
//! and filesystem/space information readers.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use super::decode::{RootRef, decode_root_item, decode_root_ref, format_uuid, optional_uuid};
use super::ioctl::{
    BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_GLOBAL_RESERVE, BTRFS_BLOCK_GROUP_METADATA,
    BTRFS_BLOCK_GROUP_SYSTEM, BTRFS_FS_INFO_REQUESTED_FLAGS, BtrfsError, FeaturesArgs, FsInfoArgs,
    GetSubvolInfoArgs, INCOMPAT_EXTENT_TREE_V2, INCOMPAT_METADATA_UUID, INCOMPAT_SKINNY_METADATA,
    LAST_FREE_OBJECTID, ROOT_BACKREF_KEY, ROOT_ITEM_KEY, ROOT_SUBVOL_RDONLY, ROOT_TREE,
    SpaceInfoEntry, features_args, fs_info_args, open_dir, space_info_entries, subvol_info_args,
};
use super::tree_search::{Key, SearchIo, TreeSearch, TreeSearchConfig};

/// First user subvolume root id (`256`).
pub const FIRST_USER_ROOT_ID: u64 = super::ioctl::FIRST_FREE_OBJECTID;
/// Last user subvolume root id (`u64::MAX - 255`, i.e. `2^64 - 256`).
pub const LAST_USER_ROOT_ID: u64 = LAST_FREE_OBJECTID;

/// Placement information from a `ROOT_BACKREF` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBackref {
    /// Parent root id that contains this subvolume.
    pub parent_root_id: u64,
    /// Inode of the directory containing the subvolume in the parent root.
    pub dirid: u64,
    /// Sequence number from the root ref.
    pub sequence: u64,
    /// Subvolume name inside the parent root (lossy UTF-8).
    pub name: String,
}

/// Metadata for one user subvolume root, combining the `ROOT_ITEM` payload and
/// its optional `ROOT_BACKREF` placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootInfo {
    /// Subvolume root id (key objectid).
    pub root_id: u64,
    /// `ROOT_ITEM` key offset (may be non-zero, e.g. transaction id).
    pub key_offset: u64,
    /// Root item generation.
    pub generation: u64,
    /// Root item generation_v2.
    pub generation_v2: u64,
    /// Root flags (`ROOT_SUBVOL_RDONLY` = 1).
    pub flags: u64,
    /// True when `ROOT_SUBVOL_RDONLY` is set.
    pub readonly: bool,
    /// Bytes used by this root's metadata tree.
    pub bytes_used: u64,
    /// Root directory inode.
    pub root_dirid: u64,
    /// B-tree level.
    pub level: u8,
    /// Formatted subvolume UUID.
    pub uuid: String,
    /// Formatted parent subvolume UUID, when non-zero.
    pub parent_uuid: Option<String>,
    /// Formatted received subvolume UUID, when non-zero.
    pub received_uuid: Option<String>,
    /// Creation transaction id.
    pub ctransid: u64,
    /// Original transaction id.
    pub otransid: u64,
    /// Placement backref, when present.
    pub backref: Option<RootBackref>,
}

impl RootInfo {
    /// Placement parent root id from `ROOT_BACKREF`, when present.
    pub fn parent_root_id(&self) -> Option<u64> {
        self.backref.as_ref().map(|backref| backref.parent_root_id)
    }

    /// Placement name from `ROOT_BACKREF`, when present.
    pub fn name(&self) -> Option<&str> {
        self.backref.as_ref().map(|backref| backref.name.as_str())
    }
}

/// Enumerated user subvolume roots from the root tree (`tree id 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootTree {
    roots: BTreeMap<u64, RootInfo>,
}

impl RootTree {
    fn root_min_key() -> Key {
        Key::new(FIRST_USER_ROOT_ID, 0, 0)
    }

    fn root_max_key() -> Key {
        Key::new(LAST_USER_ROOT_ID, 255, u64::MAX)
    }

    fn search_config(config: &TreeSearchConfig) -> TreeSearchConfig {
        // Root enumeration needs multiple item types (ROOT_ITEM,
        // ROOT_BACKREF) and ignores others client-side.
        TreeSearchConfig {
            only_type: None,
            ..*config
        }
    }

    /// Enumerate user roots from the root tree using the real ioctl backend.
    pub fn enumerate(fd: RawFd, config: &TreeSearchConfig) -> Result<Self, BtrfsError> {
        let cfg = Self::search_config(config);
        let mut search = TreeSearch::new(
            fd,
            ROOT_TREE,
            Self::root_min_key(),
            Self::root_max_key(),
            cfg,
        )?;
        Self::collect(&mut search)
    }

    /// Enumerate user roots using an injected search backend.
    pub fn enumerate_with_io(
        fd: RawFd,
        io: &dyn SearchIo,
        config: &TreeSearchConfig,
    ) -> Result<Self, BtrfsError> {
        let cfg = Self::search_config(config);
        let mut search = TreeSearch::with_io(
            fd,
            io,
            ROOT_TREE,
            Self::root_min_key(),
            Self::root_max_key(),
            cfg,
        )?;
        Self::collect(&mut search)
    }

    fn collect(search: &mut TreeSearch<'_>) -> Result<Self, BtrfsError> {
        let mut roots: BTreeMap<u64, RootInfo> = BTreeMap::new();
        let mut backrefs: BTreeMap<u64, Vec<RootBackref>> = BTreeMap::new();

        search.for_each(|item| {
            match item.key.type_ {
                ROOT_ITEM_KEY => {
                    let root_id = item.key.objectid;
                    if !(FIRST_USER_ROOT_ID..=LAST_USER_ROOT_ID).contains(&root_id) {
                        return Ok(());
                    }
                    let decoded = decode_root_item(item.data)?;
                    let info = RootInfo {
                        root_id,
                        key_offset: item.key.offset,
                        generation: decoded.generation,
                        generation_v2: decoded.generation_v2,
                        flags: decoded.flags,
                        readonly: decoded.is_readonly(),
                        bytes_used: decoded.bytes_used,
                        root_dirid: decoded.root_dirid,
                        level: decoded.level,
                        uuid: format_uuid(&decoded.uuid),
                        parent_uuid: optional_uuid(&decoded.parent_uuid),
                        received_uuid: optional_uuid(&decoded.received_uuid),
                        ctransid: decoded.ctransid,
                        otransid: decoded.otransid,
                        backref: None,
                    };
                    if roots.insert(root_id, info).is_some() {
                        return Err(BtrfsError::Malformed(format!(
                            "duplicate ROOT_ITEM for root id {root_id} (key offset {})",
                            item.key.offset
                        )));
                    }
                }
                ROOT_BACKREF_KEY => {
                    let child_id = item.key.objectid;
                    let parent_id = item.key.offset;
                    if !(FIRST_USER_ROOT_ID..=LAST_USER_ROOT_ID).contains(&child_id) {
                        return Ok(());
                    }
                    let decoded: RootRef = decode_root_ref(item.data)?;
                    backrefs.entry(child_id).or_default().push(RootBackref {
                        parent_root_id: parent_id,
                        dirid: decoded.dirid,
                        sequence: decoded.sequence,
                        name: decoded.name,
                    });
                }
                // ROOT_REF (156) and any unknown/extra item types are ignored
                // safely; they are not needed for root metadata.
                _ => {}
            }
            Ok(())
        })?;

        for (child_id, mut refs) in backrefs {
            if let Some(root) = roots.get_mut(&child_id) {
                refs.sort_by(|left, right| {
                    (left.parent_root_id, left.name.as_str())
                        .cmp(&(right.parent_root_id, right.name.as_str()))
                });
                if let Some(first) = refs.into_iter().next() {
                    root.backref = Some(first);
                }
            }
        }

        Ok(Self { roots })
    }

    /// Look up a root by root id.
    pub fn get(&self, root_id: u64) -> Option<&RootInfo> {
        self.roots.get(&root_id)
    }

    /// True when the root id is present.
    pub fn contains(&self, root_id: u64) -> bool {
        self.roots.contains_key(&root_id)
    }

    /// Number of enumerated roots.
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// True when no roots were found.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Iterate roots in ascending root id order.
    pub fn iter(&self) -> impl Iterator<Item = &RootInfo> {
        self.roots.values()
    }

    /// Iterate root ids in ascending order.
    pub fn root_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.roots.keys().copied()
    }

    /// Look up a root by its formatted UUID.
    pub fn find_by_uuid(&self, uuid: &str) -> Option<&RootInfo> {
        self.roots.values().find(|root| root.uuid == uuid)
    }
}

/// Decoded `GET_SUBVOL_INFO` information for an opened directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubvolInfo {
    /// Subvolume root id (`treeid`).
    pub treeid: u64,
    /// Subvolume name.
    pub name: String,
    /// Parent subvolume id.
    pub parent_id: u64,
    /// Directory inode id of the subvolume root.
    pub dirid: u64,
    /// Subvolume generation.
    pub generation: u64,
    /// Subvolume flags.
    pub flags: u64,
    /// True when read-only.
    pub readonly: bool,
    /// Formatted subvolume UUID.
    pub uuid: String,
    /// Formatted parent UUID, when non-zero.
    pub parent_uuid: Option<String>,
    /// Formatted received UUID, when non-zero.
    pub received_uuid: Option<String>,
    /// Creation transaction id.
    pub ctransid: u64,
    /// Original transaction id.
    pub otransid: u64,
    /// Send transaction id.
    pub stransid: u64,
    /// Receive transaction id.
    pub rtransid: u64,
}

impl SubvolInfo {
    /// Convert raw ioctl arguments into a [`SubvolInfo`].
    pub fn from_args(args: &GetSubvolInfoArgs) -> Self {
        let name_end = args
            .name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(args.name.len());
        let name = String::from_utf8_lossy(&args.name[..name_end]).into_owned();
        Self {
            treeid: args.treeid,
            name,
            parent_id: args.parent_id,
            dirid: args.dirid,
            generation: args.generation,
            flags: args.flags,
            readonly: args.flags & ROOT_SUBVOL_RDONLY != 0,
            uuid: format_uuid(&args.uuid),
            parent_uuid: optional_uuid(&args.parent_uuid),
            received_uuid: optional_uuid(&args.received_uuid),
            ctransid: args.ctransid,
            otransid: args.otransid,
            stransid: args.stransid,
            rtransid: args.rtransid,
        }
    }
}

/// Read `GET_SUBVOL_INFO` for an already-open directory fd.
pub fn subvol_info_fd(fd: RawFd) -> Result<SubvolInfo, BtrfsError> {
    let args = subvol_info_args(fd)?;
    Ok(SubvolInfo::from_args(&args))
}

/// Open `path` (must be a directory inside a Btrfs mount) and resolve its
/// subvolume information via `BTRFS_IOC_GET_SUBVOL_INFO`.
pub fn resolve_path(path: &Path) -> Result<SubvolInfo, BtrfsError> {
    let fd = open_dir(path)?;
    subvol_info_fd(fd.as_raw_fd())
}

/// One parsed line from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_id: u64,
    pub parent_id: u64,
    pub major: u32,
    pub minor: u32,
    /// Mount root relative to the filesystem (`root` field, escapes decoded).
    pub root: String,
    /// Mount point (escapes decoded).
    pub mount_point: String,
    pub mount_options: String,
    pub optional_fields: Vec<String>,
    pub fstype: String,
    /// Mount source / device (escapes decoded).
    pub mount_source: String,
    pub super_options: String,
}

impl MountInfo {
    /// True for Btrfs mounts.
    pub fn is_btrfs(&self) -> bool {
        self.fstype == "btrfs"
    }

    /// Parse one key from the comma-separated super options.
    pub fn super_option(&self, key: &str) -> Option<String> {
        self.super_options.split(',').find_map(|field| {
            let (name, value) = field.split_once('=')?;
            if name == key {
                Some(decode_mountinfo_escape(value))
            } else {
                None
            }
        })
    }

    /// The `subvol=` mount option, when present.
    pub fn subvol_option(&self) -> Option<String> {
        self.super_option("subvol")
    }

    /// The `subvolid=` mount option, when present and numeric.
    pub fn subvolid_option(&self) -> Option<u64> {
        self.super_option("subvolid")
            .and_then(|value| value.parse().ok())
    }

    /// Mount point as a path.
    pub fn mount_point_path(&self) -> &Path {
        Path::new(&self.mount_point)
    }

    /// True when `path` is this mount's mount point (lexically).
    pub fn is_at_path(&self, path: &Path) -> bool {
        Path::new(&self.mount_point) == path
    }

    /// Mount source as a path (for device paths; may not be a valid path for
    /// pseudo sources).
    pub fn mount_source_path(&self) -> PathBuf {
        PathBuf::from(&self.mount_source)
    }
}

/// Decode octal escapes (`\040`, `\011`, `\012`, `\134`, ...) used by
/// `/proc/self/mountinfo`.
pub fn decode_mountinfo_escape(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[index + 1])
            && (b'0'..=b'7').contains(&bytes[index + 2])
            && (b'0'..=b'7').contains(&bytes[index + 3])
        {
            let value = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mountinfo_error(message: impl Into<String>) -> BtrfsError {
    BtrfsError::InvalidData {
        context: "mountinfo",
        message: message.into(),
    }
}

/// Parse a single `/proc/self/mountinfo` line.
pub fn parse_mountinfo_line(line: &str) -> Result<MountInfo, BtrfsError> {
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    if parts.len() < 10 {
        return Err(mountinfo_error(format!(
            "expected at least 10 whitespace-separated fields, found {}",
            parts.len()
        )));
    }
    let separator = parts
        .iter()
        .position(|part| *part == "-")
        .ok_or_else(|| mountinfo_error("missing '-' separator"))?;
    if separator < 6 {
        return Err(mountinfo_error(format!(
            "expected at least 6 fields before '-', found {separator}"
        )));
    }
    if parts.len() < separator + 4 {
        return Err(mountinfo_error(
            "missing fstype, mount source, or super options after '-'",
        ));
    }
    if parts.len() > separator + 4 {
        return Err(mountinfo_error(format!(
            "unexpected {} extra fields after super options",
            parts.len() - (separator + 4)
        )));
    }

    let mount_id = parts[0]
        .parse::<u64>()
        .map_err(|_| mountinfo_error(format!("invalid mount id {:?}", parts[0])))?;
    let parent_id = parts[1]
        .parse::<u64>()
        .map_err(|_| mountinfo_error(format!("invalid parent id {:?}", parts[1])))?;
    let (major_text, minor_text) = parts[2]
        .split_once(':')
        .ok_or_else(|| mountinfo_error(format!("invalid major:minor {:?}", parts[2])))?;
    let major = major_text
        .parse::<u32>()
        .map_err(|_| mountinfo_error(format!("invalid major number {:?}", major_text)))?;
    let minor = minor_text
        .parse::<u32>()
        .map_err(|_| mountinfo_error(format!("invalid minor number {:?}", minor_text)))?;

    Ok(MountInfo {
        mount_id,
        parent_id,
        major,
        minor,
        root: decode_mountinfo_escape(parts[3]),
        mount_point: decode_mountinfo_escape(parts[4]),
        mount_options: parts[5].to_string(),
        optional_fields: parts[6..separator]
            .iter()
            .map(|field| (*field).to_string())
            .collect(),
        fstype: parts[separator + 1].to_string(),
        mount_source: decode_mountinfo_escape(parts[separator + 2]),
        super_options: parts[separator + 3].to_string(),
    })
}

/// Parse the contents of `/proc/self/mountinfo`.
pub fn parse_mountinfo(input: &str) -> Result<Vec<MountInfo>, BtrfsError> {
    let mut mounts = Vec::new();
    for (index, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mount = parse_mountinfo_line(line).map_err(|error| match error {
            BtrfsError::InvalidData { message, .. } => {
                mountinfo_error(format!("line {}: {message}", index + 1))
            }
            other => other,
        })?;
        mounts.push(mount);
    }
    Ok(mounts)
}

/// Read and parse `/proc/self/mountinfo`.
pub fn read_mountinfo() -> Result<Vec<MountInfo>, BtrfsError> {
    let content =
        std::fs::read_to_string("/proc/self/mountinfo").map_err(|error| BtrfsError::Io {
            operation: "read /proc/self/mountinfo",
            source: error,
        })?;
    parse_mountinfo(&content)
}

/// Find the most specific mount (any filesystem type) containing `path`.
///
/// `path` should be absolute; matching is component-wise.
pub fn find_mount_for_path<'a>(mounts: &'a [MountInfo], path: &Path) -> Option<&'a MountInfo> {
    mounts
        .iter()
        .filter(|mount| path.starts_with(Path::new(&mount.mount_point)))
        .max_by_key(|mount| mount.mount_point.len())
}

/// Find the most specific Btrfs mount containing `path`.
pub fn find_btrfs_mount_for_path<'a>(
    mounts: &'a [MountInfo],
    path: &Path,
) -> Option<&'a MountInfo> {
    mounts
        .iter()
        .filter(|mount| mount.is_btrfs() && path.starts_with(Path::new(&mount.mount_point)))
        .max_by_key(|mount| mount.mount_point.len())
}

/// Decoded `BTRFS_IOC_FS_INFO` identity and geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInfo {
    pub max_id: u64,
    pub num_devices: u64,
    /// Formatted filesystem UUID (`fsid`).
    pub uuid: String,
    /// Formatted metadata UUID, when non-zero.
    pub metadata_uuid: Option<String>,
    pub nodesize: u32,
    pub sectorsize: u32,
    pub clone_alignment: u32,
    pub csum_type: u16,
    pub csum_size: u16,
    /// Output flags reported by the kernel.
    pub flags: u64,
    pub generation: u64,
}

impl FsInfo {
    /// Convert raw ioctl arguments into [`FsInfo`].
    pub fn from_args(args: &FsInfoArgs) -> Self {
        Self {
            max_id: args.max_id,
            num_devices: args.num_devices,
            uuid: format_uuid(&args.fsid),
            metadata_uuid: optional_uuid(&args.metadata_uuid),
            nodesize: args.nodesize,
            sectorsize: args.sectorsize,
            clone_alignment: args.clone_alignment,
            csum_type: args.csum_type,
            csum_size: args.csum_size,
            flags: args.flags,
            generation: args.generation,
        }
    }
}

/// Read filesystem info, requesting csum/generation/metadata UUID fields.
pub fn read_fs_info(fd: RawFd) -> Result<FsInfo, BtrfsError> {
    let args = fs_info_args(fd, BTRFS_FS_INFO_REQUESTED_FLAGS)?;
    Ok(FsInfo::from_args(&args))
}

/// Decoded filesystem feature flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Features {
    pub compat: u64,
    pub compat_ro: u64,
    pub incompat: u64,
}

impl Features {
    /// Convert raw ioctl arguments into [`Features`].
    pub fn from_args(args: &FeaturesArgs) -> Self {
        Self {
            compat: args.compat_flags,
            compat_ro: args.compat_ro_flags,
            incompat: args.incompat_flags,
        }
    }

    /// True when skinny metadata (`METADATA_ITEM`) is enabled.
    pub fn has_skinny_metadata(&self) -> bool {
        self.incompat & INCOMPAT_SKINNY_METADATA != 0
    }

    /// True when no-holes is enabled.
    pub fn has_no_holes(&self) -> bool {
        self.incompat & super::ioctl::INCOMPAT_NO_HOLES != 0
    }

    /// True when the metadata UUID feature is enabled.
    pub fn has_metadata_uuid(&self) -> bool {
        self.incompat & INCOMPAT_METADATA_UUID != 0
    }

    /// True when extent tree v2 is enabled (not supported by the scanner).
    pub fn has_extent_tree_v2(&self) -> bool {
        self.incompat & INCOMPAT_EXTENT_TREE_V2 != 0
    }
}

/// Read filesystem features via `BTRFS_IOC_GET_FEATURES`.
pub fn read_features(fd: RawFd) -> Result<Features, BtrfsError> {
    let args = features_args(fd)?;
    Ok(Features::from_args(&args))
}

/// Logical used/total bytes per space category, ignoring global reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpaceUsage {
    pub data_used_bytes: u64,
    pub data_total_bytes: u64,
    pub metadata_used_bytes: u64,
    pub metadata_total_bytes: u64,
    pub system_used_bytes: u64,
    pub system_total_bytes: u64,
}

/// Summarize `SPACE_INFO` entries into data/metadata/system used/total bytes.
///
/// The global reserve pseudo-entry (`flags & 1 << 49`) is ignored. Entries
/// with profile bits (RAID/DUP/etc.) are matched via the DATA/METADATA/SYSTEM
/// flag bits only.
pub fn summarize_space_info(entries: &[SpaceInfoEntry]) -> SpaceUsage {
    let mut usage = SpaceUsage::default();
    for entry in entries {
        if entry.flags & BTRFS_BLOCK_GROUP_GLOBAL_RESERVE != 0 {
            continue;
        }
        if entry.flags & BTRFS_BLOCK_GROUP_DATA != 0 {
            usage.data_used_bytes = usage.data_used_bytes.saturating_add(entry.used_bytes);
            usage.data_total_bytes = usage.data_total_bytes.saturating_add(entry.total_bytes);
        }
        if entry.flags & BTRFS_BLOCK_GROUP_METADATA != 0 {
            usage.metadata_used_bytes = usage.metadata_used_bytes.saturating_add(entry.used_bytes);
            usage.metadata_total_bytes =
                usage.metadata_total_bytes.saturating_add(entry.total_bytes);
        }
        if entry.flags & BTRFS_BLOCK_GROUP_SYSTEM != 0 {
            usage.system_used_bytes = usage.system_used_bytes.saturating_add(entry.used_bytes);
            usage.system_total_bytes = usage.system_total_bytes.saturating_add(entry.total_bytes);
        }
    }
    usage
}

/// Read and summarize `BTRFS_IOC_SPACE_INFO`.
pub fn read_space_usage(fd: RawFd) -> Result<SpaceUsage, BtrfsError> {
    Ok(summarize_space_info(&space_info_entries(fd)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ioctl::{EXTENT_DATA_KEY, ROOT_BACKREF_KEY, ROOT_REF_KEY, SpaceInfoEntry};
    use crate::btrfs::test_support::{FakeItem, FakeSearchIo, root_item_payload, root_ref_payload};
    use crate::btrfs::tree_search::Key;

    fn uuid(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    #[test]
    fn enumerate_roots_filters_range_and_attaches_backrefs() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_TREE,
            vec![
                // Root 256: live, offset 0, uuid 0x11, no parent uuid.
                FakeItem::new(
                    Key::new(256, ROOT_ITEM_KEY, 0),
                    root_item_payload(1, 0, 4096, uuid(0x11), [0; 16]),
                ),
                // Root 259: read-only snapshot, non-zero key offset 13.
                FakeItem::new(
                    Key::new(259, ROOT_ITEM_KEY, 13),
                    root_item_payload(9, ROOT_SUBVOL_RDONLY, 8192, uuid(0x22), uuid(0x11)),
                ),
                // Backref for 259: parent 257, name snapshot.
                FakeItem::new(
                    Key::new(259, ROOT_BACKREF_KEY, 257),
                    root_ref_payload(5919, 3, b"snapshot"),
                ),
                // A ROOT_REF item and an unknown type must be ignored safely.
                FakeItem::new(Key::new(256, ROOT_REF_KEY, 259), b"not needed".to_vec()),
                FakeItem::new(Key::new(260, 200, 0), b"mystery".to_vec()),
                // Internal roots outside [256, u64 - 256] are outside the
                // search range; the fake backend filters them out, and the
                // real search range excludes them too.
                FakeItem::new(
                    Key::new(5, ROOT_ITEM_KEY, 0),
                    root_item_payload(1, 0, 0, uuid(0x33), [0; 16]),
                ),
                FakeItem::new(
                    Key::new(u64::MAX - 8, ROOT_ITEM_KEY, 0),
                    root_item_payload(1, 0, 0, uuid(0x44), [0; 16]),
                ),
            ],
        );

        let tree = RootTree::enumerate_with_io(-1, &io, &TreeSearchConfig::default()).unwrap();
        assert_eq!(tree.len(), 2);
        assert!(tree.contains(256));
        assert!(tree.contains(259));
        assert!(!tree.contains(5));
        assert!(tree.get(u64::MAX - 8).is_none());
        assert!(tree.get(999).is_none());

        let live = tree.get(256).unwrap();
        assert_eq!(live.key_offset, 0);
        assert_eq!(live.generation, 1);
        assert_eq!(live.bytes_used, 4096);
        assert!(!live.readonly);
        assert_eq!(live.uuid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(live.parent_uuid, None);
        assert_eq!(live.parent_root_id(), None);
        assert!(live.backref.is_none());

        let snapshot = tree.get(259).unwrap();
        assert_eq!(snapshot.key_offset, 13);
        assert_eq!(snapshot.generation, 9);
        assert_eq!(snapshot.bytes_used, 8192);
        assert!(snapshot.readonly);
        assert_eq!(
            snapshot.parent_uuid.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(
            snapshot.backref,
            Some(RootBackref {
                parent_root_id: 257,
                dirid: 5919,
                sequence: 3,
                name: "snapshot".to_string(),
            })
        );
        assert_eq!(snapshot.parent_root_id(), Some(257));
        assert_eq!(snapshot.name(), Some("snapshot"));

        let ids: Vec<u64> = tree.root_ids().collect();
        assert_eq!(ids, vec![256, 259]);
        assert_eq!(tree.iter().count(), 2);
        assert_eq!(
            tree.find_by_uuid("22222222-2222-2222-2222-222222222222")
                .map(|root| root.root_id),
            Some(259)
        );
        assert!(
            tree.find_by_uuid("00000000-0000-0000-0000-000000000000")
                .is_none()
        );
    }

    #[test]
    fn enumerate_roots_with_type_filter_config_still_sees_all_needed_types() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_TREE,
            vec![
                FakeItem::new(
                    Key::new(256, ROOT_ITEM_KEY, 0),
                    root_item_payload(1, 0, 0, uuid(1), [0; 16]),
                ),
                FakeItem::new(
                    Key::new(256, ROOT_BACKREF_KEY, 5),
                    root_ref_payload(256, 1, b"live"),
                ),
            ],
        );
        let cfg = TreeSearchConfig {
            only_type: Some(EXTENT_DATA_KEY),
            nr_items: 1,
            buffer_size: 4096,
            ..TreeSearchConfig::default()
        };
        let tree = RootTree::enumerate_with_io(-1, &io, &cfg).unwrap();
        assert_eq!(tree.get(256).unwrap().name(), Some("live"));
    }

    #[test]
    fn enumerate_roots_reports_truncated_root_items_as_errors() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_TREE,
            vec![FakeItem::new(
                Key::new(256, ROOT_ITEM_KEY, 0),
                vec![0u8; 100],
            )],
        );
        let error = RootTree::enumerate_with_io(-1, &io, &TreeSearchConfig::default()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("root_item"));

        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_TREE,
            vec![FakeItem::new(
                Key::new(256, ROOT_BACKREF_KEY, 5),
                vec![0u8; 4],
            )],
        );
        let error = RootTree::enumerate_with_io(-1, &io, &TreeSearchConfig::default()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
    }

    #[test]
    fn enumerate_roots_chooses_deterministic_backref_and_handles_orphans() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_TREE,
            vec![
                FakeItem::new(
                    Key::new(257, ROOT_ITEM_KEY, 0),
                    root_item_payload(2, ROOT_SUBVOL_RDONLY, 0, uuid(2), uuid(1)),
                ),
                FakeItem::new(
                    Key::new(257, ROOT_BACKREF_KEY, 10),
                    root_ref_payload(5, 1, b"z"),
                ),
                FakeItem::new(
                    Key::new(257, ROOT_BACKREF_KEY, 8),
                    root_ref_payload(4, 1, b"b"),
                ),
                FakeItem::new(
                    Key::new(258, ROOT_BACKREF_KEY, 5),
                    root_ref_payload(6, 1, b"orphan"),
                ),
            ],
        );
        let tree = RootTree::enumerate_with_io(-1, &io, &TreeSearchConfig::default()).unwrap();
        assert_eq!(
            tree.get(257).unwrap().backref,
            Some(RootBackref {
                parent_root_id: 8,
                dirid: 4,
                sequence: 1,
                name: "b".to_string(),
            })
        );
    }

    #[test]
    fn subvol_info_converts_args_and_masks_name_at_nul() {
        let mut name = [0u8; 256];
        name[..4].copy_from_slice(b"root");
        name[4] = 0;
        name[5] = b'x';
        let args = GetSubvolInfoArgs {
            treeid: 256,
            name,
            parent_id: 5,
            dirid: 256,
            generation: 42,
            flags: ROOT_SUBVOL_RDONLY,
            uuid: uuid(0xab),
            parent_uuid: uuid(0xcd),
            received_uuid: [0; 16],
            ctransid: 10,
            otransid: 9,
            stransid: 8,
            rtransid: 7,
            ..Default::default()
        };

        let info = SubvolInfo::from_args(&args);
        assert_eq!(info.treeid, 256);
        assert_eq!(info.name, "root");
        assert_eq!(info.parent_id, 5);
        assert_eq!(info.dirid, 256);
        assert_eq!(info.generation, 42);
        assert_eq!(info.flags, ROOT_SUBVOL_RDONLY);
        assert!(info.readonly);
        assert_eq!(info.uuid, "abababab-abab-abab-abab-abababababab");
        assert_eq!(
            info.parent_uuid.as_deref(),
            Some("cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd")
        );
        assert_eq!(info.received_uuid, None);
        assert_eq!(info.ctransid, 10);
        assert_eq!(info.otransid, 9);
        assert_eq!(info.stransid, 8);
        assert_eq!(info.rtransid, 7);

        // No NUL terminator still decodes the full array; non-UTF-8 is lossy.
        let mut args = GetSubvolInfoArgs::default();
        args.name.fill(b'a');
        args.name[0] = 0xff;
        let info = SubvolInfo::from_args(&args);
        assert_eq!(info.name.chars().next(), Some('\u{fffd}'));
        assert_eq!(info.name.chars().count(), 256);
    }

    #[test]
    fn mountinfo_parses_fields_escapes_and_options() {
        let input = concat!(
            "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n",
            "40 35 0:32 /root / rw,relatime shared:1 - btrfs /dev/vda3 rw,compress=zstd:3,subvol=/root,subvolid=256\n",
            "41 40 0:33 / /mnt/img\\040space rw,relatime - btrfs /dev/disk\\040by\\134id rw,subvol=/live,subvolid=5\n",
            "42 41 0:34 / /mnt/img\\040space/nested rw - ext4 /dev/sda1 rw\n"
        );
        let mounts = parse_mountinfo(input).unwrap();
        assert_eq!(mounts.len(), 4);

        let ext3 = &mounts[0];
        assert_eq!(ext3.mount_id, 36);
        assert_eq!(ext3.parent_id, 35);
        assert_eq!((ext3.major, ext3.minor), (98, 0));
        assert_eq!(ext3.root, "/mnt1");
        assert_eq!(ext3.mount_point, "/mnt2");
        assert_eq!(ext3.mount_options, "rw,noatime");
        assert_eq!(ext3.optional_fields, vec!["master:1".to_string()]);
        assert_eq!(ext3.fstype, "ext3");
        assert_eq!(ext3.mount_source, "/dev/root");
        assert_eq!(ext3.super_options, "rw,errors=continue");
        assert!(!ext3.is_btrfs());

        let root = &mounts[1];
        assert!(root.is_btrfs());
        assert_eq!(root.root, "/root");
        assert_eq!(root.mount_point, "/");
        assert_eq!(root.subvol_option().as_deref(), Some("/root"));
        assert_eq!(root.subvolid_option(), Some(256));
        assert!(root.super_option("compress").as_deref() == Some("zstd:3"));
        assert_eq!(root.super_option("missing"), None);
        assert_eq!(root.mount_point_path(), Path::new("/"));

        let image = &mounts[2];
        assert_eq!(image.mount_point, "/mnt/img space");
        assert_eq!(image.mount_source, "/dev/disk by\\id");
        assert_eq!(image.subvol_option().as_deref(), Some("/live"));
        assert_eq!(image.subvolid_option(), Some(5));
        assert!(image.is_at_path(Path::new("/mnt/img space")));
        assert!(!image.is_at_path(Path::new("/mnt/img space/nested")));

        let nested = &mounts[3];
        assert_eq!(nested.mount_point, "/mnt/img space/nested");
        assert_eq!(nested.optional_fields, Vec::<String>::new());
    }

    #[test]
    fn mountinfo_rejects_malformed_lines() {
        let cases = [
            "",
            "1 2 3:4 / /mnt rw - ext4 /dev/sda1",
            "1 2 3:4 / /mnt rw -",
            "1 2 notmajor / /mnt rw - ext4 /dev/sda1 rw",
            "x 2 3:4 / /mnt rw - ext4 /dev/sda1 rw",
            "1 2 3:4 / /mnt rw - ext4 /dev/sda1 rw extra",
        ];
        for case in cases {
            if case.is_empty() {
                assert!(parse_mountinfo(case).unwrap().is_empty());
            } else {
                let error = parse_mountinfo(case).unwrap_err();
                assert!(matches!(error, BtrfsError::InvalidData { .. }));
                assert!(error.to_string().contains("mountinfo"));
            }
        }
        let error = parse_mountinfo("bad line\n").unwrap_err();
        assert!(error.to_string().contains("line 1"));
        // Blank lines are skipped, CRLF tolerated.
        let mounts =
            parse_mountinfo("\r\n40 35 0:32 / / rw - btrfs /dev/vda3 rw,subvol=/root\r\n\r\n")
                .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].mount_point, "/");
    }

    #[test]
    fn mount_escape_decoding_handles_octal_and_partial_sequences() {
        assert_eq!(decode_mountinfo_escape("/a\\040b"), "/a b");
        assert_eq!(decode_mountinfo_escape("\\011\\012\\134"), "\t\n\\");
        assert_eq!(decode_mountinfo_escape("\\04"), "\\04");
        assert_eq!(decode_mountinfo_escape("\\999"), "\\999");
        assert_eq!(decode_mountinfo_escape("plain"), "plain");
    }

    #[test]
    fn finds_most_specific_btrfs_mount_by_path_components() {
        let mounts = parse_mountinfo(concat!(
            "1 0 0:1 / / rw - btrfs /dev/a rw,subvol=/\n",
            "2 1 0:2 / /mnt/data rw - btrfs /dev/b rw,subvol=/x\n",
            "3 1 0:3 / /mnt/data/ext rw - ext4 /dev/c rw\n",
            "4 1 0:4 / /mnt/data2 rw - btrfs /dev/d rw,subvol=/y\n",
            "5 1 0:5 / /other rw - ext4 /dev/e rw\n"
        ))
        .unwrap();

        assert_eq!(
            find_btrfs_mount_for_path(&mounts, Path::new("/"))
                .unwrap()
                .mount_point,
            "/"
        );
        assert_eq!(
            find_btrfs_mount_for_path(&mounts, Path::new("/mnt/data/file"))
                .unwrap()
                .mount_point,
            "/mnt/data"
        );
        // The ext4 mount is not chosen by the Btrfs-specific helper, and
        // component matching prevents "/mnt/data" from matching "/mnt/data2".
        assert_eq!(
            find_mount_for_path(&mounts, Path::new("/mnt/data/ext/file"))
                .unwrap()
                .mount_point,
            "/mnt/data/ext"
        );
        assert_eq!(
            find_btrfs_mount_for_path(&mounts, Path::new("/mnt/data2/file"))
                .unwrap()
                .mount_point,
            "/mnt/data2"
        );
        assert_eq!(
            find_btrfs_mount_for_path(&mounts, Path::new("/other/file"))
                .unwrap()
                .mount_point,
            "/"
        );
        assert_eq!(
            find_btrfs_mount_for_path(&mounts, Path::new("/mnt/data2x"))
                .unwrap()
                .mount_point,
            "/"
        );
        assert!(find_mount_for_path(&mounts, Path::new("relative/path")).is_none());
    }

    #[test]
    fn read_mountinfo_reads_proc_self_mountinfo() {
        let mounts = read_mountinfo().unwrap();
        assert!(!mounts.is_empty());
        assert!(
            mounts
                .iter()
                .all(|mount| mount.mount_point.starts_with('/'))
        );
    }

    #[test]
    fn fs_info_converts_args_and_formats_uuids() {
        let mut args = FsInfoArgs {
            max_id: 300,
            num_devices: 1,
            fsid: uuid(0x12),
            nodesize: 16384,
            sectorsize: 4096,
            clone_alignment: 4096,
            csum_type: 3,
            csum_size: 4,
            flags: BTRFS_FS_INFO_REQUESTED_FLAGS,
            generation: 1234,
            metadata_uuid: uuid(0x34),
            ..Default::default()
        };

        let info = FsInfo::from_args(&args);
        assert_eq!(info.max_id, 300);
        assert_eq!(info.num_devices, 1);
        assert_eq!(info.uuid, "12121212-1212-1212-1212-121212121212");
        assert_eq!(
            info.metadata_uuid.as_deref(),
            Some("34343434-3434-3434-3434-343434343434")
        );
        assert_eq!(info.nodesize, 16384);
        assert_eq!(info.sectorsize, 4096);
        assert_eq!(info.clone_alignment, 4096);
        assert_eq!(info.csum_type, 3);
        assert_eq!(info.csum_size, 4);
        assert_eq!(info.flags, BTRFS_FS_INFO_REQUESTED_FLAGS);
        assert_eq!(info.generation, 1234);

        args.metadata_uuid = [0; 16];
        assert_eq!(FsInfo::from_args(&args).metadata_uuid, None);
    }

    #[test]
    fn features_decode_and_expose_incompat_bits() {
        let args = FeaturesArgs {
            compat_flags: 1,
            compat_ro_flags: 2,
            incompat_flags: INCOMPAT_SKINNY_METADATA | INCOMPAT_METADATA_UUID,
        };
        let features = Features::from_args(&args);
        assert_eq!(features.compat, 1);
        assert_eq!(features.compat_ro, 2);
        assert!(features.has_skinny_metadata());
        assert!(features.has_metadata_uuid());
        assert!(!features.has_no_holes());
        assert!(!features.has_extent_tree_v2());
    }

    #[test]
    fn space_info_summary_ignores_global_reserve_and_sums_categories() {
        let entries = vec![
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_DATA,
                total_bytes: 1000,
                used_bytes: 400,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_DATA | (1 << 6),
                total_bytes: 500,
                used_bytes: 100,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_METADATA,
                total_bytes: 800,
                used_bytes: 300,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_METADATA | (1 << 6),
                total_bytes: 200,
                used_bytes: 50,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_SYSTEM,
                total_bytes: 64,
                used_bytes: 32,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_GLOBAL_RESERVE,
                total_bytes: 9999,
                used_bytes: 9999,
            },
            SpaceInfoEntry {
                flags: BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_GLOBAL_RESERVE,
                total_bytes: 9999,
                used_bytes: 9999,
            },
        ];
        let usage = summarize_space_info(&entries);
        assert_eq!(
            usage,
            SpaceUsage {
                data_used_bytes: 500,
                data_total_bytes: 1500,
                metadata_used_bytes: 350,
                metadata_total_bytes: 1000,
                system_used_bytes: 32,
                system_total_bytes: 64,
            }
        );
        assert_eq!(summarize_space_info(&[]), SpaceUsage::default());
    }

    #[test]
    fn root_search_config_clears_only_type() {
        let cfg = TreeSearchConfig {
            only_type: Some(EXTENT_DATA_KEY),
            buffer_size: 1234,
            nr_items: 5,
            ..TreeSearchConfig::default()
        };
        let adjusted = RootTree::search_config(&cfg);
        assert_eq!(adjusted.only_type, None);
        assert_eq!(adjusted.buffer_size, 1234);
        assert_eq!(adjusted.nr_items, 5);
        // Verify no accidental mutation of the original.
        assert_eq!(cfg.only_type, Some(EXTENT_DATA_KEY));
    }
}
