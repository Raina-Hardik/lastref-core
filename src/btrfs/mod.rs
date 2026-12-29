//! Read-only low-level Btrfs access: ioctls, streaming tree search, metadata
//! decoders, root enumeration, mountinfo parsing, and data-extent scanning.
//!
//! The scanner never opens files for writing and never calls mutation ioctls.
//! It requires root/`CAP_SYS_ADMIN` for `TREE_SEARCH_V2`; the other read-only
//! ioctls (`GET_SUBVOL_INFO`, `FS_INFO`, `GET_FEATURES`, `SPACE_INFO`) work
//! unprivileged.

pub mod decode;
pub mod detail;
pub mod ioctl;
pub mod metadata;
pub mod roots;
pub mod scan;
#[cfg(test)]
mod test_support;
pub mod tree_search;

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

pub use decode::{
    DecodeError, ExtentItem, FileExtent, FileExtentKind, InlineRef, RootItem, RootRef,
    decode_extent_item_header, decode_file_extent, decode_inline_refs, decode_root_item,
    decode_root_ref, format_uuid, optional_uuid, uuid_is_zero,
};
pub use detail::{
    DetailScan, DetailScanStats, FileDetailEntry, scan_file_details, scan_file_details_with_io,
};
pub use ioctl::{
    BTRFS_FS_INFO_REQUESTED_FLAGS, BtrfsError, FeaturesArgs, FsInfoArgs, GetSubvolInfoArgs,
    InoLookupArgs, SearchArgsV2Hdr, SearchHeader, SearchKey, SpaceInfoEntry,
};
pub use metadata::{
    MetadataScan, MetadataScanStats, scan_metadata_extents, scan_metadata_extents_with_io,
};
pub use roots::{
    FIRST_USER_ROOT_ID, Features, FsInfo, LAST_USER_ROOT_ID, MountInfo, RootBackref, RootInfo,
    RootTree, SpaceUsage, SubvolInfo, decode_mountinfo_escape, find_btrfs_mount_for_path,
    find_mount_for_path, parse_mountinfo, parse_mountinfo_line, read_features, read_fs_info,
    read_mountinfo, read_space_usage, resolve_path, subvol_info_fd, summarize_space_info,
};
pub use scan::{
    CompactOwners, ExtentScan, ExtentScanStats, GroupedScan, INLINE_OWNER_CAPACITY, MountScan,
    open_and_scan, scan_extents, scan_extents_with_io, scan_grouped, scan_grouped_with_io,
};
pub use tree_search::{
    DEFAULT_BUFFER_SIZE, DEFAULT_MAX_BUFFER_SIZE, DEFAULT_MAX_OVERFLOW_RETRIES, DEFAULT_NR_ITEMS,
    Key, SYSTEM_SEARCH_IO, SearchIo, SearchItem, SearchStats, SystemSearchIo, TreeSearch,
    TreeSearchConfig, full_tree_search,
};

use ioctl::{BTRFS_FS_INFO_REQUESTED_FLAGS as FS_INFO_FLAGS, fs_info_args, open_dir};

/// An opened Btrfs mountpoint for read-only inspection.
///
/// The file descriptor is opened with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and
/// closed when this value is dropped.
#[derive(Debug)]
pub struct Btrfs {
    fd: OwnedFd,
    mountpoint: PathBuf,
}

impl Btrfs {
    /// Open and verify a Btrfs mountpoint directory read-only.
    ///
    /// Verification issues `BTRFS_IOC_FS_INFO`; non-Btrfs directories fail
    /// with [`BtrfsError::NotBtrfs`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BtrfsError> {
        let path = path.as_ref();
        let fd = open_dir(path)?;
        // Verify this directory belongs to a Btrfs filesystem via a read-only
        // ioctl; map ENOTTY/EINVAL to a clean NotBtrfs/Unsupported error.
        let _ = fs_info_args(fd.as_raw_fd(), FS_INFO_FLAGS)?;
        Ok(Self {
            fd,
            mountpoint: path.to_path_buf(),
        })
    }

    /// The mountpoint path that was opened.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Borrow the underlying file descriptor.
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Read filesystem identity/geometry (including generation and checksum
    /// info).
    pub fn fs_info(&self) -> Result<FsInfo, BtrfsError> {
        read_fs_info(self.fd())
    }

    /// Read the current filesystem generation.
    pub fn generation(&self) -> Result<u64, BtrfsError> {
        Ok(self.fs_info()?.generation)
    }

    /// Read filesystem feature flags.
    pub fn features(&self) -> Result<Features, BtrfsError> {
        read_features(self.fd())
    }

    /// Read data/metadata/system used bytes from `SPACE_INFO`.
    pub fn space_usage(&self) -> Result<SpaceUsage, BtrfsError> {
        read_space_usage(self.fd())
    }

    /// Enumerate user subvolume roots from the root tree with default search
    /// configuration.
    pub fn root_tree(&self) -> Result<RootTree, BtrfsError> {
        self.root_tree_with_config(&TreeSearchConfig::default())
    }

    /// Enumerate user subvolume roots with a custom search configuration.
    pub fn root_tree_with_config(&self, config: &TreeSearchConfig) -> Result<RootTree, BtrfsError> {
        RootTree::enumerate(self.fd(), config)
    }

    /// Scan data extents for `root_ids` with the given search configuration.
    pub fn scan_extents(
        &self,
        root_ids: &[u64],
        config: &TreeSearchConfig,
    ) -> Result<ExtentScan, BtrfsError> {
        scan::scan_extents(self.fd(), root_ids, config)
    }

    /// Scan per-file data attribution for `root_ids` using already-resolved
    /// data extents (for example `ExtentScan::extents`).
    pub fn scan_file_details(
        &self,
        root_ids: &[u64],
        extents: &[crate::model::Extent],
        config: &TreeSearchConfig,
    ) -> Result<DetailScan, BtrfsError> {
        detail::scan_file_details(self.fd(), root_ids, extents, config)
    }

    /// Scan data extents using the default search configuration.
    pub fn scan_extents_default(&self, root_ids: &[u64]) -> Result<ExtentScan, BtrfsError> {
        self.scan_extents(root_ids, &TreeSearchConfig::default())
    }

    /// Scan metadata extents and attribute tree blocks to `root_ids`.
    ///
    /// Reads filesystem geometry for `nodesize` from `BTRFS_IOC_FS_INFO`.
    pub fn scan_metadata_extents(
        &self,
        root_ids: &[u64],
        config: &TreeSearchConfig,
    ) -> Result<MetadataScan, BtrfsError> {
        let fs_info = self.fs_info()?;
        metadata::scan_metadata_extents(self.fd(), root_ids, fs_info.nodesize, config)
    }

    /// Scan extents while capturing filesystem generation before and after.
    pub fn scan(
        &self,
        root_ids: &[u64],
        config: &TreeSearchConfig,
    ) -> Result<MountScan, BtrfsError> {
        let fs_info_start = self.fs_info()?;
        let scan = self.scan_extents(root_ids, config)?;
        let fs_info_end = self.fs_info()?;
        Ok(MountScan {
            fs_info_start,
            fs_info_end,
            scan,
        })
    }

    /// Scan data extents and return grouped totals directly, avoiding
    /// per-extent owner Vec allocations and a second grouping pass.
    pub fn scan_grouped(
        &self,
        root_ids: &[u64],
        config: &TreeSearchConfig,
    ) -> Result<GroupedScan, BtrfsError> {
        scan::scan_grouped(self.fd(), root_ids, config)
    }

    /// Resolve a path inside a Btrfs mount to subvolume info via
    /// `GET_SUBVOL_INFO` (opens the path itself, read-only/directory).
    pub fn subvol_info(path: &Path) -> Result<SubvolInfo, BtrfsError> {
        resolve_path(path)
    }

    /// Parse `/proc/self/mountinfo`.
    pub fn mountinfo() -> Result<Vec<MountInfo>, BtrfsError> {
        read_mountinfo()
    }
}
