//! Btrfs ioctl UAPI constants, `#[repr(C)]` argument structs, and safe
//! read-only wrappers.
//!
//! The constants and layouts here were verified against the kernel UAPI
//! headers during M0 (see `M0-findings.md`). All ioctl request numbers use the
//! asm-generic `_IOC` encoding shared by x86_64/aarch64 and glibc/musl.
//!
//! Only read-only ioctls are wrapped. No subvolume or filesystem mutation
//! ioctls are exposed.

use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Btrfs ioctl magic number (`BTRFS_IOCTL_MAGIC`).
pub const BTRFS_IOCTL_MAGIC: u32 = 0x94;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}

/// `BTRFS_IOC_TREE_SEARCH` (v1, fixed 4 KiB buffer). Not used by the scanner;
/// kept for completeness and constant verification.
pub const BTRFS_IOC_TREE_SEARCH: u32 = ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 17, 4096);
/// `BTRFS_IOC_TREE_SEARCH_V2` (variable payload buffer).
pub const BTRFS_IOC_TREE_SEARCH_V2: u32 = ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 17, 112);
/// `BTRFS_IOC_INO_LOOKUP`.
pub const BTRFS_IOC_INO_LOOKUP: u32 = ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 18, 4096);
/// `BTRFS_IOC_INO_LOOKUP_USER`.
pub const BTRFS_IOC_INO_LOOKUP_USER: u32 = ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 62, 4096);
/// `BTRFS_IOC_FS_INFO`.
pub const BTRFS_IOC_FS_INFO: u32 = ioc(IOC_READ, BTRFS_IOCTL_MAGIC, 31, 1024);
/// `BTRFS_IOC_GET_SUBVOL_INFO`.
pub const BTRFS_IOC_GET_SUBVOL_INFO: u32 = ioc(IOC_READ, BTRFS_IOCTL_MAGIC, 60, 504);
/// `BTRFS_IOC_GET_SUBVOL_ROOTREF`.
pub const BTRFS_IOC_GET_SUBVOL_ROOTREF: u32 =
    ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 61, 4096);
/// `BTRFS_IOC_GET_FEATURES`.
pub const BTRFS_IOC_GET_FEATURES: u32 = ioc(IOC_READ, BTRFS_IOCTL_MAGIC, 57, 24);
/// `BTRFS_IOC_SPACE_INFO`.
pub const BTRFS_IOC_SPACE_INFO: u32 = ioc(IOC_READ | IOC_WRITE, BTRFS_IOCTL_MAGIC, 20, 16);

/// Payload capacity of the fixed-size v1 search arguments.
pub const BTRFS_SEARCH_ARGS_BUFSIZE: usize = 4096 - 104;

// Well-known Btrfs tree ids.
/// Root tree id.
pub const ROOT_TREE: u64 = 1;
/// Extent tree id.
pub const EXTENT_TREE: u64 = 2;
/// Top-level filesystem tree id (`FS_TREE`).
pub const FS_TREE: u64 = 5;

/// First user subvolume root id.
pub const FIRST_FREE_OBJECTID: u64 = 256;
/// Last user subvolume root id (`(1 << 64) - 256`).
pub const LAST_FREE_OBJECTID: u64 = u64::MAX - 255;

// Btrfs key types.
pub const INODE_ITEM_KEY: u32 = 1;
pub const INODE_REF_KEY: u32 = 12;
pub const DIR_ITEM_KEY: u32 = 84;
pub const DIR_INDEX_KEY: u32 = 96;
pub const EXTENT_DATA_KEY: u32 = 108;
pub const ROOT_ITEM_KEY: u32 = 132;
pub const ROOT_BACKREF_KEY: u32 = 144;
pub const ROOT_REF_KEY: u32 = 156;
pub const EXTENT_ITEM_KEY: u32 = 168;
pub const METADATA_ITEM_KEY: u32 = 169;
pub const EXTENT_OWNER_REF_KEY: u32 = 172;
pub const TREE_BLOCK_REF_KEY: u32 = 176;
pub const EXTENT_DATA_REF_KEY: u32 = 178;
pub const SHARED_BLOCK_REF_KEY: u32 = 182;
pub const SHARED_DATA_REF_KEY: u32 = 184;
pub const BLOCK_GROUP_ITEM_KEY: u32 = 192;

// Extent item flags.
pub const EXTENT_FLAG_DATA: u64 = 1;
pub const EXTENT_FLAG_TREE_BLOCK: u64 = 2;

// File extent item types.
pub const FILE_EXTENT_INLINE: u8 = 0;
pub const FILE_EXTENT_REG: u8 = 1;
pub const FILE_EXTENT_PREALLOC: u8 = 2;

// File extent compression types.
pub const COMPRESSION_NONE: u8 = 0;
pub const COMPRESSION_ZLIB: u8 = 1;
pub const COMPRESSION_LZO: u8 = 2;
pub const COMPRESSION_ZSTD: u8 = 3;

/// `ROOT_SUBVOL_RDONLY` flag in `btrfs_root_item.flags`.
pub const ROOT_SUBVOL_RDONLY: u64 = 1;

// Feature incompat bits.
pub const INCOMPAT_MIXED_BACKREF: u64 = 1 << 0;
pub const INCOMPAT_SKINNY_METADATA: u64 = 1 << 8;
pub const INCOMPAT_NO_HOLES: u64 = 1 << 9;
pub const INCOMPAT_METADATA_UUID: u64 = 1 << 10;
pub const INCOMPAT_EXTENT_TREE_V2: u64 = 1 << 13;

// FS_INFO flags.
pub const BTRFS_FS_INFO_FLAG_CSUM_INFO: u64 = 1 << 0;
pub const BTRFS_FS_INFO_FLAG_GENERATION: u64 = 1 << 1;
pub const BTRFS_FS_INFO_FLAG_METADATA_UUID: u64 = 1 << 2;
/// Fields requested from `BTRFS_IOC_FS_INFO` (supported since Linux 5.9).
pub const BTRFS_FS_INFO_REQUESTED_FLAGS: u64 =
    BTRFS_FS_INFO_FLAG_CSUM_INFO | BTRFS_FS_INFO_FLAG_GENERATION | BTRFS_FS_INFO_FLAG_METADATA_UUID;

// Block group / space info flags.
pub const BTRFS_BLOCK_GROUP_DATA: u64 = 1 << 0;
pub const BTRFS_BLOCK_GROUP_SYSTEM: u64 = 1 << 1;
pub const BTRFS_BLOCK_GROUP_METADATA: u64 = 1 << 2;
/// Global reserve pseudo-entry reported by `SPACE_INFO`; never counted.
pub const BTRFS_BLOCK_GROUP_GLOBAL_RESERVE: u64 = 1 << 49;

/// `struct btrfs_ioctl_search_key` (104 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchKey {
    pub tree_id: u64,
    pub min_objectid: u64,
    pub max_objectid: u64,
    pub min_offset: u64,
    pub max_offset: u64,
    pub min_transid: u64,
    pub max_transid: u64,
    pub min_type: u32,
    pub max_type: u32,
    pub nr_items: u32,
    pub unused: u32,
    pub unused1: u64,
    pub unused2: u64,
    pub unused3: u64,
    pub unused4: u64,
}

/// `struct btrfs_ioctl_search_header` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchHeader {
    pub transid: u64,
    pub objectid: u64,
    pub offset: u64,
    pub type_: u32,
    pub len: u32,
}

/// Header of `struct btrfs_ioctl_search_args_v2` (112 bytes). The variable
/// payload buffer of `buf_size` bytes immediately follows this header.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchArgsV2Hdr {
    pub key: SearchKey,
    pub buf_size: u64,
}

/// `struct btrfs_ioctl_ino_lookup_args` (4096 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InoLookupArgs {
    pub treeid: u64,
    pub objectid: u64,
    pub name: [u8; 4080],
}

/// `struct btrfs_ioctl_timespec` (16 bytes due to padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoctlTimespec {
    pub sec: u64,
    pub nsec: u32,
    pub _pad: u32,
}

/// `struct btrfs_ioctl_get_subvol_info_args` (504 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetSubvolInfoArgs {
    pub treeid: u64,
    pub name: [u8; 256],
    pub parent_id: u64,
    pub dirid: u64,
    pub generation: u64,
    pub flags: u64,
    pub uuid: [u8; 16],
    pub parent_uuid: [u8; 16],
    pub received_uuid: [u8; 16],
    pub ctransid: u64,
    pub otransid: u64,
    pub stransid: u64,
    pub rtransid: u64,
    pub ctime: IoctlTimespec,
    pub otime: IoctlTimespec,
    pub stime: IoctlTimespec,
    pub rtime: IoctlTimespec,
    pub reserved: [u64; 8],
}

/// `struct btrfs_ioctl_fs_info_args` (1024 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FsInfoArgs {
    pub max_id: u64,
    pub num_devices: u64,
    pub fsid: [u8; 16],
    pub nodesize: u32,
    pub sectorsize: u32,
    pub clone_alignment: u32,
    pub csum_type: u16,
    pub csum_size: u16,
    pub flags: u64,
    pub generation: u64,
    pub metadata_uuid: [u8; 16],
    pub reserved: [u8; 944],
}

/// `struct btrfs_ioctl_feature_flags` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FeaturesArgs {
    pub compat_flags: u64,
    pub compat_ro_flags: u64,
    pub incompat_flags: u64,
}

/// Fixed header of `struct btrfs_ioctl_space_args` (16 bytes). The flexible
/// array of [`SpaceInfoEntry`] values follows this header.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpaceInfoArgsHeader {
    pub space_slots: u64,
    pub total_spaces: u64,
}

/// `struct btrfs_ioctl_space_info` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpaceInfoEntry {
    pub flags: u64,
    pub total_bytes: u64,
    pub used_bytes: u64,
}

// Compile-time verification of UAPI constants and struct layouts.
const _: () = assert!(BTRFS_IOC_TREE_SEARCH == 0xd000_9411);
const _: () = assert!(BTRFS_IOC_TREE_SEARCH_V2 == 0xc070_9411);
const _: () = assert!(BTRFS_IOC_INO_LOOKUP == 0xd000_9412);
const _: () = assert!(BTRFS_IOC_INO_LOOKUP_USER == 0xd000_943e);
const _: () = assert!(BTRFS_IOC_FS_INFO == 0x8400_941f);
const _: () = assert!(BTRFS_IOC_GET_SUBVOL_INFO == 0x81f8_943c);
const _: () = assert!(BTRFS_IOC_GET_SUBVOL_ROOTREF == 0xd000_943d);
const _: () = assert!(BTRFS_IOC_GET_FEATURES == 0x8018_9439);
const _: () = assert!(BTRFS_IOC_SPACE_INFO == 0xc010_9414);

const _: () = assert!(BTRFS_SEARCH_ARGS_BUFSIZE == 3992);
const _: () = assert!(LAST_FREE_OBJECTID == 0xffff_ffff_ffff_ff00);

const _: () = assert!(size_of::<SearchKey>() == 104);
const _: () = assert!(offset_of!(SearchKey, tree_id) == 0);
const _: () = assert!(offset_of!(SearchKey, min_objectid) == 8);
const _: () = assert!(offset_of!(SearchKey, max_objectid) == 16);
const _: () = assert!(offset_of!(SearchKey, min_offset) == 24);
const _: () = assert!(offset_of!(SearchKey, max_offset) == 32);
const _: () = assert!(offset_of!(SearchKey, min_transid) == 40);
const _: () = assert!(offset_of!(SearchKey, max_transid) == 48);
const _: () = assert!(offset_of!(SearchKey, min_type) == 56);
const _: () = assert!(offset_of!(SearchKey, max_type) == 60);
const _: () = assert!(offset_of!(SearchKey, nr_items) == 64);

const _: () = assert!(size_of::<SearchHeader>() == 32);
const _: () = assert!(offset_of!(SearchHeader, transid) == 0);
const _: () = assert!(offset_of!(SearchHeader, objectid) == 8);
const _: () = assert!(offset_of!(SearchHeader, offset) == 16);
const _: () = assert!(offset_of!(SearchHeader, type_) == 24);
const _: () = assert!(offset_of!(SearchHeader, len) == 28);

const _: () = assert!(size_of::<SearchArgsV2Hdr>() == 112);
const _: () = assert!(offset_of!(SearchArgsV2Hdr, key) == 0);
const _: () = assert!(offset_of!(SearchArgsV2Hdr, buf_size) == 104);

const _: () = assert!(size_of::<InoLookupArgs>() == 4096);
const _: () = assert!(size_of::<GetSubvolInfoArgs>() == 504);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, name) == 8);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, parent_id) == 264);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, dirid) == 272);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, generation) == 280);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, flags) == 288);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, uuid) == 296);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, parent_uuid) == 312);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, received_uuid) == 328);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, ctransid) == 344);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, ctime) == 376);
const _: () = assert!(offset_of!(GetSubvolInfoArgs, reserved) == 440);
const _: () = assert!(size_of::<IoctlTimespec>() == 16);

const _: () = assert!(size_of::<FsInfoArgs>() == 1024);
const _: () = assert!(offset_of!(FsInfoArgs, num_devices) == 8);
const _: () = assert!(offset_of!(FsInfoArgs, fsid) == 16);
const _: () = assert!(offset_of!(FsInfoArgs, nodesize) == 32);
const _: () = assert!(offset_of!(FsInfoArgs, sectorsize) == 36);
const _: () = assert!(offset_of!(FsInfoArgs, clone_alignment) == 40);
const _: () = assert!(offset_of!(FsInfoArgs, csum_type) == 44);
const _: () = assert!(offset_of!(FsInfoArgs, csum_size) == 46);
const _: () = assert!(offset_of!(FsInfoArgs, flags) == 48);
const _: () = assert!(offset_of!(FsInfoArgs, generation) == 56);
const _: () = assert!(offset_of!(FsInfoArgs, metadata_uuid) == 64);
const _: () = assert!(offset_of!(FsInfoArgs, reserved) == 80);

const _: () = assert!(size_of::<FeaturesArgs>() == 24);
const _: () = assert!(size_of::<SpaceInfoArgsHeader>() == 16);
const _: () = assert!(size_of::<SpaceInfoEntry>() == 24);

/// Errors returned by the read-only Btrfs layer.
#[derive(Debug)]
pub enum BtrfsError {
    /// A filesystem/I/O operation failed.
    Io {
        operation: &'static str,
        source: io::Error,
    },
    /// Permission denied; Btrfs metadata search requires root/CAP_SYS_ADMIN.
    PermissionDenied { operation: &'static str },
    /// The target is not a Btrfs filesystem (or the ioctl is not implemented).
    NotBtrfs { operation: &'static str },
    /// The kernel/toolchain does not support the requested ioctl.
    Unsupported {
        operation: &'static str,
        message: String,
    },
    /// A variable-sized ioctl buffer was too small (`EOVERFLOW`).
    Overflow {
        operation: &'static str,
        required: u64,
    },
    /// Caller supplied an invalid argument.
    InvalidArgument(String),
    /// A kernel response or on-disk metadata item was malformed.
    Malformed(String),
    /// Non-metadata input (for example `/proc/self/mountinfo`) could not be
    /// parsed.
    InvalidData {
        context: &'static str,
        message: String,
    },
}

impl fmt::Display for BtrfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => {
                write!(f, "I/O error during {operation}: {source}")
            }
            Self::PermissionDenied { operation } => write!(
                f,
                "permission denied during {operation} (root/CAP_SYS_ADMIN may be required)"
            ),
            Self::NotBtrfs { operation } => write!(
                f,
                "{operation} failed: not a Btrfs filesystem or ioctl unsupported (ENOTTY)"
            ),
            Self::Unsupported { operation, message } => {
                write!(f, "{operation} is not supported: {message}")
            }
            Self::Overflow {
                operation,
                required,
            } => write!(f, "{operation} buffer overflow (required {required} bytes)"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::Malformed(message) => write!(f, "malformed Btrfs metadata response: {message}"),
            Self::InvalidData { context, message } => write!(f, "{context}: {message}"),
        }
    }
}

impl std::error::Error for BtrfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Map an OS error from a Btrfs ioctl/open into a clean [`BtrfsError`].
pub fn map_os_error(operation: &'static str, error: io::Error) -> BtrfsError {
    match error.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => BtrfsError::PermissionDenied { operation },
        Some(libc::ENOTTY) => BtrfsError::NotBtrfs { operation },
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => {
            BtrfsError::Unsupported {
                operation,
                message: error.to_string(),
            }
        }
        Some(libc::EOVERFLOW) => BtrfsError::Overflow {
            operation,
            required: 0,
        },
        _ => BtrfsError::Io {
            operation,
            source: error,
        },
    }
}

/// Allocate a zeroed `#[repr(C)]` plain-old-data argument struct.
fn zeroed<T>() -> T {
    // SAFETY: every caller passes a `#[repr(C)]` struct containing only
    // integer/byte-array fields, for which all-zero bytes are a valid value.
    unsafe { std::mem::zeroed() }
}

impl Default for InoLookupArgs {
    fn default() -> Self {
        zeroed()
    }
}

impl Default for GetSubvolInfoArgs {
    fn default() -> Self {
        zeroed()
    }
}

impl Default for FsInfoArgs {
    fn default() -> Self {
        zeroed()
    }
}

/// Open a directory read-only with `O_DIRECTORY | O_CLOEXEC`.
///
/// This is the only way the scanner opens Btrfs mountpoints or subvolume
/// directories; it never opens for writing.
pub fn open_dir(path: &Path) -> Result<OwnedFd, BtrfsError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        BtrfsError::InvalidArgument(format!("path contains NUL byte: {}", path.display()))
    })?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(map_os_error("open", io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a freshly opened, valid file descriptor and we take
    // exclusive ownership of it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Execute one raw `BTRFS_IOC_TREE_SEARCH_V2` ioctl.
///
/// `buffer` must start with a valid [`SearchArgsV2Hdr`] followed by at least
/// `buf_size` bytes of payload space, all 8-byte aligned (a `Vec<u64>` sized
/// with `(size_of::<SearchArgsV2Hdr>() + buf_size).div_ceil(8)` words works).
///
/// On `EOVERFLOW`, the kernel writes the required payload size into
/// `SearchArgsV2Hdr::buf_size`; this wrapper surfaces it as
/// [`BtrfsError::Overflow`].
pub fn tree_search_v2_ioctl(fd: RawFd, buffer: &mut [u64]) -> Result<(), BtrfsError> {
    if size_of_val(buffer) < size_of::<SearchArgsV2Hdr>() {
        return Err(BtrfsError::InvalidArgument(
            "TREE_SEARCH_V2 buffer is smaller than its header".to_string(),
        ));
    }
    let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_TREE_SEARCH_V2 as _, buffer.as_mut_ptr()) };
    if ret >= 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EOVERFLOW) {
        // The kernel updated `buf_size` in the header with the required size.
        // SAFETY: the buffer is large enough for the header and 8-byte
        // aligned, and `SearchArgsV2Hdr` has alignment 8.
        let required = unsafe { (*(buffer.as_ptr() as *const SearchArgsV2Hdr)).buf_size };
        return Err(BtrfsError::Overflow {
            operation: "BTRFS_IOC_TREE_SEARCH_V2",
            required,
        });
    }
    Err(map_os_error("BTRFS_IOC_TREE_SEARCH_V2", error))
}

/// Read filesystem info, requesting csum, generation, and metadata UUID.
pub fn fs_info_args(fd: RawFd, requested_flags: u64) -> Result<FsInfoArgs, BtrfsError> {
    let mut args: FsInfoArgs = zeroed();
    args.flags = requested_flags;
    let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_FS_INFO as _, &mut args) };
    if ret < 0 {
        return Err(map_os_error(
            "BTRFS_IOC_FS_INFO",
            io::Error::last_os_error(),
        ));
    }
    Ok(args)
}

/// Read filesystem feature flags.
pub fn features_args(fd: RawFd) -> Result<FeaturesArgs, BtrfsError> {
    let mut args: FeaturesArgs = zeroed();
    let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_GET_FEATURES as _, &mut args) };
    if ret < 0 {
        return Err(map_os_error(
            "BTRFS_IOC_GET_FEATURES",
            io::Error::last_os_error(),
        ));
    }
    Ok(args)
}

/// Read subvolume info for an open directory fd.
pub fn subvol_info_args(fd: RawFd) -> Result<GetSubvolInfoArgs, BtrfsError> {
    let mut args: GetSubvolInfoArgs = zeroed();
    let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_GET_SUBVOL_INFO as _, &mut args) };
    if ret < 0 {
        return Err(map_os_error(
            "BTRFS_IOC_GET_SUBVOL_INFO",
            io::Error::last_os_error(),
        ));
    }
    Ok(args)
}

/// Look up the path of an inode within a tree (`treeid == 0` means the tree
/// containing `fd`). Requires CAP_SYS_ADMIN in practice.
pub fn ino_lookup_args(fd: RawFd, treeid: u64, objectid: u64) -> Result<InoLookupArgs, BtrfsError> {
    let mut args: InoLookupArgs = zeroed();
    args.treeid = treeid;
    args.objectid = objectid;
    let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_INO_LOOKUP as _, &mut args) };
    if ret < 0 {
        return Err(map_os_error(
            "BTRFS_IOC_INO_LOOKUP",
            io::Error::last_os_error(),
        ));
    }
    Ok(args)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

/// Read all per-block-group space info entries from `BTRFS_IOC_SPACE_INFO`.
///
/// The kernel's two-step protocol is handled: first query `total_spaces` with
/// zero slots, then fetch the entries. If the filesystem changes between the
/// two calls and more entries appear, the query is retried with a larger
/// buffer.
pub fn space_info_entries(fd: RawFd) -> Result<Vec<SpaceInfoEntry>, BtrfsError> {
    const MAX_ENTRIES: u64 = 1_000_000;
    const MAX_ATTEMPTS: usize = 4;

    let mut slots: u64 = 0;
    for attempt in 0..MAX_ATTEMPTS {
        let words = (slots as usize)
            .checked_mul(3)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(|| BtrfsError::Malformed("SPACE_INFO entry count overflow".to_string()))?;
        let mut buffer = vec![0u64; words];
        // Write the header fields as little-endian bytes into the aligned
        // buffer (the buffer is exactly the header when `slots == 0`).
        buffer[0] = slots.to_le();
        buffer[1] = 0;
        let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_SPACE_INFO as _, buffer.as_mut_ptr()) };
        if ret < 0 {
            return Err(map_os_error(
                "BTRFS_IOC_SPACE_INFO",
                io::Error::last_os_error(),
            ));
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr() as *const u8,
                buffer.len() * size_of::<u64>(),
            )
        };
        let reported_slots = read_u64_le(bytes, 0);
        let reported_total = read_u64_le(bytes, 8);
        // Some kernels leave `total_spaces` zero on the probe call, or leave
        // it unchanged/zero on the data call; fall back to the slot count the
        // probe reported or the slot count we requested.
        let total = if reported_total == 0 {
            if slots == 0 { reported_slots } else { slots }
        } else {
            reported_total
        };
        if total == 0 {
            return Ok(Vec::new());
        }
        if total > MAX_ENTRIES {
            return Err(BtrfsError::Malformed(format!(
                "SPACE_INFO reported implausible entry count {total}"
            )));
        }
        if slots < total {
            slots = total;
            if attempt + 1 == MAX_ATTEMPTS {
                return Err(BtrfsError::Malformed(
                    "SPACE_INFO entry count kept changing during read".to_string(),
                ));
            }
            continue;
        }
        let entries_to_read = total as usize;
        let mut entries = Vec::with_capacity(entries_to_read);
        for index in 0..entries_to_read {
            let offset = 16 + index * 24;
            entries.push(SpaceInfoEntry {
                flags: read_u64_le(bytes, offset),
                total_bytes: read_u64_le(bytes, offset + 8),
                used_bytes: read_u64_le(bytes, offset + 16),
            });
        }
        return Ok(entries);
    }
    Err(BtrfsError::Malformed(
        "SPACE_INFO entry count did not stabilize".to_string(),
    ))
}

/// Return the borrowed raw fd of an [`OwnedFd`].
pub fn fd_raw(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn constants_and_struct_sizes_match_uapi() {
        assert_eq!(BTRFS_IOC_TREE_SEARCH, 0xd000_9411);
        assert_eq!(BTRFS_IOC_TREE_SEARCH_V2, 0xc070_9411);
        assert_eq!(BTRFS_IOC_INO_LOOKUP, 0xd000_9412);
        assert_eq!(BTRFS_IOC_FS_INFO, 0x8400_941f);
        assert_eq!(BTRFS_IOC_GET_SUBVOL_INFO, 0x81f8_943c);
        assert_eq!(BTRFS_IOC_GET_FEATURES, 0x8018_9439);
        assert_eq!(BTRFS_IOC_SPACE_INFO, 0xc010_9414);

        assert_eq!(size_of::<SearchKey>(), 104);
        assert_eq!(size_of::<SearchHeader>(), 32);
        assert_eq!(size_of::<SearchArgsV2Hdr>(), 112);
        assert_eq!(size_of::<InoLookupArgs>(), 4096);
        assert_eq!(size_of::<GetSubvolInfoArgs>(), 504);
        assert_eq!(size_of::<FsInfoArgs>(), 1024);
        assert_eq!(size_of::<FeaturesArgs>(), 24);
        assert_eq!(size_of::<SpaceInfoEntry>(), 24);
    }

    #[test]
    fn error_mapping_distinguishes_common_errnos() {
        for errno in [libc::EPERM, libc::EACCES] {
            let error = map_os_error("test", io::Error::from_raw_os_error(errno));
            assert!(matches!(
                error,
                BtrfsError::PermissionDenied { operation: "test" }
            ));
            assert!(error.to_string().contains("permission denied"));
        }
        let not_btrfs = map_os_error("test", io::Error::from_raw_os_error(libc::ENOTTY));
        assert!(matches!(
            not_btrfs,
            BtrfsError::NotBtrfs { operation: "test" }
        ));
        for errno in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP] {
            let error = map_os_error("test", io::Error::from_raw_os_error(errno));
            assert!(matches!(error, BtrfsError::Unsupported { .. }));
        }
        let overflow = map_os_error("test", io::Error::from_raw_os_error(libc::EOVERFLOW));
        assert!(matches!(overflow, BtrfsError::Overflow { required: 0, .. }));
        let io_error = map_os_error("test", io::Error::from_raw_os_error(libc::EIO));
        assert!(matches!(io_error, BtrfsError::Io { .. }));
        assert!(std::error::Error::source(&io_error).is_some());
    }

    #[test]
    fn open_dir_opens_directories_read_only_and_rejects_files() {
        let dir = tempfile::tempdir().unwrap();
        let fd = open_dir(dir.path()).unwrap();
        assert!(fd.as_raw_fd() >= 0);

        let file = dir.path().join("regular");
        std::fs::write(&file, b"x").unwrap();
        let error = open_dir(&file).unwrap_err();
        assert!(matches!(error, BtrfsError::Io { .. }));

        let missing = dir.path().join("missing");
        let error = open_dir(&missing).unwrap_err();
        assert!(matches!(error, BtrfsError::Io { .. }));

        let with_nul = Path::new("bad\0path");
        let error = open_dir(with_nul).unwrap_err();
        assert!(matches!(error, BtrfsError::InvalidArgument(_)));
    }

    #[test]
    fn tree_search_ioctl_rejects_too_small_buffer_without_syscall() {
        let mut buffer = [0u64; 1];
        let error = tree_search_v2_ioctl(-1, &mut buffer).unwrap_err();
        assert!(matches!(error, BtrfsError::InvalidArgument(_)));
    }

    #[test]
    fn space_info_on_invalid_fd_is_clean_error() {
        // -1 is not a valid fd, so the ioctl fails with EBADF without making
        // any assumptions about the host filesystem.
        let error = space_info_entries(-1).unwrap_err();
        assert!(matches!(error, BtrfsError::Io { .. }));
    }
}
