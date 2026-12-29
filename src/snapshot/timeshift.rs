//! Direct Timeshift config, metadata, and Btrfs snapshot discovery.
//!
//! Everything in this module is read-only and works without the Timeshift CLI
//! or daemon. The layout was derived from the Timeshift source
//! (`src/Core/Main.vala`, `Snapshot.vala`, `SnapshotRepo.vala`) and verified
//! against a real Btrfs image:
//!
//! - Config: `/etc/timeshift/timeshift.json` (legacy `/etc/timeshift.json`).
//!   JSON values are strings, e.g. `"btrfs_mode": "true"` and
//!   `"backup_device_uuid": "<uuid>"`.
//! - Btrfs storage: `<top-level Btrfs mount>/timeshift-btrfs/snapshots/`.
//! - Snapshot directories: `YYYY-MM-DD_HH-MM-SS` using **local wall-clock
//!   time** when created. The sibling `info.json` stores `"created"` as Unix
//!   epoch seconds (UTC), which is authoritative for RFC 3339 timestamps.
//! - Snapshot roots: one subvolume directory per source subvolume (`@`,
//!   optionally `@home`) directly inside the snapshot directory. Timeshift's
//!   `info.json` `"subvolumes"` map is informational; it can list `@home` even
//!   when a snapshot only copied `@`, so actual root directories are scanned.
//! - Timeshift creates writable Btrfs snapshots (`btrfs subvolume snapshot`
//!   without `-r`, confirmed on a real image), unlike Snapper. Read-only is
//!   therefore not used as a filter; a root must resolve to a distinct Btrfs
//!   subvolume.
//! - A Timeshift snapshot that captured multiple source subvolumes (for
//!   example `@` and `@home`) is represented as one [`Snapshot`] per physical
//!   root because index v1 maps one root id per snapshot entry. Entries from
//!   the same Timeshift snapshot share `config`, `display_name` (the snapshot
//!   timestamp directory), `timestamp`, and `description`, and differ only in
//!   their `timeshift:<config>:<timestamp>:<subvol>` id and root/path fields.
//!   Selection/UI code must treat all entries with the same
//!   `(manager, config, display_name)` group as one Timeshift snapshot when
//!   asking "what is freed if I delete this snapshot".
//!
//! Discovery is layout-independent: storage and live source paths come from
//! `/proc/self/mountinfo` entries (injectable for tests), and every path is
//! resolved to a root id through [`SubvolumeResolver`]. In the usual Timeshift
//! layout the snapshot roots live in the top-level Btrfs subvolume and are
//! only reachable if that top-level (or `timeshift-btrfs`/`snapshots`) is
//! mounted somewhere in the namespace; otherwise discovery reports a warning
//! while still returning any resolvable live source roots.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::btrfs::MountInfo;
use crate::model::{LiveRoot, Snapshot};

use super::{SnapshotError, SubvolumeResolver};

/// Default Timeshift configuration path.
pub const DEFAULT_TIMESHIFT_CONFIG_PATH: &str = "/etc/timeshift/timeshift.json";
/// Legacy Timeshift configuration path (migrated to the default path).
pub const LEGACY_TIMESHIFT_CONFIG_PATH: &str = "/etc/timeshift.json";

const CONFIG_FILE_NAME: &str = "timeshift.json";
const TIMESHIFT_BTRFS_DIR: &str = "timeshift-btrfs";
const SNAPSHOTS_DIR_NAME: &str = "snapshots";
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// Parsed Timeshift schedule settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeshiftSchedule {
    /// Monthly snapshots enabled.
    pub monthly: bool,
    /// Weekly snapshots enabled.
    pub weekly: bool,
    /// Daily snapshots enabled.
    pub daily: bool,
    /// Hourly snapshots enabled.
    pub hourly: bool,
    /// Boot snapshots enabled.
    pub boot: bool,
}

/// Parsed Timeshift `timeshift.json` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeshiftConfig {
    /// Whether Timeshift is configured for Btrfs snapshots.
    pub btrfs_mode: bool,
    /// UUID of the device Timeshift uses for snapshot storage.
    pub backup_device_uuid: Option<String>,
    /// Whether `@home` is included as a source subvolume.
    pub include_btrfs_home: bool,
    /// Schedule flags (informational for discovery).
    pub schedule: TimeshiftSchedule,
}

/// Parsed Timeshift snapshot `info.json` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeshiftMetadata {
    /// Creation time as Unix epoch seconds (UTC), from `"created"`.
    pub created_unix: Option<i64>,
    /// Snapshot backend type (`"btrfs"` or `"rsync"`), when present.
    pub snapshot_type: Option<String>,
    /// System device UUID recorded as `"sys-uuid"`.
    pub sys_uuid: Option<String>,
    /// User comment from `"comments"`.
    pub comments: Option<String>,
    /// Snapshot tags from `"tags"` (for example `"daily"` or `"ondemand"`).
    pub tags: Option<String>,
    /// Whether the snapshot was marked `"live"`.
    pub live: bool,
    /// Subvolume names listed as keys under `"subvolumes"`, sorted.
    pub subvolumes: Vec<String>,
}

/// Result of Timeshift discovery.
///
/// Discovery is best-effort: missing configs/storage, malformed metadata, and
/// unresolvable roots are reported through `warnings` instead of panicking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeshiftDiscovery {
    /// Deduplicated live source subvolumes, ordered by root id.
    pub live_roots: Vec<LiveRoot>,
    /// Deduplicated Timeshift snapshot roots, ordered by root id.
    ///
    /// Multi-root Timeshift snapshots (`@` + `@home`) have one entry per root
    /// sharing `config`, `display_name`, `timestamp`, and `description`; group
    /// by `(config, display_name)` to select the whole snapshot together.
    pub snapshots: Vec<Snapshot>,
    /// Non-fatal problems encountered during discovery.
    pub warnings: Vec<String>,
}

/// Parse Timeshift config JSON text.
///
/// Timeshift writes all values as strings (for example `"btrfs_mode": "true"`);
/// JSON booleans are also accepted defensively. Unknown fields are ignored.
pub fn parse_timeshift_config(content: &str) -> Result<TimeshiftConfig, SnapshotError> {
    let value: Value = serde_json::from_str(content)
        .map_err(|err| SnapshotError::invalid_timeshift_config(format!("invalid JSON: {err}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| SnapshotError::invalid_timeshift_config("expected a JSON object"))?;

    let btrfs_mode = config_bool(object, "btrfs_mode", false)?;
    let include_btrfs_home = if object.contains_key("include_btrfs_home") {
        config_bool(object, "include_btrfs_home", false)?
    } else {
        config_bool(object, "include_btrfs_home_for_backup", false)?
    };
    let backup_device_uuid = config_optional_string(object, "backup_device_uuid")?;
    let schedule = TimeshiftSchedule {
        monthly: config_bool(object, "schedule_monthly", false)?,
        weekly: config_bool(object, "schedule_weekly", false)?,
        daily: config_bool(object, "schedule_daily", false)?,
        hourly: config_bool(object, "schedule_hourly", false)?,
        boot: config_bool(object, "schedule_boot", false)?,
    };

    Ok(TimeshiftConfig {
        btrfs_mode,
        backup_device_uuid,
        include_btrfs_home,
        schedule,
    })
}

fn config_bool(
    object: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, SnapshotError> {
    let Some(value) = object.get(key) else {
        return Ok(default);
    };
    bool_from_value(value).ok_or_else(|| {
        SnapshotError::invalid_timeshift_config(format!(
            "field `{key}` must be a boolean string or JSON boolean"
        ))
    })
}

fn config_optional_string(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, SnapshotError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(SnapshotError::invalid_timeshift_config(format!(
            "field `{key}` must be a string"
        ))),
    }
}

fn bool_from_value(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Parse Timeshift snapshot `info.json` text.
pub fn parse_timeshift_metadata(content: &str) -> Result<TimeshiftMetadata, SnapshotError> {
    let value: Value = serde_json::from_str(content)
        .map_err(|err| SnapshotError::invalid_timeshift_metadata(format!("invalid JSON: {err}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| SnapshotError::invalid_timeshift_metadata("expected a JSON object"))?;

    let created_unix = match object.get("created") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(parse_unix_seconds(trimmed).map_err(|message| {
                    SnapshotError::invalid_timeshift_metadata(format!(
                        "invalid `created` timestamp {trimmed:?}: {message}"
                    ))
                })?)
            }
        }
        Some(Value::Number(number)) => {
            let seconds = number.as_i64().ok_or_else(|| {
                SnapshotError::invalid_timeshift_metadata(
                    "field `created` must be an unsigned integer or string",
                )
            })?;
            if seconds < 0 {
                return Err(SnapshotError::invalid_timeshift_metadata(
                    "field `created` must not be negative",
                ));
            }
            Some(seconds)
        }
        Some(_) => {
            return Err(SnapshotError::invalid_timeshift_metadata(
                "field `created` must be a string of Unix epoch seconds",
            ));
        }
    };

    let snapshot_type = metadata_optional_string(object, "type")?;
    let sys_uuid = metadata_optional_string(object, "sys-uuid")?;
    let comments = metadata_optional_string(object, "comments")?;
    let tags = metadata_optional_string(object, "tags")?;
    let live = match object.get("live") {
        None | Some(Value::Null) => false,
        Some(value) => bool_from_value(value).ok_or_else(|| {
            SnapshotError::invalid_timeshift_metadata(
                "field `live` must be a boolean string or JSON boolean",
            )
        })?,
    };

    let mut subvolumes = Vec::new();
    match object.get("subvolumes") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            subvolumes.extend(map.keys().cloned());
            subvolumes.sort();
        }
        Some(_) => {
            return Err(SnapshotError::invalid_timeshift_metadata(
                "field `subvolumes` must be a JSON object",
            ));
        }
    }

    Ok(TimeshiftMetadata {
        created_unix,
        snapshot_type,
        sys_uuid,
        comments,
        tags,
        live,
        subvolumes,
    })
}

fn metadata_optional_string(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, SnapshotError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(SnapshotError::invalid_timeshift_metadata(format!(
            "field `{key}` must be a string"
        ))),
    }
}

fn parse_unix_seconds(value: &str) -> Result<i64, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("expected unsigned decimal Unix epoch seconds".to_owned());
    }
    let seconds: i64 = value
        .parse()
        .map_err(|_| "value is out of range".to_owned())?;
    Ok(seconds)
}

/// Convert Timeshift's `info.json` `created` value (Unix epoch seconds) to
/// RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn parse_timeshift_timestamp(value: &str) -> Result<String, SnapshotError> {
    let trimmed = value.trim();
    let invalid = |message: String| SnapshotError::invalid_timeshift_timestamp(trimmed, message);
    let seconds = parse_unix_seconds(trimmed).map_err(invalid)?;
    format_unix_utc(seconds).map_err(invalid)
}

fn format_unix_utc(seconds: i64) -> Result<String, String> {
    if seconds < 0 {
        return Err("timestamp must not be negative".to_owned());
    }
    let days = seconds / 86_400;
    let time_of_day = seconds % 86_400;
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return Err("year is outside the supported range 1..=9999".to_owned());
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = year + i64::from(month <= 2);
    (year, month, day)
}

/// Validate a Timeshift snapshot directory name (`YYYY-MM-DD_HH-MM-SS`) and
/// normalize it to RFC 3339 UTC.
///
/// Timeshift writes these directory names using the **local wall-clock** time
/// at snapshot creation, so this conversion treats the components as UTC and
/// is only intended as a fallback when `info.json` has no `created` field.
/// Discovery prefers `info.json`'s Unix epoch timestamp whenever available.
pub fn parse_timeshift_dir_timestamp(name: &str) -> Result<String, SnapshotError> {
    let invalid = |message: &str| SnapshotError::invalid_timeshift_timestamp(name, message);
    let bytes = name.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'_'
        || bytes[13] != b'-'
        || bytes[16] != b'-'
    {
        return Err(invalid("expected format `YYYY-MM-DD_HH-MM-SS`"));
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 7 | 10 | 13 | 16) {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(invalid("expected ASCII digits in timestamp fields"));
        }
    }
    let digits = |start: usize, end: usize| -> u32 {
        bytes[start..end]
            .iter()
            .fold(0u32, |acc, byte| acc * 10 + u32::from(byte - b'0'))
    };
    let year = digits(0, 4);
    let month = digits(5, 7);
    let day = digits(8, 10);
    let hour = digits(11, 13);
    let minute = digits(14, 16);
    let second = digits(17, 19);

    if year == 0 {
        return Err(invalid("year must be between 1 and 9999"));
    }
    if !(1..=12).contains(&month) {
        return Err(invalid("month must be between 1 and 12"));
    }
    if !(1..=days_in_month(year, month)).contains(&day) {
        return Err(invalid("day is out of range for the month"));
    }
    if hour > 23 {
        return Err(invalid("hour must be between 0 and 23"));
    }
    if minute > 59 {
        return Err(invalid("minute must be between 0 and 59"));
    }
    if second > 59 {
        return Err(invalid("second must be between 0 and 59"));
    }

    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn looks_like_timeshift_dir_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 19
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'_'
        && bytes[13] == b'-'
        && bytes[16] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7 | 10 | 13 | 16) || byte.is_ascii_digit())
}

fn is_leap_year(year: u32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Discover Timeshift live roots and snapshots using `/proc/self/mountinfo`.
///
/// `config_path_or_dir` may be either a Timeshift JSON config file or a
/// directory containing `timeshift.json` (for example `/etc/timeshift`).
/// Member order in [`TimeshiftDiscovery`] is deterministic (root id order).
pub fn discover_timeshift(
    config_path_or_dir: &Path,
    resolver: &dyn SubvolumeResolver,
) -> TimeshiftDiscovery {
    let mut state = DiscoveryState::default();
    let Some((config_path, config)) = load_config(config_path_or_dir, &mut state.warnings) else {
        return state.into_discovery();
    };
    if !config.btrfs_mode {
        state.warn(format!(
            "Timeshift config '{}' is not in Btrfs mode (btrfs_mode=false); skipping Timeshift discovery",
            config_path.display()
        ));
        return state.into_discovery();
    }
    match crate::btrfs::read_mountinfo() {
        Ok(mounts) => {
            discover_with_mounts(&config_path, &config, &mounts, resolver, &mut state);
        }
        Err(err) => state.warn(format!(
            "cannot read /proc/self/mountinfo for Timeshift discovery: {err}"
        )),
    }
    state.into_discovery()
}

/// Like [`discover_timeshift`], but with an injected mount table.
///
/// Production callers should use [`discover_timeshift`]; this variant keeps
/// discovery fully testable without touching the host mount namespace.
pub fn discover_timeshift_with_mountinfo(
    config_path_or_dir: &Path,
    mounts: &[MountInfo],
    resolver: &dyn SubvolumeResolver,
) -> TimeshiftDiscovery {
    let mut state = DiscoveryState::default();
    let Some((config_path, config)) = load_config(config_path_or_dir, &mut state.warnings) else {
        return state.into_discovery();
    };
    if !config.btrfs_mode {
        state.warn(format!(
            "Timeshift config '{}' is not in Btrfs mode (btrfs_mode=false); skipping Timeshift discovery",
            config_path.display()
        ));
        return state.into_discovery();
    }
    discover_with_mounts(&config_path, &config, mounts, resolver, &mut state);
    state.into_discovery()
}

#[derive(Default)]
struct DiscoveryState {
    live_roots: Vec<LiveRoot>,
    snapshots: Vec<Snapshot>,
    warnings: Vec<String>,
}

impl DiscoveryState {
    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    fn into_discovery(self) -> TimeshiftDiscovery {
        TimeshiftDiscovery {
            live_roots: self.live_roots,
            snapshots: self.snapshots,
            warnings: self.warnings,
        }
    }
}

struct PendingSnapshot {
    id: String,
    config_label: String,
    dir_name: String,
    timestamp: String,
    description: Option<String>,
    subvol_name: String,
    root_id: u64,
    parent_root_id: Option<u64>,
    parent_uuid: Option<String>,
    path: PathBuf,
}

#[derive(Default)]
struct PendingState {
    entries: Vec<PendingSnapshot>,
    root_ids: BTreeSet<u64>,
    ids: BTreeSet<String>,
}

fn load_config(
    config_path_or_dir: &Path,
    warnings: &mut Vec<String>,
) -> Option<(PathBuf, TimeshiftConfig)> {
    let input_metadata = match fs::metadata(config_path_or_dir) {
        Ok(metadata) => Some(metadata),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            warnings.push(format!(
                "cannot access Timeshift config '{}': {err}",
                config_path_or_dir.display()
            ));
            return None;
        }
    };
    let candidates = config_candidates(config_path_or_dir, input_metadata.as_ref());

    let mut selected = None;
    for candidate in &candidates {
        match fs::metadata(candidate) {
            Ok(metadata) => {
                selected = Some((candidate.clone(), metadata));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                warnings.push(format!(
                    "cannot access Timeshift config '{}': {err}",
                    candidate.display()
                ));
                return None;
            }
        }
    }
    let Some((config_path, metadata)) = selected else {
        let path = candidates
            .first()
            .cloned()
            .unwrap_or_else(|| config_path_or_dir.to_path_buf());
        warnings.push(format!(
            "Timeshift config '{}' does not exist",
            path.display()
        ));
        return None;
    };
    if !metadata.is_file() {
        warnings.push(format!(
            "Timeshift config '{}' is not a regular file",
            config_path.display()
        ));
        return None;
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        warnings.push(format!(
            "Timeshift config '{}' is too large to be a Timeshift config",
            config_path.display()
        ));
        return None;
    }
    let content = match fs::read_to_string(&config_path) {
        Ok(content) => content,
        Err(err) => {
            warnings.push(format!(
                "cannot read Timeshift config '{}': {err}",
                config_path.display()
            ));
            return None;
        }
    };
    match parse_timeshift_config(&content) {
        Ok(config) => Some((config_path, config)),
        Err(err) => {
            warnings.push(format!(
                "invalid Timeshift config '{}': {err}",
                config_path.display()
            ));
            None
        }
    }
}

fn config_candidates(input: &Path, input_metadata: Option<&fs::Metadata>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if input_metadata.is_some_and(fs::Metadata::is_dir) {
        let current = input.join(CONFIG_FILE_NAME);
        candidates.push(current);
        // Timeshift's legacy layout places timeshift.json next to the
        // /etc/timeshift directory: /etc/timeshift.json.
        if input.file_name().and_then(|name| name.to_str()) == Some("timeshift")
            && let Some(parent) = input.parent()
        {
            let legacy = parent.join(CONFIG_FILE_NAME);
            if !candidates.contains(&legacy) {
                candidates.push(legacy);
            }
        }
    } else {
        candidates.push(input.to_path_buf());
        if input_metadata.is_none()
            && input.file_name().and_then(|name| name.to_str()) == Some(CONFIG_FILE_NAME)
            && let Some(parent) = input.parent()
            && parent.file_name().and_then(|name| name.to_str()) == Some("timeshift")
            && let Some(grandparent) = parent.parent()
        {
            let legacy = grandparent.join(CONFIG_FILE_NAME);
            if !candidates.contains(&legacy) {
                candidates.push(legacy);
            }
        }
    }
    candidates
}

fn discover_with_mounts(
    config_path: &Path,
    config: &TimeshiftConfig,
    mounts: &[MountInfo],
    resolver: &dyn SubvolumeResolver,
    state: &mut DiscoveryState,
) {
    let config_label = config_label(config_path);
    let storage_candidates = storage_candidates(mounts);
    if storage_candidates.is_empty() {
        state.warn(
            "no Btrfs top-level mount found in mountinfo to locate Timeshift snapshots directory 'timeshift-btrfs/snapshots'",
        );
    }
    let storage_dirs = locate_storage_dirs(storage_candidates, &mut state.warnings);

    let mut pending = PendingState::default();
    for storage_dir in storage_dirs {
        let container_root_id = match resolver.resolve_path(&storage_dir) {
            Ok(Some(container)) => Some(container.root_id),
            Ok(None) => None,
            Err(err) => {
                state.warn(format!(
                    "failed to resolve Timeshift snapshots directory '{}': {err}",
                    storage_dir.display()
                ));
                None
            }
        };
        discover_storage_dir(
            &config_label,
            &storage_dir,
            container_root_id,
            resolver,
            &mut pending,
            state,
        );
    }

    let subvol_names: BTreeSet<String> = pending
        .entries
        .iter()
        .map(|entry| entry.subvol_name.clone())
        .collect();
    let (live_roots, live_by_name) =
        discover_live_roots(config, mounts, &subvol_names, resolver, &mut state.warnings);

    let live_ids: BTreeSet<u64> = live_roots.iter().map(|root| root.root_id).collect();
    let mut snapshots = Vec::new();
    for entry in pending.entries {
        if live_ids.contains(&entry.root_id) {
            state.warn(format!(
                "Timeshift snapshot '{}' root id {} collides with a live root; skipping",
                entry.id, entry.root_id
            ));
            continue;
        }
        let source_root_id = live_by_name.get(&entry.subvol_name).copied();
        snapshots.push(Snapshot {
            id: entry.id,
            root_id: entry.root_id,
            parent_root_id: entry.parent_root_id,
            source_root_id,
            parent_uuid: entry.parent_uuid,
            path: entry.path.to_string_lossy().into_owned(),
            manager: "timeshift".to_owned(),
            config: Some(entry.config_label),
            display_name: entry.dir_name,
            timestamp: Some(entry.timestamp),
            description: entry.description,
        });
    }
    snapshots.sort_by(|left, right| {
        left.root_id
            .cmp(&right.root_id)
            .then_with(|| left.id.cmp(&right.id))
    });
    state.live_roots = live_roots;
    state.snapshots = snapshots;
}

fn config_label(config_path: &Path) -> String {
    let stem = config_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::trim)
        .filter(|stem| !stem.is_empty());
    stem.unwrap_or("timeshift").to_owned()
}

fn normalized_mount_subvolume(mount: &MountInfo) -> String {
    let root = mount.root.trim_matches('/');
    if !root.is_empty() {
        return root.to_owned();
    }
    mount
        .subvol_option()
        .unwrap_or_default()
        .trim_matches('/')
        .to_owned()
}

fn storage_candidates(mounts: &[MountInfo]) -> Vec<PathBuf> {
    let target = format!("{TIMESHIFT_BTRFS_DIR}/{SNAPSHOTS_DIR_NAME}");
    let mut candidates = BTreeSet::new();
    for mount in mounts {
        if !mount.is_btrfs() {
            continue;
        }
        let root = normalized_mount_subvolume(mount);
        let remainder = if root.is_empty() {
            target.as_str()
        } else if target == root {
            ""
        } else if let Some(rest) = target.strip_prefix(&format!("{root}/")) {
            rest
        } else {
            continue;
        };
        let mount_point = mount.mount_point_path();
        let candidate = if remainder.is_empty() {
            mount_point.to_path_buf()
        } else {
            mount_point.join(remainder)
        };
        candidates.insert(candidate);
    }
    candidates.into_iter().collect()
}

fn locate_storage_dirs(candidates: Vec<PathBuf>, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut existing = Vec::new();
    let mut missing = Vec::new();
    for candidate in candidates {
        match fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_dir() => existing.push(candidate),
            Ok(_) => warnings.push(format!(
                "Timeshift snapshots path '{}' is not a directory; skipping",
                candidate.display()
            )),
            Err(err) if err.kind() == io::ErrorKind::NotFound => missing.push(candidate),
            Err(err) => warnings.push(format!(
                "cannot access Timeshift snapshots directory '{}': {err}",
                candidate.display()
            )),
        }
    }
    if existing.is_empty() {
        for path in missing {
            warnings.push(format!(
                "Timeshift snapshots directory '{}' does not exist; no snapshots discovered",
                path.display()
            ));
        }
    }
    existing
}

fn discover_storage_dir(
    config_label: &str,
    storage_dir: &Path,
    container_root_id: Option<u64>,
    resolver: &dyn SubvolumeResolver,
    pending: &mut PendingState,
    state: &mut DiscoveryState,
) {
    let read_dir = match fs::read_dir(storage_dir) {
        Ok(read_dir) => read_dir,
        Err(err) => {
            state.warn(format!(
                "cannot list Timeshift snapshots directory '{}': {err}",
                storage_dir.display()
            ));
            return;
        }
    };

    let mut snapshot_dirs: Vec<(String, PathBuf, String)> = Vec::new();
    for entry_result in read_dir {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(err) => {
                state.warn(format!(
                    "error listing Timeshift snapshots directory '{}': {err}",
                    storage_dir.display()
                ));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) => {
                state.warn(format!(
                    "cannot inspect Timeshift snapshots entry '{}': {err}",
                    entry.path().display()
                ));
                continue;
            }
        };
        if !file_type.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(dir_name) = file_name.to_str() else {
            continue;
        };
        let dir_path = entry.path();
        match parse_timeshift_dir_timestamp(dir_name) {
            Ok(dir_timestamp) => snapshot_dirs.push((dir_name.to_owned(), dir_path, dir_timestamp)),
            Err(err) => {
                if looks_like_timeshift_dir_name(dir_name) {
                    state.warn(format!(
                        "ignoring Timeshift snapshot directory '{}': {err}",
                        dir_path.display()
                    ));
                }
            }
        }
    }
    snapshot_dirs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    for (dir_name, dir_path, dir_timestamp) in snapshot_dirs {
        discover_snapshot_dir(
            config_label,
            container_root_id,
            &dir_name,
            &dir_path,
            &dir_timestamp,
            resolver,
            pending,
            state,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_snapshot_dir(
    config_label: &str,
    container_root_id: Option<u64>,
    dir_name: &str,
    dir_path: &Path,
    dir_timestamp: &str,
    resolver: &dyn SubvolumeResolver,
    pending: &mut PendingState,
    state: &mut DiscoveryState,
) {
    let metadata = match read_metadata(dir_path) {
        Ok(metadata) => metadata,
        Err(message) => {
            state.warn(format!(
                "Timeshift snapshot '{}' at '{}': {message}; skipping snapshot",
                dir_name,
                dir_path.display()
            ));
            return;
        }
    };

    if let Some(metadata) = &metadata
        && let Some(kind) = &metadata.snapshot_type
        && !kind.eq_ignore_ascii_case("btrfs")
    {
        state.warn(format!(
            "Timeshift snapshot '{}' at '{}' is not a Btrfs snapshot (type={kind:?}); skipping",
            dir_name,
            dir_path.display()
        ));
        return;
    }

    let timestamp = match metadata.as_ref().and_then(|meta| meta.created_unix) {
        Some(seconds) => match format_unix_utc(seconds) {
            Ok(timestamp) => timestamp,
            Err(message) => {
                state.warn(format!(
                    "Timeshift snapshot '{}' at '{}': invalid info.json 'created' value {seconds}: {message}; skipping snapshot",
                    dir_name,
                    dir_path.display()
                ));
                return;
            }
        },
        None => {
            state.warn(format!(
                "Timeshift snapshot '{}' at '{}': {}; using directory name as UTC timestamp",
                dir_name,
                dir_path.display(),
                if metadata.is_some() {
                    "info.json has no 'created' value"
                } else {
                    "missing info.json"
                }
            ));
            dir_timestamp.to_owned()
        }
    };
    let description = metadata
        .as_ref()
        .and_then(|meta| meta.comments.clone().or_else(|| meta.tags.clone()));

    let read_dir = match fs::read_dir(dir_path) {
        Ok(read_dir) => read_dir,
        Err(err) => {
            state.warn(format!(
                "cannot list Timeshift snapshot directory '{}': {err}",
                dir_path.display()
            ));
            return;
        }
    };
    let mut child_dirs = Vec::new();
    for entry_result in read_dir {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(err) => {
                state.warn(format!(
                    "error listing Timeshift snapshot directory '{}': {err}",
                    dir_path.display()
                ));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) => {
                state.warn(format!(
                    "cannot inspect Timeshift snapshot root '{}': {err}",
                    entry.path().display()
                ));
                continue;
            }
        };
        if !file_type.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(subvol_name) = file_name.to_str() else {
            state.warn(format!(
                "ignoring Timeshift snapshot root with non-UTF-8 name '{}'",
                entry.path().display()
            ));
            continue;
        };
        if subvol_name.starts_with('.') {
            continue;
        }
        child_dirs.push((subvol_name.to_owned(), entry.path()));
    }
    child_dirs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    let mut collected = Vec::new();
    for (subvol_name, root_path) in child_dirs {
        let resolved = match resolver.resolve_path(&root_path) {
            Ok(Some(resolved)) => resolved,
            Ok(None) => {
                state.warn(format!(
                    "Timeshift snapshot '{}' root '{}' could not be resolved to a Btrfs subvolume; skipping",
                    dir_name,
                    root_path.display()
                ));
                continue;
            }
            Err(err) => {
                state.warn(format!(
                    "Timeshift snapshot '{}' root '{}' failed to resolve: {err}; skipping",
                    dir_name,
                    root_path.display()
                ));
                continue;
            }
        };
        if let Some(container) = container_root_id
            && resolved.root_id == container
        {
            state.warn(format!(
                "Timeshift snapshot '{}' path '{}' resolves to container root id {container}, not a distinct Btrfs subvolume; skipping",
                dir_name,
                root_path.display()
            ));
            continue;
        }
        // Timeshift creates writable snapshot subvolumes, so both read-only and
        // writable roots are accepted here.
        let snapshot_id = format!("timeshift:{config_label}:{dir_name}:{subvol_name}");
        if pending.ids.contains(&snapshot_id) {
            state.warn(format!(
                "duplicate Timeshift snapshot id '{snapshot_id}'; skipping '{}'",
                root_path.display()
            ));
            continue;
        }
        if pending.root_ids.contains(&resolved.root_id) {
            state.warn(format!(
                "duplicate Timeshift snapshot root id {} at '{}'; skipping",
                resolved.root_id,
                root_path.display()
            ));
            continue;
        }
        pending.ids.insert(snapshot_id.clone());
        pending.root_ids.insert(resolved.root_id);
        let parent_root_id = resolved.parent_root_id;
        let parent_uuid = resolved.parent_uuid.filter(|uuid| !uuid.trim().is_empty());
        collected.push(PendingSnapshot {
            id: snapshot_id,
            config_label: config_label.to_owned(),
            dir_name: dir_name.to_owned(),
            timestamp: timestamp.clone(),
            description: description.clone(),
            subvol_name,
            root_id: resolved.root_id,
            parent_root_id,
            parent_uuid,
            path: root_path,
        });
    }

    if collected.is_empty() {
        state.warn(format!(
            "Timeshift snapshot '{}' at '{}' has no usable Btrfs subvolume roots; skipping",
            dir_name,
            dir_path.display()
        ));
        return;
    }
    pending.entries.extend(collected);
}

fn read_metadata(dir_path: &Path) -> Result<Option<TimeshiftMetadata>, String> {
    let info_path = dir_path.join("info.json");
    let metadata = match fs::metadata(&info_path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!("cannot access '{}': {err}", info_path.display()));
        }
    };
    if !metadata.is_file() {
        return Err(format!("'{}' is not a regular file", info_path.display()));
    }
    if metadata.len() > MAX_METADATA_BYTES {
        return Err(format!(
            "'{}' is too large to be Timeshift metadata",
            info_path.display()
        ));
    }
    let content = fs::read_to_string(&info_path)
        .map_err(|err| format!("cannot read '{}': {err}", info_path.display()))?;
    parse_timeshift_metadata(&content)
        .map(Some)
        .map_err(|err| format!("'{}': {err}", info_path.display()))
}

fn discover_live_roots(
    config: &TimeshiftConfig,
    mounts: &[MountInfo],
    snapshot_subvol_names: &BTreeSet<String>,
    resolver: &dyn SubvolumeResolver,
    warnings: &mut Vec<String>,
) -> (Vec<LiveRoot>, BTreeMap<String, u64>) {
    let mut needed = BTreeSet::new();
    needed.insert("@".to_owned());
    if config.include_btrfs_home {
        needed.insert("@home".to_owned());
    }
    needed.extend(snapshot_subvol_names.iter().cloned());

    let mut candidates_by_name: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    for mount in mounts {
        if !mount.is_btrfs() {
            continue;
        }
        let subvol = normalized_mount_subvolume(mount);
        if subvol.is_empty() {
            continue;
        }
        candidates_by_name
            .entry(subvol)
            .or_default()
            .insert(mount.mount_point_path().to_path_buf());
    }

    let mut live_roots_by_id: BTreeMap<u64, LiveRoot> = BTreeMap::new();
    let mut live_by_name = BTreeMap::new();
    for name in needed {
        let Some(paths) = candidates_by_name.get(&name) else {
            warnings.push(format!(
                "could not locate live Timeshift source subvolume '{name}' in Btrfs mountinfo"
            ));
            continue;
        };
        let mut resolved: Option<(u64, PathBuf)> = None;
        let mut problem: Option<String> = None;
        for path in paths {
            match resolver.resolve_path(path) {
                Ok(Some(subvolume)) => {
                    resolved = Some((subvolume.root_id, path.clone()));
                    break;
                }
                Ok(None) => {
                    problem = Some(format!(
                        "path '{}' could not be resolved to a Btrfs subvolume",
                        path.display()
                    ));
                }
                Err(err) => {
                    problem = Some(format!(
                        "path '{}' failed to resolve: {err}",
                        path.display()
                    ));
                }
            }
        }
        let Some((root_id, path)) = resolved else {
            warnings.push(format!(
                "live Timeshift source subvolume '{name}' could not be resolved ({})",
                problem.unwrap_or_else(|| "no mount path".to_owned())
            ));
            continue;
        };
        if let Some(existing) = live_roots_by_id.get(&root_id) {
            warnings.push(format!(
                "live Timeshift source subvolume '{name}' resolves to root id {root_id} already discovered at '{}'; skipping duplicate '{}'",
                existing.path,
                path.display()
            ));
        } else {
            live_roots_by_id.insert(
                root_id,
                LiveRoot {
                    root_id,
                    path: path.to_string_lossy().into_owned(),
                },
            );
        }
        live_by_name.insert(name, root_id);
    }

    let live_roots = live_roots_by_id.into_values().collect();
    (live_roots, live_by_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    use tempfile::TempDir;

    use crate::snapshot::{ResolvedSubvolume, SubvolumeResolver};

    #[derive(Default)]
    struct FakeResolver {
        entries: BTreeMap<PathBuf, ResolvedSubvolume>,
        errors: BTreeMap<PathBuf, String>,
        calls: RefCell<Vec<PathBuf>>,
    }

    impl FakeResolver {
        fn insert(&mut self, path: impl Into<PathBuf>, subvolume: ResolvedSubvolume) {
            self.entries.insert(path.into(), subvolume);
        }

        fn insert_error(&mut self, path: impl Into<PathBuf>, message: impl Into<String>) {
            self.errors.insert(path.into(), message.into());
        }

        fn calls(&self) -> Vec<PathBuf> {
            self.calls.borrow().clone()
        }
    }

    impl SubvolumeResolver for FakeResolver {
        fn resolve_path(&self, path: &Path) -> Result<Option<ResolvedSubvolume>, SnapshotError> {
            self.calls.borrow_mut().push(path.to_path_buf());
            if let Some(message) = self.errors.get(path) {
                return Err(SnapshotError::resolver(path, message.clone()));
            }
            Ok(self.entries.get(path).cloned())
        }
    }

    fn subvol(
        root_id: u64,
        parent_root_id: Option<u64>,
        parent_uuid: Option<&str>,
        read_only: bool,
    ) -> ResolvedSubvolume {
        ResolvedSubvolume {
            root_id,
            parent_root_id,
            parent_uuid: parent_uuid.map(str::to_owned),
            read_only,
        }
    }

    fn btrfs_mount(id: u64, root: &str, mount_point: &Path, super_options: &str) -> MountInfo {
        MountInfo {
            mount_id: id,
            parent_id: 1,
            major: 0,
            minor: 30,
            root: root.to_owned(),
            mount_point: mount_point.to_string_lossy().into_owned(),
            mount_options: "rw".to_owned(),
            optional_fields: Vec::new(),
            fstype: "btrfs".to_owned(),
            mount_source: "/dev/vda2".to_owned(),
            super_options: super_options.to_owned(),
        }
    }

    fn timeshift_config_json(include_home: bool) -> String {
        format!(
            r#"{{
  "backup_device_uuid" : "9b32f4ab-4576-2141-b367-8e15b16b1b81",
  "parent_device_uuid" : "",
  "do_first_run" : "false",
  "btrfs_mode" : "true",
  "include_btrfs_home" : "{include_home}",
  "include_btrfs_home_for_backup" : "{include_home}",
  "stop_cron_emails" : "true",
  "schedule_monthly" : "false",
  "schedule_weekly" : "false",
  "schedule_daily" : "true",
  "schedule_hourly" : "false",
  "schedule_boot" : "true",
  "count_monthly" : "2",
  "count_weekly" : "3",
  "count_daily" : "5",
  "count_hourly" : "6",
  "count_boot" : "5",
  "snapshot_size" : "0",
  "snapshot_count" : "0",
  "date_format" : "%Y-%m-%d %H:%M:%S",
  "exclude" : [
    "/timeshift-btrfs/*"
  ],
  "exclude-apps" : [
  ]
}}"#
        )
    }

    fn timeshift_info_json(created: &str, comments: &str, tags: &str) -> String {
        format!(
            r#"{{
  "created" : "{created}",
  "sys-uuid" : "device-uuid",
  "sys-distro" : "Ubuntu 24.04 LTS",
  "app-version" : "24.01.1",
  "file_count" : "12345",
  "tags" : "{tags}",
  "comments" : "{comments}",
  "live" : "false",
  "type" : "btrfs",
  "subvolumes" : {{
    "@" : [ "@", "256", "4096", "2048", "device-uuid" ]
  }}
}}"#
        )
    }

    struct Fixture {
        _temp: TempDir,
        config_dir: PathBuf,
        config_path: PathBuf,
        top: PathBuf,
        storage: PathBuf,
        root_mount: PathBuf,
        home_mount: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = TempDir::new().expect("tempdir");
            let base = temp.path().to_path_buf();
            let config_dir = base.join("etc/timeshift");
            fs::create_dir_all(&config_dir).expect("create config dir");
            let config_path = config_dir.join("timeshift.json");
            let top = base.join("top");
            let storage = top.join("timeshift-btrfs/snapshots");
            fs::create_dir_all(&storage).expect("create storage");
            let root_mount = base.join("rootfs");
            fs::create_dir_all(&root_mount).expect("create root mount");
            let home_mount = base.join("homefs");
            fs::create_dir_all(&home_mount).expect("create home mount");
            Self {
                _temp: temp,
                config_dir,
                config_path,
                top,
                storage,
                root_mount,
                home_mount,
            }
        }

        fn write_config(&self, text: &str) -> PathBuf {
            fs::write(&self.config_path, text).expect("write config");
            self.config_path.clone()
        }

        fn write_config_json(&self, include_home: bool) -> PathBuf {
            self.write_config(&timeshift_config_json(include_home))
        }

        fn mounts(&self) -> Vec<MountInfo> {
            vec![
                btrfs_mount(1, "/", &self.top, "subvolid=5"),
                btrfs_mount(2, "/@", &self.root_mount, "subvol=/@,subvolid=256"),
                btrfs_mount(3, "/@home", &self.home_mount, "subvol=/@home,subvolid=257"),
            ]
        }

        fn resolver(&self) -> FakeResolver {
            let mut resolver = FakeResolver::default();
            resolver.insert(self.top.clone(), subvol(5, None, None, false));
            resolver.insert(self.storage.clone(), subvol(5, None, None, false));
            resolver.insert(self.root_mount.clone(), subvol(256, Some(5), None, false));
            resolver.insert(self.home_mount.clone(), subvol(257, Some(5), None, false));
            resolver
        }

        fn snapshot_dir(&self, name: &str) -> PathBuf {
            let dir = self.storage.join(name);
            fs::create_dir_all(&dir).expect("create snapshot dir");
            dir
        }

        fn add_root(&self, snapshot_dir: &Path, name: &str) -> PathBuf {
            let path = snapshot_dir.join(name);
            fs::create_dir_all(&path).expect("create snapshot root");
            path
        }

        fn write_info(&self, snapshot_dir: &Path, content: &str) {
            fs::write(snapshot_dir.join("info.json"), content).expect("write info.json");
        }
    }

    #[test]
    fn parses_real_default_config_shape() {
        let parsed = parse_timeshift_config(
            r#"{
  "backup_device_uuid" : "",
  "parent_device_uuid" : "",
  "do_first_run" : "true",
  "btrfs_mode" : "false",
  "include_btrfs_home" : "false",
  "stop_cron_emails" : "true",
  "schedule_monthly" : "false",
  "schedule_weekly" : "false",
  "schedule_daily" : "false",
  "schedule_hourly" : "false",
  "schedule_boot" : "false",
  "count_monthly" : "2",
  "count_weekly" : "3",
  "count_daily" : "5",
  "count_hourly" : "6",
  "count_boot" : "5",
  "snapshot_size" : "0",
  "snapshot_count" : "0",
  "exclude" : [
  ],
  "exclude-apps" : [
  ]
}"#,
        )
        .expect("parse config");
        assert!(!parsed.btrfs_mode);
        assert!(!parsed.include_btrfs_home);
        assert_eq!(parsed.backup_device_uuid, None);
        assert_eq!(parsed.schedule, TimeshiftSchedule::default());
    }

    #[test]
    fn parses_btrfs_config_schedule_and_legacy_home_key() {
        let parsed = parse_timeshift_config(
            r#"{
  "backup_device_uuid" : " 11111111-2222-3333-4444-555555555555 ",
  "btrfs_mode" : "TRUE",
  "include_btrfs_home_for_backup" : "true",
  "schedule_monthly" : "true",
  "schedule_weekly" : "false",
  "schedule_daily" : "true",
  "schedule_hourly" : true,
  "schedule_boot" : "true"
}"#,
        )
        .expect("parse config");
        assert!(parsed.btrfs_mode);
        assert!(parsed.include_btrfs_home);
        assert_eq!(
            parsed.backup_device_uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(
            parsed.schedule,
            TimeshiftSchedule {
                monthly: true,
                weekly: false,
                daily: true,
                hourly: true,
                boot: true,
            }
        );

        let precedence = parse_timeshift_config(
            r#"{"btrfs_mode":"true","include_btrfs_home":"false","include_btrfs_home_for_backup":"true"}"#,
        )
        .expect("parse config");
        assert!(!precedence.include_btrfs_home);
    }

    #[test]
    fn rejects_invalid_timeshift_config() {
        for case in [
            "",
            "not json",
            "[]",
            r#"{"btrfs_mode":"maybe"}"#,
            r#"{"btrfs_mode":true,"backup_device_uuid":123}"#,
            r#"{"btrfs_mode":"true","schedule_daily":[]}"#,
        ] {
            let error = parse_timeshift_config(case).expect_err(case);
            assert!(!error.to_string().is_empty(), "empty error for {case:?}");
        }
    }

    #[test]
    fn parses_real_timeshift_metadata() {
        let metadata = parse_timeshift_metadata(
            r#"{
  "created" : "1798545600",
  "sys-uuid" : "device-uuid",
  "sys-distro" : "Ubuntu 24.04 LTS",
  "app-version" : "24.01.1",
  "file_count" : "12345",
  "tags" : "daily",
  "comments" : "before upgrade",
  "live" : "false",
  "type" : "btrfs",
  "subvolumes" : {
    "@home" : [ "@home", "257", "0", "0", "device-uuid" ],
    "@" : [ "@", "256", "4096", "2048", "device-uuid" ]
  }
}"#,
        )
        .expect("parse metadata");
        assert_eq!(metadata.created_unix, Some(1_798_545_600));
        assert_eq!(metadata.snapshot_type.as_deref(), Some("btrfs"));
        assert_eq!(metadata.sys_uuid.as_deref(), Some("device-uuid"));
        assert_eq!(metadata.comments.as_deref(), Some("before upgrade"));
        assert_eq!(metadata.tags.as_deref(), Some("daily"));
        assert!(!metadata.live);
        assert_eq!(metadata.subvolumes, vec!["@", "@home"]);
    }

    #[test]
    fn parses_minimal_metadata_and_normalizes_empty_optional_fields() {
        let metadata = parse_timeshift_metadata(
            r#"{"created":"0","comments":"   ","tags":"","live":false,"subvolumes":null}"#,
        )
        .expect("parse metadata");
        assert_eq!(metadata.created_unix, Some(0));
        assert_eq!(metadata.snapshot_type, None);
        assert_eq!(metadata.comments, None);
        assert_eq!(metadata.tags, None);
        assert!(!metadata.live);
        assert!(metadata.subvolumes.is_empty());

        let minimal = parse_timeshift_metadata("{}").expect("parse metadata");
        assert_eq!(minimal, TimeshiftMetadata::default());
    }

    #[test]
    fn rejects_malformed_timeshift_metadata() {
        for case in [
            "",
            "nope",
            "[]",
            r#"{"created":"not-a-number"}"#,
            r#"{"created":"-1"}"#,
            r#"{"created":-1}"#,
            r#"{"created":1.5}"#,
            r#"{"live":"maybe"}"#,
            r#"{"subvolumes":[]}"#,
            r#"{"type":42}"#,
        ] {
            let error = parse_timeshift_metadata(case).expect_err(case);
            assert!(!error.to_string().is_empty(), "empty error for {case:?}");
        }
    }

    #[test]
    fn converts_timeshift_timestamps_and_directory_names() {
        assert_eq!(
            parse_timeshift_timestamp("0").unwrap(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            parse_timeshift_timestamp("1798545600").unwrap(),
            "2026-12-29T12:00:00Z"
        );
        assert_eq!(
            parse_timeshift_timestamp("951782400").unwrap(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            parse_timeshift_dir_timestamp("2026-12-29_18-00-00").unwrap(),
            "2026-12-29T18:00:00Z"
        );
        assert_eq!(
            parse_timeshift_dir_timestamp("2024-02-29_23-59-59").unwrap(),
            "2024-02-29T23:59:59Z"
        );
        for case in [
            "",
            "-1",
            "abc",
            "1798545600x",
            "253402300800",
            "99999999999999999999999999",
        ] {
            assert!(
                parse_timeshift_timestamp(case).is_err(),
                "expected {case:?} to be rejected"
            );
        }
        for case in [
            "",
            "2023-02-29_00-00-00",
            "2026-13-01_00-00-00",
            "2026-01-01 00:00:00",
            "2026-01-01T00:00:00",
            "2026-01-01_24-00-00",
            "2026-01-01_00-60-00",
            "2026-01-01_00-00-60",
            "0000-01-01_00-00-00",
            "2026-1-01_00-00-00",
        ] {
            assert!(
                parse_timeshift_dir_timestamp(case).is_err(),
                "expected {case:?} to be rejected"
            );
        }
    }

    #[test]
    fn missing_config_warns_and_returns_empty_without_resolving() {
        let temp = TempDir::new().expect("tempdir");
        let missing = temp.path().join("missing/timeshift.json");
        let resolver = FakeResolver::default();

        let discovery = discover_timeshift_with_mountinfo(&missing, &[], &resolver);

        assert!(discovery.live_roots.is_empty());
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("does not exist"));
        assert!(discovery.warnings[0].contains("missing/timeshift.json"));
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn config_directory_without_timeshift_json_warns() {
        let temp = TempDir::new().expect("tempdir");
        let resolver = FakeResolver::default();

        let discovery = discover_timeshift_with_mountinfo(temp.path(), &[], &resolver);

        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("timeshift.json"));
        assert!(discovery.snapshots.is_empty());
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn invalid_json_config_warns_and_returns_empty() {
        let fixture = Fixture::new();
        fixture.write_config("{ this is not json");
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.live_roots, Vec::new());
        assert_eq!(discovery.snapshots, Vec::new());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("invalid"));
        assert!(discovery.warnings[0].contains("timeshift.json"));
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn rsync_mode_config_warns_and_skips() {
        let fixture = Fixture::new();
        fixture.write_config(r#"{"btrfs_mode":"false"}"#);
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.live_roots.is_empty());
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("btrfs_mode"));
        assert!(discovery.warnings[0].contains("not in Btrfs mode"));
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn missing_btrfs_mode_defaults_to_rsync_and_skips() {
        let fixture = Fixture::new();
        fixture.write_config("{}");
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.live_roots.is_empty());
        assert!(discovery.snapshots.is_empty());
        assert!(discovery.warnings[0].contains("btrfs_mode"));
    }

    #[test]
    fn live_root_is_included_even_with_zero_snapshots() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_dir, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(
            discovery.live_roots,
            vec![LiveRoot {
                root_id: 256,
                path: fixture.root_mount.display().to_string(),
            }]
        );
        assert!(discovery.snapshots.is_empty());
    }

    #[test]
    fn include_home_adds_home_live_root_even_with_zero_snapshots() {
        let fixture = Fixture::new();
        fixture.write_config_json(true);
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(
            discovery.live_roots,
            vec![
                LiveRoot {
                    root_id: 256,
                    path: fixture.root_mount.display().to_string(),
                },
                LiveRoot {
                    root_id: 257,
                    path: fixture.home_mount.display().to_string(),
                },
            ]
        );
    }

    #[test]
    fn basic_snapshot_maps_metadata_fields_and_utc_created_timestamp() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_18-00-00"); // local UTC+6 time
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", "daily"));
        let mut resolver = fixture.resolver();
        resolver.insert(root.clone(), subvol(300, Some(5), Some("live-uuid"), true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        let snapshot = &discovery.snapshots[0];
        assert_eq!(snapshot.id, "timeshift:timeshift:2026-12-29_18-00-00:@");
        assert_eq!(snapshot.root_id, 300);
        assert_eq!(snapshot.parent_root_id, Some(5));
        assert_eq!(snapshot.source_root_id, Some(256));
        assert_eq!(snapshot.parent_uuid.as_deref(), Some("live-uuid"));
        assert_eq!(snapshot.path, root.display().to_string());
        assert_eq!(snapshot.manager, "timeshift");
        assert_eq!(snapshot.config.as_deref(), Some("timeshift"));
        assert_eq!(snapshot.display_name, "2026-12-29_18-00-00");
        // info.json `created` is UTC epoch and wins over the local dir name.
        assert_eq!(snapshot.timestamp.as_deref(), Some("2026-12-29T12:00:00Z"));
        // Empty comments fall back to the snapshot's schedule tag.
        assert_eq!(snapshot.description.as_deref(), Some("daily"));
    }

    #[test]
    fn multi_root_snapshot_roots_share_timestamp_name_and_config() {
        let fixture = Fixture::new();
        fixture.write_config_json(true);
        let dir = fixture.snapshot_dir("2026-12-30_01-02-03");
        let root = fixture.add_root(&dir, "@");
        let home = fixture.add_root(&dir, "@home");
        fixture.write_info(
            &dir,
            r#"{
  "created" : "1798545600",
  "tags" : "daily",
  "comments" : "before upgrade",
  "type" : "btrfs",
  "subvolumes" : {
    "@" : [ "@", "256", "0", "0", "device-uuid" ],
    "@home" : [ "@home", "257", "0", "0", "device-uuid" ]
  }
}"#,
        );
        let mut resolver = fixture.resolver();
        resolver.insert(root.clone(), subvol(400, Some(5), Some("uuid-@"), false));
        resolver.insert(home.clone(), subvol(401, Some(5), Some("uuid-@home"), true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 2);
        let root_snapshot = &discovery.snapshots[0];
        let home_snapshot = &discovery.snapshots[1];
        assert_eq!(root_snapshot.root_id, 400);
        assert_eq!(home_snapshot.root_id, 401);
        assert_eq!(
            root_snapshot.id,
            "timeshift:timeshift:2026-12-30_01-02-03:@"
        );
        assert_eq!(
            home_snapshot.id,
            "timeshift:timeshift:2026-12-30_01-02-03:@home"
        );
        for snapshot in [root_snapshot, home_snapshot] {
            assert_eq!(snapshot.display_name, "2026-12-30_01-02-03");
            assert_eq!(snapshot.timestamp.as_deref(), Some("2026-12-29T12:00:00Z"));
            assert_eq!(snapshot.config.as_deref(), Some("timeshift"));
            assert_eq!(snapshot.description.as_deref(), Some("before upgrade"));
            assert_eq!(snapshot.manager, "timeshift");
            assert_eq!(snapshot.parent_root_id, Some(5));
        }
        assert_eq!(root_snapshot.source_root_id, Some(256));
        assert_eq!(home_snapshot.source_root_id, Some(257));
        assert_eq!(root_snapshot.parent_uuid.as_deref(), Some("uuid-@"));
        assert_eq!(home_snapshot.parent_uuid.as_deref(), Some("uuid-@home"));
        assert_eq!(root_snapshot.path, root.display().to_string());
        assert_eq!(home_snapshot.path, home.display().to_string());
        // Writability differs (Timeshift snapshots are writable in general),
        // and both are still accepted.
    }

    #[test]
    fn metadata_listing_absent_home_root_does_not_warn() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(
            &dir,
            r#"{
  "created" : "1798545600",
  "type" : "btrfs",
  "subvolumes" : {
    "@" : [ "@", "256", "0", "0", "device-uuid" ],
    "@home" : [ "@home", "257", "0", "0", "device-uuid" ]
  }
}"#,
        );
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].source_root_id, Some(256));
    }

    #[test]
    fn writable_timeshift_snapshot_root_is_accepted() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", "ondemand"));
        let mut resolver = fixture.resolver();
        // Timeshift creates snapshots without `-r`, so real roots are writable.
        resolver.insert(root.clone(), subvol(300, Some(5), Some("live-uuid"), false));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].root_id, 300);
        assert_eq!(discovery.snapshots[0].path, root.display().to_string());
    }

    #[test]
    fn missing_info_json_warns_and_uses_directory_timestamp() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-05-06_07-08-09");
        let root = fixture.add_root(&dir, "@");
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(
            discovery.snapshots[0].timestamp.as_deref(),
            Some("2026-05-06T07:08:09Z")
        );
        assert_eq!(discovery.snapshots[0].description, None);
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("missing info.json"));
    }

    #[test]
    fn metadata_without_created_falls_back_to_directory_timestamp_with_warning() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-05-06_07-08-09");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, r#"{"type":"btrfs","tags":"weekly"}"#);
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(
            discovery.snapshots[0].timestamp.as_deref(),
            Some("2026-05-06T07:08:09Z")
        );
        assert_eq!(
            discovery.snapshots[0].description.as_deref(),
            Some("weekly")
        );
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("no 'created'"));
    }

    #[test]
    fn malformed_or_non_btrfs_metadata_skips_only_that_snapshot() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let good_dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let good_root = fixture.add_root(&good_dir, "@");
        fixture.write_info(&good_dir, &timeshift_info_json("1798545600", "", ""));

        let bad_json_dir = fixture.snapshot_dir("2026-12-29_11-00-00");
        let bad_json_root = fixture.add_root(&bad_json_dir, "@");
        fixture.write_info(&bad_json_dir, "not json at all");

        let rsync_dir = fixture.snapshot_dir("2026-12-29_12-00-00");
        let rsync_root = fixture.add_root(&rsync_dir, "@");
        fixture.write_info(&rsync_dir, r#"{"created":"1798545600","type":"rsync"}"#);

        let mut resolver = fixture.resolver();
        resolver.insert(good_root, subvol(300, Some(5), None, true));
        resolver.insert(bad_json_root, subvol(301, Some(5), None, true));
        resolver.insert(rsync_root, subvol(302, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].root_id, 300);
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("info.json"), "{warnings}");
        assert!(warnings.contains("2026-12-29_11-00-00"), "{warnings}");
        assert!(warnings.contains("not a Btrfs snapshot"), "{warnings}");
        assert!(warnings.contains("2026-12-29_12-00-00"), "{warnings}");
    }

    #[test]
    fn invalid_utf8_info_json_warns_without_panicking() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        fixture.add_root(&dir, "@");
        fs::write(dir.join("info.json"), [0xff, 0xfe, 0xfd]).unwrap();
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("info.json"));
    }

    #[test]
    fn missing_resolver_entries_and_errors_are_non_fatal_warnings() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let missing_dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let missing_root = fixture.add_root(&missing_dir, "@");
        fixture.write_info(&missing_dir, &timeshift_info_json("1798545600", "", ""));
        let error_dir = fixture.snapshot_dir("2026-12-29_11-00-00");
        let error_root = fixture.add_root(&error_dir, "@");
        fixture.write_info(&error_dir, &timeshift_info_json("1798549200", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert_error(error_root.clone(), "ioctl failed");

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.live_roots.len(), 1);
        let warnings = discovery.warnings.join("\n");
        assert!(
            warnings.contains(&missing_root.display().to_string()),
            "{warnings}"
        );
        assert!(warnings.contains("could not be resolved"), "{warnings}");
        assert!(
            warnings.contains(&error_root.display().to_string()),
            "{warnings}"
        );
        assert!(warnings.contains("ioctl failed"), "{warnings}");
        assert!(
            warnings.contains("no usable Btrfs subvolume roots"),
            "{warnings}"
        );
    }

    #[test]
    fn plain_directory_resolving_to_container_root_is_skipped() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(dir.clone(), subvol(5, None, None, false));
        // A plain directory inside the top-level root resolves to root id 5.
        resolver.insert(root, subvol(5, None, None, false));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.snapshots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(
            warnings.contains("not a distinct Btrfs subvolume"),
            "{warnings}"
        );
        assert!(
            warnings.contains("no usable Btrfs subvolume roots"),
            "{warnings}"
        );
    }

    #[test]
    fn duplicate_snapshot_root_ids_are_skipped_with_warning() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let first_dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let first_root = fixture.add_root(&first_dir, "@");
        fixture.write_info(&first_dir, &timeshift_info_json("1798545600", "", ""));
        let second_dir = fixture.snapshot_dir("2026-12-29_11-00-00");
        let second_root = fixture.add_root(&second_dir, "@");
        fixture.write_info(&second_dir, &timeshift_info_json("1798549200", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(first_root, subvol(300, Some(5), None, true));
        resolver.insert(second_root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(
            discovery.snapshots[0].id,
            "timeshift:timeshift:2026-12-29_10-00-00:@"
        );
        let warnings = discovery.warnings.join("\n");
        assert!(
            warnings.contains("duplicate Timeshift snapshot root id 300"),
            "{warnings}"
        );
    }

    #[test]
    fn snapshot_root_colliding_with_live_root_is_skipped_with_warning() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(256, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert!(discovery.snapshots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("collides with a live root"), "{warnings}");
    }

    #[test]
    fn unrelated_storage_entries_are_ignored_and_bad_timestamp_warns() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let valid_dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&valid_dir, "@");
        fixture.write_info(&valid_dir, &timeshift_info_json("1798545600", "", ""));
        fs::create_dir_all(fixture.storage.join(".sync")).unwrap();
        fs::create_dir_all(fixture.storage.join("123")).unwrap();
        fs::create_dir_all(fixture.storage.join("not-a-date")).unwrap();
        fs::create_dir_all(fixture.storage.join("2026-13-01_00-00-00")).unwrap();
        fs::write(fixture.storage.join("file.txt"), b"ignore").unwrap();
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("2026-13-01_00-00-00"));
        assert!(discovery.warnings[0].contains("month"));
    }

    #[test]
    fn snapshots_are_sorted_by_root_id_deterministically() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let later_name = fixture.snapshot_dir("2026-12-30_10-00-00");
        let later_root = fixture.add_root(&later_name, "@");
        fixture.write_info(&later_name, &timeshift_info_json("1798634400", "", ""));
        let earlier_name = fixture.snapshot_dir("2026-12-29_10-00-00");
        let earlier_root = fixture.add_root(&earlier_name, "@");
        fixture.write_info(&earlier_name, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(later_root, subvol(200, Some(5), None, true));
        resolver.insert(earlier_root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        let root_ids: Vec<u64> = discovery.snapshots.iter().map(|s| s.root_id).collect();
        assert_eq!(root_ids, vec![200, 300]);
    }

    #[test]
    fn missing_snapshots_dir_warns_but_keeps_live_root() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        fs::remove_dir_all(&fixture.storage).unwrap();
        let resolver = fixture.resolver();

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_path, &fixture.mounts(), &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.live_roots[0].root_id, 256);
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("does not exist"));
        assert!(discovery.warnings[0].contains("snapshots"));
    }

    #[test]
    fn no_top_level_mount_warns_but_discovers_live_roots() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let mounts = vec![
            btrfs_mount(2, "/@", &fixture.root_mount, "subvol=/@,subvolid=256"),
            btrfs_mount(
                3,
                "/@home",
                &fixture.home_mount,
                "subvol=/@home,subvolid=257",
            ),
        ];
        let resolver = fixture.resolver();

        let discovery = discover_timeshift_with_mountinfo(&fixture.config_path, &mounts, &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("no Btrfs top-level mount"));
    }

    #[test]
    fn storage_mount_at_timeshift_btrfs_subdir_is_supported() {
        let temp = TempDir::new().expect("tempdir");
        let base = temp.path();
        let config_dir = base.join("etc/timeshift");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("timeshift.json"),
            timeshift_config_json(false),
        )
        .unwrap();
        let storage_mount = base.join("mounted-timeshift-btrfs");
        let snap_dir = storage_mount.join("snapshots/2026-12-29_10-00-00");
        let root = snap_dir.join("@");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            snap_dir.join("info.json"),
            timeshift_info_json("1798545600", "", ""),
        )
        .unwrap();
        let root_mount = base.join("rootfs");
        fs::create_dir_all(&root_mount).unwrap();
        let mounts = vec![
            btrfs_mount(
                1,
                "/timeshift-btrfs",
                &storage_mount,
                "subvol=/timeshift-btrfs",
            ),
            btrfs_mount(2, "/@", &root_mount, "subvol=/@,subvolid=256"),
        ];
        let mut resolver = FakeResolver::default();
        resolver.insert(storage_mount.clone(), subvol(5, None, None, false));
        resolver.insert(root_mount.clone(), subvol(256, Some(5), None, false));
        resolver.insert(root.clone(), subvol(500, Some(5), None, true));

        let discovery = discover_timeshift_with_mountinfo(&config_dir, &mounts, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].root_id, 500);
        assert_eq!(discovery.snapshots[0].path, root.display().to_string());
    }

    #[test]
    fn duplicate_snapshot_ids_across_storage_roots_skip_the_later_root() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir_one = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root_one = fixture.add_root(&dir_one, "@");
        fixture.write_info(&dir_one, &timeshift_info_json("1798545600", "", ""));
        let other_top = fixture._temp.path().join("top2");
        let other_storage = other_top.join("timeshift-btrfs/snapshots");
        let dir_two = other_storage.join("2026-12-29_10-00-00");
        let root_two = dir_two.join("@");
        fs::create_dir_all(&root_two).unwrap();
        fs::write(
            dir_two.join("info.json"),
            timeshift_info_json("1798545600", "", ""),
        )
        .unwrap();
        let mounts = vec![
            btrfs_mount(1, "/", &other_top, "subvolid=5"),
            btrfs_mount(2, "/", &fixture.top, "subvolid=5"),
            btrfs_mount(3, "/@", &fixture.root_mount, "subvol=/@,subvolid=256"),
        ];
        let mut resolver = fixture.resolver();
        resolver.insert(other_top.clone(), subvol(5, None, None, false));
        resolver.insert(
            fixture
                .top
                .join("timeshift-btrfs/snapshots/2026-12-29_10-00-00"),
            subvol(5, None, None, false),
        );
        resolver.insert(
            other_storage.join("2026-12-29_10-00-00"),
            subvol(5, None, None, false),
        );
        resolver.insert(root_one.clone(), subvol(300, Some(5), None, true));
        resolver.insert(root_two.clone(), subvol(301, Some(5), None, true));

        let discovery = discover_timeshift_with_mountinfo(&fixture.config_path, &mounts, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].root_id, 300);
        assert_eq!(discovery.snapshots[0].path, root_one.display().to_string());
        let warnings = discovery.warnings.join("\n");
        assert!(
            warnings.contains("duplicate Timeshift snapshot id"),
            "{warnings}"
        );
    }

    #[test]
    fn storage_mount_directly_at_snapshots_directory_is_supported() {
        let temp = TempDir::new().expect("tempdir");
        let base = temp.path();
        let config_dir = base.join("etc/timeshift");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("timeshift.json"),
            timeshift_config_json(false),
        )
        .unwrap();
        let storage_mount = base.join("mounted-snapshots");
        let dir = storage_mount.join("2026-12-29_10-00-00");
        let root = dir.join("@");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            dir.join("info.json"),
            timeshift_info_json("1798545600", "", ""),
        )
        .unwrap();
        let root_mount = base.join("rootfs");
        fs::create_dir_all(&root_mount).unwrap();
        let mounts = vec![
            btrfs_mount(
                1,
                "/timeshift-btrfs/snapshots",
                &storage_mount,
                "subvol=/timeshift-btrfs/snapshots",
            ),
            btrfs_mount(2, "/@", &root_mount, "subvol=/@,subvolid=256"),
        ];
        let mut resolver = FakeResolver::default();
        resolver.insert(storage_mount.clone(), subvol(5, None, None, false));
        resolver.insert(root_mount.clone(), subvol(256, Some(5), None, false));
        resolver.insert(root.clone(), subvol(501, Some(5), None, true));

        let discovery = discover_timeshift_with_mountinfo(&config_dir, &mounts, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].root_id, 501);
        assert_eq!(discovery.snapshots[0].path, root.display().to_string());
    }

    #[test]
    fn legacy_config_next_to_timeshift_dir_is_used_as_fallback() {
        let fixture = Fixture::new();
        let legacy_path = fixture.config_dir.parent().unwrap().join("timeshift.json");
        fs::write(&legacy_path, timeshift_config_json(false)).unwrap();
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&fixture.config_dir, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(
            discovery.snapshots[0].id,
            "timeshift:timeshift:2026-12-29_10-00-00:@"
        );
    }

    #[test]
    fn custom_config_file_name_qualifies_snapshot_ids() {
        let fixture = Fixture::new();
        let custom_path = fixture.config_dir.join("root.json");
        fs::write(&custom_path, timeshift_config_json(false)).unwrap();
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));

        let discovery =
            discover_timeshift_with_mountinfo(&custom_path, &fixture.mounts(), &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(
            discovery.snapshots[0].id,
            "timeshift:root:2026-12-29_10-00-00:@"
        );
        assert_eq!(discovery.snapshots[0].config.as_deref(), Some("root"));
    }

    #[test]
    fn missing_live_source_mount_warns_and_leaves_source_root_none() {
        let fixture = Fixture::new();
        fixture.write_config_json(false);
        let dir = fixture.snapshot_dir("2026-12-29_10-00-00");
        let root = fixture.add_root(&dir, "@");
        fixture.write_info(&dir, &timeshift_info_json("1798545600", "", ""));
        let mut resolver = fixture.resolver();
        resolver.insert(root, subvol(300, Some(5), None, true));
        let mounts: Vec<MountInfo> = fixture
            .mounts()
            .into_iter()
            .filter(|mount| mount.root != "/@")
            .collect();

        let discovery = discover_timeshift_with_mountinfo(&fixture.config_path, &mounts, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].source_root_id, None);
        assert!(discovery.live_roots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(
            warnings.contains("live Timeshift source subvolume '@'"),
            "{warnings}"
        );
    }

    #[test]
    fn live_root_paths_come_from_mountinfo_not_hardcoded_layouts() {
        let fixture = Fixture::new();
        fixture.write_config_json(true);
        let custom_root = fixture._temp.path().join("weird/root-place");
        let custom_home = fixture._temp.path().join("another/home-place");
        fs::create_dir_all(&custom_root).unwrap();
        fs::create_dir_all(&custom_home).unwrap();
        let mounts = vec![
            btrfs_mount(1, "/", &fixture.top, "subvolid=5"),
            btrfs_mount(2, "/@", &custom_root, "subvol=/@,subvolid=256"),
            btrfs_mount(3, "/@home", &custom_home, "subvol=/@home,subvolid=257"),
        ];
        let mut resolver = fixture.resolver();
        resolver.insert(custom_root.clone(), subvol(256, Some(5), None, false));
        resolver.insert(custom_home.clone(), subvol(257, Some(5), None, false));

        let discovery = discover_timeshift_with_mountinfo(&fixture.config_path, &mounts, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(
            discovery.live_roots,
            vec![
                LiveRoot {
                    root_id: 256,
                    path: custom_root.display().to_string(),
                },
                LiveRoot {
                    root_id: 257,
                    path: custom_home.display().to_string(),
                },
            ]
        );
    }
}
