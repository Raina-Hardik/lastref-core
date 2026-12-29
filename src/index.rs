//! JSONL v2 index format: validation, compact/pretty output, and atomic file
//! writing. Version 1 indexes are still readable and are converted on load.
//!
//! The on-disk format is a UTF-8 JSON Lines stream:
//!
//! 1. A single `header` record describing the scan, filesystem, owners, and
//!    totals (including metadata accounting buckets in v2).
//! 2. Zero or more `group` records, one per identical data owner set.
//! 3. Zero or more `metadata_group` records, one per identical metadata owner
//!    set (v2 only).
//! 4. Zero or more `file` records with optional per-file detail (v2 only).
//!
//! Both records are compact single-line JSON in files. Pretty output is meant
//! for human inspection on stdout and is still a stream of valid JSON values
//! for tools such as `jq`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::model::{FileDetail, Filesystem, Group, Index, LiveRoot, Snapshot, Totals};

/// Marker stored in the `format` field of every index header.
pub const INDEX_FORMAT: &str = "lastref-index";
/// Version emitted by this build. Versions 1 and 2 are accepted when reading.
pub const INDEX_VERSION: u32 = 2;

/// Errors returned while reading, validating, or writing an index.
#[derive(Debug)]
pub enum IndexError {
    /// Filesystem I/O failed.
    Io(io::Error),
    /// A line could not be parsed or failed record-level validation.
    Malformed {
        /// 1-based line number in the input.
        line: usize,
        /// Human-readable explanation.
        message: String,
    },
    /// The index header declared a version this build cannot handle.
    UnsupportedVersion {
        /// Version found in the header.
        version: u64,
    },
    /// An in-memory index failed validation before being written.
    Invalid(String),
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Malformed { line, message } => {
                write!(f, "malformed index at line {line}: {message}")
            }
            Self::UnsupportedVersion { version } => write!(
                f,
                "unsupported index version {version} (this build supports versions 1 and 2)"
            ),
            Self::Invalid(message) => write!(f, "invalid index: {message}"),
        }
    }
}

impl std::error::Error for IndexError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IndexError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Serialize)]
struct HeaderRecordRef<'a> {
    kind: &'static str,
    format: &'static str,
    version: u32,
    scanned_at: &'a str,
    filesystem: &'a Filesystem,
    snapshots: &'a [Snapshot],
    live_roots: &'a [LiveRoot],
    totals: &'a Totals,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderRecord {
    kind: String,
    format: String,
    version: u64,
    scanned_at: String,
    filesystem: Filesystem,
    snapshots: Vec<Snapshot>,
    live_roots: Vec<LiveRoot>,
    totals: Totals,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1Totals {
    accounted_data_bytes: u64,
    unexplained_data_bytes: u64,
    data_used_bytes: u64,
    metadata_used_bytes: u64,
    system_used_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1HeaderRecord {
    kind: String,
    format: String,
    version: u64,
    scanned_at: String,
    filesystem: Filesystem,
    snapshots: Vec<Snapshot>,
    live_roots: Vec<LiveRoot>,
    totals: V1Totals,
}

#[derive(Serialize)]
struct GroupRecordRef<'a> {
    kind: &'static str,
    owners: &'a [u64],
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupRecord {
    kind: String,
    owners: Vec<u64>,
    bytes: u64,
}

#[derive(Serialize)]
struct FileRecordRef<'a> {
    kind: &'static str,
    root_id: u64,
    path: &'a str,
    bytes: u64,
    exclusive_bytes: u64,
    shared_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    kind: String,
    root_id: u64,
    path: String,
    bytes: u64,
    exclusive_bytes: u64,
    shared_bytes: u64,
}

fn malformed(line: usize, message: impl Into<String>) -> IndexError {
    IndexError::Malformed {
        line,
        message: message.into(),
    }
}

fn required_str<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    line: usize,
) -> Result<&'a str, IndexError> {
    match object.get(field) {
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(malformed(line, format!("field `{field}` must be a string"))),
        None => Err(malformed(line, format!("missing required field `{field}`"))),
    }
}

fn parse_header(value: Value, line: usize) -> Result<(Index, u64), IndexError> {
    let version = {
        let object = value
            .as_object()
            .ok_or_else(|| malformed(line, "expected header JSON object"))?;
        let kind = required_str(object, "kind", line)?;
        if kind != "header" {
            return Err(malformed(
                line,
                format!("expected a header record with kind \"header\", found {kind:?}"),
            ));
        }
        let format = required_str(object, "format", line)?;
        if format != INDEX_FORMAT {
            return Err(malformed(
                line,
                format!("unsupported index format {format:?} (expected {INDEX_FORMAT:?})"),
            ));
        }
        let version_value = object
            .get("version")
            .ok_or_else(|| malformed(line, "missing required field `version`"))?;
        let version = version_value
            .as_u64()
            .ok_or_else(|| malformed(line, "field `version` must be a non-negative integer"))?;
        if version != 1 && version != u64::from(INDEX_VERSION) {
            return Err(IndexError::UnsupportedVersion { version });
        }
        version
    };

    let index = if version == 1 {
        let record: V1HeaderRecord = serde_json::from_value(value)
            .map_err(|error| malformed(line, format!("invalid header record: {error}")))?;
        if record.kind != "header" || record.format != INDEX_FORMAT || record.version != 1 {
            return Err(malformed(line, "header record fields are inconsistent"));
        }
        let V1HeaderRecord {
            kind: _,
            format: _,
            version: _,
            scanned_at,
            filesystem,
            snapshots,
            live_roots,
            totals,
        } = record;
        let V1Totals {
            accounted_data_bytes,
            unexplained_data_bytes,
            data_used_bytes,
            metadata_used_bytes,
            system_used_bytes,
        } = totals;
        Index {
            scanned_at,
            filesystem,
            snapshots,
            live_roots,
            totals: Totals {
                accounted_data_bytes,
                unexplained_data_bytes,
                data_used_bytes,
                metadata_used_bytes,
                system_used_bytes,
                // v1 had no metadata attribution: treat all metadata as
                // unexplained so the v2 accounting invariant holds.
                accounted_metadata_bytes: 0,
                unexplained_metadata_bytes: metadata_used_bytes,
            },
            groups: Vec::new(),
            metadata_groups: Vec::new(),
            files: Vec::new(),
        }
    } else {
        let record: HeaderRecord = serde_json::from_value(value)
            .map_err(|error| malformed(line, format!("invalid header record: {error}")))?;
        if record.kind != "header"
            || record.format != INDEX_FORMAT
            || record.version != u64::from(INDEX_VERSION)
        {
            return Err(malformed(line, "header record fields are inconsistent"));
        }
        let HeaderRecord {
            kind: _,
            format: _,
            version: _,
            scanned_at,
            filesystem,
            snapshots,
            live_roots,
            totals,
        } = record;
        Index {
            scanned_at,
            filesystem,
            snapshots,
            live_roots,
            totals,
            groups: Vec::new(),
            metadata_groups: Vec::new(),
            files: Vec::new(),
        }
    };
    validate_metadata(&index).map_err(|message| malformed(line, message))?;
    Ok((index, version))
}

enum ParsedRecord {
    Group(Group),
    MetadataGroup(Group),
    File(FileDetail),
}

fn parse_group_record(
    value: Value,
    line: usize,
    known_owners: &BTreeSet<u64>,
    expected_kind: &str,
) -> Result<Group, IndexError> {
    let record: GroupRecord = serde_json::from_value(value)
        .map_err(|error| malformed(line, format!("invalid {expected_kind} record: {error}")))?;
    if record.kind != expected_kind {
        return Err(malformed(
            line,
            format!(
                "unknown record kind {:?} (expected {expected_kind:?})",
                record.kind
            ),
        ));
    }
    let GroupRecord {
        kind: _,
        owners,
        bytes,
    } = record;
    let group = Group { owners, bytes };
    validate_group(&group).map_err(|message| malformed(line, message))?;
    for &owner in &group.owners {
        if !known_owners.contains(&owner) {
            return Err(malformed(
                line,
                format!("{expected_kind} references unknown owner root id {owner}"),
            ));
        }
    }
    Ok(group)
}

fn parse_file_record(
    value: Value,
    line: usize,
    known_owners: &BTreeSet<u64>,
) -> Result<FileDetail, IndexError> {
    let record: FileRecord = serde_json::from_value(value)
        .map_err(|error| malformed(line, format!("invalid file record: {error}")))?;
    if record.kind != "file" {
        return Err(malformed(
            line,
            format!("unknown record kind {:?} (expected \"file\")", record.kind),
        ));
    }
    let FileRecord {
        kind: _,
        root_id,
        path,
        bytes,
        exclusive_bytes,
        shared_bytes,
    } = record;
    let file = FileDetail {
        root_id,
        path,
        bytes,
        exclusive_bytes,
        shared_bytes,
    };
    validate_file_detail(&file).map_err(|message| malformed(line, message))?;
    if !known_owners.contains(&file.root_id) {
        return Err(malformed(
            line,
            format!("file references unknown owner root id {}", file.root_id),
        ));
    }
    Ok(file)
}

fn parse_record(
    value: Value,
    line: usize,
    known_owners: &BTreeSet<u64>,
    version: u64,
) -> Result<ParsedRecord, IndexError> {
    let kind = {
        let object = value
            .as_object()
            .ok_or_else(|| malformed(line, "expected record JSON object"))?;
        required_str(object, "kind", line)?.to_string()
    };
    match (version, kind.as_str()) {
        (1, "group") | (2, "group") => Ok(ParsedRecord::Group(parse_group_record(
            value,
            line,
            known_owners,
            "group",
        )?)),
        (2, "metadata_group") => Ok(ParsedRecord::MetadataGroup(parse_group_record(
            value,
            line,
            known_owners,
            "metadata_group",
        )?)),
        (2, "file") => Ok(ParsedRecord::File(parse_file_record(
            value,
            line,
            known_owners,
        )?)),
        (1, "metadata_group") | (1, "file") => Err(malformed(
            line,
            format!(
                "record kind {kind:?} is not supported in index version 1 (requires version 2)"
            ),
        )),
        _ => Err(malformed(line, format!("unknown record kind {kind:?}"))),
    }
}

/// Read and validate an index from a compact JSONL reader.
///
/// Accepts both v1 and v2 indexes. A v1 index is converted in memory to the
/// v2 model with empty metadata groups and no file detail; all v1 metadata
/// bytes become `unexplained_metadata_bytes`.
pub fn read_index<R: BufRead>(mut reader: R) -> Result<Index, IndexError> {
    let mut buffer = Vec::new();
    let mut line_number = 0usize;
    let mut header: Option<Index> = None;
    let mut version = 0u64;
    let mut known_owners = BTreeSet::new();
    let mut groups = Vec::new();
    let mut metadata_groups = Vec::new();
    let mut files = Vec::new();
    let mut seen_owner_sets: BTreeSet<Vec<u64>> = BTreeSet::new();
    let mut seen_metadata_owner_sets: BTreeSet<Vec<u64>> = BTreeSet::new();
    let mut seen_files: BTreeSet<(u64, String)> = BTreeSet::new();

    loop {
        buffer.clear();
        let bytes_read = reader.read_until(b'\n', &mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        line_number += 1;

        let mut line = buffer.as_slice();
        if let Some(stripped) = line.strip_suffix(b"\n") {
            line = stripped;
        }
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        let text = std::str::from_utf8(line)
            .map_err(|_| malformed(line_number, "line is not valid UTF-8"))?;
        if text.trim().is_empty() {
            return Err(malformed(
                line_number,
                "empty line (expected a JSON record)",
            ));
        }
        let value: Value = serde_json::from_str(text)
            .map_err(|error| malformed(line_number, format!("invalid JSON: {error}")))?;

        if header.is_none() {
            let (index, parsed_version) = parse_header(value, line_number)?;
            known_owners = index.owner_root_ids();
            version = parsed_version;
            header = Some(index);
        } else {
            match parse_record(value, line_number, &known_owners, version)? {
                ParsedRecord::Group(group) => {
                    if !seen_owner_sets.insert(group.owners.clone()) {
                        return Err(malformed(
                            line_number,
                            format!("duplicate group for owners {:?}", group.owners),
                        ));
                    }
                    groups.push(group);
                }
                ParsedRecord::MetadataGroup(group) => {
                    if !seen_metadata_owner_sets.insert(group.owners.clone()) {
                        return Err(malformed(
                            line_number,
                            format!("duplicate metadata group for owners {:?}", group.owners),
                        ));
                    }
                    metadata_groups.push(group);
                }
                ParsedRecord::File(file) => {
                    if !seen_files.insert((file.root_id, file.path.clone())) {
                        return Err(malformed(
                            line_number,
                            format!(
                                "duplicate file record for root id {} path {:?}",
                                file.root_id, file.path
                            ),
                        ));
                    }
                    files.push(file);
                }
            }
        }
    }

    let mut index = header.ok_or_else(|| malformed(1, "empty input: missing header record"))?;
    index.groups = groups;
    index.metadata_groups = metadata_groups;
    index.files = files;
    validate_groups_and_totals(&index)
        .map_err(|message| malformed(1, format!("invalid index: {message}")))?;
    Ok(index)
}

/// Read and validate an index from a string of compact JSONL.
pub fn read_index_str(input: &str) -> Result<Index, IndexError> {
    read_index(input.as_bytes())
}

/// Read and validate an index from a file.
pub fn read_index_file(path: &Path) -> Result<Index, IndexError> {
    let file = File::open(path)?;
    read_index(BufReader::new(file))
}

/// Validate an in-memory index against the v2 invariants.
pub fn validate_index(index: &Index) -> Result<(), IndexError> {
    validate_metadata(index).map_err(IndexError::Invalid)?;
    validate_groups_and_totals(index).map_err(IndexError::Invalid)
}

fn validate_metadata(index: &Index) -> Result<(), String> {
    if index.scanned_at.trim().is_empty() {
        return Err("`scanned_at` must not be empty".to_string());
    }
    if index.filesystem.uuid.trim().is_empty() {
        return Err("`filesystem.uuid` must not be empty".to_string());
    }
    if index.filesystem.mountpoint.trim().is_empty() {
        return Err("`filesystem.mountpoint` must not be empty".to_string());
    }

    let mut snapshot_ids = BTreeSet::new();
    let mut snapshot_roots = BTreeSet::new();
    for (position, snapshot) in index.snapshots.iter().enumerate() {
        if snapshot.id.trim().is_empty() {
            return Err(format!("snapshot {position}: `id` must not be empty"));
        }
        if !snapshot_ids.insert(snapshot.id.as_str()) {
            return Err(format!(
                "snapshot {position}: duplicate snapshot id {:?}",
                snapshot.id
            ));
        }
        if !snapshot_roots.insert(snapshot.root_id) {
            return Err(format!(
                "snapshot {position}: duplicate snapshot root id {}",
                snapshot.root_id
            ));
        }
        if snapshot.path.trim().is_empty() {
            return Err(format!("snapshot {position}: `path` must not be empty"));
        }
        if snapshot.manager.trim().is_empty() {
            return Err(format!("snapshot {position}: `manager` must not be empty"));
        }
        if snapshot.display_name.trim().is_empty() {
            return Err(format!(
                "snapshot {position}: `display_name` must not be empty"
            ));
        }
        if snapshot
            .config
            .as_deref()
            .is_some_and(|config| config.trim().is_empty())
        {
            return Err(format!(
                "snapshot {position}: `config` must not be empty when present"
            ));
        }
        if snapshot
            .parent_uuid
            .as_deref()
            .is_some_and(|uuid| uuid.trim().is_empty())
        {
            return Err(format!(
                "snapshot {position}: `parent_uuid` must not be empty when present"
            ));
        }
    }

    let mut live_roots = BTreeSet::new();
    for (position, live_root) in index.live_roots.iter().enumerate() {
        if live_root.path.trim().is_empty() {
            return Err(format!("live root {position}: `path` must not be empty"));
        }
        if !live_roots.insert(live_root.root_id) {
            return Err(format!(
                "live root {position}: duplicate live root id {}",
                live_root.root_id
            ));
        }
    }

    if let Some(root_id) = snapshot_roots.intersection(&live_roots).next() {
        return Err(format!(
            "root id {root_id} appears as both a snapshot and a live root"
        ));
    }

    Ok(())
}

fn validate_group(group: &Group) -> Result<(), String> {
    if group.owners.is_empty() {
        return Err("group `owners` must not be empty".to_string());
    }
    for pair in group.owners.windows(2) {
        if pair[0] == pair[1] {
            return Err(format!(
                "group `owners` must not contain duplicate root id {}",
                pair[0]
            ));
        }
        if pair[0] > pair[1] {
            return Err(format!(
                "group `owners` must be sorted in strictly increasing order ({} before {})",
                pair[0], pair[1]
            ));
        }
    }
    Ok(())
}

fn validate_file_detail(file: &FileDetail) -> Result<(), String> {
    if file.path.is_empty() {
        return Err("file `path` must not be empty".to_string());
    }
    if !file.path.starts_with('/') {
        return Err(format!(
            "file `path` {:?} must be absolute and start with '/'",
            file.path
        ));
    }
    if file.path.contains('\0') {
        return Err("file `path` must not contain NUL".to_string());
    }
    let total = file
        .exclusive_bytes
        .checked_add(file.shared_bytes)
        .ok_or_else(|| "file `exclusive_bytes` + `shared_bytes` overflows u64".to_string())?;
    if total != file.bytes {
        return Err(format!(
            "file `bytes` is {}, but exclusive_bytes + shared_bytes is {total}",
            file.bytes
        ));
    }
    Ok(())
}

fn validate_groups_and_totals(index: &Index) -> Result<(), String> {
    let known_owners = index.owner_root_ids();
    let mut seen_owner_sets: BTreeSet<&[u64]> = BTreeSet::new();
    let mut accounted = 0u64;

    for (position, group) in index.groups.iter().enumerate() {
        validate_group(group).map_err(|message| format!("group {position}: {message}"))?;
        for &owner in &group.owners {
            if !known_owners.contains(&owner) {
                return Err(format!(
                    "group {position}: references unknown owner root id {owner}"
                ));
            }
        }
        if !seen_owner_sets.insert(group.owners.as_slice()) {
            return Err(format!(
                "group {position}: duplicate group for owners {:?}",
                group.owners
            ));
        }
        accounted = accounted
            .checked_add(group.bytes)
            .ok_or_else(|| format!("group {position}: accounted byte total overflows u64"))?;
    }

    let mut seen_metadata_owner_sets: BTreeSet<&[u64]> = BTreeSet::new();
    let mut accounted_metadata = 0u64;
    for (position, group) in index.metadata_groups.iter().enumerate() {
        validate_group(group).map_err(|message| format!("metadata group {position}: {message}"))?;
        for &owner in &group.owners {
            if !known_owners.contains(&owner) {
                return Err(format!(
                    "metadata group {position}: references unknown owner root id {owner}"
                ));
            }
        }
        if !seen_metadata_owner_sets.insert(group.owners.as_slice()) {
            return Err(format!(
                "metadata group {position}: duplicate metadata group for owners {:?}",
                group.owners
            ));
        }
        accounted_metadata = accounted_metadata.checked_add(group.bytes).ok_or_else(|| {
            format!("metadata group {position}: accounted byte total overflows u64")
        })?;
    }

    let mut seen_files: BTreeSet<(u64, &str)> = BTreeSet::new();
    for (position, file) in index.files.iter().enumerate() {
        validate_file_detail(file).map_err(|message| format!("file {position}: {message}"))?;
        if !known_owners.contains(&file.root_id) {
            return Err(format!(
                "file {position}: references unknown owner root id {}",
                file.root_id
            ));
        }
        if !seen_files.insert((file.root_id, file.path.as_str())) {
            return Err(format!(
                "file {position}: duplicate file for root id {} path {:?}",
                file.root_id, file.path
            ));
        }
    }

    if index.totals.accounted_data_bytes != accounted {
        return Err(format!(
            "`totals.accounted_data_bytes` is {}, but groups sum to {accounted}",
            index.totals.accounted_data_bytes
        ));
    }
    if index.totals.accounted_metadata_bytes != accounted_metadata {
        return Err(format!(
            "`totals.accounted_metadata_bytes` is {}, but metadata groups sum to {accounted_metadata}",
            index.totals.accounted_metadata_bytes
        ));
    }
    if !index.filesystem.stale {
        let expected_used = index
            .totals
            .accounted_data_bytes
            .checked_add(index.totals.unexplained_data_bytes)
            .ok_or_else(|| "`totals` byte sum overflows u64".to_string())?;
        if expected_used != index.totals.data_used_bytes {
            return Err(format!(
                "`totals.data_used_bytes` is {}, but accounted + unexplained is {expected_used}",
                index.totals.data_used_bytes
            ));
        }
        let expected_metadata_used = index
            .totals
            .accounted_metadata_bytes
            .checked_add(index.totals.unexplained_metadata_bytes)
            .ok_or_else(|| "`totals` metadata byte sum overflows u64".to_string())?;
        if expected_metadata_used != index.totals.metadata_used_bytes {
            return Err(format!(
                "`totals.metadata_used_bytes` is {}, but accounted + unexplained is {expected_metadata_used}",
                index.totals.metadata_used_bytes
            ));
        }
    }

    Ok(())
}

fn encode_error(error: serde_json::Error) -> IndexError {
    IndexError::Invalid(format!("failed to encode index: {error}"))
}

fn write_json_record<W: Write, T: Serialize>(
    writer: &mut W,
    record: &T,
    pretty: bool,
) -> Result<(), IndexError> {
    let mut text = if pretty {
        serde_json::to_string_pretty(record)
    } else {
        serde_json::to_string(record)
    }
    .map_err(encode_error)?;
    text.push('\n');
    writer.write_all(text.as_bytes())?;
    Ok(())
}

fn header_record(index: &Index) -> HeaderRecordRef<'_> {
    HeaderRecordRef {
        kind: "header",
        format: INDEX_FORMAT,
        version: INDEX_VERSION,
        scanned_at: &index.scanned_at,
        filesystem: &index.filesystem,
        snapshots: &index.snapshots,
        live_roots: &index.live_roots,
        totals: &index.totals,
    }
}

fn write_records<W: Write>(index: &Index, writer: &mut W, pretty: bool) -> Result<(), IndexError> {
    write_json_record(writer, &header_record(index), pretty)?;
    for group in &index.groups {
        let record = GroupRecordRef {
            kind: "group",
            owners: &group.owners,
            bytes: group.bytes,
        };
        write_json_record(writer, &record, pretty)?;
    }
    for group in &index.metadata_groups {
        let record = GroupRecordRef {
            kind: "metadata_group",
            owners: &group.owners,
            bytes: group.bytes,
        };
        write_json_record(writer, &record, pretty)?;
    }
    for file in &index.files {
        let record = FileRecordRef {
            kind: "file",
            root_id: file.root_id,
            path: file.path.as_str(),
            bytes: file.bytes,
            exclusive_bytes: file.exclusive_bytes,
            shared_bytes: file.shared_bytes,
        };
        write_json_record(writer, &record, pretty)?;
    }
    Ok(())
}

fn write_compact_unchecked<W: Write>(index: &Index, writer: &mut W) -> Result<(), IndexError> {
    write_records(index, writer, false)
}

/// Write an index as compact JSONL (one JSON record per line) to `writer`.
///
/// Always emits the v2 schema.
pub fn write_index_compact<W: Write>(index: &Index, writer: W) -> Result<(), IndexError> {
    validate_index(index)?;
    let mut writer = writer;
    write_compact_unchecked(index, &mut writer)
}

/// Write an index as pretty-printed JSON records to `writer`.
///
/// Each record is formatted with indentation and terminated by a newline, so
/// the output is human-readable and remains a valid stream of JSON values for
/// `jq` and similar tools. This is not the compact on-disk JSONL format;
/// [`read_index`] expects the compact format. Always emits the v2 schema.
pub fn write_index_pretty<W: Write>(index: &Index, writer: W) -> Result<(), IndexError> {
    validate_index(index)?;
    let mut writer = writer;
    write_records(index, &mut writer, true)
}

/// Serialize an index to a compact JSONL string.
pub fn to_jsonl_compact(index: &Index) -> Result<String, IndexError> {
    let mut output = Vec::new();
    write_index_compact(index, &mut output)?;
    String::from_utf8(output)
        .map_err(|error| IndexError::Invalid(format!("encoded index is not UTF-8: {error}")))
}

/// Serialize an index to a pretty-printed JSON stream string.
pub fn to_jsonl_pretty(index: &Index) -> Result<String, IndexError> {
    let mut output = Vec::new();
    write_index_pretty(index, &mut output)?;
    String::from_utf8(output)
        .map_err(|error| IndexError::Invalid(format!("encoded index is not UTF-8: {error}")))
}

/// Write a compact index atomically to `path`.
///
/// The index is written to a temporary file in the same directory and renamed
/// over `path` only after a successful write/flush/sync. On failure, the
/// temporary file is removed and an existing destination is left untouched.
pub fn write_index_file_atomic(path: &Path, index: &Index) -> Result<(), IndexError> {
    validate_index(index)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        IndexError::Invalid(format!("output path {} has no file name", path.display()))
    })?;
    let file_name = file_name.to_string_lossy();

    let mut attempt = 0u32;
    let (temp_path, mut temp_file) = loop {
        let candidate = parent.join(format!(".{file_name}.tmp-{}-{attempt}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 1000 => {
                attempt += 1;
            }
            Err(error) => return Err(IndexError::Io(error)),
        }
    };

    let write_result = (|| -> Result<(), IndexError> {
        write_compact_unchecked(index, &mut temp_file)?;
        temp_file.flush()?;
        temp_file.sync_all()?;
        Ok(())
    })();
    drop(temp_file);

    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(IndexError::Io(error));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileDetail, Group};

    const V1_FIXTURE: &str = include_str!("../tests/fixtures/index-v1.jsonl");
    const V2_FIXTURE: &str = include_str!("../tests/fixtures/index-v2.jsonl");

    fn fixture_index() -> Index {
        read_index_str(V2_FIXTURE).unwrap()
    }

    fn v1_fixture_index() -> Index {
        read_index_str(V1_FIXTURE).unwrap()
    }

    fn header_value(fixture: &str) -> Value {
        serde_json::from_str(fixture.lines().next().unwrap()).unwrap()
    }

    fn fixture_with_header(fixture: &str, header: &Value) -> String {
        let mut output = serde_json::to_string(header).unwrap();
        output.push('\n');
        for line in fixture.lines().skip(1) {
            output.push_str(line);
            output.push('\n');
        }
        output
    }

    fn mutated_fixture_for(fixture: &str, mutate: impl FnOnce(&mut Map<String, Value>)) -> String {
        let mut value = header_value(fixture);
        mutate(value.as_object_mut().unwrap());
        fixture_with_header(fixture, &value)
    }

    fn mutated_fixture(mutate: impl FnOnce(&mut Map<String, Value>)) -> String {
        mutated_fixture_for(V2_FIXTURE, mutate)
    }

    fn mutated_v1_fixture(mutate: impl FnOnce(&mut Map<String, Value>)) -> String {
        mutated_fixture_for(V1_FIXTURE, mutate)
    }

    fn fixture_with_record(record: &str) -> String {
        let header = header_value(V2_FIXTURE);
        format!("{}\n{record}\n", serde_json::to_string(&header).unwrap())
    }

    fn assert_malformed(input: &str, expected_line: usize, needle: &str) {
        let error = read_index_str(input).unwrap_err();
        match &error {
            IndexError::Malformed { line, message } => {
                assert_eq!(*line, expected_line, "error was: {error}");
                assert!(
                    message.contains(needle),
                    "message {message:?} does not contain {needle:?}"
                );
            }
            other => panic!("expected malformed error, got {other:?}"),
        }
    }

    #[test]
    fn golden_v2_fixture_reads_with_expected_fields_and_round_trips_exactly() {
        let index = fixture_index();

        assert_eq!(index.scanned_at, "2026-12-29T12:00:00Z");
        assert_eq!(
            index.filesystem,
            Filesystem {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mountpoint: "/".to_string(),
                generation_start: 42,
                generation_end: 42,
                stale: false,
            }
        );
        assert_eq!(index.snapshots.len(), 2);
        assert_eq!(index.snapshots[0].id, "snapper:root:1");
        assert_eq!(index.snapshots[0].root_id, 257);
        assert_eq!(index.snapshots[0].parent_root_id, Some(259));
        assert_eq!(index.snapshots[0].source_root_id, Some(256));
        assert_eq!(
            index.snapshots[0].parent_uuid.as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        assert_eq!(index.snapshots[0].path, "/.snapshots/1/snapshot");
        assert_eq!(index.snapshots[0].manager, "snapper");
        assert_eq!(index.snapshots[0].config.as_deref(), Some("root"));
        assert_eq!(index.snapshots[0].display_name, "1");
        assert_eq!(
            index.snapshots[0].timestamp.as_deref(),
            Some("2026-12-29T11:00:00Z")
        );
        assert_eq!(index.snapshots[1].root_id, 258);
        assert_eq!(
            index.live_roots,
            vec![LiveRoot {
                root_id: 256,
                path: "/".to_string(),
            }]
        );
        assert_eq!(
            index.totals,
            Totals {
                accounted_data_bytes: 12288,
                unexplained_data_bytes: 4096,
                data_used_bytes: 16384,
                metadata_used_bytes: 8192,
                system_used_bytes: 64,
                accounted_metadata_bytes: 6144,
                unexplained_metadata_bytes: 2048,
            }
        );
        assert_eq!(
            index.groups,
            vec![
                Group {
                    owners: vec![256],
                    bytes: 2048,
                },
                Group {
                    owners: vec![256, 257],
                    bytes: 4096,
                },
                Group {
                    owners: vec![257],
                    bytes: 2048,
                },
                Group {
                    owners: vec![257, 258],
                    bytes: 4096,
                },
            ]
        );
        assert_eq!(
            index.metadata_groups,
            vec![
                Group {
                    owners: vec![256, 257],
                    bytes: 1024,
                },
                Group {
                    owners: vec![257],
                    bytes: 1024,
                },
                Group {
                    owners: vec![257, 258],
                    bytes: 2048,
                },
                Group {
                    owners: vec![258],
                    bytes: 2048,
                },
            ]
        );
        assert_eq!(
            index.files,
            vec![
                FileDetail {
                    root_id: 256,
                    path: "/dir/other.bin".to_string(),
                    bytes: 2048,
                    exclusive_bytes: 2048,
                    shared_bytes: 0,
                },
                FileDetail {
                    root_id: 256,
                    path: "/file.bin".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 4096,
                    shared_bytes: 4096,
                },
                FileDetail {
                    root_id: 257,
                    path: "/file.bin".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 0,
                    shared_bytes: 8192,
                },
                FileDetail {
                    root_id: 258,
                    path: "/snap-only.txt".to_string(),
                    bytes: 1024,
                    exclusive_bytes: 1024,
                    shared_bytes: 0,
                },
            ]
        );
        assert!(index.has_detail());

        assert!(validate_index(&index).is_ok());
        assert_eq!(to_jsonl_compact(&index).unwrap(), V2_FIXTURE);
    }

    #[test]
    fn golden_v1_fixture_reads_converts_and_writes_as_v2() {
        let index = v1_fixture_index();

        assert_eq!(
            index.totals,
            Totals {
                accounted_data_bytes: 12288,
                unexplained_data_bytes: 4096,
                data_used_bytes: 16384,
                metadata_used_bytes: 2048,
                system_used_bytes: 64,
                accounted_metadata_bytes: 0,
                unexplained_metadata_bytes: 2048,
            }
        );
        assert_eq!(
            index.groups,
            vec![
                Group {
                    owners: vec![256, 257],
                    bytes: 4096,
                },
                Group {
                    owners: vec![256],
                    bytes: 2048,
                },
                Group {
                    owners: vec![257, 258],
                    bytes: 4096,
                },
                Group {
                    owners: vec![257],
                    bytes: 2048,
                },
            ]
        );
        assert!(index.metadata_groups.is_empty());
        assert!(index.files.is_empty());
        assert!(!index.has_detail());
        assert!(validate_index(&index).is_ok());

        let compact = to_jsonl_compact(&index).unwrap();
        assert_ne!(compact, V1_FIXTURE);
        let header: Value = serde_json::from_str(compact.lines().next().unwrap()).unwrap();
        assert_eq!(header["version"], 2);
        assert_eq!(header["totals"]["accounted_metadata_bytes"], 0);
        assert_eq!(header["totals"]["unexplained_metadata_bytes"], 2048);
        assert!(
            compact
                .lines()
                .skip(1)
                .all(|line| line.contains("\"kind\":\"group\""))
        );
        assert_eq!(compact.lines().count(), 1 + index.groups.len());
        assert_eq!(read_index_str(&compact).unwrap(), index);
    }

    #[test]
    fn v1_rejects_v2_record_kinds() {
        let header = V1_FIXTURE.lines().next().unwrap();
        for record in [
            "{\"kind\":\"metadata_group\",\"owners\":[257],\"bytes\":1}",
            "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/file.bin\",\"bytes\":4096,\"exclusive_bytes\":4096,\"shared_bytes\":0}",
        ] {
            let input = format!("{header}\n{record}\n");
            assert_malformed(&input, 2, "not supported in index version 1");
        }
    }

    #[test]
    fn v1_header_stays_strict_about_unknown_totals_fields() {
        let input = mutated_v1_fixture(|header| {
            header["totals"]["accounted_metadata_bytes"] = Value::from(0);
        });
        assert_malformed(&input, 1, "unknown field `accounted_metadata_bytes`");
    }

    #[test]
    fn fixture_selection_math_respects_live_roots() {
        let index = fixture_index();
        assert_eq!(index.freed_bytes([257]), 2048);
        assert_eq!(index.freed_bytes([258]), 0);
        assert_eq!(index.freed_bytes([257, 258]), 6144);
        assert_eq!(index.freed_bytes([256]), 0);
        assert_eq!(index.freed_bytes([256, 257, 258]), 6144);

        assert_eq!(index.freed_metadata_bytes([257]), 1024);
        assert_eq!(index.freed_metadata_bytes([258]), 2048);
        assert_eq!(index.freed_metadata_bytes([257, 258]), 5120);
        assert_eq!(index.freed_metadata_bytes([256]), 0);
        assert_eq!(index.freed_metadata_bytes([256, 257, 258]), 5120);
        assert_eq!(index.freed_metadata_bytes([999, 257]), 1024);
    }

    #[test]
    fn compact_and_pretty_writers_match_string_helpers() {
        let index = fixture_index();

        let mut compact = Vec::new();
        write_index_compact(&index, &mut compact).unwrap();
        assert_eq!(compact, V2_FIXTURE.as_bytes());
        assert_eq!(to_jsonl_compact(&index).unwrap().as_bytes(), compact);

        let mut pretty = Vec::new();
        write_index_pretty(&index, &mut pretty).unwrap();
        let pretty_string = String::from_utf8(pretty).unwrap();
        assert_eq!(to_jsonl_pretty(&index).unwrap(), pretty_string);
        assert!(pretty_string.contains("\n  \"kind\": \"header\""));
        assert!(pretty_string.contains("\"kind\": \"metadata_group\""));
        assert!(pretty_string.contains("\"kind\": \"file\""));
        assert!(pretty_string.ends_with("}\n"));

        let values: Vec<Value> = serde_json::Deserializer::from_str(&pretty_string)
            .into_iter::<Value>()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            values.len(),
            1 + index.groups.len() + index.metadata_groups.len() + index.files.len()
        );
        assert_eq!(values[0]["kind"], "header");
        let group_count = index.groups.len();
        let metadata_count = index.metadata_groups.len();
        assert!(
            values[1..1 + group_count]
                .iter()
                .all(|value| value["kind"] == "group")
        );
        assert!(
            values[1 + group_count..1 + group_count + metadata_count]
                .iter()
                .all(|value| value["kind"] == "metadata_group")
        );
        assert!(
            values[1 + group_count + metadata_count..]
                .iter()
                .all(|value| value["kind"] == "file")
        );
    }

    #[test]
    fn round_trip_preserves_optional_fields_and_omits_missing_ones() {
        let mut index = fixture_index();
        index.snapshots[0].parent_root_id = Some(260);
        index.snapshots[0].description = Some("before upgrade".to_string());
        index.snapshots[1].timestamp = None;
        index.snapshots[1].parent_root_id = None;
        index.snapshots[1].source_root_id = None;
        index.snapshots[1].config = None;
        index.totals.unexplained_data_bytes = 99;
        index.totals.data_used_bytes = index.totals.accounted_data_bytes + 99;
        index.totals.unexplained_metadata_bytes = 77;
        index.totals.metadata_used_bytes = index.totals.accounted_metadata_bytes + 77;

        let compact = to_jsonl_compact(&index).unwrap();
        assert!(!compact.lines().nth(1).unwrap().is_empty());
        let header: Value = serde_json::from_str(compact.lines().next().unwrap()).unwrap();
        assert!(header["snapshots"][1].get("timestamp").is_none());
        assert!(header["snapshots"][1].get("parent_root_id").is_none());
        assert!(header["snapshots"][1].get("config").is_none());
        assert!(header["snapshots"][1].get("source_root_id").is_none());
        assert!(header["snapshots"][1].get("parent_uuid").is_none());
        assert!(header["snapshots"][1].get("description").is_none());
        assert_eq!(header["snapshots"][0]["parent_root_id"], 260);
        assert_eq!(header["totals"]["accounted_metadata_bytes"], 6144);
        assert_eq!(header["totals"]["unexplained_metadata_bytes"], 77);

        let parsed = read_index_str(&compact).unwrap();
        assert_eq!(parsed, index);
    }

    #[test]
    fn reader_accepts_crlf_line_endings() {
        let crlf_v2 = V2_FIXTURE.replace('\n', "\r\n");
        assert_eq!(read_index_str(&crlf_v2).unwrap(), fixture_index());
        let crlf_v1 = V1_FIXTURE.replace('\n', "\r\n");
        assert_eq!(read_index_str(&crlf_v1).unwrap(), v1_fixture_index());
    }

    #[test]
    fn rejects_empty_and_non_object_input() {
        assert_malformed("", 1, "missing header record");
        assert_malformed("\n", 1, "empty line");
        assert_malformed("   \n", 1, "empty line");
        assert_malformed("[]", 1, "expected header JSON object");
        assert_malformed("null", 1, "expected header JSON object");
    }

    #[test]
    fn rejects_invalid_utf8() {
        let bytes = [b'{', 0xff, b'}', b'\n'];
        let error = read_index(&bytes[..]).unwrap_err();
        match error {
            IndexError::Malformed { line, message } => {
                assert_eq!(line, 1);
                assert!(message.contains("valid UTF-8"));
            }
            other => panic!("expected malformed error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_truncated_or_corrupt_lines() {
        let header = V2_FIXTURE.lines().next().unwrap();
        assert_malformed("{\"kind\":\"header\"", 1, "invalid JSON");
        assert_malformed(
            &format!("{header}\n{{\"kind\":\"group\",\"owners\":[257]"),
            2,
            "invalid JSON",
        );
        let appended_line = V2_FIXTURE.lines().count() + 1;
        assert_malformed(
            &format!("{V2_FIXTURE}not json\n"),
            appended_line,
            "invalid JSON",
        );
        let first_group = V2_FIXTURE.lines().nth(1).unwrap();
        assert_malformed(&format!("{header}\n\n{first_group}\n"), 2, "empty line");
    }

    #[test]
    fn rejects_missing_or_wrong_header_fields() {
        let missing_scanned_at = mutated_fixture(|header| {
            header.remove("scanned_at");
        });
        assert_malformed(&missing_scanned_at, 1, "missing field `scanned_at`");

        let missing_format = mutated_fixture(|header| {
            header.remove("format");
        });
        assert_malformed(&missing_format, 1, "missing required field `format`");

        let missing_kind = mutated_fixture(|header| {
            header.remove("kind");
        });
        assert_malformed(&missing_kind, 1, "missing required field `kind`");

        let wrong_kind = mutated_fixture(|header| {
            header.insert("kind".to_string(), Value::String("group".to_string()));
        });
        assert_malformed(&wrong_kind, 1, "expected a header record");

        let wrong_format = mutated_fixture(|header| {
            header.insert("format".to_string(), Value::String("other".to_string()));
        });
        assert_malformed(&wrong_format, 1, "unsupported index format");

        let missing_version = mutated_fixture(|header| {
            header.remove("version");
        });
        assert_malformed(&missing_version, 1, "missing required field `version`");

        let string_version = mutated_fixture(|header| {
            header.insert("version".to_string(), Value::String("2".to_string()));
        });
        assert_malformed(&string_version, 1, "non-negative integer");

        let unknown_field = mutated_fixture(|header| {
            header.insert("future".to_string(), Value::Bool(true));
        });
        assert_malformed(&unknown_field, 1, "unknown field `future`");

        let missing_mountpoint = mutated_fixture(|header| {
            header["filesystem"]
                .as_object_mut()
                .unwrap()
                .remove("mountpoint");
        });
        assert_malformed(&missing_mountpoint, 1, "missing field `mountpoint`");

        let missing_snapshot_root = mutated_fixture(|header| {
            header["snapshots"][0]
                .as_object_mut()
                .unwrap()
                .remove("root_id");
        });
        assert_malformed(&missing_snapshot_root, 1, "missing field `root_id`");

        let empty_scanned_at = mutated_fixture(|header| {
            header.insert("scanned_at".to_string(), Value::String(String::new()));
        });
        assert_malformed(&empty_scanned_at, 1, "`scanned_at` must not be empty");

        let missing_accounted_metadata = mutated_fixture(|header| {
            header["totals"]
                .as_object_mut()
                .unwrap()
                .remove("accounted_metadata_bytes");
        });
        assert_malformed(
            &missing_accounted_metadata,
            1,
            "missing field `accounted_metadata_bytes`",
        );

        let missing_unexplained_metadata = mutated_fixture(|header| {
            header["totals"]
                .as_object_mut()
                .unwrap()
                .remove("unexplained_metadata_bytes");
        });
        assert_malformed(
            &missing_unexplained_metadata,
            1,
            "missing field `unexplained_metadata_bytes`",
        );
    }

    #[test]
    fn rejects_unknown_newer_version_clearly() {
        for version in [0u64, 3, 99] {
            let input = mutated_fixture(|header| {
                header.insert("version".to_string(), Value::from(version));
            });
            let error = read_index_str(&input).unwrap_err();
            match error {
                IndexError::UnsupportedVersion { version: found } => {
                    assert_eq!(found, version);
                    let text = IndexError::UnsupportedVersion { version }.to_string();
                    assert!(text.contains(&format!("unsupported index version {version}")));
                    assert!(text.contains("supports versions 1 and 2"));
                }
                other => panic!("expected unsupported version, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_invalid_header_relationships_and_totals() {
        let duplicate_root = mutated_fixture(|header| {
            header["snapshots"][1]["root_id"] = Value::from(257);
        });
        assert_malformed(&duplicate_root, 1, "duplicate snapshot root id 257");

        let duplicate_id = mutated_fixture(|header| {
            header["snapshots"][1]["id"] = Value::from("snapper:root:1");
        });
        assert_malformed(&duplicate_id, 1, "duplicate snapshot id");

        let overlapping = mutated_fixture(|header| {
            header["live_roots"][0]["root_id"] = Value::from(257);
        });
        assert_malformed(
            &overlapping,
            1,
            "appears as both a snapshot and a live root",
        );

        let duplicate_live = mutated_fixture(|header| {
            let live = header["live_roots"][0].clone();
            header["live_roots"].as_array_mut().unwrap().push(live);
        });
        assert_malformed(&duplicate_live, 1, "duplicate live root id");

        let mismatched_totals = mutated_fixture(|header| {
            header["totals"]["accounted_data_bytes"] = Value::from(1);
        });
        assert_malformed(&mismatched_totals, 1, "accounted_data_bytes");

        let mismatched_data_used = mutated_fixture(|header| {
            header["totals"]["data_used_bytes"] = Value::from(999_999);
        });
        assert_malformed(&mismatched_data_used, 1, "data_used_bytes");

        let mismatched_metadata_totals = mutated_fixture(|header| {
            header["totals"]["accounted_metadata_bytes"] = Value::from(1);
        });
        assert_malformed(&mismatched_metadata_totals, 1, "accounted_metadata_bytes");

        let mismatched_metadata_used = mutated_fixture(|header| {
            header["totals"]["metadata_used_bytes"] = Value::from(999_999);
        });
        assert_malformed(&mismatched_metadata_used, 1, "metadata_used_bytes");

        let stale_inconsistent = mutated_fixture(|header| {
            header["filesystem"]["stale"] = Value::Bool(true);
            header["totals"]["data_used_bytes"] = Value::from(1);
            header["totals"]["metadata_used_bytes"] = Value::from(1);
        });
        let parsed = read_index_str(&stale_inconsistent).unwrap();
        assert!(parsed.filesystem.stale);

        let empty_config = mutated_fixture(|header| {
            header["snapshots"][0]["config"] = Value::String(String::new());
        });
        assert_malformed(&empty_config, 1, "config");
    }

    fn fixture_with_group(group: &str) -> String {
        fixture_with_record(group)
    }

    #[test]
    fn rejects_invalid_group_records() {
        assert_malformed(
            &fixture_with_group("{\"kind\":\"extent\",\"owners\":[257],\"bytes\":1}"),
            2,
            "unknown record kind",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[257]}"),
            2,
            "missing field `bytes`",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"bytes\":1}"),
            2,
            "missing field `owners`",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[257],\"bytes\":1,\"extra\":2}"),
            2,
            "unknown field `extra`",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[],\"bytes\":1}"),
            2,
            "must not be empty",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[258,257],\"bytes\":1}"),
            2,
            "must be sorted",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[257,257],\"bytes\":1}"),
            2,
            "must not contain duplicate",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"group\",\"owners\":[999],\"bytes\":1}"),
            2,
            "unknown owner root id 999",
        );
        let duplicate_line = V2_FIXTURE.lines().count() + 1;
        assert_malformed(
            &format!("{V2_FIXTURE}{{\"kind\":\"group\",\"owners\":[257],\"bytes\":1}}\n"),
            duplicate_line,
            "duplicate group",
        );
        let mismatched_totals =
            fixture_with_group("{\"kind\":\"group\",\"owners\":[257],\"bytes\":1}");
        assert_malformed(&mismatched_totals, 1, "accounted_data_bytes");
    }

    #[test]
    fn rejects_invalid_metadata_group_records() {
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"owners\":[257]}"),
            2,
            "missing field `bytes`",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"bytes\":1}"),
            2,
            "missing field `owners`",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"metadata_group\",\"owners\":[257],\"bytes\":1,\"extra\":2}",
            ),
            2,
            "unknown field `extra`",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"owners\":[],\"bytes\":1}"),
            2,
            "must not be empty",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"owners\":[258,257],\"bytes\":1}"),
            2,
            "must be sorted",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"owners\":[257,257],\"bytes\":1}"),
            2,
            "must not contain duplicate",
        );
        assert_malformed(
            &fixture_with_group("{\"kind\":\"metadata_group\",\"owners\":[999],\"bytes\":1}"),
            2,
            "unknown owner root id 999",
        );
        let duplicate_line = V2_FIXTURE.lines().count() + 1;
        assert_malformed(
            &format!("{V2_FIXTURE}{{\"kind\":\"metadata_group\",\"owners\":[257],\"bytes\":1}}\n"),
            duplicate_line,
            "duplicate metadata group",
        );
        let mut header = header_value(V2_FIXTURE);
        header["totals"]["accounted_data_bytes"] = Value::from(0);
        let mismatched_totals = format!(
            "{}\n{{\"kind\":\"metadata_group\",\"owners\":[257],\"bytes\":1}}\n",
            serde_json::to_string(&header).unwrap()
        );
        assert_malformed(&mismatched_totals, 1, "accounted_metadata_bytes");
    }

    #[test]
    fn metadata_group_validation_rejects_bad_in_memory_indexes() {
        let mut index = fixture_index();
        index.metadata_groups[0].owners = vec![257, 256];
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("must be sorted")
        );

        let mut index = fixture_index();
        index.metadata_groups[0].owners = vec![];
        assert!(matches!(
            validate_index(&index),
            Err(IndexError::Invalid(message)) if message.contains("must not be empty")
        ));

        let mut index = fixture_index();
        index.metadata_groups[0].owners = vec![999];
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("unknown owner root id 999")
        );

        let mut index = fixture_index();
        let duplicate = index.metadata_groups[0].clone();
        index.metadata_groups.push(duplicate);
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("duplicate metadata group")
        );

        let mut index = fixture_index();
        index.metadata_groups[0].bytes += 1;
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("accounted_metadata_bytes")
        );
    }

    #[test]
    fn rejects_invalid_file_records() {
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":999,\"path\":\"/a\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0}",
            ),
            2,
            "unknown owner root id 999",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"relative\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0}",
            ),
            2,
            "must be absolute",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0}",
            ),
            2,
            "must not be empty",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/a\\u0000b\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0}",
            ),
            2,
            "NUL",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/a\",\"bytes\":2,\"exclusive_bytes\":1,\"shared_bytes\":0}",
            ),
            2,
            "exclusive_bytes + shared_bytes",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/a\",\"bytes\":0,\"exclusive_bytes\":18446744073709551615,\"shared_bytes\":1}",
            ),
            2,
            "overflows u64",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/a\",\"bytes\":1,\"exclusive_bytes\":1}",
            ),
            2,
            "missing field `shared_bytes`",
        );
        assert_malformed(
            &fixture_with_group(
                "{\"kind\":\"file\",\"root_id\":256,\"path\":\"/a\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0,\"extra\":1}",
            ),
            2,
            "unknown field `extra`",
        );
        let duplicate_line = V2_FIXTURE.lines().count() + 1;
        assert_malformed(
            &format!(
                "{V2_FIXTURE}{{\"kind\":\"file\",\"root_id\":256,\"path\":\"/file.bin\",\"bytes\":1,\"exclusive_bytes\":1,\"shared_bytes\":0}}\n"
            ),
            duplicate_line,
            "duplicate file record",
        );
    }

    #[test]
    fn file_validation_rejects_bad_in_memory_indexes() {
        let mut index = fixture_index();
        index.files[0].root_id = 999;
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("unknown owner root id 999")
        );

        let mut index = fixture_index();
        index.files[0].path = "relative".to_string();
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("must be absolute")
        );

        let mut index = fixture_index();
        index.files[0].path = "/bad\0path".to_string();
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("NUL")
        );

        let mut index = fixture_index();
        index.files[0].bytes += 1;
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("exclusive_bytes + shared_bytes")
        );

        let mut index = fixture_index();
        let duplicate = index.files[0].clone();
        index.files.push(duplicate);
        assert!(
            validate_index(&index)
                .unwrap_err()
                .to_string()
                .contains("duplicate file")
        );
    }

    #[test]
    fn write_validation_rejects_invalid_index_and_writes_nothing() {
        let mut index = fixture_index();
        index.totals.accounted_data_bytes += 1;

        let mut output = Vec::new();
        let error = write_index_compact(&index, &mut output).unwrap_err();
        assert!(matches!(error, IndexError::Invalid(_)));
        assert!(output.is_empty());

        let error = write_index_pretty(&index, &mut output).unwrap_err();
        assert!(matches!(error, IndexError::Invalid(_)));
        assert!(output.is_empty());

        let error = to_jsonl_compact(&index).unwrap_err();
        assert!(matches!(error, IndexError::Invalid(_)));
    }

    #[test]
    fn atomic_write_writes_replaces_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.jsonl");
        let index = fixture_index();

        write_index_file_atomic(&path, &index).unwrap();
        assert_eq!(read_index_file(&path).unwrap(), index);
        assert_eq!(fs::read_to_string(&path).unwrap(), V2_FIXTURE);
        let header: Value =
            serde_json::from_str(fs::read_to_string(&path).unwrap().lines().next().unwrap())
                .unwrap();
        assert_eq!(header["version"], 2);

        let mut updated = index.clone();
        updated.totals.unexplained_data_bytes = 12345;
        updated.totals.data_used_bytes = updated.totals.accounted_data_bytes + 12345;
        write_index_file_atomic(&path, &updated).unwrap();
        assert_eq!(read_index_file(&path).unwrap(), updated);

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("index.jsonl")]);
    }

    #[test]
    fn atomic_write_leaves_destination_alone_on_validation_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.jsonl");
        let mut invalid = fixture_index();
        invalid.totals.accounted_data_bytes += 1;

        let error = write_index_file_atomic(&path, &invalid).unwrap_err();
        assert!(matches!(error, IndexError::Invalid(_)));
        assert!(!path.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn atomic_write_cleans_up_temp_file_when_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();

        let error = write_index_file_atomic(&target, &fixture_index()).unwrap_err();
        assert!(matches!(error, IndexError::Io(_)));

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("target")]);
    }

    #[test]
    fn atomic_write_reports_missing_parent_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("index.jsonl");
        let error = write_index_file_atomic(&path, &fixture_index()).unwrap_err();
        assert!(matches!(error, IndexError::Io(_)));

        let missing = dir.path().join("does-not-exist.jsonl");
        let error = read_index_file(&missing).unwrap_err();
        assert!(matches!(error, IndexError::Io(_)));
    }
}
