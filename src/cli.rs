//! Command-line parsing, output policy, and the scan/index boundary.
//!
//! The CLI owns argument handling, deciding where index output goes, and
//! enforcing `--dry-run`. The actual Btrfs scan and index serialization live
//! behind the [`Scanner`], [`IndexDocument`], and [`IndexFileWriter`] traits so
//! later milestones can plug in the real scanner and index writer without
//! changing argument parsing or output-policy behaviour.

use std::ffi::CString;
use std::fmt;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{Args, Parser, Subcommand};

use crate::index::{self, IndexError};
use crate::model::Index;
use crate::scan::scan_mountpoint;
use crate::snapshot::DEFAULT_TIMESHIFT_CONFIG_PATH;

/// Default Btrfs mountpoint to scan.
pub const DEFAULT_MOUNTPOINT: &str = "/";

/// Default Snapper config directory.
pub const DEFAULT_SNAPPER_CONFIG_DIR: &str = "/etc/snapper/configs";

/// Linux `BTRFS_SUPER_MAGIC` from `<linux/magic.h>`.
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;

/// Top-level `lastref` command line.
#[derive(Debug, Parser)]
#[command(
    name = "lastref",
    version,
    about = "Read-only Btrfs snapshot space explorer",
    propagate_version = true
)]
pub struct Cli {
    /// Run read-only and never create or overwrite an output file
    #[arg(long, global = true)]
    pub dry_run: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// Supported subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a mounted Btrfs filesystem and emit a lastref index
    Scan(ScanArgs),
}

/// Options for `lastref scan`.
#[derive(Debug, Clone, Args)]
pub struct ScanArgs {
    /// Path to the mounted Btrfs filesystem to scan
    #[arg(long, value_name = "PATH", default_value = DEFAULT_MOUNTPOINT)]
    pub mountpoint: PathBuf,

    /// Write compact JSONL to FILE ('-' writes compact JSONL to stdout)
    #[arg(long, value_name = "FILE", value_parser = parse_output_target)]
    pub output: Option<OutputTarget>,

    /// Directory containing Snapper config files
    #[arg(
        long,
        value_name = "DIR",
        default_value = DEFAULT_SNAPPER_CONFIG_DIR
    )]
    pub snapper_config_dir: PathBuf,

    /// Timeshift config file or directory
    #[arg(
        long,
        value_name = "PATH",
        default_value = DEFAULT_TIMESHIFT_CONFIG_PATH
    )]
    pub timeshift_config: PathBuf,

    /// Include per-file data attribution detail records in the index
    #[arg(long)]
    pub detail: bool,
}

/// Where `--output` asks the index to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputTarget {
    /// `--output -`: compact JSONL to stdout.
    Stdout,
    /// `--output FILE`: compact JSONL to a file.
    File(PathBuf),
}

impl FromStr for OutputTarget {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "-" {
            Ok(Self::Stdout)
        } else if value.is_empty() {
            Err("output path must not be empty".to_owned())
        } else {
            Ok(Self::File(PathBuf::from(value)))
        }
    }
}

fn parse_output_target(value: &str) -> Result<OutputTarget, String> {
    value.parse()
}

/// Inputs the scanner needs for one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    pub mountpoint: PathBuf,
    pub snapper_config_dir: PathBuf,
    pub timeshift_config: PathBuf,
    pub detail: bool,
}

impl ScanRequest {
    pub fn from_scan_args(args: &ScanArgs) -> Self {
        Self {
            mountpoint: args.mountpoint.clone(),
            snapper_config_dir: args.snapper_config_dir.clone(),
            timeshift_config: args.timeshift_config.clone(),
            detail: args.detail,
        }
    }
}

/// Resolved output behaviour after applying `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputMode {
    /// No `--output` (or `--dry-run` with a file target): pretty output to stdout.
    PrettyStdout,
    /// `--output -`: compact JSONL to stdout.
    CompactStdout,
    /// `--output FILE`: compact JSONL written atomically to FILE.
    CompactFile(PathBuf),
}

impl OutputMode {
    /// Decide the output mode from the requested output and dry-run state.
    ///
    /// Dry-run never allows a file destination; an explicit `--output FILE`
    /// degrades to pretty stdout so the scan result is still shown.
    pub fn resolve(output: Option<&OutputTarget>, dry_run: bool) -> Self {
        match output {
            Some(OutputTarget::File(path)) if !dry_run => Self::CompactFile(path.clone()),
            Some(OutputTarget::File(_)) | None => Self::PrettyStdout,
            Some(OutputTarget::Stdout) => Self::CompactStdout,
        }
    }
}

/// A scanned index that can render itself in the two supported layouts.
pub trait IndexDocument {
    /// Render human-readable pretty output (valid JSON/JSONL).
    fn write_pretty(&self, out: &mut dyn Write) -> io::Result<()>;

    /// Render compact JSONL.
    fn write_compact(&self, out: &mut dyn Write) -> io::Result<()>;

    /// Access the concrete index for atomic file writing when available.
    fn as_index(&self) -> Option<&Index> {
        None
    }
}

impl IndexDocument for Index {
    fn write_pretty(&self, out: &mut dyn Write) -> io::Result<()> {
        index::write_index_pretty(self, out).map_err(|error| io::Error::other(error.to_string()))
    }

    fn write_compact(&self, out: &mut dyn Write) -> io::Result<()> {
        index::write_index_compact(self, out).map_err(|error| io::Error::other(error.to_string()))
    }

    fn as_index(&self) -> Option<&Index> {
        Some(self)
    }
}

/// Produces an index for a scan request.
pub trait Scanner {
    /// Run a read-only scan.
    fn scan(&self, request: &ScanRequest) -> Result<Box<dyn IndexDocument>, CliError>;
}

/// Writes an index to a file destination.
pub trait IndexFileWriter {
    /// Write compact JSONL atomically to `path` (temp file in the same
    /// directory, then rename).
    fn write_atomic(&self, path: &Path, index: &dyn IndexDocument) -> Result<(), CliError>;
}

/// Errors surfaced by the CLI and its backends.
#[derive(Debug)]
pub enum CliError {
    /// The scan requires root privileges.
    RootRequired { euid: u32 },
    /// The mountpoint does not exist, is not a directory, or cannot be inspected.
    InvalidMountpoint { path: PathBuf, reason: String },
    /// The mountpoint exists but is not on a Btrfs filesystem.
    NotBtrfs { path: PathBuf },
    /// The backend scan failed.
    ScanFailed { message: String },
    /// Writing output failed.
    WriteOutput {
        destination: String,
        source: io::Error,
    },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootRequired { euid } => {
                write!(f, "scan requires root privileges (effective uid is {euid})")
            }
            Self::InvalidMountpoint { path, reason } => {
                write!(f, "invalid mountpoint '{}': {reason}", path.display())
            }
            Self::NotBtrfs { path } => {
                write!(
                    f,
                    "mountpoint '{}' is not a Btrfs filesystem",
                    path.display()
                )
            }
            Self::ScanFailed { message } => write!(f, "scan failed: {message}"),
            Self::WriteOutput {
                destination,
                source,
            } => write!(f, "failed to write {destination}: {source}"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WriteOutput { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Check whether an effective uid may run scans.
pub fn check_root(euid: u32) -> Result<(), CliError> {
    if euid == 0 {
        Ok(())
    } else {
        Err(CliError::RootRequired { euid })
    }
}

/// Current effective uid.
pub fn current_euid() -> u32 {
    // SAFETY: geteuid takes no arguments, has no preconditions, and cannot fail.
    unsafe { libc::geteuid() }
}

/// Check that a mountpoint exists, is a directory, and is Btrfs.
pub fn validate_mountpoint(path: &Path) -> Result<(), CliError> {
    let metadata = std::fs::metadata(path).map_err(|err| CliError::InvalidMountpoint {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !metadata.is_dir() {
        return Err(CliError::InvalidMountpoint {
            path: path.to_path_buf(),
            reason: "not a directory".to_owned(),
        });
    }

    let magic = filesystem_magic(path).map_err(|err| CliError::InvalidMountpoint {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    check_filesystem_magic(path, magic)
}

/// Validate a `statfs` filesystem magic value against Btrfs.
pub fn check_filesystem_magic(path: &Path, magic: i64) -> Result<(), CliError> {
    if magic == BTRFS_SUPER_MAGIC {
        Ok(())
    } else {
        Err(CliError::NotBtrfs {
            path: path.to_path_buf(),
        })
    }
}

// `statfs.f_type` is `__fsword_t` on glibc and `c_ulong` on musl.
#[allow(clippy::useless_conversion)]
fn filesystem_magic(path: &Path) -> io::Result<i64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an interior NUL byte",
        )
    })?;
    // SAFETY: `statfs` is a plain struct; zeroed memory is valid to pass as an
    // out-parameter to libc::statfs.
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stats` is valid
    // writable memory of the correct size for the duration of the call.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stats) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    i64::try_from(stats.f_type)
        .map_err(|_| io::Error::other("filesystem magic does not fit in i64"))
}

/// Real scanner used by the binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemScanner;

impl Scanner for SystemScanner {
    fn scan(&self, request: &ScanRequest) -> Result<Box<dyn IndexDocument>, CliError> {
        check_root(current_euid())?;
        validate_mountpoint(&request.mountpoint)?;
        let result = scan_mountpoint(
            &request.mountpoint,
            &request.snapper_config_dir,
            &request.timeshift_config,
            request.detail,
        )
        .map_err(|error| CliError::ScanFailed {
            message: error.to_string(),
        })?;
        for warning in &result.warnings {
            eprintln!("warning: {warning}");
        }
        Ok(Box::new(result.index))
    }
}

/// Writes compact JSONL indexes atomically via the index module.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFileWriter;

impl IndexFileWriter for SystemFileWriter {
    fn write_atomic(&self, path: &Path, index: &dyn IndexDocument) -> Result<(), CliError> {
        let destination = path.display().to_string();
        let Some(concrete) = index.as_index() else {
            return Err(CliError::WriteOutput {
                destination,
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "index document does not support atomic file output",
                ),
            });
        };
        index::write_index_file_atomic(path, concrete).map_err(|error| match error {
            IndexError::Io(source) => CliError::WriteOutput {
                destination,
                source,
            },
            other => CliError::WriteOutput {
                destination,
                source: io::Error::other(other.to_string()),
            },
        })
    }
}

/// Execute a parsed CLI command, writing index output to `stdout`.
///
/// Errors are returned rather than printed so callers can control stderr and
/// exit codes; the binary prints them to stderr and exits non-zero.
pub fn run_with<S, W>(
    cli: &Cli,
    scanner: &S,
    file_writer: &W,
    stdout: &mut dyn Write,
) -> Result<(), CliError>
where
    S: Scanner + ?Sized,
    W: IndexFileWriter + ?Sized,
{
    match &cli.command {
        Command::Scan(args) => {
            let request = ScanRequest::from_scan_args(args);
            let index = scanner.scan(&request)?;
            let mode = OutputMode::resolve(args.output.as_ref(), cli.dry_run);

            match mode {
                OutputMode::PrettyStdout => {
                    index
                        .write_pretty(stdout)
                        .map_err(|source| CliError::WriteOutput {
                            destination: "stdout".to_owned(),
                            source,
                        })?;
                    stdout.flush().map_err(|source| CliError::WriteOutput {
                        destination: "stdout".to_owned(),
                        source,
                    })?;
                }
                OutputMode::CompactStdout => {
                    index
                        .write_compact(stdout)
                        .map_err(|source| CliError::WriteOutput {
                            destination: "stdout".to_owned(),
                            source,
                        })?;
                    stdout.flush().map_err(|source| CliError::WriteOutput {
                        destination: "stdout".to_owned(),
                        source,
                    })?;
                }
                OutputMode::CompactFile(path) => {
                    // `OutputMode::resolve` never yields a file target when
                    // dry-run is set, so this is only reached in normal mode.
                    debug_assert!(!cli.dry_run);
                    file_writer.write_atomic(&path, index.as_ref())?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PRETTY_OUTPUT: &str = "{\n  \"kind\": \"header\"\n}\n";
    const COMPACT_OUTPUT: &str = "{\"kind\":\"header\"}\n";

    struct FakeIndex;

    impl IndexDocument for FakeIndex {
        fn write_pretty(&self, out: &mut dyn Write) -> io::Result<()> {
            out.write_all(PRETTY_OUTPUT.as_bytes())
        }

        fn write_compact(&self, out: &mut dyn Write) -> io::Result<()> {
            out.write_all(COMPACT_OUTPUT.as_bytes())
        }
    }

    struct FakeScanner {
        fail: bool,
        request: RefCell<Option<ScanRequest>>,
    }

    impl FakeScanner {
        fn ok() -> Self {
            Self {
                fail: false,
                request: RefCell::new(None),
            }
        }

        fn failing() -> Self {
            Self {
                fail: true,
                request: RefCell::new(None),
            }
        }
    }

    impl Scanner for FakeScanner {
        fn scan(&self, request: &ScanRequest) -> Result<Box<dyn IndexDocument>, CliError> {
            *self.request.borrow_mut() = Some(request.clone());
            if self.fail {
                Err(CliError::ScanFailed {
                    message: "boom".to_owned(),
                })
            } else {
                Ok(Box::new(FakeIndex))
            }
        }
    }

    #[derive(Default)]
    struct FakeWriter {
        calls: RefCell<Vec<(PathBuf, String)>>,
    }

    impl IndexFileWriter for FakeWriter {
        fn write_atomic(&self, path: &Path, index: &dyn IndexDocument) -> Result<(), CliError> {
            let mut buffer = Vec::new();
            index
                .write_compact(&mut buffer)
                .map_err(|source| CliError::WriteOutput {
                    destination: path.display().to_string(),
                    source,
                })?;
            let output = String::from_utf8(buffer).expect("compact output is UTF-8");
            self.calls.borrow_mut().push((path.to_path_buf(), output));
            Ok(())
        }
    }

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid CLI arguments")
    }

    fn scan_args(args: &[&str]) -> ScanArgs {
        match parse(args).command {
            Command::Scan(scan) => scan,
        }
    }

    fn run_parsed(args: &[&str]) -> (Result<(), CliError>, String, FakeScanner, FakeWriter) {
        let cli = parse(args);
        let scanner = FakeScanner::ok();
        let writer = FakeWriter::default();
        let mut stdout = Vec::new();
        let result = run_with(&cli, &scanner, &writer, &mut stdout);
        let output = String::from_utf8(stdout).expect("stdout is UTF-8");
        (result, output, scanner, writer)
    }

    #[test]
    fn parses_default_scan_options() {
        let args = scan_args(&["lastref", "scan"]);
        assert_eq!(args.mountpoint, PathBuf::from("/"));
        assert_eq!(
            args.snapper_config_dir,
            PathBuf::from("/etc/snapper/configs")
        );
        assert_eq!(
            args.timeshift_config,
            PathBuf::from(DEFAULT_TIMESHIFT_CONFIG_PATH)
        );
        assert!(!args.detail);
        assert_eq!(args.output, None);
    }

    #[test]
    fn parses_scan_overrides() {
        let args = scan_args(&[
            "lastref",
            "scan",
            "--mountpoint",
            "/mnt/btrfs",
            "--output",
            "/tmp/index.jsonl",
            "--snapper-config-dir",
            "/tmp/snapper-configs",
            "--timeshift-config",
            "/tmp/timeshift.json",
            "--detail",
        ]);
        assert_eq!(args.mountpoint, PathBuf::from("/mnt/btrfs"));
        assert_eq!(
            args.output,
            Some(OutputTarget::File(PathBuf::from("/tmp/index.jsonl")))
        );
        assert_eq!(
            args.snapper_config_dir,
            PathBuf::from("/tmp/snapper-configs")
        );
        assert_eq!(args.timeshift_config, PathBuf::from("/tmp/timeshift.json"));
        assert!(args.detail);
    }

    #[test]
    fn parses_dash_output_as_stdout() {
        let args = scan_args(&["lastref", "scan", "--output", "-"]);
        assert_eq!(args.output, Some(OutputTarget::Stdout));
    }

    #[test]
    fn rejects_empty_output_path() {
        let error = Cli::try_parse_from(["lastref", "scan", "--output", ""])
            .expect_err("empty output path must fail");
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn dry_run_is_accepted_before_and_after_subcommand() {
        assert!(parse(&["lastref", "--dry-run", "scan"]).dry_run);
        assert!(parse(&["lastref", "scan", "--dry-run"]).dry_run);
        assert!(!parse(&["lastref", "scan"]).dry_run);
    }

    #[test]
    fn subcommand_is_required() {
        let error = Cli::try_parse_from(["lastref"]).expect_err("subcommand should be required");
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn delete_and_apply_commands_are_not_exposed() {
        for command in ["delete", "apply", "prune"] {
            assert!(Cli::try_parse_from(["lastref", command]).is_err());
        }
    }

    #[test]
    fn output_mode_resolution_matrix() {
        let file = OutputTarget::File(PathBuf::from("/tmp/out.jsonl"));

        assert_eq!(OutputMode::resolve(None, false), OutputMode::PrettyStdout);
        assert_eq!(OutputMode::resolve(None, true), OutputMode::PrettyStdout);
        assert_eq!(
            OutputMode::resolve(Some(&OutputTarget::Stdout), false),
            OutputMode::CompactStdout
        );
        assert_eq!(
            OutputMode::resolve(Some(&OutputTarget::Stdout), true),
            OutputMode::CompactStdout
        );
        assert_eq!(
            OutputMode::resolve(Some(&file), false),
            OutputMode::CompactFile(PathBuf::from("/tmp/out.jsonl"))
        );
        assert_eq!(
            OutputMode::resolve(Some(&file), true),
            OutputMode::PrettyStdout
        );
    }

    #[test]
    fn no_output_pretty_prints_to_stdout() {
        let (result, output, _scanner, writer) = run_parsed(&["lastref", "scan"]);

        result.expect("run succeeds");
        assert_eq!(output, PRETTY_OUTPUT);
        assert!(writer.calls.borrow().is_empty());
    }

    #[test]
    fn output_dash_prints_compact_jsonl_to_stdout() {
        let (result, output, _scanner, writer) = run_parsed(&["lastref", "scan", "--output", "-"]);

        result.expect("run succeeds");
        assert_eq!(output, COMPACT_OUTPUT);
        assert!(writer.calls.borrow().is_empty());
    }

    #[test]
    fn output_file_uses_compact_writer_and_not_stdout() {
        let (result, output, _scanner, writer) =
            run_parsed(&["lastref", "scan", "--output", "/tmp/lastref-index.jsonl"]);

        result.expect("run succeeds");
        assert!(output.is_empty());
        let calls = writer.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, PathBuf::from("/tmp/lastref-index.jsonl"));
        assert_eq!(calls[0].1, COMPACT_OUTPUT);
    }

    #[test]
    fn scan_request_is_passed_to_scanner() {
        let cli = parse(&[
            "lastref",
            "scan",
            "--mountpoint",
            "/mnt/btrfs",
            "--snapper-config-dir",
            "/tmp/snapper",
            "--timeshift-config",
            "/tmp/timeshift.json",
            "--detail",
        ]);
        let scanner = FakeScanner::ok();
        let writer = FakeWriter::default();
        let mut stdout = Vec::new();
        run_with(&cli, &scanner, &writer, &mut stdout).expect("run succeeds");

        let request = scanner
            .request
            .borrow()
            .clone()
            .expect("scanner received request");
        assert_eq!(request.mountpoint, PathBuf::from("/mnt/btrfs"));
        assert_eq!(request.snapper_config_dir, PathBuf::from("/tmp/snapper"));
        assert_eq!(
            request.timeshift_config,
            PathBuf::from("/tmp/timeshift.json")
        );
        assert!(request.detail);
    }

    #[test]
    fn dry_run_with_output_file_pretty_prints_and_never_writes() {
        let base = unique_temp_path("dry-run");
        std::fs::create_dir_all(&base).expect("create temp dir");
        let absent_path = base.join("new-index.jsonl");
        let existing_path = base.join("existing-index.jsonl");
        std::fs::write(&existing_path, b"keep me\n").expect("seed existing file");

        let cli = parse(&[
            "lastref",
            "--dry-run",
            "scan",
            "--output",
            absent_path.to_str().expect("utf-8 temp path"),
        ]);
        let scanner = FakeScanner::ok();
        let writer = FakeWriter::default();
        let mut stdout = Vec::new();
        run_with(&cli, &scanner, &writer, &mut stdout).expect("dry-run succeeds");

        assert_eq!(
            String::from_utf8(stdout).expect("stdout is UTF-8"),
            PRETTY_OUTPUT
        );
        assert!(writer.calls.borrow().is_empty());
        assert!(!absent_path.exists());

        let cli = parse(&[
            "lastref",
            "scan",
            "--dry-run",
            "--output",
            existing_path.to_str().expect("utf-8 temp path"),
        ]);
        let mut stdout = Vec::new();
        run_with(&cli, &scanner, &writer, &mut stdout).expect("dry-run succeeds");

        assert_eq!(
            String::from_utf8(stdout).expect("stdout is UTF-8"),
            PRETTY_OUTPUT
        );
        assert!(writer.calls.borrow().is_empty());
        assert_eq!(
            std::fs::read(&existing_path).expect("read existing file"),
            b"keep me\n"
        );

        std::fs::remove_dir_all(&base).expect("clean temp dir");
    }

    #[test]
    fn dry_run_with_no_output_pretty_prints() {
        let (result, output, _scanner, writer) = run_parsed(&["lastref", "--dry-run", "scan"]);
        result.expect("run succeeds");
        assert_eq!(output, PRETTY_OUTPUT);
        assert!(writer.calls.borrow().is_empty());
    }

    #[test]
    fn dry_run_with_output_dash_keeps_compact_stdout() {
        let (result, output, _scanner, writer) =
            run_parsed(&["lastref", "--dry-run", "scan", "--output", "-"]);
        result.expect("run succeeds");
        assert_eq!(output, COMPACT_OUTPUT);
        assert!(writer.calls.borrow().is_empty());
    }

    #[test]
    fn scan_error_writes_nothing_and_propagates() {
        let cli = parse(&["lastref", "scan", "--output", "/tmp/should-not-exist"]);
        let scanner = FakeScanner::failing();
        let writer = FakeWriter::default();
        let mut stdout = Vec::new();
        let error = run_with(&cli, &scanner, &writer, &mut stdout).expect_err("scan fails");

        assert!(matches!(error, CliError::ScanFailed { .. }));
        assert!(error.to_string().contains("boom"));
        assert!(stdout.is_empty());
        assert!(writer.calls.borrow().is_empty());
    }

    #[test]
    fn root_check_accepts_only_uid_zero() {
        assert!(check_root(0).is_ok());
        let error = check_root(1000).expect_err("non-root rejected");
        assert!(matches!(error, CliError::RootRequired { euid: 1000 }));
        assert!(error.to_string().contains("root"));
    }

    #[test]
    fn mountpoint_validation_rejects_missing_paths() {
        let path = unique_temp_path("missing-mountpoint");
        let error = validate_mountpoint(&path).expect_err("missing path rejected");
        assert!(matches!(error, CliError::InvalidMountpoint { .. }));
        assert!(error.to_string().contains("invalid mountpoint"));
    }

    #[test]
    fn mountpoint_validation_rejects_regular_files() {
        let path = unique_temp_path("file-mountpoint");
        std::fs::write(&path, b"not a directory").expect("create temp file");

        let error = validate_mountpoint(&path).expect_err("file rejected");
        match error {
            CliError::InvalidMountpoint { reason, .. } => assert_eq!(reason, "not a directory"),
            other => panic!("unexpected error: {other:?}"),
        }

        std::fs::remove_file(&path).expect("clean temp file");
    }

    #[test]
    fn filesystem_magic_check_accepts_btrfs_and_rejects_others() {
        let path = Path::new("/");
        assert!(check_filesystem_magic(path, BTRFS_SUPER_MAGIC).is_ok());

        let error = check_filesystem_magic(path, 0xef53).expect_err("ext4 is not btrfs");
        assert!(matches!(error, CliError::NotBtrfs { .. }));
        assert!(error.to_string().contains("not a Btrfs filesystem"));
    }

    #[test]
    fn validate_mountpoint_inspects_real_root() {
        match validate_mountpoint(Path::new("/")) {
            Ok(()) | Err(CliError::NotBtrfs { .. }) => {}
            other => panic!("unexpected result for /: {other:?}"),
        }
    }

    #[test]
    fn system_scanner_enforces_root_before_scanning() {
        let request = ScanRequest {
            mountpoint: PathBuf::from("/"),
            snapper_config_dir: PathBuf::from(DEFAULT_SNAPPER_CONFIG_DIR),
            timeshift_config: PathBuf::from(DEFAULT_TIMESHIFT_CONFIG_PATH),
            detail: false,
        };
        let result = SystemScanner.scan(&request);
        match current_euid() {
            0 => match result {
                Err(CliError::NotBtrfs { .. }) | Err(CliError::ScanFailed { .. }) | Ok(_) => {}
                Err(other) => panic!("unexpected root scan error: {other:?}"),
            },
            euid => match result {
                Err(CliError::RootRequired { euid: got }) => assert_eq!(got, euid),
                Ok(_) => panic!("non-root scan unexpectedly succeeded"),
                Err(other) => panic!("unexpected non-root scan error: {other:?}"),
            },
        }
    }

    #[test]
    fn system_file_writer_requires_concrete_index() {
        let error = SystemFileWriter
            .write_atomic(Path::new("/tmp/out"), &FakeIndex)
            .expect_err("generic document cannot be written atomically");
        assert!(matches!(error, CliError::WriteOutput { .. }));
    }

    fn unique_temp_path(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lastref-cli-test-{}-{label}-{id}",
            std::process::id()
        ))
    }
}
