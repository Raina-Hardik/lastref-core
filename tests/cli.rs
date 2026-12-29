use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn lastref(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lastref"))
        .args(args)
        .output()
        .expect("run lastref binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn unique_temp_path(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "lastref-bin-test-{}-{label}-{id}",
        std::process::id()
    ))
}

#[test]
fn help_lists_scan_subcommand() {
    let output = lastref(&["--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("scan"), "{text}");
    assert!(text.contains("--dry-run"), "{text}");
}

#[test]
fn version_reports_binary_name_and_version() {
    let output = lastref(&["--version"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.starts_with("lastref "), "{text}");
    assert!(text.contains(env!("CARGO_PKG_VERSION")), "{text}");
}

#[test]
fn scan_help_documents_all_options() {
    let output = lastref(&["scan", "--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    for expected in [
        "--mountpoint",
        "--output",
        "--snapper-config-dir",
        "--timeshift-config",
        "--detail",
        "--dry-run",
    ] {
        assert!(text.contains(expected), "missing {expected} in:\n{text}");
    }
}

#[test]
fn missing_subcommand_exits_nonzero_with_error_on_stderr() {
    let output = lastref(&[]);
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    assert!(!stderr(&output).is_empty());
}

#[test]
fn delete_command_is_rejected() {
    let output = lastref(&["delete"]);
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    assert!(!stderr(&output).is_empty());
}

#[test]
fn scan_errors_go_to_stderr_not_stdout() {
    let output = lastref(&["scan"]);
    // The M1 skeleton cannot complete a scan yet, so it must fail cleanly.
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    let error = stderr(&output);
    assert!(error.starts_with("error: "), "{error}");
    assert!(
        error.contains("root privileges")
            || error.contains("not a Btrfs filesystem")
            || error.contains("scan failed")
            || error.contains("permission denied"),
        "unexpected error: {error}"
    );
}

#[test]
fn dry_run_with_output_file_never_creates_or_overwrites() {
    let base = unique_temp_path("dry-run");
    fs::create_dir_all(&base).expect("create temp dir");
    let new_path = base.join("new.jsonl");
    let existing_path = base.join("existing.jsonl");
    fs::write(&existing_path, b"original\n").expect("seed existing file");

    let output = lastref(&[
        "scan",
        "--dry-run",
        "--output",
        new_path.to_str().expect("utf-8 path"),
    ]);
    // Scan fails in the M1 skeleton, but the file must never be created.
    assert!(!output.status.success());
    assert!(!new_path.exists());

    let output = lastref(&[
        "--dry-run",
        "scan",
        "--output",
        existing_path.to_str().expect("utf-8 path"),
    ]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(&existing_path).expect("read existing file"),
        b"original\n"
    );

    fs::remove_dir_all(&base).expect("clean temp dir");
}

#[test]
fn dry_run_is_accepted_after_subcommand() {
    let output = lastref(&["scan", "--dry-run"]);
    assert!(!output.status.success());
    assert!(stderr(&output).starts_with("error: "));
}

#[test]
fn empty_output_path_is_rejected_by_parser() {
    let output = lastref(&["scan", "--output", ""]);
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    assert!(!stderr(&output).is_empty());
}
