# lastref-core

Core scanner and extent-sharing engine for lastref, a read-only Btrfs
snapshot space explorer.

lastref answers one question: if I delete these snapshots, how much space do
I get back? Snapshots share data, so the space freed by deleting several is
not the sum of their individual sizes. lastref-core scans the filesystem
once, records which snapshots reference each extent, and lets the UI or TUI
compute the freed space for any selection without rescanning.

## Scope

- Read-only. It never deletes snapshots or subvolumes; it shows the command
  for you to run.
- Runs as a small root-only scanner that writes an index to a file or stdout,
  so it works over SSH.
- Target snapshot layouts: Snapper first, then Timeshift.
- Linux only: glibc and musl (including Alpine), x86_64 and aarch64.

## Status

Early design stage.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
