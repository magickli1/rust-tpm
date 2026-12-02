# Repository Guidelines

## Project Structure

`rust-tpm` is a single Rust library package imported as `rust_tpm`. `src/lib.rs` exposes TPM types and wire encoding in `src/types/`, command and session handling in `src/command/`, transports in `src/tcti/`, and event log parsing in `src/eventlog/`. The CLI lives in the separate `rust-tpm-tools` repository.

## Build and Development

Run these commands from the repository root with the pinned Rust 1.92.0 toolchain.

- `cargo build` compiles the library with default features.
- `cargo fmt --all -- --check` checks formatting. Run `cargo fmt --all` to apply it.
- `cargo clippy --all-targets --all-features -- -D warnings` lints the library and test targets.
- `cargo test` runs the suite with Cargo default features (`device`, `swtpm`, `mssim`, `serde`). Same as the CI default-features step on Unix.
- `cargo test --no-default-features --features swtpm,mssim,serde,json` runs the offline CI suite with only `device` disabled (same command on Unix and Windows). Dropping `device` here is an offline feature-set choice; it is unrelated to CUSE e2e.
- `cargo hack check --feature-powerset --skip integration-swtpm,integration-mssim` keeps the feature-off compile check; its `--no-default-features` pass covers the empty feature set.
- `cargo test --doc --all-features` runs doctests (same as the CI `doc` job).
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` builds API docs and fails on rustdoc warnings.
- CI also runs the offline suite in Ubuntu and Fedora containers (`distro` job in `.github/workflows/ci.yml`).
- Live simulator PR gates live in `.github/workflows/e2e.yml`: `integration-swtpm`, examples against swtpm (`cargo run --example <name>` for each `examples/*.rs`), the mssim + combined coverage job, and Ubuntu-only `device-cuse` smoke (`swtpm` CUSE → `/dev/tpm0`; not multi-distro / Windows).
- Memory sanitizers and Valgrind are out of scope as PR hard gates for this pure-Rust host stack (no `libtss2` FFI).

## Coding Style

Use rustfmt’s four-space indentation, `snake_case` for files, modules, and functions, `UpperCamelCase` for types, and `SCREAMING_SNAKE_CASE` for constants. Use established TPM terms such as `PcrSelectionList`. Document public items with Rustdoc and use stable public paths in examples. Example binaries under `examples/` use `snake_case` stems (`get_random.rs`, `create_primary.rs`, `seal_unseal.rs`), matching their Cargo target names. Reuse existing error types and preserve TPM response codes. Keep library and test code free of `libtss2` linkage.

## Testing

Use Rust’s built-in test harness. Keep private unit tests in source under `#[cfg(test)]`. Add a case under `tests/` for each new public API, mirroring its source area. Use shared helpers in `tests/common/`, fixtures in `tests/<area>/testdata/`, and deterministic mock TCTI tests. Name cases for the behavior they verify, such as `get_random_zero_requests_empty_digest`.

CI requires 90% line coverage from a merged `cargo llvm-cov` profile: offline suite
(`--no-default-features --features swtpm,mssim,serde,json`), then `integration-swtpm`, then
`integration-mssim` (swtpm and `tpm_server` / `TPM_SERVER` must be available). Run the same
three `--no-report` passes and `report --fail-under-lines 90` locally before opening a PR.
Separately, `cargo test --features integration-swtpm` or `integration-mssim` exercises live
e2e without coverage instrumentation.

## Commits and Pull Requests

Keep commits focused, use a short subject that explains the change, and sign off with `git commit -s`. The initial commit uses a `feat:` prefix. Open focused PRs against `main` and use the template to explain what changed, why, and which checks passed. Flag breaking API changes and keep CI green. See [CONTRIBUTING.md](CONTRIBUTING.md).
