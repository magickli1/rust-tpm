# Contributing to rust-tpm

Thanks for helping. Prefer small, focused pull requests; keep CI green; discuss on the PR.

## Ways to contribute

- Bug reports and feature ideas via Issues
- Pull requests for code, tests, and documentation that already lives in the public tree
- Security reports via [SECURITY.md](SECURITY.md) (do **not** open a public issue for vulnerabilities)

## Development workflow

1. Fork (if needed) and create a topic branch from `main` (for example `feat/…` or `fix/…`).
2. Keep the diff minimal: change only what the stated goal forces (no drive-by refactors).
3. Open a pull request against `main`. CI must pass before merge.
4. Prefer one logical change per commit.

Do **not** commit private maintainer planning notes or other unpublished internal docs in ordinary contribution PRs unless maintainers explicitly ask to publish them.

## Quality gates (CI)

Local offline checks match `.github/workflows/ci.yml`. Live simulator jobs live in
`.github/workflows/e2e.yml` (not the default `cargo test` path). From this package root:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
# Default features (device,swtpm,mssim,serde) — same as ci.yml default-features step (Unix)
RUSTFLAGS="-Dwarnings" cargo test
# Offline tests — same feature set as ci.yml (does NOT enable integration-swtpm / integration-mssim)
# Only `device` is disabled; the remaining defaults plus `json` stay on.
# Unrelated to CUSE: offline drop of `device` is not the e2e device-cuse smoke.
RUSTFLAGS="-Dwarnings" cargo test --no-default-features --features swtpm,mssim,serde,json
cargo hack check --feature-powerset --skip integration-swtpm,integration-mssim
cargo test --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check   # advisories + yanked + licenses + bans (no separate cargo-audit)
# Coverage gate (offline suite; CI fails under 90% line rate; not a live Codecov badge)
# Match CI features; skip integration-swtpm/mssim (those live in e2e.yml).
cargo llvm-cov clean --workspace
cargo llvm-cov --fail-under-lines 90 --no-default-features \
  --features swtpm,mssim,serde,json
```

Live e2e (needs a provisioned simulator; see `e2e.yml`). These are PR-hard
gates alongside the offline `ci.yml` jobs:

```bash
cargo test --features integration-swtpm -- --test-threads=1
cargo test --features integration-mssim
# Examples against a live swtpm (default TCTI 127.0.0.1:2321; or set TCTI)
# Start swtpm first — same socket flags as tests/common::SwtpmInstance.
# Run any entry under examples/ (self_test issues Shutdown; run it last).
cargo run --example get_random
cargo run --example create_primary
```

The simulator workflow also requires 90% combined line coverage. With both
simulators installed, run the same three coverage passes in a clean
coverage target directory.

```bash
cargo llvm-cov clean --workspace
cargo llvm-cov --locked --no-report --no-default-features --features swtpm,mssim,serde,json
cargo llvm-cov --locked --no-report --features integration-swtpm -- --test-threads=1
cargo llvm-cov --locked --no-report --features integration-mssim
cargo llvm-cov report --fail-under-lines 90
```

Do **not** use `cargo test --all-features` for local or offline CI: that turns on
`integration-swtpm` / `integration-mssim` and expects live sims.

CI also runs multi-OS `test`, Linux multi-distro containers (Ubuntu 24.04 + Fedora 41,
offline suite), feature powerset, MSRV (`rust-version` / pinned `1.92.0`), docs/doctests,
`deny`, coverage (offline fail-under 90), focused nightly `miri` (`--lib`, skip slow ECC
vectors), and `no-tss-linkage` (rejects `libtss2*` / `tss-esapi*` on the resolve graph and
ELF `DT_NEEDED`). Live swtpm integration, examples-against-swtpm, mssim/coverage, and
Ubuntu-only `device-cuse` DeviceTcti smoke (`ubuntu-24.04` only; not Fedora/Windows) live
in `e2e.yml` and run on every PR. Pages deploy via `docs.yml` (`cargo doc` →
`upload-pages-artifact` → `deploy-pages`). One-time: repo **Settings → Pages →
Source = GitHub Actions**, then re-run `docs.yml` (or push to `main`).

Skipped on purpose (not process theater):

- **Conventional commits / git-cliff** — not in tree; do not add a commit-lint stack.
- **`cargo-semver-checks`** — the first release establishes the baseline for future API compatibility checks.
- **Separate `cargo audit`** — covered by `cargo deny check` advisories + `yanked = "deny"`.
- **Valgrind / memory-sanitizer PR hard gates** — out of scope for this pure-Rust host stack (no `libtss2` FFI).

Also enforced:

- No linking `libtss2*` / `tss-esapi*` (including tests)
- Prefer pure-Rust crypto; native crypto crates need an explicit maintainer-approved exception
- Use `#[expect(lint, reason = "...")]` (or a narrow `allow` with reason) instead of silencing lints without explanation

Do not invent extra exotic gates beyond these workflows.

## Testing layout

Keep public tests and in-source unit tests separate:

1. **`tests/` roughly mirrors `src/`** — for example `tests/types/algorithm/…` covers `src/types/algorithm/…`, and the same idea applies to `command`, `tcti`, and `eventlog`. Integration targets are `cargo test --test types|command|tcti|eventlog|docs`.
2. **`tests/` is for external / public API tests only** — façade paths (`rust_tpm::…`), mock TCTI contracts, simulator e2e (`integration-swtpm` / `integration-mssim`), and ignored device checks.
3. **Every public `rust_tpm::…` API must have at least one case under `tests/`** (mirrored under `tests/command|types|tcti|eventlog/…`). In-source `#[cfg(test)]` covers **internal** helpers only and does **not** satisfy public API coverage.
4. **Internal unit tests stay in source** — private helpers and module internals use `#[cfg(test)]` in the same `.rs` file (or an adjacent `#[cfg(test)]` module in that tree), not under `tests/`.
5. **Shared public-test helpers** live in `tests/common/`. **Fixtures** live in `tests/<area>/testdata/` (for example `tests/command/testdata/`, `tests/eventlog/testdata/`), never under `src/**/testdata`.
6. **Same change** — every new public item lands with a `tests/` case in the same PR/change set.
7. **Offline first** — prefer mock TCTI (`rust_tpm::MockTcti` / `rust_tpm::mock` / `Context::with_tcti`) for deterministic public coverage; live simulator tests are feature-gated (`integration-swtpm` / `integration-mssim`) or `#[ignore]` for real devices. Keep fixtures deterministic (fixed bytes / checked-in testdata).

```bash
cargo test --offline
cargo test --offline --features integration-swtpm -- --list
cargo test --offline --features integration-mssim -- --list
```

CLI coverage lives in [rust-tpm-tools](https://github.com/magickli1/rust-tpm-tools).

## Naming

Follow [Rust API guidelines](https://rust-lang.github.io/api-guidelines/naming.html) and the TPM vocabulary already used in this tree. Names must not be too broad, inaccurate, or against convention.

- **Precision** — prefer domain terms that say what the item is. Avoid bare file/module stems such as `data`, `output`, `util`, `helper`, `manager`, or `info` alone; do not use `common` as a **file** name inside a domain folder (shared harness dirs like `tests/common/` are fine). Prefer `ac_output.rs` / `AcOutput` over `output.rs` / `Output`.
- **Accuracy** — the name must match what the item actually is (no misleading `context_data` for evict-only tests). Misleading names are defects.
- **Convention** — no novel jargon, no plan/milestone IDs (`M0`, `u3`, …), no non-idiomatic mixed styles (`Camel_snake`, random ALLCAPS modules).
- **Module path readability** — let directories scope meaning; do not restate the parent path in the file stem (`types/algorithm/ecc.rs`, not `types_algorithm_ecc.rs` at the wrong level).
- **Abbreviations** — use only TPM-standard short forms already in the tree (`pcr`, `nv`, `tcti`, `hmac`, …); expand novel shortenings.
- **Directories / files** — lowercase `snake_case`. Files implementing individual TPM commands follow the existing compact command stems, such as `gettime.rs` and `getcommandauditdigest.rs`. Public command methods use Rust word boundaries, such as `get_time` and `get_command_audit_digest`. Example binaries under `examples/` are ordinary Rust targets, so their stems use `snake_case` with an underscore between words (`get_random.rs`, `create_primary.rs`, `seal_unseal.rs`) — not the compact command stems, which do not read as `snake_case` for anything longer than one word.
- **Types** — `UpperCamelCase`. Keep familiar TPM acronyms readable (`Context`, `Tcti`, `PcrSelectionList`, `AcOutput`).
- **Functions / methods / modules / variables** — `snake_case`. Boolean names should read as predicates when helpful (`is_compiled`, `more_data`).
- **Constants / statics** — `SCREAMING_SNAKE_CASE` (`TPM_PT_FAMILY_INDICATOR_VALUE`).
- **Crates / packages** — package `rust-tpm`, library crate `rust_tpm`.
- **Public imports / re-exports** — document and prefer façade paths (`rust_tpm::command::…`, `rust_tpm::types::…`, `rust_tpm::tcti::…`, `rust_tpm::eventlog::…`). Keep `pub use` façades stable for integrators; do not churn export paths without a called-out break.

## Public API

- Document every public item with rustdoc (`///`); add `# Examples` when a short snippet clarifies usage.
- Prefer `rust_tpm::…` paths in docs and examples (not deep private module paths).
- Call out breaking changes in the PR description (and release notes when maintainers cut a release). Prefer additive APIs when practical.
- New public surface must ship with a `tests/` case (see Testing layout).

## Errors and results

- Use the crate’s existing error types (`Result` / command and TCTI errors already in tree); do not invent parallel error enums for the same layer.
- No bare `unwrap()` / `expect()` in library non-test code unless an invariant is proven and commented.
- Map TPM response codes into the existing RC / error presentation; do not swallow RCs or replace them with opaque strings.

## Unsafe and FFI

- Minimize `unsafe`; every block needs `// SAFETY:` (and `# Safety` on public unsafe APIs) stating the invariants.
- Do not link or call TSS (`libtss2*` / `tss-esapi*`) from library or test code — matches the CI no-TSS gate.
- Prefer pure-Rust crypto; native crypto / FFI needs maintainer approval.

## Commits

- Short, why-focused subject (and body when needed); say why the change exists, not a file laundry list.
- Include a human `Signed-off-by` line matching the commit author.
- Do not add tool/model attribution trailers (`Assisted-by`, tool `Co-authored-by`, “Generated by …”) unless maintainers explicitly require them for that change.

## Coding style

- Follow `rustfmt` output; do not hand-format against it.
- Match surrounding module style and error-handling patterns.

## Pull request checklist

- [ ] CI green (`.github/workflows/ci.yml` offline + distro suite; `e2e.yml` swtpm / examples / mssim / Ubuntu `device-cuse` gates)
- [ ] New/changed public APIs have cases under `tests/`
- [ ] Docs / help text updated when user-visible behavior changes
- [ ] No secrets, large binaries, or generated noise

## Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the project [BSD-2-Clause](LICENSE) license.
