## Summary

<!-- What changed and why (crate `rust_tpm`; native Rust TSS2 software stack, no libtss2) -->

## Test plan

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] Offline tests: `RUSTFLAGS=-Dwarnings cargo test --no-default-features --features swtpm,mssim,serde,json`
- [ ] Live sims via `e2e.yml` / `cargo test --features integration-swtpm` (or `integration-mssim`) when applicable
- [ ] Coverage / deny as applicable

## Notes

<!-- Breaking API changes, follow-ups -->
