## Summary

Describe what changed and why.

## Verification

- [ ] Ran `cargo fmt --all -- --check`
- [ ] Ran `cargo check --all-targets --locked`
- [ ] Ran `cargo clippy --all-targets --locked -- -D warnings`
- [ ] Ran `cargo test --all-targets --locked`
- [ ] Added or updated offline tests (`wiremock` / `assert_cmd` / `proptest` / in-memory store; no live Graph calls)
- [ ] Updated documentation (`README.md`, `docs/*.md`, `SKILL.md`) where user-visible behaviour changed
- [ ] Checked that no tokens, real tenant/client IDs, or real directory data appear in code, tests or docs
- [ ] If touching directory writes or HTTP requests: followed `src/change.rs`, marked `(changes the directory)` in CLI help, and updated/passed `tests/write_paths.rs`
