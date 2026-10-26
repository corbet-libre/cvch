# cvch agent notes

Work in a lane (`~/agents/scratch/lane-new <lane>`); never edit `~/agents/scratch/ws`.
Run commands from the lane root (`<lane>/ws`); `<lane>` below is your lane name.

Build and test (quote the verdict line, never infer from a pipe):
- `~/agents/scratch/cbuild <lane> test -p cvch` — native suite, green
  (lib `32 passed, 0 failed`), exit 0
- `~/agents/scratch/cbuild <lane> fmt -p cvch -- --check` — must be clean
- Full gate (strict clippy `--locked`, wasm32 check + wasm lib tests,
  nightly 100% coverage) runs in CI only: `.ci/verify.sh`.

Land: `cargo fmt` in touched repos, rebase on main (never force-push),
`cbuild <lane> xtask land --dry`, then `xtask land`.

Invariants (rule -> enforcing test in `src/tests/link.rs` unless noted):
- `forbid(unsafe_code)`; no DB, file cache, env lookup or payload journal
  -> `src/lib.rs:6` + clippy gate in `.ci/verify.sh`
- Link secret and bond never stored; host holds hashes only
  -> `server_side_data_cannot_derive_the_bond`
- One error variant, redacted `Debug`: no payload leaks
  -> `token_text_is_strict_and_roundtrips`
- Atomic store update; failed updates commit nothing; single use
  -> `memory_store_edges`
- `uses` never exceeds the remaining device allowance
  -> `allowance_checks_run_on_the_device`
- Overshoot is counted as lost, never refused; decline/revoke take nothing
  -> `overshoot_is_counted_as_lost_not_refused`
- Strict wire bounds (uses, duration, notice/reply sizes, fixed sign-off)
  -> `options_enforce_bounds_and_fixed_signoff`

Pointers: `src/link.rs`, `docs/CONTRACT.md`, `docs/PROVIDERS.md`,
`docs/COVERAGE.md`, `.ci/verify.sh`.
Commits: explicit paths, imperative, author per `~/agents/AGENT.md`; no AI trailers.
LGPL-3.0-only WITH linking exception; no GPL/AGPL-only deps; never publish to a registry.
