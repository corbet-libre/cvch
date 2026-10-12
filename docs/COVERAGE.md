# Coverage contract

CI targets 100% of reachable production lines and branches. Stable Rust runs
the existing native and wasm checks. Nightly Rust is used only for LLVM branch
instrumentation, which currently requires it. Both jobs use the same resolved
Cargo.lock snapshot; all build and test commands after resolution use --locked.

The coverage job executes real tests with cargo-llvm-cov and retains the raw JSON
even when the gate fails. The checker compares integer covered/total counts for
both metrics; rounded percentages cannot pass. An empty report cannot pass.
The report excludes integration-test harness files under tests/, not production
code. No production source exclusions are currently approved.

A failing gate is missing evidence, not permission to lower the threshold or
change domain behavior. Add meaningful failure and round-trip tests. Document
any genuinely unreachable defensive branch precisely before excluding it. Native
coverage does not establish browser execution; keep the actual wasm vectors.

First-party declarations follow main. Their resolved full revisions remain in
Cargo.lock, with exactly one source per first-party crate. Final verification
uses the committed resolution with --locked; it does not refresh dependencies.
Dependency updates are separate candidates and must retain their tested lockfile.
The coverage result applies to that exact source and dependency snapshot.

## Emitted source metric

The acceptance metric is now 100% of upstream LLVM LCOV's emitted production
source line counters (DA) and branch counters (BRDA), from the same execution as
the retained raw JSON. This is source coverage, not every generic instantiation.
LLVM JSON and LCOV summary totals can count generic copies differently from
the merged source records. The original JSON checker remains diagnostic code;
its stricter instantiation totals are not described as passed.

The source gate requires a nonempty report, an exact file inventory matching the
companion JSON, matching raw summary metadata, complete emitted branch counts
and no duplicate, unknown or zero counters. It has no production exclusions.
Actual browser/device execution remains separate from native coverage.

## Unreachable role verification checks

`role::verify` keeps three defensive checks that no input can make fire; each is a
reviewed single-arm exclusion in `.github/coverage-exclusions.json`, and every other
line and branch stays required.

- `payload.role != context.purpose.role()`: the preceding canonical-bytes comparison
  rebuilds the signed payload from the payload's own purpose, and the purpose is then
  required to equal the context's, so the role cannot differ.
- `context.now < payload.issued_at` and `context.now >= payload.valid_until`:
  `csgn::KeyRing::verify` already rejected a time outside the signed window, and the
  issued/valid checks before these equate the signed window with the payload's.
