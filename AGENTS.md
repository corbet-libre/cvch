# Agent instructions

Write all comments and documentation in English. cvch is reusable voucher
expertise. The host chooses rules, scope, entitlement meanings, projections and
persistence. No direct database/file cache, hidden environment lookup or raw
payload journal. Owned Rust forbids unsafe code; use maintained crypto libraries.

Preserve legacy v2 single-use/member-bound behavior. General v3 signed grants
have explicit issuer and caller ceilings; caller rules can tighten but cannot
increase signed authorization. Atomic replay/quota storage belongs to the host.
Complete output is opt-in and RAM-only; default errors/Debug reveal no payload.
Do not claim blind issuance or cryptographic issuer unlinkability: the verifier
knows its configured issuer. Minimal attestation output omits issuer identity.

No live issuance, provider calls, paid operations, deployment or registry release.
Format locally; compile/test on Crow, preserving fmt, strict clippy, real native
and Wasm tests and complete source coverage. Latest compatible dependencies,
first-party main, no exact manifest pins. LGPL with existing linking exception.
