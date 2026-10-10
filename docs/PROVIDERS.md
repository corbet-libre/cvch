# Voucher mechanisms, credentials and extension choices

## Implemented formats

The existing v2 member-bound single-use format and v3 general signed grants use
maintained Ed25519 verification. V3 adds arbitrary authenticated entitlements,
issuer/caller ceilings and a scoped keyed usage identity. These are distinct
versioned formats; a v2 signature never authorizes v3 reuse. The simple payload
retains existing issuer interoperability without embedding a policy interpreter.
No custom signature primitive or blind-issuance construction is implemented.

The verifier receives a trusted public key and stable issuer identity domain.
Only authorized issuers need signing secrets. HMAC privacy keys are independent,
RAM-owned and injected by the host. `Usage` is the caller's atomic quota/idempotency
port; database credentials never enter cvch. Local verification quotes zero
third-party service fee, not zero CPU/hosting cost. Simulation uses the actual
signature, validation and projection path with fixture keys and a dummy usage
decision, returning a distinct result without state mutation.

## Candidate arsenal (reviewed 2026-10-10)

These formats/providers are not implemented or automatically accepted. An adapter
must verify its own complete authenticated format and map only verified facts
into the domain. Merely decoding claims is never verification. All must preserve
issuer-specific identity, expiry, scope, recipient, signed usage and host replay
semantics; no library by itself makes a reusable bearer credential single-use.

| Candidate and primary reference | Work that upstream can supply | Required trust/cost boundary |
|---|---|---|
| [JWT via jsonwebtoken](https://github.com/Keats/jsonwebtoken) | Maintained signature and claim validation. | Fixed issuer/key/algorithm/audience policy; authenticated grant ID and ceilings. Local validation is separate from any issuer API fee. |
| [COSE via coset](https://github.com/google/coset) | Established CBOR/COSE representations and signature-data construction. | coset types alone do not verify trust: supply maintained cryptographic verification and an explicit issuer/profile. No ad hoc CBOR canonicalization. |
| [Eclipse Biscuit](https://doc.biscuitsec.org/usage/rust.html) | Rust token verification, attenuation and authorization evaluation. | Explicit issuer public key and bounded authorizer policy; host owns revocation/usage state. Delegation is not anonymous issuance. |
| [Macaroons](https://github.com/macaroon-rs/macaroon) | Caveat-bearing bearer credentials and discharge verification. | Research only: this Rust upstream currently explicitly warns against production before a security audit. Do not adopt on feature breadth alone. |
| [Privacy Pass](https://www.rfc-editor.org/rfc/rfc9578.html) | Separate cpps integration supplies actual public-token authentication/redemption. | Preserve its token-consumption semantics; do not invent arbitrary voucher entitlement fields or a stable person identity. |

Remote promotion/gift-card APIs are a separate adapter direction: issuing or
redeeming can mutate vendor state and incur fees. They need cost permits, atomic
operation identity and uncertainty reconciliation before any provider call.
They are not enabled by the local signed-grant implementation. Payment collection
and deposit transitions belong to cpmt/crpt/cscw.

The repository's own fixture keys and signed vectors are test material, never
production trust anchors. No remote issuance/redemption or paid test was run.
