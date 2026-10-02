# cvch

**One-use member-bound voucher redemption for cvld admission.**

`cvld` community gatekeeping owns admission and sponsorship policy. `cvch`
checks one signed voucher and calls a host-owned atomic spend port. Its
attestation contains the recipient binding and expiry, without the voucher ID
or sponsor key.

## Scope

Home: `cvld` → `cmty` → `cgts`. One voucher mechanism handles member, admin,
organisation and event issuers; quotas and expiry requirements are `crbk`
settings. Provider ordering and fallback belong to `cfbk`. This leaf does not
manage Forum rooms, create an issuer directory or persist a sponsor graph.

A successful `redeem` depends on the caller's authentic recipient/community,
approved sponsor key and a durable atomic `SpendStore`. The included test store
is an actual in-memory set: it validates the call order and one-use behavior
within a process, without establishing crash recovery or multi-process safety.
A production adapter must provide those properties through the storage owner
and `crlt`. Attestation privacy is narrower than end-to-end sponsor anonymity;
the verifier receives a sponsor key and this is not a blind-signature protocol.

## Dependency choices

Ed25519-Dalek verifies actual sponsor signatures, RustCrypto `sha2` supplies
SHA-256 receipt/binding derivation, and Serde JSON preserves the existing
versioned wire arrays. These established implementations cover the required
operations without local cryptographic primitives or another signature suite.
The fixture tests execute natively and on actual Node Wasm. See
[the contract](docs/CONTRACT.md) for expiry and persistence requirements.

Role invitations use the original `csgn` COSE verifier and Policy's existing
persistent signer. `role::issuance_bytes` binds target community, recipient,
role, purpose and protected lifetime. `role::verify` produces an opaque unspent
value; the host must atomically spend its original receipt with a resumable
lifecycle record before applying a role. `role::redeem` delegates the spend
to the original host port. Neither result manufactures membership.

The three purposes are first-root bootstrap, founder admin and root-board
membership. The last is scoped to `root` and verified only under the common
root Policy ring: using a source community's COSE issuer would reveal that
community. No source community/sponsor field exists. The service checks live
admin authority before each 30-day issue/renewal and does not store a sponsor
graph. First-root bootstrap keeps a community being created until actual
passport/passkey redemption. Those service transactions are not supplied by
this pure leaf or claimed by its in-memory spend fixture.

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt),
with the incorporated [GPL version 3](LICENSES/GPL-3.0-only.txt).
Combined works may link statically or dynamically without relinking duties;
library modifications stay LGPL.
See [licensing notes](LICENSE.md).

The v2 sponsor signature includes `member_binding(receipt_id(id), member_id)`.
The verifier receives the authenticated community-local recipient separately;
intercepting a voucher or replacing its binding does not authorize redemption.
The host atomically spends the receipt only after this check. Redemption expiry
is a deadline for using the invitation, not the member's gate validity; the
community's rulebook supplies that separate lifetime.

## Continuous verification

Dependency updates follow main and are tested against one CI-resolved lockfile.
Line and branch coverage target 100%; failures remain blocking. See
[the coverage contract](docs/COVERAGE.md) for measurement and exclusions.
