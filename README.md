# cvch

**One general voucher: an unguessable link.**

`cvld` community gatekeeping owns admission and sponsorship policy. `cvch`
owns the voucher itself: a link whose 256-bit secret travels in the URL
fragment (`cvch2.` plus 64 lowercase hex digits; a QR code is only a
rendering). The issuer sets the number of uses, the duration and sign-off.
Issuing spends nothing; each actual admission takes one use; an applicant
declined at sign-off takes nothing; a revoked link stops while completed
admissions stay. Every refusal is the uniform `Error::Rejected`.

## Scope

Home: `cvld` -> `cmty` -> `cgts`. The leaf provides the pure `Link` state
machine, the host flows (`Vouching`), the device flows (`Sponsor`), the
`LinkStore` port (host-owned atomic, durable storage) and the `Allowance` port
to the accounting lane (`can_issue`, `remaining`, `spend_on_admission`,
`bond_established`). `MemoryLinks` and `MemoryAllowance` are real in-memory
implementations for tests and single-process hosts.

## Privacy shape

The link text carries a 256-bit secret and the issuer device's HPKE public key
in the URL fragment; no host sees it. From the secret the library derives a
lookup id, a redemption secret, a management secret (the host keeps only hashes
of the last two) and the bond secret, which is never sent. The host stores no
issuer. The newcomer's device seals (member, bond nonce, handle) to the issuer
device with HPKE; the host relays the bytes opaque. The issuer's device opens
the notice, records the spend and establishes the bond. In visible mode only,
the issuer's device signs `endorsement_bytes` for the newcomer's profile.

## Sign-off

Single-use links default to no sign-off, multi-use links to sign-off. For
ordinary members this is fixed; the host passes `may_set_signoff` only for
admins and roots. A waiting applicant holds a slot but takes no use until the
issuer's device confirms with its management secret.

## Dependency choices

RustCrypto `sha2` and `hmac` supply the derivations, `hpke` (RFC 9180) seals the
notices, `hex` the strict text form and `zeroize` wipes secrets. No local cryptographic primitives. See
[the contract](docs/CONTRACT.md).

## Continuous verification

Dependency updates follow main and are tested against one CI-resolved lockfile.
Line and branch coverage target 100%; failures remain blocking. See
[the coverage contract](docs/COVERAGE.md) for measurement and exclusions.

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt),
with the incorporated [GPL version 3](LICENSES/GPL-3.0-only.txt).
Combined works may link statically or dynamically without relinking duties;
library modifications stay LGPL.
See [licensing notes](LICENSE.md).
