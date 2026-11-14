# cvch — reusable voucher expertise

Member-bound voucher links for admission. No database connections or hidden
persistence: the host supplies the atomic store; the application chooses what to retain.

| Format | Usage contract |
|---|---|
| `link` (the voucher) | Unguessable link (256-bit secret and the issuer device's HPKE key in the URL fragment) with uses, duration, sign-off and revocation. The host stores a lookup id and hashes only and never an issuer; the newcomer seals a notice to the issuer's device; the issuer's device records the spend and the bond. `LinkStore` (host, atomic) and `Allowance` (accounting lane) ports. |

The signed v2 voucher and its text form are gone: `link` replaced them. The v3 `grants` API and the `role` port described in older revisions are not in the current source, which has the `link` module only. No blind issuance, custody or transferable
monetary balance is invented.

## Privacy and costs

The voucher link keeps its secrets in the URL fragment; the host stores a lookup id and
hashes only. All data stays in RAM unless the caller decides to persist it. Operator
secrets never enter output. No network provider or remote price lookup is implicitly
activated; use cfbk to select eligible mechanisms.

## Integration arsenal and tests

Built-in formats integrate maintained `ed25519-dalek`, `hmac`, `sha2`, serde and
cfbk. Vendor coupon APIs, signed JWT/COSE vouchers and Privacy Pass credentials
have different semantics: implement explicit adapters rather than reinterpret
these formats. Privacy Pass verification belongs to cpps; payment collection to
cpmt/crpt. A catalogue candidate is not a working vendor integration.

Tests live in `src/tests/` and `tests/`; see `docs/COVERAGE.md`. No live issuance,
provider sandbox or billable operation was executed.

See the [mechanism and credential catalogue](docs/PROVIDERS.md) for implemented
formats, researched upstream alternatives and their explicit adoption limits.
