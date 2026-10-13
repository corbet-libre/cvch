# cvch — reusable voucher expertise

Authenticated vouchers and caller-selected entitlements, with opaque atomic
usage records and explicit information projection. No database connections or
hidden persistence. The issuer signs with maintained Ed25519; the application
chooses what a voucher means and what to retain.

| Format | Usage contract |
|---|---|
| `link` (the voucher) | Unguessable link (256-bit secret and the issuer device's HPKE key in the URL fragment) with uses, duration, sign-off and revocation. The host stores a lookup id and hashes only and never an issuer; the newcomer seals a notice to the issuer's device; the issuer's device records the spend and the bond. `LinkStore` (host, atomic) and `Allowance` (accounting lane) ports. |
| `role` | Original purpose-bound role invitations; retire when community creation stops using them. |
| `grants::Grant` | Signed scope, time period, optional recipient, issuer use ceiling, arbitrary entitlements and extensions. Caller may tighten the ceiling and request specific fields. |

The signed v2 voucher and its text form are gone: `link` replaced them. No blind issuance, custody or transferable
monetary balance is invented. The configured verifier knows the issuer key;
minimal outputs omit it, which is not cryptographic issuer unlinkability.

## General flow

An issuer creates a `Grant`, signs `grants::signing_bytes`, and supplies the wire
object. Signing bytes sort all nested JSON objects through maintained serde_json;
this exact versioned encoding is the owned format, not a claim of an external
canonical-JSON standard. All integer fields retain their full integer precision.
The verifier uses strict upstream Ed25519 verification and rejects malformed,
expired, wrong-scope, wrong-recipient, excessive or incomplete grants before
calling state. Hosts bound wire bodies before deserializing untrusted requests;
the library additionally limits its signed payload to 64 KiB.

Configure `grants::Service` with the trusted issuer key, stable real issuer identity
domain and an independent random blinding key of at least 32 bytes. Request the
scope, opaque registration identity, optional recipient binding, ceiling and
entitlement fields. `redeem` returns the selected fields and period after atomic
reservation. Level/period are examples, not fixed application policy.

`Usage::reserve` receives only a scoped HMAC comparison key, opaque registration,
effective maximum, expiry and keyed terms digest. It atomically checks and reserves
up to min(signed ceiling, caller ceiling), treating identical retries idempotently.
Changed signed terms or effective ceilings under the same issuer ID fail closed.
The host must preserve state across processes/restarts for the required replay
horizon. Do not implement count-then-write. Quota windows, release and migration
are caller policy; they must not silently rearm a still-valid grant.

## Privacy, credentials and costs

Minimal projection is normal. `Request::complete` explicitly returns the entire
authenticated grant, including unknown issuer extension fields. All data stays in
RAM; only the caller decides to persist requested information. Raw Grant and
Redeemed have no Debug implementation. Operator secrets never enter output.
Blinding keys have zeroizing owners; upstream memory copies, host swap and dumps
remain host concerns. Rotating blinding keys or changing issuer identity domains
requires a deliberate host state migration. Credential refresh does not create a
new identity namespace by itself.

`grants::preview` reports exact zero third-party service fee for local signature
verification. CPU/hosting cost is separate. No network provider or remote price
lookup is implicitly activated. Use cfbk to select eligible mechanisms; remote
vendor voucher adapters need their own bound nonzero/zero/unknown fee declaration
before becoming eligible for dispatch.

`grants::Service::simulate` verifies fixture signatures and applies the same
scope, period, recipient and entitlement transformation as redemption. An explicit
`SimulatedUsage` fixture models the host state outcome without invoking a state
port. Its distinct output cannot be converted into a production `Redeemed`. No external sandbox is needed for local Ed25519.
Fixture keys must never be deployed as production trust anchors.

## Integration arsenal and tests

Built-in formats integrate maintained `ed25519-dalek`, `hmac`, `sha2`, serde and
cfbk. Vendor coupon APIs, signed JWT/COSE vouchers and Privacy Pass credentials
have different semantics: implement explicit adapters rather than reinterpret
these formats. Privacy Pass verification belongs to cpps; payment collection to
cpmt/crpt. A catalogue candidate is not a working vendor integration.

Tests cover real signature verification, tampering, membership/recipient and
scope binding, time limits, rich/minimal projections, duplicate/changed terms,
concurrent X>1 claims and existing single-use behavior. Native and Wasm suites run
in CI. No live issuance, provider sandbox or billable operation was executed.

See the [mechanism and credential catalogue](docs/PROVIDERS.md) for implemented
formats, researched upstream alternatives and their explicit adoption limits.
