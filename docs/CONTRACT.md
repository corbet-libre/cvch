# Voucher domain contract

See [README](../README.md) for the current reusable API and tested boundaries.
The voucher itself is the `link` module (below). V3 general grants carry signed entitlements and
issuer ceiling, with a caller ceiling that can only tighten it. Privacy projection
and HMAC state identities live in cvch; atomic state/persistence belongs to caller.
Raw provider input remains RAM-only and full available data is opt-in. No external
calls, custody, blind issuance or issuer-unlinkability construction is claimed.
No deployment/publication/live issuance is authorized by implementation work.

The original `role` port verifies `cvch.role.v3` invitations using an independently
configured current Policy COSE key ring. BootstrapRoot and FounderAdmin bind the
exact target community, original member binding, purpose, role and exclusive
redemption deadline. The private Verified result is unspent: the host must join
its original receipt claim with genuine admission, role and creation-state changes
in the same atomic transaction. Verification alone never grants membership.
RootBoardMember invitations remain refused; root-board admission requires its
separate holder-bound CPSD credential. This port preserves the v2 receipt namespace
and does not introduce a new issuer, signing primitive or persistent voucher store.

## Voucher links

The host record holds the lookup id, hashes of the redemption and management
secrets, community, options, revocation flag and the waiting and admitted people
with their opaque sealed notices. It stores no issuer, link secret, public key
or bond. The link text (`cvch3.` + secret + the issuer device's HPKE public key + the issuer's opaque community member id)
stays in the URL fragment. Creation is authorised through `Allowance::can_issue`
for the authenticated member, who is not stored (ALPHA-BLOCKER: the accounting
lane replaces this with a zero-knowledge proof that some member has allowance).
On the issuer's device uses must not exceed the remaining allowance, the device
revokes open links when the allowance reaches zero, and a bounded overshoot from
concurrent uses is counted as permanently lost. Presenting a link checks id and
redemption secret, community, expiry, revocation and free uses; without sign-off
the applicant is admitted, with sign-off a slot is held until the issuer's device
confirms with its management secret. A decline takes nothing; revoking releases
waiting applicants and completed admissions stay. Sign-off is fixed by use count
unless the host passes `may_set_signoff` (admins and roots). Every failure is
`Error::Rejected`. In visible mode only, the issuer's device signs
`endorsement_bytes` for the newcomer's profile.
