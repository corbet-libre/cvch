# Voucher domain contract

See [README](../README.md) for the current reusable API and tested boundaries.
V2 remains one-use member-bound. V3 general grants carry signed entitlements and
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
