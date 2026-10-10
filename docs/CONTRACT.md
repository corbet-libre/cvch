# Voucher domain contract

See [README](../README.md) for the current reusable API and tested boundaries.
V2 remains one-use member-bound. V3 general grants carry signed entitlements and
issuer ceiling, with a caller ceiling that can only tighten it. Privacy projection
and HMAC state identities live in cvch; atomic state/persistence belongs to caller.
Raw provider input remains RAM-only and full available data is opt-in. No external
calls, custody, blind issuance or issuer-unlinkability construction is claimed.
No deployment/publication/live issuance is authorized by implementation work.
