# Voucher contract

The v2 issuance signature binds the voucher ID, redemption deadline, community
and intended recipient's `member_binding`. The host supplies the authenticated
member independently of the voucher. Verification rejects a different member,
community, changed binding, invalid signature or expired voucher before calling
the host's atomic first-claim store. A failed attempt burns nothing; replay fails.
The voucher binding and receipt use existing RustCrypto SHA-256, and signatures
use ed25519-dalek. No cryptographic primitive is implemented here.

The redemption deadline is protocol time, measured in seconds so a sponsor can
withdraw an unused invitation at its specified expiry. It is never stored as a
member activity time or used as the membership gate's validity. The host chooses
a day-granularity gate lifetime from current community policy. Only an opaque
spent marker and current gate metadata may survive redemption; no sponsor key,
voucher ID or signature is retained in member state.
