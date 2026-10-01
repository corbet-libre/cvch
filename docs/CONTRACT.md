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

## Ownership and proof limits

Home: `cvld` → `cmty` → `cgts`. All issuer categories use this one mechanism;
`crbk` supplies quotas/expiry and `cfbk` owns any provider ordering/fallback.
Forum does not own membership sponsorship policy.

The library authenticates against a sponsor public key supplied by the host;
it implements no blind issuance or issuer directory. Omission from the
attestation is not a proof of anonymity against a verifier that already knows
the key-to-sponsor mapping. The durable, cross-process `SpendStore` adapter is
a composition obligation through the storage owner and `crlt`. In-memory
fixture success must not be reported as restart or concurrent-server safety.
