# Voucher contract

A voucher is a link. The host stores a `Link` record per issued link: the
lookup id, a hash of the redemption secret, community, issuer, options
(uses 1..=1000, lifetime up to 366 days, sign-off), revocation flag, the
waiting applicants and the completed admissions. It never stores the link
secret and cannot derive the bond.

## Rules

* The host record holds the lookup id, hashes of the redemption and management
  secrets, community, options, revocation flag, waiting and admitted people
  with their opaque sealed notices. It stores no issuer, link secret, public
  key or bond.
* Creation is authorised through `Allowance::can_issue` for the authenticated
  member, who is not stored. ALPHA-BLOCKER: the accounting lane replaces this
  with a zero-knowledge proof that some member has allowance.
* On the device, uses must not exceed the remaining allowance, and the device
  revokes its open links when the allowance reaches zero. A bounded overshoot
  from concurrent uses is counted as permanently lost, never refused.
* Presenting a link checks id and redemption secret, community, expiry,
  revocation and free uses. Without sign-off the applicant is admitted; with
  sign-off a slot is held and nothing is taken until the issuer's device
  confirms.
* A decline releases the slot and takes nothing. Revoking releases waiting
  applicants; completed admissions stay and the admitted person may present
  again (outcome `Known`).
* Sign-off is fixed by use count unless the host passes `may_set_signoff`.
* Every failure is `Error::Rejected`.

## Ownership and proof limits

Home: `cvld` -> `cmty` -> `cgts`. The durable, atomic `LinkStore` and the
accounting `Allowance` are composition obligations of the host; the in-memory
fixtures do not establish restart or multi-process safety. Allowance limits,
success proofs, obligations and rewards belong to the accounting lane.
