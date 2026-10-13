# Voucher contract

A voucher is a link. The host stores a `Link` record per issued link: the
lookup id, a hash of the redemption secret, community, issuer, options
(uses 1..=1000, lifetime up to 366 days, sign-off), revocation flag, the
waiting applicants and the completed admissions. It never stores the link
secret and cannot derive the bond.

## Rules

* Issuing spends nothing and is refused when the issuer's `can_issue` is false.
* Presenting a link checks the id and redemption secret, community, expiry,
  revocation, remaining free uses and that the applicant is not the issuer.
  Without sign-off the applicant is admitted and one use is taken; with
  sign-off a slot is held and nothing is taken until the issuer confirms.
* A decline releases the slot and takes nothing. Revoking releases every
  waiting applicant and stops the link; completed admissions stay and the
  admitted person may present again (outcome `Known`) without a further use.
* The use is taken from the allowance at admission through
  `spend_on_admission`; if that fails the admission is undone.
* Sign-off is fixed by use count (`default_signoff`) unless the host passes
  `may_set_signoff` (admins and roots).
* The sponsor's community handle is stored on an admission only when the host
  supplies it, that is, when the visibility setting is on at that moment.
* Every failure is `Error::Rejected`, with no detail about which check failed.

## Ownership and proof limits

Home: `cvld` -> `cmty` -> `cgts`. The durable, atomic `LinkStore` and the
accounting `Allowance` are composition obligations of the host; the in-memory
fixtures do not establish restart or multi-process safety. Allowance limits,
success proofs, obligations and rewards belong to the accounting lane.
