# Agent instructions

Write all code comments and documentation in English.

## Product boundary

- cvch is the reusable voucher leaf under cvld/cmty/cgts. crbk owns
  community rules (who may sponsor, quotas, expiry policy, the sign-off and
  visibility settings); cvch owns the link format, its state machine and the
  ports. The accounting lane owns allowance, obligations and rewards behind
  the `Allowance` port.
- The link secret never reaches a host: store and logs see only the lookup id
  and a hash of the redemption secret. The bond secret stays on the devices.
  Errors are uniform; no secret, id or sponsor enters errors, logs or fixtures.
- The host owns atomic durable storage. Concurrent presentations cannot take
  more uses than the link carries.
- This crate is LGPL-3.0-only WITH LGPL-3.0-linking-exception: combined works
  may link statically or dynamically without relinking duties; library
  modifications stay LGPL. Do not add implementation code available
  only under the full GPL or AGPL.
- No live issuance in tests. Fixtures only.
