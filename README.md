# cvch

**One-use member-bound voucher redemption for cvld/cfrm admission.**

`cfrm` owns who may sponsor and policy. `cvch` proves a voucher was validly
redeemed for one member, once, without revealing sponsor identity.

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt),
with the incorporated [GPL version 3](LICENSES/GPL-3.0-only.txt).
Combined works may link statically or dynamically without relinking duties;
library modifications stay LGPL.
See [licensing notes](LICENSE.md).

The v2 sponsor signature includes `member_binding(receipt_id(id), member_id)`.
The verifier receives the authenticated community-local recipient separately;
intercepting a voucher or replacing its binding does not authorize redemption.
The host atomically spends the receipt only after this check. Redemption expiry
is a deadline for using the invitation, not the member's gate validity; the
community's rulebook supplies that separate lifetime.
