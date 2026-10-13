//! Vouchers: one general link primitive, plus original role invitations.
//!
//! [`link`] is the voucher: an unguessable link with uses, duration, sign-off
//! and revocation, over host-owned atomic storage and an accounting port.
//! [`role`] keeps the original purpose-bound role invitations for community
//! creation until that flow retires them; [`grants`] are general signed grants
//! with host ceilings.

#![forbid(unsafe_code)]

/// General reusable vouchers with caller-selected entitlements and usage ceilings.
pub mod grants;

/// The one voucher: unguessable link, uses, duration, sign-off, revocation.
pub mod link;

/// Original purpose-bound role invitations authenticated by the Policy signer.
pub mod role;

use sha2::{Digest, Sha256};

/// Errors carry no sponsor identity or voucher secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Malformed, forged, expired, revoked, exhausted or unknown voucher.
    /// Uniform to avoid oracle queries.
    #[error("voucher rejected")]
    Rejected,
}

/// Redemption receipt id for host atomic store: hash of voucher id.
/// Concurrent attempts with the same id map to the same key and cannot both win.
#[must_use]
pub fn receipt_id(voucher_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"cvch.receipt.v1\n");
    h.update(voucher_id.as_bytes());
    hex(&h.finalize())
}

/// Member-bound redemption binding: hash of receipt + member.
/// Proves the voucher belongs to this member, not another holder.
#[must_use]
pub fn member_binding(receipt: &str, member_id: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"cvch.binding.v1\n");
    h.update(receipt.as_bytes());
    h.update(b"\n");
    h.update(member_id);
    hex(&h.finalize())
}

/// Host-owned single-use store. The host (e.g. cvld's receipt domain)
/// implements atomic first-claim-wins durably; the library only computes
/// keys. Returns `true` when this caller won the claim, `false` when spent.
/// Must survive restarts — a process-local store would re-arm vouchers.
pub trait SpendStore {
    /// Atomically claim `receipt`. Returns `true` when this caller won.
    fn try_claim(&mut self, receipt: &str) -> bool;
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests;
