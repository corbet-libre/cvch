//! Authenticated vouchers with minimal output and caller-owned usage state.
//!
//! The sponsor signs a voucher code off-band. The redeemer presents it once,
//! bound to their member id. The host owns atomic single-use storage; the
//! library owns format, expiry, member binding and attestation bytes without
//! sponsor identity.

#![forbid(unsafe_code)]

/// Canonical text form of a voucher for pasting or scanning.
pub mod code;

/// General reusable vouchers with caller-selected entitlements and usage ceilings.
pub mod grants;

/// Original purpose-bound role invitations authenticated by the Policy signer.
pub mod role;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Voucher as issued by a sponsor. The code is presented once by the redeemer.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Voucher {
    /// Opaque voucher id, unique per issuance.
    pub id: String,
    /// Expiry as unix seconds per host clock.
    pub valid_until: u64,
    /// Sponsor-approved recipient binding, computed with `member_binding`.
    pub member_binding: String,
    /// Sponsor signature over issuance bytes (64 bytes, host verifies with sponsor key).
    pub signature: Vec<u8>,
}

/// Errors carry no sponsor identity or voucher secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Malformed voucher, bad signature, expired or already spent.
    /// Uniform to avoid oracle queries.
    #[error("voucher rejected")]
    Rejected,
}

/// Canonical issuance bytes the sponsor signs.
#[must_use]
pub fn issuance_bytes(
    voucher_id: &str,
    valid_until: u64,
    community_id: &str,
    binding: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "cvch.issuance.v2",
        voucher_id,
        valid_until,
        community_id,
        binding,
    ]))
    .expect("JSON serializes")
}

/// Verify sponsor signature and expiry. Returns unit on success.
/// Single-use enforcement belongs in the host atomic store; call this first.
pub fn verify(
    voucher: &Voucher,
    sponsor_key: &VerifyingKey,
    community_id: &str,
    member_id: &[u8],
    now_secs: u64,
) -> Result<(), Error> {
    if voucher.id.is_empty()
        || voucher.id.len() > 128
        || member_id.is_empty()
        || member_id.len() > 1024
        || voucher.member_binding != member_binding(&receipt_id(&voucher.id), member_id)
    {
        return Err(Error::Rejected);
    }
    if now_secs >= voucher.valid_until {
        return Err(Error::Rejected);
    }
    let msg = issuance_bytes(
        &voucher.id,
        voucher.valid_until,
        community_id,
        &voucher.member_binding,
    );
    let sig = Signature::from_slice(&voucher.signature).map_err(|_| Error::Rejected)?;
    sponsor_key
        .verify(&msg, &sig)
        .map_err(|_| Error::Rejected)?;
    Ok(())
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

/// Successful redemption: member-bound proof input for cvld issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption {
    /// `member_binding(receipt, member)` — what the host attests.
    pub binding: String,
    /// Voucher expiry, carried into the attestation.
    pub valid_until: u64,
}

/// One audited redemption path: verify, atomically claim, then bind.
/// Failed verification never touches the store, so it cannot burn a
/// voucher. The first claim wins globally; later attempts — same or
/// different member — are rejected as spent.
pub fn redeem<S: SpendStore>(
    store: &mut S,
    voucher: &Voucher,
    sponsor_key: &VerifyingKey,
    community_id: &str,
    member_id: &[u8],
    now_secs: u64,
) -> Result<Redemption, Error> {
    verify(voucher, sponsor_key, community_id, member_id, now_secs)?;
    let receipt = receipt_id(&voucher.id);
    if !store.try_claim(&receipt) {
        return Err(Error::Rejected);
    }
    Ok(Redemption {
        binding: member_binding(&receipt, member_id),
        valid_until: voucher.valid_until,
    })
}

/// Attestation bytes the host signs with Ed25519 for cvld issuance.
/// Contains binding and expiry only: no sponsor identity, no voucher secret.
#[must_use]
pub fn attestation_bytes(binding: &str, valid_until: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "cvch.attestation.v1",
        binding,
        valid_until
    ]))
    .expect("JSON serializes")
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
