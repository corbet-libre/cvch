//! Vouchers: one general link primitive.
//!
//! [`link`] is the voucher: an unguessable link with uses, duration, sign-off
//! and revocation, over host-owned atomic storage and an accounting port.

#![forbid(unsafe_code)]

/// The one voucher: unguessable link, uses, duration, sign-off, revocation.
pub mod link;

/// Errors carry no sponsor identity or voucher secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Malformed, forged, expired, revoked, exhausted or unknown voucher.
    /// Uniform to avoid oracle queries.
    #[error("voucher rejected")]
    Rejected,
}

#[cfg(test)]
mod tests;
