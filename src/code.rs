//! Canonical text form of a voucher, for members to paste or scan.
//!
//! `cvch1.` followed by the unpadded base64url (RFC 4648 section 5) of
//! `0x01 || valid_until (u64, big endian) || id length (u8) || id (UTF-8) ||
//! member binding (32 bytes) || signature (64 bytes)`. Decoding is strict: one
//! spelling per voucher, no padding, whitespace, other alphabets, trailing
//! bytes or non-canonical final bits. Every refusal is the uniform
//! [`Error::Rejected`].
use crate::{Error, Voucher};

/// Versioned prefix of the text form.
pub const PREFIX: &str = "cvch1.";
const VERSION: u8 = 1;
const SIGNATURE: usize = 64;
const BINDING: usize = 32;
/// Longest accepted text form, bounding work before any decoding.
pub const MAXIMUM_LENGTH: usize = 512;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

impl Voucher {
    /// The canonical text form. Refuses a voucher whose fields cannot be encoded
    /// exactly: an empty or oversized id, a binding that is not 64 lowercase
    /// hexadecimal digits, or a signature that is not 64 bytes.
    pub fn to_code(&self) -> Result<String, Error> {
        let id = self.id.as_bytes();
        if id.is_empty() || id.len() > 128 || self.signature.len() != SIGNATURE {
            return Err(Error::Rejected);
        }
        let binding = decode_hex(&self.member_binding)?;
        let mut bytes = Vec::with_capacity(2 + 8 + id.len() + BINDING + SIGNATURE);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.valid_until.to_be_bytes());
        bytes.push(u8::try_from(id.len()).map_err(|_| Error::Rejected)?);
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&binding);
        bytes.extend_from_slice(&self.signature);
        Ok(format!("{PREFIX}{}", encode(&bytes)))
    }

    /// Strictly decode the canonical text form. Signature, expiry and binding
    /// are checked later by [`crate::verify`].
    pub fn from_code(code: &str) -> Result<Self, Error> {
        if code.len() > MAXIMUM_LENGTH {
            return Err(Error::Rejected);
        }
        let body = code.strip_prefix(PREFIX).ok_or(Error::Rejected)?;
        let bytes = decode(body)?;
        let (&version, rest) = bytes.split_first().ok_or(Error::Rejected)?;
        if version != VERSION || rest.len() < 8 + 1 {
            return Err(Error::Rejected);
        }
        let (valid_until, rest) = rest.split_at(8);
        let valid_until = u64::from_be_bytes(valid_until.try_into().map_err(|_| Error::Rejected)?);
        let (&length, rest) = rest.split_first().ok_or(Error::Rejected)?;
        let length = usize::from(length);
        if length == 0 || length > 128 || rest.len() != length + BINDING + SIGNATURE {
            return Err(Error::Rejected);
        }
        let (id, rest) = rest.split_at(length);
        let (binding, signature) = rest.split_at(BINDING);
        Ok(Self {
            id: String::from_utf8(id.to_vec()).map_err(|_| Error::Rejected)?,
            valid_until,
            member_binding: crate::hex(binding),
            signature: signature.to_vec(),
        })
    }
}

fn decode_hex(text: &str) -> Result<[u8; BINDING], Error> {
    let raw = text.as_bytes();
    if raw.len() != BINDING * 2 || !raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::Rejected);
    }
    let mut out = [0u8; BINDING];
    for (slot, pair) in out.iter_mut().zip(raw.chunks(2)) {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *slot = digit(pair[0]) << 4 | digit(pair[1]);
    }
    Ok(out)
}

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let raw = text.as_bytes();
    if raw.len() % 4 == 1 {
        return Err(Error::Rejected);
    }
    let mut values = Vec::with_capacity(raw.len());
    for &b in raw {
        values.push(
            ALPHABET
                .iter()
                .position(|a| *a == b)
                .ok_or(Error::Rejected)? as u32,
        );
    }
    let mut out = Vec::with_capacity(raw.len() / 4 * 3 + 2);
    for chunk in values.chunks(4) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, v)| n | v << (18 - 6 * i));
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    // Exactly one spelling: re-encoding must give the same text (final bits zero).
    if encode(&out) != text {
        return Err(Error::Rejected);
    }
    Ok(out)
}
