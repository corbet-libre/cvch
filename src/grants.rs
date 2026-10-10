//! General signed grants. The v3 format deliberately differs from legacy one-use
//! vouchers: applications must not reinterpret a v2 voucher as a reusable grant.
use crate::Error;
use cfbk::cost::{Amount, Price, Quote, Unit};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Issuer-authenticated grant payload. No automatic Debug leakage.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Grant {
    /// Issuer-unique opaque grant ID.
    pub id: String,
    /// Signed application policy scope.
    pub scope: String,
    /// Earliest redemption time, Unix seconds.
    pub valid_from: u64,
    /// Exclusive end of validity, Unix seconds.
    pub valid_until: u64,
    /// Issuer-authorized maximum distinct registrations/uses.
    pub maximum: u64,
    /// Optional signed recipient constraint, supplied as an opaque host binding.
    pub recipient: Option<String>,
    /// Arbitrary issuer-authenticated entitlements, interpreted inside caller domain policy.
    pub entitlements: BTreeMap<String, serde_json::Value>,
    /// Issuer extension fields, available in explicitly complete output.
    pub extensions: BTreeMap<String, serde_json::Value>,
    /// Ed25519 signature over `signing_bytes`, excluded from its signed payload.
    pub signature: Vec<u8>,
}

/// Deterministic, versioned signed payload. All nested JSON objects are sorted;
/// JSON scalar representation is the owned wire contract, not an external standard.
pub fn signing_bytes(grant: &Grant) -> Vec<u8> {
    let mut payload = serde_json::json!([
        "cvch.grant.v3",
        grant.id,
        grant.scope,
        grant.valid_from,
        grant.valid_until,
        grant.maximum,
        grant.recipient,
        grant.entitlements,
        grant.extensions
    ]);
    payload.sort_all_objects();
    serde_json::to_vec(&payload).expect("JSON values serialize")
}

/// Caller-selected task, including the stricter of caller and signed usage ceilings.
pub struct Request<'a> {
    /// Expected authenticated scope.
    pub scope: &'a str,
    /// Stable opaque registration ID; retries are idempotent.
    pub registration: &'a str,
    /// Expected opaque recipient binding, when the grant constrains a recipient.
    pub recipient: &'a str,
    /// Caller ceiling; may tighten but cannot increase the signed maximum.
    pub maximum: u64,
    /// Entitlements required by the application; missing fields reject before claiming.
    pub fields: &'a [&'a str],
    /// Return complete authenticated payload as well as the selected projection.
    pub complete: bool,
}

/// Minimal record for the caller's atomic usage state, containing no voucher payload.
pub struct Claim<'a> {
    /// Scoped, keyed comparison identity, independent of recipient/registration.
    pub key: &'a str,
    /// Caller-provided idempotent registration identity.
    pub registration: &'a str,
    /// Effective maximum distinct registrations.
    pub maximum: u64,
    /// Exclusive expiry; host retains consumed state for the required replay horizon.
    pub valid_until: u64,
    /// Digest of the entire authenticated grant and effective policy. Conflicting
    /// reuse of an issuer ID must be rejected, even under the same registration.
    pub terms: &'a str,
}

/// Atomic caller state; no direct persistence lives in this library.
pub trait Usage {
    /// Reserve one use up to the ceiling, or return true for an identical retry.
    /// Fail closed for unavailable state, changed terms or exhausted allowance.
    fn reserve(&mut self, claim: Claim<'_>) -> bool;
}

/// Domain result after authentication, projection and successful atomic reservation.
/// Complete provider information remains a private transient value.
pub struct Redeemed {
    projection: Projection,
}
struct Projection {
    entitlements: BTreeMap<String, serde_json::Value>,
    valid_from: u64,
    valid_until: u64,
    complete: Option<Grant>,
}
impl Redeemed {
    /// Selected authenticated entitlements only.
    pub fn entitlements(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.projection.entitlements
    }
    /// Authenticated validity period, with an exclusive end.
    pub fn period(&self) -> (u64, u64) {
        (self.projection.valid_from, self.projection.valid_until)
    }
    /// Complete authenticated payload, only when explicitly requested.
    pub fn complete(&self) -> Option<&Grant> {
        self.projection.complete.as_ref()
    }
}

/// RAM-only verifier. Identity blinding is independent from the issuer signing key.
pub struct Service {
    issuer: VerifyingKey,
    domain: String,
    key: Zeroizing<Vec<u8>>,
}
impl Service {
    /// Configure a trusted issuer, its stable identity domain and >=32 random bytes
    /// of caller blinding material. Share domains only for the same real issuer
    /// identity space. Key rotation requires an explicit host state migration.
    pub fn new(issuer: VerifyingKey, domain: String, key: Vec<u8>) -> Result<Self, Error> {
        if domain.is_empty() || key.len() < 32 {
            return Err(Error::Rejected);
        }
        Ok(Self {
            issuer,
            domain,
            key: Zeroizing::new(key),
        })
    }
    fn blind(&self, purpose: &str, data: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts key length");
        for item in [
            b"cvch.v3".as_slice(),
            self.domain.as_bytes(),
            purpose.as_bytes(),
            data,
        ] {
            mac.update(&(item.len() as u64).to_be_bytes());
            mac.update(item);
        }
        hex::encode(mac.finalize().into_bytes())
    }
    /// Validate bounded payload/signature, project requested meaning and atomically claim.
    /// Upstream Ed25519 performs cryptography; arbitrary caller JSON cannot bypass it.
    pub fn redeem(
        &self,
        grant: &Grant,
        request: &Request<'_>,
        store: &mut impl Usage,
        now: u64,
    ) -> Result<Redeemed, Error> {
        let (projection, signed) = self.verify(grant, request, now)?;
        let maximum = grant.maximum.min(request.maximum);
        let key = self.blind(
            "grant-identity",
            &serde_json::to_vec(&[request.scope, &grant.id]).expect("strings serialize"),
        );
        let terms = self.blind(
            "grant-terms",
            &serde_json::to_vec(&(signed, maximum)).expect("bytes serialize"),
        );
        if !store.reserve(Claim {
            key: &key,
            registration: request.registration,
            maximum,
            valid_until: grant.valid_until,
            terms: &terms,
        }) {
            return Err(Error::Rejected);
        }
        Ok(Redeemed { projection })
    }
    /// Verify a supplied fixture with the real signature, policy and projection
    /// path. The explicit usage outcome models caller-owned atomic state; no
    /// state port or provider is invoked and no production redemption is created.
    pub fn simulate(
        &self,
        grant: &Grant,
        request: &Request<'_>,
        usage: SimulatedUsage,
        now: u64,
    ) -> Result<Simulation, Error> {
        let (projection, _) = self.verify(grant, request, now)?;
        match usage {
            SimulatedUsage::Available | SimulatedUsage::IdenticalRetry => {
                Ok(Simulation { projection })
            }
            SimulatedUsage::Rejected => Err(Error::Rejected),
        }
    }
    fn verify(
        &self,
        grant: &Grant,
        request: &Request<'_>,
        now: u64,
    ) -> Result<(Projection, Vec<u8>), Error> {
        if grant.id.is_empty()
            || grant.id.len() > 128
            || request.scope.is_empty()
            || grant.scope != request.scope
            || request.registration.is_empty()
            || grant.maximum == 0
            || request.maximum == 0
            || grant.valid_from > now
            || now >= grant.valid_until
            || grant
                .recipient
                .as_deref()
                .is_some_and(|r| r != request.recipient)
        {
            return Err(Error::Rejected);
        }
        let signed = signing_bytes(grant);
        if signed.len() > 65536 {
            return Err(Error::Rejected);
        }
        let signature = Signature::from_slice(&grant.signature).map_err(|_| Error::Rejected)?;
        self.issuer
            .verify_strict(&signed, &signature)
            .map_err(|_| Error::Rejected)?;
        let mut entitlements = BTreeMap::new();
        for field in request.fields {
            entitlements.insert(
                (*field).into(),
                grant
                    .entitlements
                    .get(*field)
                    .ok_or(Error::Rejected)?
                    .clone(),
            );
        }
        Ok((
            Projection {
                entitlements,
                valid_from: grant.valid_from,
                valid_until: grant.valid_until,
                complete: request.complete.then(|| grant.clone()),
            },
            signed,
        ))
    }
}

/// Explicit local fee preview: no external provider service is called.
pub fn preview(unit: Unit, binding: String, valid_until: u64) -> Quote {
    Quote {
        price: Price::Exact(Amount { unit, atoms: 0 }),
        source: "local signature verification; no third-party call".into(),
        binding,
        valid_until,
    }
}
/// Explicit fixture for the host's atomic usage decision.
pub enum SimulatedUsage {
    /// A new registration fits within the authenticated and requested ceiling.
    Available,
    /// An identical registration and identical terms were previously reserved.
    IdenticalRetry,
    /// Exhausted, conflicting or unavailable host state refuses the claim.
    Rejected,
}
/// Verified fixture projection. Cannot construct a real redemption.
pub struct Simulation {
    projection: Projection,
}
impl Simulation {
    /// Selected fixture entitlements, using the real projection path.
    pub fn entitlements(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.projection.entitlements
    }
    /// Fixture validity period, with an exclusive end.
    pub fn period(&self) -> (u64, u64) {
        (self.projection.valid_from, self.projection.valid_until)
    }
    /// Complete fixture payload, only when explicitly requested.
    pub fn complete(&self) -> Option<&Grant> {
        self.projection.complete.as_ref()
    }
}

#[cfg(test)]
#[path = "tests/grants.rs"]
mod tests;
