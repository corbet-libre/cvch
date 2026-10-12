//! Role invitations extend the original voucher receipt/member binding. Policy
//! authorizes issuance and owns its persistent signer; the host owns atomic
//! redemption and lifecycle persistence. No sponsor/source community is emitted.
use crate::{Error, SpendStore, member_binding, receipt_id};
use serde::{Deserialize, Serialize};

/// The signed use of a role invitation, not a caller's authorization to issue it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// The platform operator becomes the genuine first root member.
    BootstrapRoot,
    /// The community founder becomes an admin after ordinary joining.
    FounderAdmin,
    /// An active community admin joins/renews the internal root board as member.
    RootBoardMember,
}

impl Purpose {
    /// Canonical register role carried in the signature alongside its purpose.
    /// The membership owner still controls the actual admission and role write.
    pub fn role(self) -> &'static str {
        match self {
            Self::BootstrapRoot => "root",
            Self::FounderAdmin => "admin",
            Self::RootBoardMember => "member",
        }
    }
}

/// Inputs to the original Policy signer. Community/member binding and purpose
/// come from its authenticated creation/renewal flow, never an unchecked request.
pub struct Invitation<'a> {
    /// Opaque identifier, unique across all voucher versions in the host scope.
    pub id: &'a str,
    /// Target community; root-board invitations contain only `root` here.
    pub community: &'a str,
    /// Original `member_binding(receipt_id(id), member)`.
    pub member_binding: &'a str,
    /// Exact role/context pair to sign.
    pub purpose: Purpose,
    /// Issuance time, also used for the existing COSE protected metadata.
    pub issued_at: u64,
    /// Exclusive redemption deadline, also used by the COSE envelope.
    pub valid_until: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    domain: Domain,
    id: String,
    community: String,
    member_binding: String,
    purpose: Purpose,
    role: String,
    issued_at: u64,
    valid_until: u64,
}

#[derive(Serialize, Deserialize)]
enum Domain {
    #[serde(rename = "cvch.role.v3")]
    RoleV3,
}

/// Canonical payload for Policy's existing `Kind::Credential` COSE signing.
/// No signing key is accepted or created by this leaf.
pub fn issuance_bytes(invitation: &Invitation<'_>) -> Result<Vec<u8>, Error> {
    validate(invitation)?;
    serde_json::to_vec(&Payload {
        domain: Domain::RoleV3,
        id: invitation.id.into(),
        community: invitation.community.into(),
        member_binding: invitation.member_binding.into(),
        purpose: invitation.purpose,
        role: invitation.purpose.role().into(),
        issued_at: invitation.issued_at,
        valid_until: invitation.valid_until,
    })
    .map_err(|_| Error::Rejected)
}

fn validate(invitation: &Invitation<'_>) -> Result<(), Error> {
    if invitation.id.is_empty()
        || invitation.id.len() > 128
        || invitation.community.is_empty()
        || invitation.community.len() > csgn::MAX_ISSUER_LEN
        || invitation.community.chars().any(char::is_control)
        || invitation.member_binding.len() != 64
        || !invitation
            .member_binding
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || invitation.issued_at >= invitation.valid_until
        || invitation.valid_until > i64::MAX as u64
        || (invitation.purpose == Purpose::RootBoardMember && invitation.community != "root")
    {
        return Err(Error::Rejected);
    }
    Ok(())
}

/// Authenticated redemption context selected by the hosting service.
pub struct Context<'a> {
    /// Community whose membership will be changed.
    pub community: &'a str,
    /// Actual passport-derived community member, not a voucher-selected identity.
    pub member: &'a [u8],
    /// Exact allowed use at this endpoint.
    pub purpose: Purpose,
    /// Authoritative current time.
    pub now: u64,
}

/// Verified but unspent invitation. This is not admission or role authority.
/// The host must atomically consume its receipt with its resumable lifecycle
/// record before granting the role. No serialized or caller-created equivalent
/// can substitute for this value.
pub struct Verified {
    receipt: String,
    binding: String,
    community: String,
    purpose: Purpose,
    valid_until: u64,
}

impl Verified {
    /// Original version-independent receipt key for the atomic spend store.
    pub fn receipt(&self) -> &str {
        &self.receipt
    }
    /// Original member-bound, sponsor-free attestation binding.
    pub fn binding(&self) -> &str {
        &self.binding
    }
    /// The authenticated target community.
    pub fn community(&self) -> &str {
        &self.community
    }
    /// Signed role/context binding.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    /// Exclusive redemption deadline, not a membership lease.
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
}

/// Verify original COSE bytes, recipient, target, role/context and exact deadline.
/// The independently configured ring is the authorized Policy issuer. Root-board
/// membership requires a holder-bound CPSD credential, not a transferable voucher.
pub fn verify(cose: &[u8], ring: &csgn::KeyRing, context: &Context<'_>) -> Result<Verified, Error> {
    if cose.len() > 4096 || context.member.is_empty() || context.member.len() > 1024 {
        return Err(Error::Rejected);
    }
    if context.purpose == Purpose::RootBoardMember {
        return Err(Error::Rejected);
    }
    let signed = ring
        .verify(cose, csgn::Kind::Credential, context.now)
        .map_err(|_| Error::Rejected)?;
    let payload: Payload = serde_json::from_slice(signed.payload()).map_err(|_| Error::Rejected)?;
    let canonical = issuance_bytes(&Invitation {
        id: &payload.id,
        community: &payload.community,
        member_binding: &payload.member_binding,
        purpose: payload.purpose,
        issued_at: payload.issued_at,
        valid_until: payload.valid_until,
    })?;
    let receipt = receipt_id(&payload.id);
    if canonical != signed.payload()
        || payload.community != context.community
        || payload.purpose != context.purpose
        // Unreachable: the canonical-bytes equality above forces the signed role to equal the purpose's role.
        || payload.role != context.purpose.role()
        || payload.member_binding != member_binding(&receipt, context.member)
        || payload.issued_at != signed.issued_at()
        || payload.valid_until != signed.valid_until()
        // Unreachable: csgn KeyRing::verify already rejects a time outside [issued_at, valid_until), and the two checks above equate those with the payload.
        || context.now < payload.issued_at
        || context.now >= payload.valid_until
    {
        return Err(Error::Rejected);
    }
    Ok(Verified {
        receipt,
        binding: payload.member_binding,
        community: payload.community,
        purpose: payload.purpose,
        valid_until: payload.valid_until,
    })
}

/// Successful original atomic spend. No sponsor identity, key or source
/// community can be obtained from this result. It is still not membership.
pub struct Redemption(Verified);

impl Redemption {
    /// Target community authorized by the consumed invitation.
    pub fn community(&self) -> &str {
        self.0.community()
    }
    /// Signed use and role of the consumed invitation.
    pub fn purpose(&self) -> Purpose {
        self.0.purpose()
    }
    /// Original member binding.
    pub fn binding(&self) -> &str {
        self.0.binding()
    }
    /// Redemption expiry, separate from the service's membership lifetime.
    pub fn valid_until(&self) -> u64 {
        self.0.valid_until()
    }
}

/// Original verify-before-spend path for a host whose durable lifecycle commit
/// is coordinated by its SpendStore. Failed verification never burns a receipt.
pub fn redeem<S: SpendStore>(
    store: &mut S,
    cose: &[u8],
    ring: &csgn::KeyRing,
    context: &Context<'_>,
) -> Result<Redemption, Error> {
    let verified = verify(cose, ring, context)?;
    if !store.try_claim(verified.receipt()) {
        return Err(Error::Rejected);
    }
    Ok(Redemption(verified))
}

#[cfg(test)]
#[path = "tests/role.rs"]
mod tests;
