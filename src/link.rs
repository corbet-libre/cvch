//! The one general voucher: an unguessable link with caller-set options.
//!
//! # Privacy shape
//!
//! The link text (`cvch2.` plus 64 hex digits of secret plus 64 hex digits of
//! the issuer device's HPKE public key) travels in the URL fragment and never
//! reaches a server. From the 256-bit secret the library derives, with distinct
//! labels, independent values:
//!
//! * a lookup [`LinkId`],
//! * a redemption secret the newcomer presents ([`Presentation`]); the host
//!   keeps only its hash,
//! * a management secret the issuer's device presents ([`Manage`]) to revoke,
//!   list or decide; the host keeps only its hash,
//! * a [`Bond`] secret both devices derive. It is never sent anywhere.
//!
//! The host stores no issuer. The newcomer's device seals a [`Notice`] (member,
//! bond nonce, handle) to the issuer device's HPKE key; the host relays the
//! sealed bytes opaque. The issuer's device opens the notice, establishes the
//! bond and records the spend through the [`Allowance`] port. Only in visible
//! mode does the issuer's device sign an [`endorsement_bytes`] statement for
//! the newcomer's profile; only then can anyone see the pair.
//!
//! Issuing spends nothing. Each actual admission takes one use; an applicant
//! declined at sign-off takes nothing; a revoked link stops while completed
//! admissions stay. Every refusal is the uniform [`Error::Rejected`].
use crate::Error;
use hmac::{Hmac, Mac};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use sha2::{Digest, Sha256};
use std::future::Future;
use zeroize::Zeroizing;

/// Versioned prefix of the text form.
pub const PREFIX: &str = "cvch3.";
/// Bytes of the issuer's opaque community member id inside the link text.
pub const SPONSOR_BYTES: usize = 32;
/// Link secret length in bytes (256 bits).
pub const SECRET_BYTES: usize = 32;
/// Bytes of the issuer device's HPKE public key carried in the link.
pub const PUBLIC_BYTES: usize = 32;
/// Most uses a single link may carry.
pub const MAXIMUM_USES: u32 = 1000;
/// Longest link lifetime in seconds (366 days).
pub const MAXIMUM_DURATION: u64 = 366 * 86_400;
/// Bytes of the fresh value the newcomer's device contributes to the bond.
pub const NONCE_BYTES: usize = 16;
/// Longest sealed notice the host relays, in bytes.
pub const MAXIMUM_NOTICE: usize = 8192;
/// Longest single-use key package a notice may carry, in bytes.
pub const MAXIMUM_KEY_PACKAGE: usize = 4096;
/// Longest welcome a reply may carry, in bytes.
pub const MAXIMUM_WELCOME: usize = 8192;
const FIELD_LIMIT: usize = 128;

fn reject<T>() -> Result<T, Error> {
    Err(Error::Rejected)
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Strict lowercase hex of exactly `N` bytes.
fn unhex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return reject();
    }
    hex::decode_to_slice(text, &mut bytes).map_err(|_| Error::Rejected)?;
    Ok(bytes)
}

fn derive(secret: &[u8; SECRET_BYTES], label: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(secret)
        .expect("HMAC accepts any key length");
    mac.update(b"cvch.link.v3\n");
    mac.update(label.as_bytes());
    mac.finalize().into_bytes().into()
}

fn hash(domain: &str, secret: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b"\n");
    h.update(secret);
    hex(&h.finalize())
}

fn field(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > FIELD_LIMIT {
        return reject();
    }
    Ok(())
}

/// The link secret and the issuer device's public key. Debug output is
/// redacted and memory is wiped on drop.
pub struct Token {
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    public: [u8; PUBLIC_BYTES],
    sponsor: [u8; SPONSOR_BYTES],
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

/// The issuer device's HPKE private key, kept in its vault. Never leaves it.
pub struct IssuerSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for IssuerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuerSecret(..)")
    }
}

impl IssuerSecret {
    /// Bytes for vault custody.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Rebuild from vault custody; the bytes must be a valid key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <X25519HkdfSha256 as KemTrait>::PrivateKey::from_bytes(bytes)
            .map_err(|_| Error::Rejected)?;
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }
}

/// Fresh operating-system entropy for the device flows.
pub fn entropy<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).ok().ok_or(Error::Rejected)?;
    Ok(bytes)
}

impl Token {
    /// Create a fresh link on the issuer's device from operating-system entropy;
    /// `sponsor` is the issuer's opaque community member id.
    pub fn generate(sponsor: [u8; SPONSOR_BYTES]) -> Result<(Self, IssuerSecret), Error> {
        Self::issue(entropy()?, entropy()?, sponsor)
    }

    /// Create a fresh link for the issuer's device from 32 bytes of secret
    /// entropy and 32 bytes of key entropy. An all-zero value (a failed random
    /// source) is refused. Returns the link and the matching private key.
    pub fn issue(
        secret: [u8; SECRET_BYTES],
        key_entropy: [u8; 32],
        sponsor: [u8; SPONSOR_BYTES],
    ) -> Result<(Self, IssuerSecret), Error> {
        if secret.iter().all(|byte| *byte == 0)
            || key_entropy.iter().all(|byte| *byte == 0)
            || sponsor.iter().all(|byte| *byte == 0)
        {
            return reject();
        }
        let (private, public) = X25519HkdfSha256::derive_keypair(&key_entropy);
        let public: [u8; PUBLIC_BYTES] = public.to_bytes().into();
        let token = Self {
            secret: Zeroizing::new(secret),
            public,
            sponsor,
        };
        Ok((
            token,
            IssuerSecret(Zeroizing::new(private.to_bytes().to_vec())),
        ))
    }

    /// Strict parse of the text form: exact prefix, then the secret and the
    /// public key as lowercase hex.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let digits = text.strip_prefix(PREFIX).ok_or(Error::Rejected)?;
        if digits.len() != (SECRET_BYTES + PUBLIC_BYTES + SPONSOR_BYTES) * 2
            || !digits.is_char_boundary(64)
        {
            return reject();
        }
        let (secret, rest) = digits.split_at(SECRET_BYTES * 2);
        let (public, sponsor) = rest.split_at(PUBLIC_BYTES * 2);
        let secret: [u8; SECRET_BYTES] = unhex(secret)?;
        let public: [u8; PUBLIC_BYTES] = unhex(public)?;
        let sponsor: [u8; SPONSOR_BYTES] = unhex(sponsor)?;
        if secret.iter().all(|byte| *byte == 0) || sponsor.iter().all(|byte| *byte == 0) {
            return reject();
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            public,
            sponsor,
        })
    }

    /// The issuer's opaque community member id, carried in the link text so the
    /// newcomer's account can bind its sponsor at admission. The host never sees
    /// the text, so it never learns it.
    #[must_use]
    pub fn sponsor(&self) -> [u8; SPONSOR_BYTES] {
        self.sponsor
    }

    /// The text form that goes after `#` in the invitation URL.
    #[must_use]
    pub fn fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{PREFIX}{}{}{}",
            hex(&*self.secret),
            hex(&self.public),
            hex(&self.sponsor)
        ))
    }

    /// Lookup id the host stores. Independent of every secret.
    #[must_use]
    pub fn id(&self) -> LinkId {
        LinkId(hex(&derive(&self.secret, "id")))
    }

    /// What the issuer's device registers with the host.
    #[must_use]
    pub fn registration(&self) -> Registration {
        Registration {
            id: self.id(),
            verifier: hash("cvch.redeem.verifier.v3", &derive(&self.secret, "redeem")),
            manage_verifier: hash("cvch.manage.verifier.v3", &derive(&self.secret, "manage")),
        }
    }

    /// What the newcomer presents to the host.
    #[must_use]
    pub fn presentation(&self) -> Presentation {
        Presentation {
            id: self.id(),
            secret: Zeroizing::new(derive(&self.secret, "redeem")),
        }
    }

    /// What the issuer's device presents to the host to revoke, list or decide.
    #[must_use]
    pub fn manage(&self) -> Manage {
        Manage {
            id: self.id(),
            secret: Zeroizing::new(derive(&self.secret, "manage")),
        }
    }

    /// Bond secret both devices derive at admission (the link is unique to one
    /// community). The newcomer's `nonce`
    /// reaches the issuer inside the sealed notice; the host cannot compute the
    /// result without the link secret.
    #[must_use]
    pub fn bond(&self, member: &str, nonce: &[u8; NONCE_BYTES]) -> Bond {
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&*self.secret)
            .expect("HMAC accepts any key length");
        mac.update(b"cvch.bond.v3\n");
        mac.update(&(member.len() as u64).to_be_bytes());
        mac.update(member.as_bytes());
        mac.update(nonce);
        Bond(Zeroizing::new(mac.finalize().into_bytes().into()))
    }

    /// Seal `notice` to the issuer's device. The host relays the result opaque.
    pub fn seal(&self, notice: &Notice) -> Result<Vec<u8>, Error> {
        let public = <X25519HkdfSha256 as KemTrait>::PublicKey::from_bytes(&self.public)
            .ok()
            .ok_or(Error::Rejected)?;
        let id = self.id();
        let (encapped, ciphertext) = hpke::single_shot_seal::<Seal0, Kdf, Kem>(
            &OpModeS::Base,
            &public,
            NOTICE_INFO,
            &notice.to_bytes()?,
            id.as_str().as_bytes(),
        )
        .map_err(|_| Error::Rejected)?;
        let mut sealed = encapped.to_bytes().to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }
}

type Seal0 = ChaCha20Poly1305;
type Kdf = HkdfSha256;
type Kem = X25519HkdfSha256;

const NOTICE_INFO: &[u8] = b"cvch.notice.v3";

/// What a newcomer tells the issuer's device, sealed to its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// The newcomer's member pseudonym in the community.
    pub member: String,
    /// The newcomer device's bond contribution.
    pub nonce: [u8; NONCE_BYTES],
    /// The newcomer's chosen community handle, if any.
    pub handle: Option<String>,
    /// A single-use key package of the newcomer's device, empty when the
    /// newcomer offers no direct thread. The host cannot read it: it travels
    /// only inside the sealed notice.
    pub key_package: Vec<u8>,
}

impl Notice {
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        field(&self.member)?;
        let handle = self.handle.as_deref().unwrap_or("");
        if handle.len() > FIELD_LIMIT {
            return reject();
        }
        let mut out = vec![u8::try_from(self.member.len()).map_err(|_| Error::Rejected)?];
        out.extend_from_slice(self.member.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.push(u8::try_from(handle.len()).map_err(|_| Error::Rejected)?);
        out.extend_from_slice(handle.as_bytes());
        if self.key_package.len() > MAXIMUM_KEY_PACKAGE {
            return reject();
        }
        let length = u16::try_from(self.key_package.len()).map_err(|_| Error::Rejected)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.key_package);
        Ok(out)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let take = |at: usize, len: usize| bytes.get(at..at + len).ok_or(Error::Rejected);
        let member_len = usize::from(*bytes.first().ok_or(Error::Rejected)?);
        let member = std::str::from_utf8(take(1, member_len)?).map_err(|_| Error::Rejected)?;
        field(member)?;
        let nonce: [u8; NONCE_BYTES] = take(1 + member_len, NONCE_BYTES)?
            .try_into()
            .map_err(|_| Error::Rejected)?;
        let at = 1 + member_len + NONCE_BYTES;
        let handle_len = usize::from(*bytes.get(at).ok_or(Error::Rejected)?);
        let handle = std::str::from_utf8(take(at + 1, handle_len)?).map_err(|_| Error::Rejected)?;
        let at = at + 1 + handle_len;
        let length = u16::from_be_bytes(take(at, 2)?.try_into().map_err(|_| Error::Rejected)?);
        let length = usize::from(length);
        if length > MAXIMUM_KEY_PACKAGE || bytes.len() != at + 2 + length {
            return reject();
        }
        Ok(Self {
            member: member.to_owned(),
            nonce,
            handle: (!handle.is_empty()).then(|| handle.to_owned()),
            key_package: take(at + 2, length)?.to_vec(),
        })
    }

    /// Open a notice the host relayed, on the issuer's device. Refuses a notice
    /// sealed for another link or community.
    pub fn open(sealed: &[u8], secret: &IssuerSecret, link: &LinkId) -> Result<Self, Error> {
        let private =
            <Kem as KemTrait>::PrivateKey::from_bytes(&secret.0).map_err(|_| Error::Rejected)?;
        let split = <Kem as KemTrait>::EncappedKey::size();
        if sealed.len() <= split {
            return reject();
        }
        let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(&sealed[..split])
            .ok()
            .ok_or(Error::Rejected)?;
        let plain = hpke::single_shot_open::<Seal0, Kdf, Kem>(
            &OpModeR::Base,
            &private,
            &encapped,
            NOTICE_INFO,
            &sealed[split..],
            link.as_str().as_bytes(),
        )
        .map_err(|_| Error::Rejected)?;
        Self::from_bytes(&plain)
    }
}

/// Canonical statement the issuer's device signs in visible mode for the
/// newcomer's profile: "vouched for by <handle>" in this community.
#[must_use]
pub fn endorsement_bytes(community: &str, vouchee: &str, sponsor_handle: &str) -> Vec<u8> {
    let mut out = b"cvch.endorsement.v3\n".to_vec();
    for part in [community, vouchee, sponsor_handle] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

/// Largest credential a lineage snapshot may carry.
pub const MAXIMUM_SNAPSHOT_CREDENTIAL: usize = 2048;

/// The sponsor's community credential as the newcomer received it, with the time the
/// newcomer's device received it. It is evidence for a later reader: the signed
/// credential names the sponsor's handle and the devices the community certified, so
/// once the sponsor has left it still proves which devices were the sponsor's. A reader
/// must verify it against the community's key ring AT `received_at` before trusting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The sponsor's signed community credential (COSE).
    pub credential: Vec<u8>,
    /// Unix seconds when the newcomer's device received it.
    pub received_at: u64,
}

impl Snapshot {
    /// Wire form: received-at (u64 BE), credential length (u16 BE), credential.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.credential.is_empty() || self.credential.len() > MAXIMUM_SNAPSHOT_CREDENTIAL {
            return reject();
        }
        let mut out = self.received_at.to_be_bytes().to_vec();
        out.extend_from_slice(&(self.credential.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.credential);
        Ok(out)
    }

    /// Strict parse of the wire form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 10 {
            return reject();
        }
        let received_at = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Rejected)?);
        let length = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
        if length == 0 || length > MAXIMUM_SNAPSHOT_CREDENTIAL || bytes.len() != 10 + length {
            return reject();
        }
        Ok(Self {
            credential: bytes[10..].to_vec(),
            received_at,
        })
    }
}

/// The sealed reply plaintext of a sponsor who has only an endorsement and
/// optionally the credential snapshot (no thread): a [`Reply`] without a Welcome.
pub fn reply_bytes(endorsement: &Endorsement, credential: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    Reply {
        endorsement: Some(endorsement.clone()),
        credential: credential.map(<[u8]>::to_vec),
        welcome: None,
    }
    .to_bytes()
}

/// Split a reply plaintext into the endorsement and the optional credential bytes.
/// A reply without an endorsement is refused here; read [`Reply`] for the Welcome.
pub fn parse_reply(bytes: &[u8]) -> Result<(Endorsement, Option<Vec<u8>>), Error> {
    let reply = Reply::from_bytes(bytes)?;
    Ok((reply.endorsement.ok_or(Error::Rejected)?, reply.credential))
}

/// Bond secret shared by sponsor and vouchee devices; kept in vault custody.
pub struct Bond(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Bond {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bond(..)")
    }
}

impl Bond {
    /// Secret bytes, for derivation of obligation addresses on the device.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Rebuild from vault custody.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// Largest sealed reply the host relays, in bytes.
pub const MAXIMUM_REPLY: usize = 16384;

const REPLY_INFO: &[u8] = b"cvch.reply.v3";

impl Bond {
    /// The reply key pair both devices of one vouching derive from the bond. The
    /// host never holds the bond, so it can relay a reply but not read it.
    fn reply_keys(&self) -> (<Kem as KemTrait>::PrivateKey, <Kem as KemTrait>::PublicKey) {
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&*self.0)
            .expect("HMAC accepts any key length");
        mac.update(b"cvch.reply.key.v3\n");
        let seed: [u8; 32] = mac.finalize().into_bytes().into();
        X25519HkdfSha256::derive_keypair(&seed)
    }

    /// Seal a reply (for example an [`Endorsement`]) for the other device of
    /// this vouching. `link` binds it to one link.
    pub fn seal_reply(&self, link: &LinkId, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if plain.is_empty() || plain.len() > MAXIMUM_REPLY - 64 {
            return reject();
        }
        let (_, public) = self.reply_keys();
        let (encapped, ciphertext) = hpke::single_shot_seal::<Seal0, Kdf, Kem>(
            &OpModeS::Base,
            &public,
            REPLY_INFO,
            plain,
            link.as_str().as_bytes(),
        )
        .map_err(|_| Error::Rejected)?;
        let mut sealed = encapped.to_bytes().to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// Open a reply relayed by the host. Refuses anything not sealed with this
    /// bond for this link.
    pub fn open_reply(&self, link: &LinkId, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let (private, _) = self.reply_keys();
        let split = <Kem as KemTrait>::EncappedKey::size();
        if sealed.len() <= split || sealed.len() > MAXIMUM_REPLY {
            return reject();
        }
        let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(&sealed[..split])
            .ok()
            .ok_or(Error::Rejected)?;
        hpke::single_shot_open::<Seal0, Kdf, Kem>(
            &OpModeR::Base,
            &private,
            &encapped,
            REPLY_INFO,
            &sealed[split..],
            link.as_str().as_bytes(),
        )
        .map_err(|_| Error::Rejected)
    }
}

const REPLY_VERSION: u8 = 3;
const REPLY_ENDORSEMENT: u8 = 1;
const REPLY_WELCOME: u8 = 2;
const REPLY_CREDENTIAL: u8 = 4;

/// What the sponsor's device leaves for the newcomer, sealed with the bond:
/// the signed endorsement (visible mode) and the Welcome of the direct thread
/// the sponsor created for the newcomer's key package. A later reply replaces an
/// earlier one, so a reply always carries everything the sponsor has to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// "Vouched for by <handle>", when the link is visible.
    pub endorsement: Option<Endorsement>,
    /// The sponsor's signed community credential (lineage evidence, see [`Snapshot`]).
    pub credential: Option<Vec<u8>>,
    /// The Welcome of the direct thread, when the newcomer offered a key package.
    pub welcome: Option<Vec<u8>>,
}

impl Reply {
    /// Wire form: version, flags, then each present part with a 16-bit length.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut flags = 0;
        let mut body = Vec::new();
        if let Some(endorsement) = &self.endorsement {
            flags |= REPLY_ENDORSEMENT;
            let bytes = endorsement.to_bytes()?;
            body.extend_from_slice(
                &u16::try_from(bytes.len())
                    .map_err(|_| Error::Rejected)?
                    .to_be_bytes(),
            );
            body.extend_from_slice(&bytes);
        }
        if let Some(credential) = &self.credential {
            if credential.is_empty() || credential.len() > MAXIMUM_SNAPSHOT_CREDENTIAL {
                return reject();
            }
            flags |= REPLY_CREDENTIAL;
            body.extend_from_slice(
                &u16::try_from(credential.len())
                    .map_err(|_| Error::Rejected)?
                    .to_be_bytes(),
            );
            body.extend_from_slice(credential);
        }
        if let Some(welcome) = &self.welcome {
            if welcome.is_empty() || welcome.len() > MAXIMUM_WELCOME {
                return reject();
            }
            flags |= REPLY_WELCOME;
            body.extend_from_slice(
                &u16::try_from(welcome.len())
                    .map_err(|_| Error::Rejected)?
                    .to_be_bytes(),
            );
            body.extend_from_slice(welcome);
        }
        if flags == 0 {
            return reject();
        }
        let mut out = vec![REPLY_VERSION, flags];
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Strict parse of the wire form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (version, flags, mut rest) = match bytes {
            [version, flags, rest @ ..] => (*version, *flags, rest),
            _ => return reject(),
        };
        if version != REPLY_VERSION
            || flags == 0
            || flags & !(REPLY_ENDORSEMENT | REPLY_CREDENTIAL | REPLY_WELCOME) != 0
        {
            return reject();
        }
        let mut part = |present: bool| -> Result<Option<Vec<u8>>, Error> {
            if !present {
                return Ok(None);
            }
            let (head, tail) = rest.split_at_checked(2).ok_or(Error::Rejected)?;
            let length = usize::from(u16::from_be_bytes([head[0], head[1]]));
            let (value, tail) = tail.split_at_checked(length).ok_or(Error::Rejected)?;
            rest = tail;
            Ok(Some(value.to_vec()))
        };
        let endorsement = part(flags & REPLY_ENDORSEMENT != 0)?
            .map(|bytes| Endorsement::from_bytes(&bytes))
            .transpose()?;
        let credential = part(flags & REPLY_CREDENTIAL != 0)?;
        let welcome = part(flags & REPLY_WELCOME != 0)?;
        if !rest.is_empty()
            || credential
                .as_ref()
                .is_some_and(|c| c.is_empty() || c.len() > MAXIMUM_SNAPSHOT_CREDENTIAL)
            || welcome
                .as_ref()
                .is_some_and(|w| w.is_empty() || w.len() > MAXIMUM_WELCOME)
        {
            return reject();
        }
        Ok(Self {
            endorsement,
            credential,
            welcome,
        })
    }
}

/// "Vouched for by <handle>", signed by the sponsor's device in visible mode.
/// The newcomer keeps it for the profile; whoever shows it must first check
/// that `device` belongs to the sponsor's verified lineage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsement {
    /// The sponsor's community handle.
    pub handle: String,
    /// The sponsor's device key that signed.
    pub device: [u8; 32],
    /// Ed25519 signature over [`endorsement_bytes`].
    pub signature: [u8; 64],
}

impl Endorsement {
    /// Sign-ready statement for `vouchee` in `community` is [`endorsement_bytes`];
    /// this wraps the device's answer.
    pub fn new(handle: &str, device: [u8; 32], signature: [u8; 64]) -> Result<Self, Error> {
        field(handle)?;
        Ok(Self {
            handle: handle.to_owned(),
            device,
            signature,
        })
    }

    /// Wire form: handle length, handle, device key, signature.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        field(&self.handle)?;
        let mut out = vec![u8::try_from(self.handle.len()).map_err(|_| Error::Rejected)?];
        out.extend_from_slice(self.handle.as_bytes());
        out.extend_from_slice(&self.device);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Strict parse of the wire form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let length = usize::from(*bytes.first().ok_or(Error::Rejected)?);
        if bytes.len() != 1 + length + 32 + 64 {
            return reject();
        }
        let handle = std::str::from_utf8(&bytes[1..1 + length]).map_err(|_| Error::Rejected)?;
        field(handle)?;
        let device: [u8; 32] = bytes[1 + length..33 + length]
            .try_into()
            .map_err(|_| Error::Rejected)?;
        let signature: [u8; 64] = bytes[33 + length..]
            .try_into()
            .map_err(|_| Error::Rejected)?;
        Ok(Self {
            handle: handle.to_owned(),
            device,
            signature,
        })
    }

    /// Check the signature for exactly this community and vouchee. This proves
    /// the key signed the statement, not that the key is the sponsor's: the
    /// caller must also check `device` against the sponsor's verified lineage.
    pub fn verify(&self, community: &str, vouchee: &str) -> Result<(), Error> {
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(&self.device).map_err(|_| Error::Rejected)?;
        let signature = ed25519_dalek::Signature::from_bytes(&self.signature);
        key.verify_strict(
            &endorsement_bytes(community, vouchee, &self.handle),
            &signature,
        )
        .map_err(|_| Error::Rejected)
    }
}

/// Opaque lookup key of a link (64 lowercase hexadecimal digits).
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct LinkId(String);

impl LinkId {
    /// Strict parse of a stored or transmitted id.
    pub fn parse(text: &str) -> Result<Self, Error> {
        unhex::<32>(text).map(|bytes| Self(hex(&bytes)))
    }
    /// The hexadecimal text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Once-only marker for `member`'s admission through this link. The host
    /// claims it atomically together with the admission proof, so a person is
    /// proven once even though the presentation can be repeated after sign-off.
    #[must_use]
    pub fn claim(&self, member: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"cvch.claim.v3\n");
        h.update(self.0.as_bytes());
        h.update([0]);
        h.update(member.as_bytes());
        hex(&h.finalize())
    }
}

/// A secret presented to the host together with the link id.
macro_rules! presented {
    ($name:ident, $what:literal, $domain:literal) => {
        #[doc = $what]
        pub struct $name {
            id: LinkId,
            secret: Zeroizing<[u8; 32]>,
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
        impl $name {
            /// Lookup id.
            #[must_use]
            pub fn id(&self) -> &LinkId {
                &self.id
            }
            /// Hex wire form of the secret.
            #[must_use]
            pub fn secret_hex(&self) -> Zeroizing<String> {
                Zeroizing::new(hex(&*self.secret))
            }
            /// Rebuild from the wire fields; the secret must be 64 lowercase hex digits.
            pub fn from_wire(id: &str, secret_hex: &str) -> Result<Self, Error> {
                Ok(Self {
                    id: LinkId::parse(id)?,
                    secret: Zeroizing::new(unhex(secret_hex)?),
                })
            }
            fn verifier(&self) -> String {
                hash($domain, &self.secret)
            }
        }
    };
}

presented!(
    Presentation,
    "What a newcomer presents: the lookup id and the redemption secret.",
    "cvch.redeem.verifier.v3"
);
presented!(
    Manage,
    "What the issuer's device presents to revoke, list or decide.",
    "cvch.manage.verifier.v3"
);

/// What the issuer's device registers with the host: the lookup id and the
/// hashes of the redemption and management secrets. The host never learns the
/// secrets, the issuer or the bond.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    id: LinkId,
    verifier: String,
    manage_verifier: String,
}

impl Registration {
    /// Lookup id.
    #[must_use]
    pub fn id(&self) -> &LinkId {
        &self.id
    }
    /// Hex hash of the redemption secret.
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }
    /// Hex hash of the management secret.
    #[must_use]
    pub fn manage_verifier(&self) -> &str {
        &self.manage_verifier
    }
    /// Strict parse of the wire fields (each 64 lowercase hex digits).
    pub fn from_wire(id: &str, verifier: &str, manage_verifier: &str) -> Result<Self, Error> {
        Ok(Self {
            id: LinkId::parse(id)?,
            verifier: hex(&unhex::<32>(verifier)?),
            manage_verifier: hex(&unhex::<32>(manage_verifier)?),
        })
    }
}

/// Wire form of a redemption, sent by the newcomer's device.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Request {
    /// Lookup id, 64 hex digits.
    pub id: String,
    /// Redemption secret, 64 hex digits.
    pub secret: String,
    /// Sealed notice for the issuer's device, lowercase hex. Opaque to the host.
    pub notice: String,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Request(..)")
    }
}

impl Request {
    /// Build the request for `token`, sealing `notice` to the issuer's device.
    pub fn new(token: &Token, notice: &Notice) -> Result<Self, Error> {
        let presentation = token.presentation();
        Ok(Self {
            id: presentation.id.0.clone(),
            secret: presentation.secret_hex().to_string(),
            notice: hex(&token.seal(notice)?),
        })
    }
    /// Strictly parse the request into its checked parts.
    pub fn parts(&self) -> Result<(Presentation, String), Error> {
        let presentation = Presentation::from_wire(&self.id, &self.secret)?;
        if self.notice.is_empty()
            || self.notice.len() > MAXIMUM_NOTICE * 2
            || !self.notice.len().is_multiple_of(2)
            || !self
                .notice
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return reject();
        }
        Ok((presentation, self.notice.clone()))
    }
}

/// The default sign-off rule: single-use links go without, multi-use with.
#[must_use]
pub fn default_signoff(uses: u32) -> bool {
    uses > 1
}

/// Issuer-chosen options, validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Options {
    uses: u32,
    valid_for: u64,
    signoff: bool,
}

impl Options {
    /// Validate the options. `requested_signoff` is honoured only when
    /// `may_set_signoff` (admins and roots); an ordinary member's value must be
    /// absent or equal to the fixed default.
    pub fn new(
        uses: u32,
        valid_for: u64,
        requested_signoff: Option<bool>,
        may_set_signoff: bool,
    ) -> Result<Self, Error> {
        if uses == 0 || uses > MAXIMUM_USES || valid_for == 0 || valid_for > MAXIMUM_DURATION {
            return reject();
        }
        let fixed = default_signoff(uses);
        let signoff = match requested_signoff {
            None => fixed,
            Some(value) if may_set_signoff || value == fixed => value,
            Some(_) => return reject(),
        };
        Ok(Self {
            uses,
            valid_for,
            signoff,
        })
    }
    /// Number of admissions the link allows.
    #[must_use]
    pub fn uses(&self) -> u32 {
        self.uses
    }
    /// Lifetime in seconds from issuance.
    #[must_use]
    pub fn valid_for(&self) -> u64 {
        self.valid_for
    }
    /// Whether the issuer confirms each applicant.
    #[must_use]
    pub fn signoff(&self) -> bool {
        self.signoff
    }
}

/// One person on a link: waiting for sign-off, or admitted.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    /// Applicant's member id in the community.
    pub member: String,
    /// Sealed notice for the issuer's device, lowercase hex. Opaque.
    pub notice: String,
}

/// Result of presenting a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A use was taken; the person is admitted.
    Admitted,
    /// The person waits in the lobby for the issuer.
    Waiting,
    /// The person was admitted earlier through this link; no further use is
    /// taken. Lets a lobby that polls with the same link learn the sign-off.
    Known,
}

/// What the issuer's device reads back from the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// Applicants waiting for sign-off.
    pub waiting: Vec<Entry>,
    /// Completed admissions.
    pub admitted: Vec<Entry>,
    /// Whether the link was revoked.
    pub revoked: bool,
    /// Exclusive end of validity, unix seconds.
    pub expires_at: u64,
    /// The options set at issuance.
    pub options: Options,
}

/// Link record held by the host. It holds no issuer.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Link {
    id: LinkId,
    verifier: String,
    manage_verifier: String,
    community: String,
    options: Options,
    issued_at: u64,
    revoked: bool,
    waiting: Vec<Entry>,
    admitted: Vec<Entry>,
    /// Sealed replies of the issuer's device to admitted people, relayed opaque.
    #[serde(default)]
    replies: Vec<Entry>,
}

impl Link {
    /// Issue a link. Takes nothing from any allowance.
    pub fn issue(
        registration: &Registration,
        community: &str,
        options: Options,
        now: u64,
    ) -> Result<Self, Error> {
        field(community)?;
        now.checked_add(options.valid_for).ok_or(Error::Rejected)?;
        Ok(Self {
            id: registration.id.clone(),
            verifier: registration.verifier.clone(),
            manage_verifier: registration.manage_verifier.clone(),
            community: community.to_owned(),
            options,
            issued_at: now,
            revoked: false,
            waiting: Vec::new(),
            admitted: Vec::new(),
            replies: Vec::new(),
        })
    }

    /// Lookup id.
    #[must_use]
    pub fn id(&self) -> &LinkId {
        &self.id
    }
    /// Community the link admits into.
    #[must_use]
    pub fn community(&self) -> &str {
        &self.community
    }
    /// Options set at issuance.
    #[must_use]
    pub fn options(&self) -> &Options {
        &self.options
    }
    /// Exclusive end of validity, unix seconds.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.issued_at.saturating_add(self.options.valid_for)
    }
    /// Whether it was revoked.
    #[must_use]
    pub fn revoked(&self) -> bool {
        self.revoked
    }
    /// Uses still free: not admitted and not held by a waiting applicant.
    #[must_use]
    pub fn free(&self) -> u32 {
        let taken = self.admitted.len() + self.waiting.len();
        self.options
            .uses
            .saturating_sub(u32::try_from(taken).unwrap_or(u32::MAX))
    }

    /// Whether `presentation` carries this link's id and redemption secret.
    pub fn verify(&self, presentation: &Presentation) -> Result<(), Error> {
        if presentation.id != self.id || presentation.verifier() != self.verifier {
            return reject();
        }
        Ok(())
    }

    fn authorize(&self, manage: &Manage) -> Result<(), Error> {
        if manage.id != self.id || manage.verifier() != self.manage_verifier {
            return reject();
        }
        Ok(())
    }

    /// Present the link as `member` with the sealed `notice`. Without sign-off
    /// the person is admitted at once and the use is taken; with sign-off a
    /// slot is held and the use is taken only at [`Link::decide`]. Presenting
    /// again while waiting changes nothing.
    pub fn apply(
        &mut self,
        presentation: &Presentation,
        member: &str,
        notice: &str,
        now: u64,
    ) -> Result<Outcome, Error> {
        field(member)?;
        self.verify(presentation)?;
        if self.admitted.iter().any(|entry| entry.member == member) {
            return Ok(Outcome::Known);
        }
        if self.revoked || now >= self.expires_at() {
            return reject();
        }
        if self.options.signoff && self.waiting.iter().any(|entry| entry.member == member) {
            return Ok(Outcome::Waiting);
        }
        if self.free() == 0 {
            return reject();
        }
        let entry = Entry {
            member: member.to_owned(),
            notice: notice.to_owned(),
        };
        if self.options.signoff {
            self.waiting.push(entry);
            Ok(Outcome::Waiting)
        } else {
            self.admitted.push(entry);
            Ok(Outcome::Admitted)
        }
    }

    /// The issuer's device confirms or declines a waiting applicant. Confirming
    /// takes the use; declining releases the slot and takes nothing.
    pub fn decide(&mut self, manage: &Manage, member: &str, confirm: bool) -> Result<bool, Error> {
        self.authorize(manage)?;
        let at = self
            .waiting
            .iter()
            .position(|entry| entry.member == member)
            .ok_or(Error::Rejected)?;
        let entry = self.waiting.remove(at);
        if confirm {
            self.admitted.push(entry);
        }
        Ok(confirm)
    }

    /// The issuer's device reads the people on the link.
    pub fn view(&self, manage: &Manage) -> Result<View, Error> {
        self.authorize(manage)?;
        Ok(View {
            waiting: self.waiting.clone(),
            admitted: self.admitted.clone(),
            revoked: self.revoked,
            expires_at: self.expires_at(),
            options: self.options,
        })
    }

    /// The issuer's device leaves a sealed reply for an admitted person (it
    /// replaces an earlier one). The host cannot read it.
    pub fn post_reply(&mut self, manage: &Manage, member: &str, reply: &str) -> Result<(), Error> {
        self.authorize(manage)?;
        if !self.admitted.iter().any(|entry| entry.member == member)
            || reply.is_empty()
            || reply.len() > MAXIMUM_REPLY * 2
            || !reply.len().is_multiple_of(2)
            || !reply
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return reject();
        }
        self.replies.retain(|entry| entry.member != member);
        self.replies.push(Entry {
            member: member.to_owned(),
            notice: reply.to_owned(),
        });
        Ok(())
    }

    /// The reply left for `member`, if any. Needs the redemption secret.
    pub fn reply_for(
        &self,
        presentation: &Presentation,
        member: &str,
    ) -> Result<Option<String>, Error> {
        self.verify(presentation)?;
        Ok(self
            .replies
            .iter()
            .find(|entry| entry.member == member)
            .map(|entry| entry.notice.clone()))
    }

    /// The issuer's device revokes the link. Returns the released waiting
    /// applicants; completed admissions stay. Revoking twice is harmless.
    pub fn revoke(&mut self, manage: &Manage) -> Result<Vec<Entry>, Error> {
        self.authorize(manage)?;
        self.revoked = true;
        Ok(std::mem::take(&mut self.waiting))
    }
}

/// Host-owned atomic storage for links. The host must make `update` atomic
/// (compare-and-swap or a transaction) and durable across restarts. There is
/// deliberately no query by issuer: the host does not know one.
pub trait LinkStore: Send + Sync {
    /// Store a new link; fails when the id exists.
    fn insert(&self, link: Link) -> impl Future<Output = Result<(), Error>> + Send;
    /// Atomically read, change and write one link. An unknown id is `Rejected`.
    fn update<R: Send>(
        &self,
        id: &LinkId,
        change: impl FnOnce(&mut Link) -> Result<R, Error> + Send,
    ) -> impl Future<Output = Result<R, Error>> + Send;
}

/// Device side of a bond, for the accounting lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondSide {
    /// The member who issued the link.
    Sponsor,
    /// The member who was admitted.
    Vouchee,
}

/// Narrow port to the accounting lane (allowance, obligations, rewards).
pub trait Allowance: Send + Sync {
    /// Whether the member may issue links right now.
    ///
    /// ALPHA-BLOCKER: the host calls this at creation with the authenticated
    /// member without storing it. The accounting lane replaces it with a
    /// zero-knowledge proof that some member of the community has allowance.
    fn can_issue(&self, member: &str) -> impl Future<Output = bool> + Send;
    /// Vouchers the member may still hand out; device-checked at creation.
    fn remaining(&self, member: &str) -> impl Future<Output = u32> + Send;
    /// Device side: take one voucher from the sponsor for an actual admission.
    /// A bounded overshoot from concurrent uses is accounted as permanently lost.
    fn spend_on_admission(&self, sponsor: &str, vouchee: &str) -> impl Future<Output = ()> + Send;
    /// Called on each device once the bond secret exists.
    fn bond_established(&self, side: BondSide, bond: &Bond) -> impl Future<Output = ()> + Send;
}

/// Simple in-memory [`LinkStore`] for tests and single-process hosts.
#[derive(Default)]
pub struct MemoryLinks(std::sync::Mutex<std::collections::BTreeMap<LinkId, Link>>);

impl MemoryLinks {
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<LinkId, Link>> {
        self.0
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
    }
}

impl LinkStore for MemoryLinks {
    async fn insert(&self, link: Link) -> Result<(), Error> {
        let mut map = self.lock();
        if map.contains_key(link.id()) {
            return reject();
        }
        map.insert(link.id().clone(), link);
        Ok(())
    }
    async fn update<R: Send>(
        &self,
        id: &LinkId,
        change: impl FnOnce(&mut Link) -> Result<R, Error> + Send,
    ) -> Result<R, Error> {
        let mut map = self.lock();
        let link = map.get_mut(id).ok_or(Error::Rejected)?;
        let mut working = link.clone();
        let result = change(&mut working)?;
        *link = working;
        Ok(result)
    }
}

/// Test allowance: each member has a fixed number of vouchers.
#[derive(Default)]
pub struct MemoryAllowance {
    left: std::sync::Mutex<std::collections::BTreeMap<String, u32>>,
    lost: std::sync::Mutex<u32>,
    bonds: std::sync::Mutex<Vec<(BondSide, [u8; 32])>>,
}

impl MemoryAllowance {
    /// Grant `count` vouchers to `member`.
    pub fn grant(&self, member: &str, count: u32) {
        self.left
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
            .insert(member.to_owned(), count);
    }
    /// Admissions beyond the allowance, accounted as permanently lost.
    #[must_use]
    pub fn lost(&self) -> u32 {
        *self
            .lost
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
    }
    /// Bonds reported so far.
    #[must_use]
    pub fn bonds(&self) -> Vec<(BondSide, [u8; 32])> {
        self.bonds
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
            .clone()
    }
    fn count(&self, member: &str) -> u32 {
        self.left
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
            .get(member)
            .copied()
            .unwrap_or(0)
    }
}

impl Allowance for MemoryAllowance {
    async fn can_issue(&self, member: &str) -> bool {
        self.count(member) > 0
    }
    async fn remaining(&self, member: &str) -> u32 {
        self.count(member)
    }
    async fn spend_on_admission(&self, sponsor: &str, _vouchee: &str) {
        let mut left = self
            .left
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding");
        match left.get_mut(sponsor) {
            Some(count) if *count > 0 => *count -= 1,
            _ => {
                *self
                    .lost
                    .lock()
                    .expect("in-memory store lock is poisoned only by a panic already unwinding") +=
                    1
            }
        }
    }
    async fn bond_established(&self, side: BondSide, bond: &Bond) {
        self.bonds
            .lock()
            .expect("in-memory store lock is poisoned only by a panic already unwinding")
            .push((side, *bond.as_bytes()));
    }
}

/// Host-side flows over a store. Holds no state of its own.
pub struct Vouching<'a, S, A> {
    /// Link storage.
    pub store: &'a S,
    /// Accounting port (used only to authorise creation).
    pub allowance: &'a A,
}

impl<S: LinkStore, A: Allowance> Vouching<'_, S, A> {
    /// Create a link for the authenticated member `by`, who is not stored.
    /// Spends nothing.
    pub async fn create(
        &self,
        registration: &Registration,
        community: &str,
        by: &str,
        options: Options,
        now: u64,
    ) -> Result<LinkId, Error> {
        if !self.allowance.can_issue(by).await {
            return reject();
        }
        let link = Link::issue(registration, community, options, now)?;
        let id = link.id().clone();
        self.store.insert(link).await?;
        Ok(id)
    }

    /// A newcomer presents the link with the sealed notice.
    pub async fn redeem(
        &self,
        presentation: &Presentation,
        community: &str,
        member: &str,
        notice: &str,
        now: u64,
    ) -> Result<Outcome, Error> {
        self.store
            .update(presentation.id(), |link| {
                if link.community() != community {
                    return reject();
                }
                link.apply(presentation, member, notice, now)
            })
            .await
    }

    /// The issuer's device confirms or declines a waiting applicant. Returns
    /// whether the person was admitted.
    pub async fn decide(
        &self,
        manage: &Manage,
        member: &str,
        confirm: bool,
    ) -> Result<bool, Error> {
        self.store
            .update(manage.id(), |link| link.decide(manage, member, confirm))
            .await
    }

    /// The issuer's device reads its link.
    pub async fn view(&self, manage: &Manage) -> Result<View, Error> {
        self.store
            .update(manage.id(), |link| link.view(manage))
            .await
    }

    /// The issuer's device leaves a sealed reply for an admitted person.
    pub async fn post_reply(
        &self,
        manage: &Manage,
        member: &str,
        reply: &str,
    ) -> Result<(), Error> {
        self.store
            .update(manage.id(), |link| link.post_reply(manage, member, reply))
            .await
    }

    /// A newcomer reads the reply left for `member` with the redemption secret.
    pub async fn reply(
        &self,
        presentation: &Presentation,
        member: &str,
    ) -> Result<Option<String>, Error> {
        self.store
            .update(presentation.id(), |link| {
                link.reply_for(presentation, member)
            })
            .await
    }

    /// The issuer's device revokes a link; returns the released applicants.
    pub async fn revoke(&self, manage: &Manage) -> Result<Vec<String>, Error> {
        let released = self
            .store
            .update(manage.id(), |link| link.revoke(manage))
            .await?;
        Ok(released.into_iter().map(|entry| entry.member).collect())
    }
}

/// Issuer-device flows over the accounting port.
pub struct Sponsor<'a, A> {
    /// Accounting port.
    pub allowance: &'a A,
}

impl<A: Allowance> Sponsor<'_, A> {
    /// Check, on the device, that `member` may issue a link with `options`:
    /// uses must not exceed the remaining allowance.
    pub async fn may_create(&self, member: &str, options: &Options) -> Result<(), Error> {
        if !self.allowance.can_issue(member).await
            || options.uses() > self.allowance.remaining(member).await
        {
            return reject();
        }
        Ok(())
    }

    /// Whether the device should revoke its open links: the allowance is gone.
    pub async fn should_revoke(&self, member: &str) -> bool {
        self.allowance.remaining(member).await == 0
    }

    /// An admission was completed (no sign-off, or confirmed): open the sealed
    /// notice, record the spend, derive and report the bond.
    pub async fn admitted(
        &self,
        token: &Token,
        secret: &IssuerSecret,
        sponsor: &str,
        sealed_hex: &str,
    ) -> Result<(Notice, Bond), Error> {
        let sealed = hex::decode(sealed_hex).map_err(|_| Error::Rejected)?;
        let notice = Notice::open(&sealed, secret, &token.id())?;
        self.allowance
            .spend_on_admission(sponsor, &notice.member)
            .await;
        let bond = token.bond(&notice.member, &notice.nonce);
        self.allowance
            .bond_established(BondSide::Sponsor, &bond)
            .await;
        Ok((notice, bond))
    }
}

/// Newcomer-device flow: derive and report the bond once admitted.
pub async fn vouchee_bond<A: Allowance>(
    allowance: &A,
    token: &Token,
    member: &str,
    nonce: &[u8; NONCE_BYTES],
) -> Bond {
    let bond = token.bond(member, nonce);
    allowance.bond_established(BondSide::Vouchee, &bond).await;
    bond
}
