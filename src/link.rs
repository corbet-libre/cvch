//! The one general voucher: an unguessable link with caller-set options.
//!
//! A link carries a 256-bit secret in the URL fragment (`cvch2.` plus 64
//! lowercase hexadecimal digits). From that secret the library derives three
//! independent values:
//!
//! * a lookup [`LinkId`] the host stores and the issuer's device may send,
//! * a redemption secret the newcomer presents; the host keeps only its hash,
//!   so a leaked store cannot redeem a link,
//! * a [`Bond`] secret that never leaves the two devices: the host never sees
//!   the link secret, so it cannot learn which two members share a bond.
//!
//! The issuer sets the number of uses, the duration and sign-off. Issuing
//! spends nothing. Each actual admission takes one use; an applicant declined
//! at sign-off takes nothing. Revocation stops the link and releases every
//! waiting applicant; admissions already completed stay. Every refusal is the
//! uniform [`Error::Rejected`].
//!
//! The state machine ([`Link`]) is pure; the host owns atomic storage through
//! [`LinkStore`] and the allowance rules through [`Allowance`].
use crate::Error;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::future::Future;
use zeroize::Zeroizing;

/// Versioned prefix of the text form.
pub const PREFIX: &str = "cvch2.";
/// Link secret length in bytes (256 bits).
pub const SECRET_BYTES: usize = 32;
/// Most uses a single link may carry.
pub const MAXIMUM_USES: u32 = 1000;
/// Longest link lifetime in seconds (366 days).
pub const MAXIMUM_DURATION: u64 = 366 * 86_400;
/// Bytes of the fresh value the newcomer's device contributes to the bond.
pub const NONCE_BYTES: usize = 16;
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
    mac.update(b"cvch.link.v2\n");
    mac.update(label.as_bytes());
    mac.finalize().into_bytes().into()
}

fn field(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > FIELD_LIMIT {
        return reject();
    }
    Ok(())
}

/// The link secret. Debug output is redacted and memory is wiped on drop.
pub struct Token(Zeroizing<[u8; SECRET_BYTES]>);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// Build a token from 32 bytes of operating-system entropy supplied by the
    /// caller. An all-zero value (a failed random source) is refused.
    pub fn from_entropy(bytes: [u8; SECRET_BYTES]) -> Result<Self, Error> {
        if bytes.iter().all(|byte| *byte == 0) {
            return reject();
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Strict parse of the text form: exact prefix, 64 lowercase hex digits.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let digits = text.strip_prefix(PREFIX).ok_or(Error::Rejected)?;
        Self::from_entropy(unhex(digits)?)
    }

    /// The text form that goes after `#` in the invitation URL.
    #[must_use]
    pub fn fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{PREFIX}{}", hex(&*self.0)))
    }

    /// Lookup id the host stores. Independent of the redemption secret.
    #[must_use]
    pub fn id(&self) -> LinkId {
        LinkId(hex(&derive(&self.0, "id")))
    }

    /// What the issuer's device registers with the host.
    #[must_use]
    pub fn registration(&self) -> Registration {
        Registration {
            id: self.id(),
            verifier: self.presentation().verifier(),
        }
    }

    /// What the newcomer presents to the host.
    #[must_use]
    pub fn presentation(&self) -> Presentation {
        Presentation {
            id: self.id(),
            secret: Zeroizing::new(derive(&self.0, "redeem")),
        }
    }

    /// Bond secret both devices derive at admission. The newcomer's `nonce`
    /// reaches the issuer through the host, which cannot compute the result
    /// without the link secret.
    #[must_use]
    pub fn bond(&self, community: &str, member: &str, nonce: &[u8; NONCE_BYTES]) -> Bond {
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&*self.0)
            .expect("HMAC accepts any key length");
        mac.update(b"cvch.bond.v2\n");
        for part in [community.as_bytes(), member.as_bytes()] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac.update(nonce);
        Bond(Zeroizing::new(mac.finalize().into_bytes().into()))
    }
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
        h.update(b"cvch.claim.v2\n");
        h.update(self.0.as_bytes());
        h.update([0]);
        h.update(member.as_bytes());
        hex(&h.finalize())
    }
}

/// What a newcomer sends: the lookup id and the redemption secret.
pub struct Presentation {
    id: LinkId,
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Presentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Presentation(..)")
    }
}

impl Presentation {
    /// Lookup id.
    #[must_use]
    pub fn id(&self) -> &LinkId {
        &self.id
    }
    /// Hex wire form of the redemption secret.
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
        verifier_of(&self.secret)
    }
}

/// What the issuer's device registers with the host: the lookup id and the
/// hash of the redemption secret. The host never learns the secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    id: LinkId,
    verifier: String,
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
    /// Strict parse of the wire fields (both 64 lowercase hex digits).
    pub fn from_wire(id: &str, verifier: &str) -> Result<Self, Error> {
        Ok(Self {
            id: LinkId::parse(id)?,
            verifier: hex(&unhex::<32>(verifier)?),
        })
    }
}

fn verifier_of(secret: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"cvch.link.verifier.v2\n");
    h.update(secret);
    hex(&h.finalize())
}

/// Wire form of a redemption, sent by the newcomer's device.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Request {
    /// Lookup id, 64 hex digits.
    pub id: String,
    /// Redemption secret, 64 hex digits.
    pub secret: String,
    /// The device's bond contribution, 32 hex digits.
    pub nonce: String,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Request(..)")
    }
}

impl Request {
    /// Build the request for `token` with a fresh `nonce`.
    #[must_use]
    pub fn new(token: &Token, nonce: &[u8; NONCE_BYTES]) -> Self {
        let presentation = token.presentation();
        Self {
            id: presentation.id.0.clone(),
            secret: presentation.secret_hex().to_string(),
            nonce: hex(nonce),
        }
    }
    /// Strictly parse the request into its checked parts.
    pub fn parts(&self) -> Result<(Presentation, [u8; NONCE_BYTES]), Error> {
        let presentation = Presentation::from_wire(&self.id, &self.secret)?;
        let nonce = unhex(&self.nonce)?;
        Ok((presentation, nonce))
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
    /// The newcomer device's bond contribution, hex.
    pub nonce: String,
    /// Sponsor's community handle, recorded only when visibility was on at admission.
    pub sponsor: Option<String>,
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

/// Link record held by the host.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Link {
    id: LinkId,
    verifier: String,
    community: String,
    issuer: String,
    handle: Option<String>,
    options: Options,
    issued_at: u64,
    revoked: bool,
    waiting: Vec<Entry>,
    admitted: Vec<Entry>,
}

impl Link {
    /// Issue a link. Takes nothing from any allowance.
    pub fn issue(
        registration: &Registration,
        community: &str,
        issuer: &str,
        handle: Option<&str>,
        options: Options,
        now: u64,
    ) -> Result<Self, Error> {
        field(community)?;
        field(issuer)?;
        if let Some(handle) = handle {
            field(handle)?;
        }
        now.checked_add(options.valid_for).ok_or(Error::Rejected)?;
        Ok(Self {
            id: registration.id.clone(),
            verifier: registration.verifier.clone(),
            community: community.to_owned(),
            issuer: issuer.to_owned(),
            handle: handle.map(str::to_owned),
            options,
            issued_at: now,
            revoked: false,
            waiting: Vec::new(),
            admitted: Vec::new(),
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
    /// Issuing member.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The issuer's community handle, kept for the visibility rule.
    #[must_use]
    pub fn handle(&self) -> Option<&str> {
        self.handle.as_deref()
    }
    /// Options set at issuance.
    #[must_use]
    pub fn options(&self) -> &Options {
        &self.options
    }
    /// Issuance time, unix seconds.
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    /// Exclusive end of validity, unix seconds.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.issued_at.saturating_add(self.options.valid_for)
    }
    /// Whether the issuer revoked it.
    #[must_use]
    pub fn revoked(&self) -> bool {
        self.revoked
    }
    /// Applicants waiting for sign-off.
    #[must_use]
    pub fn waiting(&self) -> &[Entry] {
        &self.waiting
    }
    /// Completed admissions.
    #[must_use]
    pub fn admitted(&self) -> &[Entry] {
        &self.admitted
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

    /// Present the link as `member`. Without sign-off the person is admitted at
    /// once and the use is taken; with sign-off a slot is held and the use is
    /// taken only at [`Link::decide`]. Presenting again while waiting changes
    /// nothing. The issuer's handle is recorded with the admission only when
    /// `sponsor_visible` (the visibility setting is on right now).
    pub fn apply(
        &mut self,
        presentation: &Presentation,
        member: &str,
        nonce: &[u8; NONCE_BYTES],
        sponsor_visible: bool,
        now: u64,
    ) -> Result<Outcome, Error> {
        field(member)?;
        self.verify(presentation)?;
        if self.admitted.iter().any(|entry| entry.member == member) {
            return Ok(Outcome::Known);
        }
        if self.revoked || now >= self.expires_at() || member == self.issuer {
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
            nonce: hex(nonce),
            sponsor: self.handle.clone().filter(|_| sponsor_visible),
        };
        if self.options.signoff {
            self.waiting.push(entry);
            Ok(Outcome::Waiting)
        } else {
            self.admitted.push(entry);
            Ok(Outcome::Admitted)
        }
    }

    /// The issuer confirms or declines a waiting applicant. Confirming takes
    /// the use and returns the admission entry; declining releases the slot and
    /// takes nothing. A revoked link has no waiting applicants left.
    pub fn decide(
        &mut self,
        by: &str,
        member: &str,
        confirm: bool,
    ) -> Result<Option<Entry>, Error> {
        if by != self.issuer {
            return reject();
        }
        let at = self
            .waiting
            .iter()
            .position(|entry| entry.member == member)
            .ok_or(Error::Rejected)?;
        let entry = self.waiting.remove(at);
        if !confirm {
            return Ok(None);
        }
        self.admitted.push(entry.clone());
        Ok(Some(entry))
    }

    /// Undo an admission whose allowance spend then failed, so no use is lost
    /// and nobody stays admitted without a spent voucher.
    pub fn rollback(&mut self, member: &str) {
        self.admitted.retain(|entry| entry.member != member);
        self.waiting.retain(|entry| entry.member != member);
    }

    /// Forget every recorded sponsor handle (the visibility setting went off).
    pub fn clear_sponsors(&mut self) {
        for entry in self.waiting.iter_mut().chain(self.admitted.iter_mut()) {
            entry.sponsor = None;
        }
    }

    /// The issuer revokes the link. Returns the released waiting applicants;
    /// completed admissions stay. Revoking twice is harmless.
    pub fn revoke(&mut self, by: &str) -> Result<Vec<Entry>, Error> {
        if by != self.issuer {
            return reject();
        }
        self.revoked = true;
        Ok(std::mem::take(&mut self.waiting))
    }
}

/// Host-owned atomic storage for links. The host must make `update` atomic
/// (compare-and-swap or a transaction) and durable across restarts.
pub trait LinkStore: Send + Sync {
    /// Store a new link; fails when the id exists.
    fn insert(&self, link: Link) -> impl Future<Output = Result<(), Error>> + Send;
    /// Atomically read, change and write one link. An unknown id is `Rejected`.
    fn update<R: Send>(
        &self,
        id: &LinkId,
        change: impl FnOnce(&mut Link) -> Result<R, Error> + Send,
    ) -> impl Future<Output = Result<R, Error>> + Send;
    /// Every link a member issued, newest first.
    fn issued_by(&self, issuer: &str) -> impl Future<Output = Result<Vec<Link>, Error>> + Send;
    /// Forget every recorded sponsor handle in every link.
    fn clear_sponsors(&self) -> impl Future<Output = Result<(), Error>> + Send;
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
    /// Whether the member may issue or keep honouring links right now.
    fn can_issue(&self, member: &str) -> impl Future<Output = bool> + Send;
    /// Take one voucher from the sponsor for an actual admission.
    fn spend_on_admission(
        &self,
        sponsor: &str,
        vouchee: &str,
    ) -> impl Future<Output = Result<(), Error>> + Send;
    /// Called on each device once the bond secret exists.
    fn bond_established(&self, side: BondSide, bond: &Bond) -> impl Future<Output = ()> + Send;
}

/// Simple in-memory [`LinkStore`] for tests and single-process hosts.
#[derive(Default)]
pub struct MemoryLinks(std::sync::Mutex<std::collections::BTreeMap<LinkId, Link>>);

impl MemoryLinks {
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<LinkId, Link>> {
        self.0.lock().expect("test store lock is never poisoned")
    }
}

impl LinkStore for MemoryLinks {
    async fn clear_sponsors(&self) -> Result<(), Error> {
        self.lock().values_mut().for_each(Link::clear_sponsors);
        Ok(())
    }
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
    async fn issued_by(&self, issuer: &str) -> Result<Vec<Link>, Error> {
        let mut links: Vec<Link> = self
            .lock()
            .values()
            .filter(|link| link.issuer == issuer)
            .cloned()
            .collect();
        links.sort_by_key(|link| std::cmp::Reverse(link.issued_at));
        Ok(links)
    }
}

/// Test allowance: each member has a fixed number of vouchers.
#[derive(Default)]
pub struct MemoryAllowance {
    left: std::sync::Mutex<std::collections::BTreeMap<String, u32>>,
    bonds: std::sync::Mutex<Vec<(BondSide, [u8; 32])>>,
}

impl MemoryAllowance {
    /// Grant `count` vouchers to `member`.
    pub fn grant(&self, member: &str, count: u32) {
        self.left
            .lock()
            .expect("test store lock is never poisoned")
            .insert(member.to_owned(), count);
    }
    /// Vouchers `member` still has.
    #[must_use]
    pub fn left(&self, member: &str) -> u32 {
        self.left
            .lock()
            .expect("test store lock is never poisoned")
            .get(member)
            .copied()
            .unwrap_or(0)
    }
    /// Bonds reported so far.
    #[must_use]
    pub fn bonds(&self) -> Vec<(BondSide, [u8; 32])> {
        self.bonds
            .lock()
            .expect("test store lock is never poisoned")
            .clone()
    }
}

impl Allowance for MemoryAllowance {
    async fn can_issue(&self, member: &str) -> bool {
        self.left(member) > 0
    }
    async fn spend_on_admission(&self, sponsor: &str, _vouchee: &str) -> Result<(), Error> {
        let mut left = self.left.lock().expect("test store lock is never poisoned");
        match left.get_mut(sponsor) {
            Some(count) if *count > 0 => {
                *count -= 1;
                Ok(())
            }
            _ => reject(),
        }
    }
    async fn bond_established(&self, side: BondSide, bond: &Bond) {
        self.bonds
            .lock()
            .expect("test store lock is never poisoned")
            .push((side, *bond.as_bytes()));
    }
}

/// Server-side flows over a store and an allowance. Holds no state of its own.
pub struct Vouching<'a, S, A> {
    /// Link storage.
    pub store: &'a S,
    /// Accounting port.
    pub allowance: &'a A,
}

impl<S: LinkStore, A: Allowance> Vouching<'_, S, A> {
    /// Create a link for `issuer`. Refused when the issuer may not issue now.
    /// Spends nothing.
    pub async fn create(
        &self,
        registration: &Registration,
        community: &str,
        issuer: &str,
        handle: Option<&str>,
        options: Options,
        now: u64,
    ) -> Result<LinkId, Error> {
        if !self.allowance.can_issue(issuer).await {
            return reject();
        }
        let link = Link::issue(registration, community, issuer, handle, options, now)?;
        let id = link.id().clone();
        self.store.insert(link).await?;
        Ok(id)
    }

    /// A newcomer presents the link. `sponsor_visible` is called with the issuer
    /// only after the presentation is known good and says whether the issuer's
    /// handle may be recorded (the visibility setting is on).
    pub async fn redeem(
        &self,
        presentation: &Presentation,
        community: &str,
        member: &str,
        nonce: &[u8; NONCE_BYTES],
        sponsor_visible: impl FnOnce(&str) -> bool + Send,
        now: u64,
    ) -> Result<Outcome, Error> {
        let issuer = self
            .store
            .update(presentation.id(), |link| {
                if link.community() != community {
                    return reject();
                }
                link.verify(presentation)?;
                Ok(link.issuer().to_owned())
            })
            .await?;
        let visible = sponsor_visible(&issuer);
        let outcome = self
            .store
            .update(presentation.id(), |link| {
                link.apply(presentation, member, nonce, visible, now)
            })
            .await?;
        match outcome {
            Outcome::Admitted => self.spend(presentation.id(), &issuer, member).await?,
            Outcome::Waiting if !self.allowance.can_issue(&issuer).await => {
                self.undo(presentation.id(), member).await?;
                return reject();
            }
            Outcome::Waiting | Outcome::Known => {}
        }
        Ok(outcome)
    }

    /// The issuer confirms or declines a waiting applicant. Returns whether the
    /// person was admitted.
    pub async fn decide(
        &self,
        id: &LinkId,
        issuer: &str,
        member: &str,
        confirm: bool,
    ) -> Result<bool, Error> {
        if confirm && !self.allowance.can_issue(issuer).await {
            return reject();
        }
        let entry = self
            .store
            .update(id, |link| link.decide(issuer, member, confirm))
            .await?;
        if entry.is_some() {
            self.spend(id, issuer, member).await?;
        }
        Ok(entry.is_some())
    }

    /// The issuer revokes a link; returns the applicants released from the lobby.
    pub async fn revoke(&self, id: &LinkId, issuer: &str) -> Result<Vec<String>, Error> {
        let released = self.store.update(id, |link| link.revoke(issuer)).await?;
        Ok(released.into_iter().map(|entry| entry.member).collect())
    }

    async fn spend(&self, id: &LinkId, sponsor: &str, vouchee: &str) -> Result<(), Error> {
        if self
            .allowance
            .spend_on_admission(sponsor, vouchee)
            .await
            .is_err()
        {
            self.undo(id, vouchee).await?;
            return reject();
        }
        Ok(())
    }

    async fn undo(&self, id: &LinkId, member: &str) -> Result<(), Error> {
        let member = member.to_owned();
        self.store
            .update(id, move |link| {
                link.rollback(&member);
                Ok(())
            })
            .await
    }
}
