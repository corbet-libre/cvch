use crate::Error;
use crate::link::*;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn block<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

const NOW: u64 = 1_000;
const NONCE: [u8; NONCE_BYTES] = [5; NONCE_BYTES];
const COMMUNITY: &str = "c";

macro_rules! test {
    ($name:ident $body:block) => {
        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn $name() $body
    };
}

fn link_keys(seed: u8) -> (Token, IssuerSecret) {
    Token::issue(
        [seed; SECRET_BYTES],
        [seed.wrapping_add(100); 32],
        [seed ^ 0x55; SPONSOR_BYTES],
    )
    .unwrap()
}

fn token(seed: u8) -> Token {
    link_keys(seed).0
}

fn options(uses: u32, signoff: Option<bool>) -> Options {
    Options::new(uses, 500, signoff, true).unwrap()
}

fn notice(member: &str) -> Notice {
    Notice {
        member: member.into(),
        nonce: NONCE,
        handle: Some("@newcomer".into()),
        key_package: vec![9; 40],
    }
}

fn sealed(t: &Token, member: &str) -> String {
    Request::new(t, &notice(member)).unwrap().notice
}

fn issue(t: &Token, opts: Options) -> Link {
    Link::issue(&t.registration(), COMMUNITY, opts, NOW).unwrap()
}

test!(token_text_is_strict_and_roundtrips {
    let t = token(0xab);
    let text = t.fragment();
    assert!(text.starts_with(PREFIX));
    assert_eq!(text.len(), PREFIX.len() + 192);
    let back = Token::parse(&text).unwrap();
    assert_eq!(back.id(), t.id());
    assert_eq!(back.fragment(), t.fragment());
    assert_eq!(format!("{t:?}"), "Token(..)");
    let digits = &text[PREFIX.len()..];
    for bad in [
        String::new(),
        digits.to_owned(),
        format!("cvch2.{digits}"),
        format!("{PREFIX}{}", &digits[1..]),
        format!("{PREFIX}{digits}0"),
        format!("{PREFIX}{}", digits.to_uppercase()),
        format!("{PREFIX}{}{}", "0".repeat(64), &digits[64..]),
        format!("{PREFIX}{}g", &digits[1..191]),
        format!("{PREFIX}{}é", &digits[..190]),
    ] {
        assert_eq!(Token::parse(&bad).unwrap_err(), Error::Rejected, "{bad}");
    }
    // A zero public key parses but cannot seal.
    let zero = Token::parse(&format!(
        "{PREFIX}{}{}{}",
        &digits[..64],
        "00".repeat(32),
        &digits[128..]
    ))
    .unwrap();
    assert!(Request::new(&zero, &notice("a")).is_err());
    assert!(Token::issue([0; 32], [1; 32], [2; 32]).is_err());
    assert!(Token::issue([1; 32], [0; 32], [2; 32]).is_err());
    assert!(Token::issue([1; 32], [1; 32], [0; 32]).is_err());
    // The text carries the issuer's member id; a zero id is refused on parse.
    assert_eq!(back.sponsor(), t.sponsor());
    assert_eq!(back.sponsor(), [0xab ^ 0x55; SPONSOR_BYTES]);
    let no_sponsor = format!("{PREFIX}{}{}", &digits[..128], "00".repeat(32));
    assert_eq!(Token::parse(&no_sponsor).unwrap_err(), Error::Rejected);
});

test!(issuer_secret_roundtrips_through_custody {
    let (t, secret) = link_keys(3);
    let again = IssuerSecret::from_bytes(secret.as_bytes()).unwrap();
    assert_eq!(again.as_bytes(), secret.as_bytes());
    assert!(IssuerSecret::from_bytes(&[1; 5]).is_err());
    assert_eq!(format!("{secret:?}"), "IssuerSecret(..)");
    let sealed = hex::decode(sealed(&t, "alice")).unwrap();
    assert!(Notice::open(&sealed, &again, &t.id()).is_ok());
});

test!(derived_values_are_independent {
    let (a, b) = (token(1), token(2));
    assert_ne!(a.id(), b.id());
    let p = a.presentation();
    let m = a.manage();
    assert_ne!(&*p.secret_hex(), &*m.secret_hex());
    assert_ne!(a.id().as_str(), &*p.secret_hex());
    let bond = a.bond("m", &NONCE);
    assert_ne!(bond.as_bytes(), &[0; 32]);
    assert_ne!(bond.as_bytes(), a.bond("n", &NONCE).as_bytes());
    assert_ne!(bond.as_bytes(), a.bond("m", &[6; NONCE_BYTES]).as_bytes());
    assert_ne!(bond.as_bytes(), b.bond("m", &NONCE).as_bytes());
    assert_eq!(Bond::from_bytes(*bond.as_bytes()).as_bytes(), bond.as_bytes());
    assert_eq!(format!("{bond:?}"), "Bond(..)");
});

test!(server_side_data_cannot_derive_the_bond {
    // Everything the host ever holds or sees about a link.
    let (t, _) = link_keys(9);
    let request = Request::new(&t, &notice("alice")).unwrap();
    let registration = t.registration();
    let manage = t.manage();
    let mut link = issue(&t, options(1, Some(false)));
    let (p, sealed_notice) = request.parts().unwrap();
    link.apply(&p, "alice", &sealed_notice, NOW).unwrap();
    let stored = serde_json::to_string(&link).unwrap();
    let bond = hex::encode(t.bond("alice", &NONCE).as_bytes());
    let known: Vec<String> = vec![
        stored.clone(),
        request.id.clone(),
        request.secret.clone(),
        request.notice.clone(),
        registration.verifier().to_owned(),
        registration.manage_verifier().to_owned(),
        manage.secret_hex().to_string(),
        t.fragment().to_string(),
    ];
    for value in &known {
        assert!(!value.contains(&bond));
    }
    // No stored value is the link secret, its public key or any plain notice field.
    let fragment = t.fragment();
    let digits = &fragment[PREFIX.len()..];
    assert!(!stored.contains(&digits[..64]));
    assert!(!stored.contains(&digits[64..]));
    assert!(!stored.contains("newcomer"));
    // Keying the bond derivation with any host-held value gives something else.
    for key in [
        hex::decode(&request.secret).unwrap(),
        hex::decode(registration.verifier()).unwrap(),
        hex::decode(registration.manage_verifier()).unwrap(),
        hex::decode(&request.id).unwrap(),
    ] {
        let mut fake = [0u8; SECRET_BYTES];
        fake.copy_from_slice(&key);
        let guess = Token::issue(fake, [1; 32], [2; 32]).unwrap().0.bond("alice", &NONCE);
        assert_ne!(guess.as_bytes(), t.bond("alice", &NONCE).as_bytes());
    }
});

test!(notice_is_sealed_to_the_issuer_and_bound_to_the_link {
    let (t, secret) = link_keys(4);
    let sealed_bytes = hex::decode(sealed(&t, "alice")).unwrap();
    assert_eq!(Notice::open(&sealed_bytes, &secret, &t.id()).unwrap(), notice("alice"));
    let other = link_keys(5);
    assert!(Notice::open(&sealed_bytes, &other.1, &t.id()).is_err());
    assert!(Notice::open(&sealed_bytes, &secret, &other.0.id()).is_err());
    assert!(Notice::open(&sealed_bytes[..10], &secret, &t.id()).is_err());
    assert!(Notice::open(&[], &secret, &t.id()).is_err());
    let mut broken = sealed_bytes.clone();
    broken[0] ^= 1;
    assert!(Notice::open(&broken, &secret, &t.id()).is_err());
    let mut tampered = sealed_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(Notice::open(&tampered, &secret, &t.id()).is_err());
});

test!(notice_encoding_is_strict {
    let plain = Notice { member: "m".into(), nonce: NONCE, handle: None, key_package: vec![] };
    let bytes = plain.to_bytes().unwrap();
    assert_eq!(Notice::from_bytes(&bytes).unwrap(), plain);
    let with = notice("alice");
    assert_eq!(Notice::from_bytes(&with.to_bytes().unwrap()).unwrap(), with);
    assert!(Notice { member: String::new(), ..plain.clone() }.to_bytes().is_err());
    assert!(Notice { handle: Some("h".repeat(129)), ..plain.clone() }.to_bytes().is_err());
    for bad in [
        vec![],
        vec![200],
        vec![1, 0xff, 5],
        [&[1u8][..], b"m", &NONCE].concat(),
        [&bytes[..], &[0]].concat(),
        [&[0u8][..], &NONCE, &[0]].concat(),
        [&[1u8][..], b"m", &NONCE, &[3], b"a"].concat(),
        [&[1u8][..], b"m", &NONCE, &[1], &[0xff]].concat(),
        // key package length missing, longer than the bytes, or over the limit
        [&[1u8][..], b"m", &NONCE, &[0]].concat(),
        [&[1u8][..], b"m", &NONCE, &[0], &[0, 5, 1]].concat(),
        [&[1u8][..], b"m", &NONCE, &[0], &[0xff, 0xff]].concat(),
    ] {
        assert!(Notice::from_bytes(&bad).is_err(), "{bad:?}");
    }
});

test!(endorsement_bytes_bind_every_field {
    let base = endorsement_bytes("c", "m", "@h");
    assert_ne!(base, endorsement_bytes("d", "m", "@h"));
    assert_ne!(base, endorsement_bytes("c", "n", "@h"));
    assert_ne!(base, endorsement_bytes("c", "m", "@i"));
    assert_ne!(endorsement_bytes("ab", "c", "d"), endorsement_bytes("a", "bc", "d"));
});

test!(wire_forms_are_strict {
    let t = token(3);
    let p = t.presentation();
    let wire = Presentation::from_wire(p.id().as_str(), &p.secret_hex()).unwrap();
    assert_eq!(wire.id(), p.id());
    assert_eq!(format!("{p:?}"), "Presentation(..)");
    assert_eq!(format!("{:?}", t.manage()), "Manage(..)");
    let id = t.id();
    assert_eq!(id.claim("a").len(), 64);
    assert_ne!(id.claim("a"), id.claim("b"));
    assert_ne!(id.claim("a"), token(4).id().claim("a"));
    assert!(LinkId::parse("zz").is_err());
    assert!(LinkId::parse(&"A".repeat(64)).is_err());
    assert!(Presentation::from_wire("zz", &p.secret_hex()).is_err());
    assert!(Presentation::from_wire(p.id().as_str(), "zz").is_err());
    let r = t.registration();
    assert_eq!(r.id(), &t.id());
    let back = Registration::from_wire(r.id().as_str(), r.verifier(), r.manage_verifier()).unwrap();
    assert_eq!(back, r);
    assert!(Registration::from_wire("zz", r.verifier(), r.manage_verifier()).is_err());
    assert!(Registration::from_wire(r.id().as_str(), "zz", r.manage_verifier()).is_err());
    assert!(Registration::from_wire(r.id().as_str(), r.verifier(), "zz").is_err());
});

test!(request_wire_roundtrips_and_is_strict {
    let t = token(13);
    let request = Request::new(&t, &notice("alice")).unwrap();
    let (presentation, sealed_notice) = request.parts().unwrap();
    assert_eq!(presentation.id(), &t.id());
    assert_eq!(sealed_notice, request.notice);
    assert_eq!(format!("{request:?}"), "Request(..)");
    assert!(Request::new(&t, &Notice { member: String::new(), ..notice("a") }).is_err());
    for bad in [String::new(), "zz".into(), "abc".into(), "A0".repeat(2), "ab".repeat(MAXIMUM_NOTICE + 1)] {
        let mut broken = request.clone();
        broken.notice = bad;
        assert!(broken.parts().is_err());
    }
    let mut broken = request.clone();
    broken.id = "x".into();
    assert!(broken.parts().is_err());
});

test!(options_enforce_bounds_and_fixed_signoff {
    assert!(!default_signoff(1));
    assert!(default_signoff(2));
    for (uses, secs) in [(0, 10), (MAXIMUM_USES + 1, 10), (1, 0), (1, MAXIMUM_DURATION + 1)] {
        assert!(Options::new(uses, secs, None, true).is_err());
    }
    let single = Options::new(1, 10, None, false).unwrap();
    assert!(!single.signoff());
    let multi = Options::new(3, 10, None, false).unwrap();
    assert!(multi.signoff());
    assert_eq!((multi.uses(), multi.valid_for()), (3, 10));
    assert!(Options::new(1, 10, Some(false), false).is_ok());
    assert!(Options::new(1, 10, Some(true), false).is_err());
    assert!(Options::new(3, 10, Some(false), false).is_err());
    assert!(Options::new(3, 10, Some(true), false).is_ok());
    assert!(Options::new(1, 10, Some(true), true).unwrap().signoff());
    assert!(!Options::new(3, 10, Some(false), true).unwrap().signoff());
});

test!(issue_validates_and_holds_no_issuer {
    let t = token(4);
    let o = options(1, None);
    let r = t.registration();
    assert!(Link::issue(&r, "", o, NOW).is_err());
    assert!(Link::issue(&r, &"x".repeat(129), o, NOW).is_err());
    assert!(Link::issue(&r, COMMUNITY, o, u64::MAX).is_err());
    let link = issue(&t, o);
    assert_eq!(link.community(), COMMUNITY);
    assert_eq!(link.expires_at(), NOW + 500);
    assert_eq!(link.options(), &o);
    assert!(!link.revoked());
    assert_eq!(link.free(), 1);
    assert_eq!(link.id(), &t.id());
    let json = serde_json::to_string(&link).unwrap();
    assert!(!json.contains("issuer"));
    assert_eq!(serde_json::from_str::<Link>(&json).unwrap(), link);
});

test!(single_use_without_signoff_admits_once {
    let t = token(5);
    let mut link = issue(&t, options(1, None));
    let p = t.presentation();
    assert_eq!(link.apply(&p, "alice", "aa", NOW).unwrap(), Outcome::Admitted);
    assert_eq!(link.free(), 0);
    assert!(link.apply(&p, "bob", "aa", NOW).is_err());
    assert_eq!(link.apply(&p, "alice", "aa", NOW).unwrap(), Outcome::Known);
    link.revoke(&t.manage()).unwrap();
    assert_eq!(link.apply(&p, "alice", "aa", NOW + 9_999).unwrap(), Outcome::Known);
});

test!(apply_rejects_wrong_secret_expiry_and_revocation {
    let t = token(6);
    let mut link = issue(&t, options(2, Some(false)));
    let other = token(8).presentation();
    assert!(link.apply(&other, "a", "aa", NOW).is_err());
    let forged = Presentation::from_wire(t.id().as_str(), &other.secret_hex()).unwrap();
    assert!(link.apply(&forged, "a", "aa", NOW).is_err());
    let p = t.presentation();
    assert!(link.apply(&p, "a", "aa", NOW + 500).is_err());
    assert!(link.apply(&p, "", "aa", NOW).is_err());
    assert!(link.apply(&p, "a", "aa", NOW + 499).is_ok());
    assert_eq!(link.revoke(&t.manage()).unwrap().len(), 0);
    assert!(link.revoked());
    assert!(link.apply(&p, "b", "aa", NOW).is_err());
    assert!(link.verify(&p).is_ok());
});

test!(signoff_holds_a_slot_and_decline_spends_nothing {
    let t = token(9);
    let p = t.presentation();
    let m = t.manage();
    let mut link = issue(&t, options(2, None));
    assert!(link.options().signoff());
    assert_eq!(link.apply(&p, "a", "aa", NOW).unwrap(), Outcome::Waiting);
    assert_eq!(link.apply(&p, "a", "aa", NOW).unwrap(), Outcome::Waiting);
    assert_eq!(link.free(), 1);
    assert_eq!(link.apply(&p, "b", "bb", NOW).unwrap(), Outcome::Waiting);
    assert!(link.apply(&p, "c", "cc", NOW).is_err());
    let stranger = token(10).manage();
    assert!(link.decide(&stranger, "a", true).is_err());
    assert!(link.decide(&m, "zed", true).is_err());
    assert!(!link.decide(&m, "a", false).unwrap());
    assert_eq!(link.free(), 1);
    assert!(link.decide(&m, "b", true).unwrap());
    let view = link.view(&m).unwrap();
    assert_eq!(view.admitted.len(), 1);
    assert_eq!(view.admitted[0].member, "b");
    assert!(view.waiting.is_empty());
    assert!(!view.revoked);
    assert_eq!(view.expires_at, NOW + 500);
    assert_eq!(view.options, *link.options());
    assert!(link.view(&stranger).is_err());
    assert_eq!(link.apply(&p, "b", "bb", NOW).unwrap(), Outcome::Known);
    assert!(link.decide(&m, "b", true).is_err());
});

test!(revoke_releases_waiting_and_requires_management_secret {
    let t = token(11);
    let p = t.presentation();
    let mut link = issue(&t, options(3, None));
    link.apply(&p, "a", "aa", NOW).unwrap();
    assert!(link.revoke(&token(12).manage()).is_err());
    assert!(link.revoke(&p_as_manage(&t)).is_err());
    let released = link.revoke(&t.manage()).unwrap();
    assert_eq!(released.len(), 1);
    assert!(link.decide(&t.manage(), "a", true).is_err());
});

/// A redemption secret is not a management secret.
fn p_as_manage(t: &Token) -> Manage {
    Manage::from_wire(t.id().as_str(), &t.presentation().secret_hex()).unwrap()
}

fn world(budget: u32) -> (MemoryLinks, MemoryAllowance) {
    let allowance = MemoryAllowance::default();
    allowance.grant("sponsor", budget);
    (MemoryLinks::default(), allowance)
}

test!(server_create_needs_the_right_to_issue_and_stores_no_issuer {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(20);
    let id = block(v.create(&t.registration(), COMMUNITY, "sponsor", options(2, None), NOW)).unwrap();
    assert_eq!(id, t.id());
    assert!(block(v.create(&t.registration(), COMMUNITY, "sponsor", options(2, None), NOW)).is_err());
    assert!(block(v.create(&token(21).registration(), COMMUNITY, "nobody", options(1, None), NOW)).is_err());
    assert!(block(v.create(&token(22).registration(), "", "sponsor", options(1, None), NOW)).is_err());
    assert_eq!(allowance.remaining_for_test("sponsor"), 1);
});

impl MemoryAllowance {
    fn remaining_for_test(&self, member: &str) -> u32 {
        block(Allowance::remaining(self, member))
    }
}

test!(full_flow_without_signoff_keeps_pair_on_devices {
    let (store, allowance) = world(2);
    let v = Vouching { store: &store, allowance: &allowance };
    let (t, secret) = link_keys(23);
    let opts = options(2, Some(false));
    block(Sponsor { allowance: &allowance }.may_create("sponsor", &opts)).unwrap();
    block(v.create(&t.registration(), COMMUNITY, "sponsor", opts, NOW)).unwrap();
    let request = Request::new(&t, &notice("alice")).unwrap();
    let (p, sealed_notice) = request.parts().unwrap();
    assert_eq!(block(v.redeem(&p, COMMUNITY, "alice", &sealed_notice, NOW)).unwrap(), Outcome::Admitted);
    assert!(block(v.redeem(&p, "other", "bob", &sealed_notice, NOW)).is_err());
    assert!(block(v.redeem(&token(99).presentation(), COMMUNITY, "bob", &sealed_notice, NOW)).is_err());
    // The issuer's device reads the relayed notice, spends and bonds.
    let view = block(v.view(&t.manage())).unwrap();
    let sponsor = Sponsor { allowance: &allowance };
    let (opened, bond) = block(sponsor.admitted(&t, &secret, "sponsor", &view.admitted[0].notice)).unwrap();
    assert_eq!(opened, notice("alice"));
    assert_eq!(allowance.remaining_for_test("sponsor"), 1);
    let theirs = block(vouchee_bond(&allowance, &t, "alice", &NONCE));
    assert_eq!(theirs.as_bytes(), bond.as_bytes());
    assert_eq!(allowance.bonds().len(), 2);
    assert_eq!(allowance.bonds()[0].0, BondSide::Sponsor);
    assert_eq!(allowance.bonds()[1].0, BondSide::Vouchee);
    assert!(block(sponsor.admitted(&t, &secret, "sponsor", "zz")).is_err());
    assert!(!block(sponsor.should_revoke("sponsor")));
});

test!(signoff_flow_confirm_decline_and_revoke {
    let (store, allowance) = world(3);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(26);
    block(v.create(&t.registration(), COMMUNITY, "sponsor", options(3, None), NOW)).unwrap();
    let p = t.presentation();
    let m = t.manage();
    for who in ["a", "b", "c1"] {
        let n = sealed(&t, who);
        assert_eq!(block(v.redeem(&p, COMMUNITY, who, &n, NOW)).unwrap(), Outcome::Waiting);
    }
    assert!(!block(v.decide(&m, "a", false)).unwrap());
    assert!(block(v.decide(&token(27).manage(), "b", true)).is_err());
    assert!(block(v.decide(&m, "b", true)).unwrap());
    let released = block(v.revoke(&m)).unwrap();
    assert_eq!(released, vec!["c1".to_owned()]);
    assert!(block(v.revoke(&token(27).manage())).is_err());
    assert!(block(v.redeem(&p, COMMUNITY, "z", "aa", NOW)).is_err());
    let view = block(v.view(&m)).unwrap();
    assert_eq!(view.admitted.len(), 1);
    assert!(view.revoked);
});

test!(allowance_checks_run_on_the_device {
    let allowance = MemoryAllowance::default();
    allowance.grant("s", 2);
    let sponsor = Sponsor { allowance: &allowance };
    assert!(block(sponsor.may_create("s", &options(2, None))).is_ok());
    assert!(block(sponsor.may_create("s", &options(3, None))).is_err());
    assert!(block(sponsor.may_create("nobody", &options(1, None))).is_err());
    allowance.grant("s", 0);
    assert!(block(sponsor.should_revoke("s")));
});

test!(overshoot_is_counted_as_lost_not_refused {
    let allowance = MemoryAllowance::default();
    allowance.grant("s", 1);
    block(allowance.spend_on_admission("s", "a"));
    block(allowance.spend_on_admission("s", "b"));
    block(allowance.spend_on_admission("nobody", "c"));
    assert_eq!(allowance.lost(), 2);
    assert_eq!(allowance.remaining_for_test("s"), 0);
    assert!(!block(allowance.can_issue("s")));
});

test!(memory_store_edges {
    let store = MemoryLinks::default();
    let t = token(30);
    let link = issue(&t, options(1, None));
    block(store.insert(link.clone())).unwrap();
    assert!(block(store.insert(link)).is_err());
    assert!(block(store.update(&token(31).id(), |_| Ok(()))).is_err());
    let failed: Result<(), Error> = block(store.update(&t.id(), |l| {
        l.revoke(&t.manage())?;
        Err(Error::Rejected)
    }));
    assert!(failed.is_err());
    assert!(!block(store.update(&t.id(), |l| Ok(l.revoked()))).unwrap());
});

test!(device_entropy_and_generated_links_are_fresh {
    let a: [u8; 16] = entropy().unwrap();
    let b: [u8; 16] = entropy().unwrap();
    assert_ne!(a, b);
    let (one, _) = Token::generate([9; SPONSOR_BYTES]).unwrap();
    let (two, _) = Token::generate([9; SPONSOR_BYTES]).unwrap();
    assert_ne!(one.id(), two.id());
    assert!(Token::parse(&one.fragment()).is_ok());
});

test!(a_reply_is_sealed_with_the_bond_and_bound_to_the_link {
    let t = token(9);
    let bond = t.bond("m", &NONCE);
    let other = t.bond("n", &NONCE);
    let sealed = bond.seal_reply(&t.id(), b"hello").unwrap();
    assert_eq!(bond.open_reply(&t.id(), &sealed).unwrap(), b"hello");
    assert!(other.open_reply(&t.id(), &sealed).is_err());
    assert!(bond.open_reply(&token(8).id(), &sealed).is_err());
    assert!(bond.open_reply(&t.id(), &sealed[..10]).is_err());
    assert!(bond.open_reply(&t.id(), &[7u8; 2000]).is_err());
    assert!(bond.open_reply(&t.id(), &[7u8; 33]).is_err());
    assert!(bond.seal_reply(&t.id(), b"").is_err());
    assert!(bond.seal_reply(&t.id(), &[1u8; MAXIMUM_REPLY]).is_err());
});

fn signed(community: &str, vouchee: &str, handle: &str) -> Endorsement {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
    let signature = key.sign(&endorsement_bytes(community, vouchee, handle));
    Endorsement::new(handle, key.verifying_key().to_bytes(), signature.to_bytes()).unwrap()
}

test!(a_notice_carries_a_bounded_key_package {
    let mut notice = Notice { member: "m".into(), nonce: NONCE, handle: None, key_package: vec![7; MAXIMUM_KEY_PACKAGE] };
    assert_eq!(Notice::from_bytes(&notice.to_bytes().unwrap()).unwrap(), notice);
    notice.key_package.push(1);
    assert!(notice.to_bytes().is_err());
});

test!(a_reply_carries_the_endorsement_and_the_welcome_strictly {
    let endorsement = signed("c", "m", "@sponsor");
    for reply in [
        Reply { endorsement: Some(endorsement.clone()), credential: None, welcome: None },
        Reply { endorsement: None, credential: Some(vec![6; 2000]), welcome: Some(vec![4; 3000]) },
        Reply { endorsement: Some(endorsement.clone()), credential: Some(vec![6; MAXIMUM_SNAPSHOT_CREDENTIAL]), welcome: Some(vec![5; MAXIMUM_WELCOME]) },
    ] {
        assert_eq!(Reply::from_bytes(&reply.to_bytes().unwrap()).unwrap(), reply);
    }
    assert!(Reply { endorsement: None, credential: None, welcome: None }.to_bytes().is_err());
    assert!(Reply { endorsement: None, credential: None, welcome: Some(vec![]) }.to_bytes().is_err());
    assert!(Reply { endorsement: None, credential: Some(vec![]), welcome: Some(vec![1; 3]) }.to_bytes().is_err());
    assert!(Reply { endorsement: None, credential: Some(vec![1; MAXIMUM_SNAPSHOT_CREDENTIAL + 1]), welcome: None }.to_bytes().is_err());
    assert!(Reply { endorsement: None, credential: None, welcome: Some(vec![1; MAXIMUM_WELCOME + 1]) }.to_bytes().is_err());
    let good = Reply { endorsement: Some(endorsement), credential: None, welcome: Some(vec![1; 9]) }.to_bytes().unwrap();
    for bad in [
        vec![],
        vec![3],
        vec![2, 2, 0, 1, 1],
        vec![3, 0],
        vec![3, 8, 0, 1, 1],
        vec![3, 2, 0, 5, 1],
        vec![3, 2, 0, 0],
        [&good[..], &[0]].concat(),
        good[..good.len() - 1].to_vec(),
        good[..5].to_vec(),
    ] {
        assert!(Reply::from_bytes(&bad).is_err(), "{bad:?}");
    }
});

test!(an_endorsement_round_trips_and_binds_community_and_vouchee {
    let endorsement = signed("c", "m", "@sponsor");
    let again = Endorsement::from_bytes(&endorsement.to_bytes().unwrap()).unwrap();
    assert_eq!(again, endorsement);
    assert!(again.verify("c", "m").is_ok());
    assert!(again.verify("d", "m").is_err());
    assert!(again.verify("c", "n").is_err());
    let mut forged = again.clone();
    forged.handle = "@other".into();
    assert!(forged.verify("c", "m").is_err());
    let mut bad_key = again.clone();
    bad_key.device = [2; 32];
    assert!(bad_key.verify("c", "m").is_err());
    assert!(Endorsement::new("", [0; 32], [0; 64]).is_err());
});

test!(an_endorsement_refuses_malformed_wire_forms {
    let bytes = signed("c", "m", "@s").to_bytes().unwrap();
    assert!(Endorsement::from_bytes(&[]).is_err());
    assert!(Endorsement::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut long = bytes.clone();
    long.push(0);
    assert!(Endorsement::from_bytes(&long).is_err());
    let mut text = bytes.clone();
    text[1] = 0xff;
    assert!(Endorsement::from_bytes(&text).is_err());
    let mut empty = vec![0u8];
    empty.extend_from_slice(&[0; 96]);
    assert!(Endorsement::from_bytes(&empty).is_err());
    let oversized = Endorsement { handle: "x".repeat(300), device: [0; 32], signature: [0; 64] };
    assert!(oversized.to_bytes().is_err());
});

test!(replies_are_left_for_admitted_people_and_read_with_the_redemption_secret {
    let t = token(6);
    let reg = t.registration();
    let mut link = Link::issue(&reg, COMMUNITY, options(1, Some(false)), NOW).unwrap();
    let notice = Notice { member: "m".into(), nonce: NONCE, handle: None, key_package: vec![] };
    let req = Request::new(&t, &notice).unwrap();
    let (presentation, sealed) = req.parts().unwrap();
    link.apply(&presentation, "m", &sealed, NOW).unwrap();
    let reply = "ab".repeat(40);
    assert_eq!(link.reply_for(&presentation, "m").unwrap(), None);
    link.post_reply(&t.manage(), "m", &reply).unwrap();
    assert_eq!(link.reply_for(&presentation, "m").unwrap(), Some(reply.clone()));
    assert_eq!(link.reply_for(&presentation, "x").unwrap(), None);
    // Only the manager, only for the admitted, only well-formed hex.
    assert!(link.post_reply(&token(7).manage(), "m", &reply).is_err());
    assert!(link.post_reply(&t.manage(), "x", &reply).is_err());
    assert!(link.post_reply(&t.manage(), "m", "").is_err());
    assert!(link.post_reply(&t.manage(), "m", "abc").is_err());
    assert!(link.post_reply(&t.manage(), "m", "zz").is_err());
    assert!(link.post_reply(&t.manage(), "m", &"ab".repeat(MAXIMUM_REPLY + 1)).is_err());
    assert!(link.reply_for(&token(7).presentation(), "m").is_err());
    // A later reply replaces the earlier one.
    link.post_reply(&t.manage(), "m", "cd").unwrap();
    assert_eq!(link.reply_for(&presentation, "m").unwrap(), Some("cd".into()));
});

test!(the_host_relays_a_sealed_endorsement_it_cannot_read {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(30);
    block(v.create(&t.registration(), COMMUNITY, "sponsor", options(1, Some(false)), NOW)).unwrap();
    let notice = Notice { member: "m".into(), nonce: NONCE, handle: None, key_package: vec![] };
    let request = Request::new(&t, &notice).unwrap();
    let (presentation, sealed) = request.parts().unwrap();
    block(v.redeem(&presentation, COMMUNITY, "m", &sealed, NOW)).unwrap();
    let bond = t.bond("m", &NONCE);
    let reply = bond.seal_reply(&t.id(), b"endorsement").unwrap();
    let hex_reply: String = reply.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(block(v.reply(&presentation, "m")).unwrap(), None);
    block(v.post_reply(&t.manage(), "m", &hex_reply)).unwrap();
    let relayed = block(v.reply(&presentation, "m")).unwrap().unwrap();
    assert_eq!(relayed, hex_reply);
    assert!(block(v.post_reply(&token(31).manage(), "m", &hex_reply)).is_err());
});

#[test]
fn reply_carries_the_endorsement_and_optionally_the_credential() {
    let endorsement = Endorsement::new("sponsor", [7; 32], [8; 64]).unwrap();
    let plain = reply_bytes(&endorsement, None).unwrap();
    assert_eq!(parse_reply(&plain).unwrap(), (endorsement.clone(), None));
    let with = reply_bytes(&endorsement, Some(&[1, 2, 3])).unwrap();
    assert_eq!(
        parse_reply(&with).unwrap(),
        (endorsement.clone(), Some(vec![1, 2, 3]))
    );
    assert!(reply_bytes(&endorsement, Some(&[])).is_err());
    assert!(parse_reply(&with[..3]).is_err());
    let snapshot = Snapshot {
        credential: vec![9; 40],
        received_at: 77,
    };
    assert_eq!(
        Snapshot::from_bytes(&snapshot.to_bytes().unwrap()).unwrap(),
        snapshot
    );
    let mut bad = snapshot.to_bytes().unwrap();
    bad.push(0);
    assert!(Snapshot::from_bytes(&bad).is_err());
}
