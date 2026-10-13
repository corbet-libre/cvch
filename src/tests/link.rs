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
    Token::issue([seed; SECRET_BYTES], [seed.wrapping_add(100); 32]).unwrap()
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
    }
}

fn sealed(t: &Token, member: &str) -> String {
    Request::new(t, COMMUNITY, &notice(member)).unwrap().notice
}

fn issue(t: &Token, opts: Options) -> Link {
    Link::issue(&t.registration(), COMMUNITY, opts, NOW).unwrap()
}

test!(token_text_is_strict_and_roundtrips {
    let t = token(0xab);
    let text = t.fragment();
    assert!(text.starts_with(PREFIX));
    assert_eq!(text.len(), PREFIX.len() + 128);
    let back = Token::parse(&text).unwrap();
    assert_eq!(back.id(), t.id());
    assert_eq!(back.fragment(), t.fragment());
    assert_eq!(format!("{t:?}"), "Token(..)");
    let digits = &text[PREFIX.len()..];
    for bad in [
        String::new(),
        digits.to_owned(),
        format!("cvch1.{digits}"),
        format!("{PREFIX}{}", &digits[1..]),
        format!("{PREFIX}{digits}0"),
        format!("{PREFIX}{}", digits.to_uppercase()),
        format!("{PREFIX}{}{}", "0".repeat(64), &digits[64..]),
        format!("{PREFIX}{}g", &digits[1..127]),
        format!("{PREFIX}{}é", &digits[..126]),
    ] {
        assert_eq!(Token::parse(&bad).unwrap_err(), Error::Rejected, "{bad}");
    }
    // A zero public key parses but cannot seal.
    let zero = Token::parse(&format!("{PREFIX}{}{}", &digits[..64], "00".repeat(32))).unwrap();
    assert!(Request::new(&zero, COMMUNITY, &notice("a")).is_err());
    assert!(Token::issue([0; 32], [1; 32]).is_err());
    assert!(Token::issue([1; 32], [0; 32]).is_err());
});

test!(issuer_secret_roundtrips_through_custody {
    let (t, secret) = link_keys(3);
    let again = IssuerSecret::from_bytes(secret.as_bytes()).unwrap();
    assert_eq!(again.as_bytes(), secret.as_bytes());
    assert!(IssuerSecret::from_bytes(&[1; 5]).is_err());
    assert_eq!(format!("{secret:?}"), "IssuerSecret(..)");
    let sealed = hex::decode(sealed(&t, "alice")).unwrap();
    assert!(Notice::open(&sealed, &again, COMMUNITY, &t.id()).is_ok());
});

test!(derived_values_are_independent {
    let (a, b) = (token(1), token(2));
    assert_ne!(a.id(), b.id());
    let p = a.presentation();
    let m = a.manage();
    assert_ne!(&*p.secret_hex(), &*m.secret_hex());
    assert_ne!(a.id().as_str(), &*p.secret_hex());
    let bond = a.bond("c", "m", &NONCE);
    assert_ne!(bond.as_bytes(), &[0; 32]);
    assert_ne!(bond.as_bytes(), a.bond("c", "n", &NONCE).as_bytes());
    assert_ne!(bond.as_bytes(), a.bond("d", "m", &NONCE).as_bytes());
    assert_ne!(bond.as_bytes(), a.bond("c", "m", &[6; NONCE_BYTES]).as_bytes());
    assert_ne!(bond.as_bytes(), b.bond("c", "m", &NONCE).as_bytes());
    assert_ne!(a.bond("ab", "c", &NONCE).as_bytes(), a.bond("a", "bc", &NONCE).as_bytes());
    assert_eq!(Bond::from_bytes(*bond.as_bytes()).as_bytes(), bond.as_bytes());
    assert_eq!(format!("{bond:?}"), "Bond(..)");
});

test!(server_side_data_cannot_derive_the_bond {
    // Everything the host ever holds or sees about a link.
    let (t, _) = link_keys(9);
    let request = Request::new(&t, COMMUNITY, &notice("alice")).unwrap();
    let registration = t.registration();
    let manage = t.manage();
    let mut link = issue(&t, options(1, Some(false)));
    let (p, sealed_notice) = request.parts().unwrap();
    link.apply(&p, "alice", &sealed_notice, NOW).unwrap();
    let stored = serde_json::to_string(&link).unwrap();
    let bond = hex::encode(t.bond(COMMUNITY, "alice", &NONCE).as_bytes());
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
        let guess = Token::issue(fake, [1; 32]).unwrap().0.bond(COMMUNITY, "alice", &NONCE);
        assert_ne!(guess.as_bytes(), t.bond(COMMUNITY, "alice", &NONCE).as_bytes());
    }
});

test!(notice_is_sealed_to_the_issuer_and_bound_to_link_and_community {
    let (t, secret) = link_keys(4);
    let sealed_bytes = hex::decode(sealed(&t, "alice")).unwrap();
    assert_eq!(Notice::open(&sealed_bytes, &secret, COMMUNITY, &t.id()).unwrap(), notice("alice"));
    let other = link_keys(5);
    assert!(Notice::open(&sealed_bytes, &other.1, COMMUNITY, &t.id()).is_err());
    assert!(Notice::open(&sealed_bytes, &secret, "elsewhere", &t.id()).is_err());
    assert!(Notice::open(&sealed_bytes, &secret, COMMUNITY, &other.0.id()).is_err());
    assert!(Notice::open(&sealed_bytes[..10], &secret, COMMUNITY, &t.id()).is_err());
    assert!(Notice::open(&[], &secret, COMMUNITY, &t.id()).is_err());
    let mut broken = sealed_bytes.clone();
    broken[0] ^= 1;
    assert!(Notice::open(&broken, &secret, COMMUNITY, &t.id()).is_err());
    let mut tampered = sealed_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(Notice::open(&tampered, &secret, COMMUNITY, &t.id()).is_err());
});

test!(notice_encoding_is_strict {
    let plain = Notice { member: "m".into(), nonce: NONCE, handle: None };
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
    let request = Request::new(&t, COMMUNITY, &notice("alice")).unwrap();
    let (presentation, sealed_notice) = request.parts().unwrap();
    assert_eq!(presentation.id(), &t.id());
    assert_eq!(sealed_notice, request.notice);
    assert_eq!(format!("{request:?}"), "Request(..)");
    assert!(Request::new(&t, COMMUNITY, &Notice { member: String::new(), ..notice("a") }).is_err());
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
    let request = Request::new(&t, COMMUNITY, &notice("alice")).unwrap();
    let (p, sealed_notice) = request.parts().unwrap();
    assert_eq!(block(v.redeem(&p, COMMUNITY, "alice", &sealed_notice, NOW)).unwrap(), Outcome::Admitted);
    assert!(block(v.redeem(&p, "other", "bob", &sealed_notice, NOW)).is_err());
    assert!(block(v.redeem(&token(99).presentation(), COMMUNITY, "bob", &sealed_notice, NOW)).is_err());
    // The issuer's device reads the relayed notice, spends and bonds.
    let view = block(v.view(&t.manage())).unwrap();
    let sponsor = Sponsor { allowance: &allowance };
    let (opened, bond) = block(sponsor.admitted(&t, &secret, COMMUNITY, "sponsor", &view.admitted[0].notice)).unwrap();
    assert_eq!(opened, notice("alice"));
    assert_eq!(allowance.remaining_for_test("sponsor"), 1);
    let theirs = block(vouchee_bond(&allowance, &t, COMMUNITY, "alice", &NONCE));
    assert_eq!(theirs.as_bytes(), bond.as_bytes());
    assert_eq!(allowance.bonds().len(), 2);
    assert_eq!(allowance.bonds()[0].0, BondSide::Sponsor);
    assert_eq!(allowance.bonds()[1].0, BondSide::Vouchee);
    assert!(block(sponsor.admitted(&t, &secret, COMMUNITY, "sponsor", "zz")).is_err());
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
    let (one, _) = Token::generate().unwrap();
    let (two, _) = Token::generate().unwrap();
    assert_ne!(one.id(), two.id());
    assert!(Token::parse(&one.fragment()).is_ok());
});
