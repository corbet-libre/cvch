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

fn token(seed: u8) -> Token {
    Token::from_entropy([seed; SECRET_BYTES]).unwrap()
}

fn options(uses: u32, signoff: Option<bool>) -> Options {
    Options::new(uses, 500, signoff, true).unwrap()
}

macro_rules! test {
    ($name:ident $body:block) => {
        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn $name() $body
    };
}

test!(token_text_is_strict_and_roundtrips {
    let t = token(0xab);
    let text = t.fragment();
    assert!(text.starts_with(PREFIX));
    assert_eq!(text.len(), PREFIX.len() + 64);
    assert_eq!(Token::parse(&text).unwrap().id(), t.id());
    assert_eq!(format!("{t:?}"), "Token(..)");
    let digits = &text[PREFIX.len()..];
    for bad in [
        String::new(),
        digits.to_owned(),
        format!("cvch1.{digits}"),
        format!("{PREFIX}{}", &digits[1..]),
        format!("{PREFIX}{digits}0"),
        format!("{PREFIX}{}", digits.to_uppercase()),
        format!("{PREFIX}{}", "0".repeat(64)),
        format!("{PREFIX}{}g", &digits[1..]),
    ] {
        assert_eq!(Token::parse(&bad).unwrap_err(), Error::Rejected, "{bad}");
    }
    assert!(Token::from_entropy([0; SECRET_BYTES]).is_err());
});

test!(derived_values_are_independent {
    let (a, b) = (token(1), token(2));
    assert_ne!(a.id(), b.id());
    assert_ne!(a.id().as_str(), &*a.presentation().secret_hex());
    assert_ne!(a.fragment().as_str(), a.id().as_str());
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

test!(link_id_and_presentation_wire_are_strict {
    let t = token(3);
    let id = t.id();
    assert_eq!(id.claim("a").len(), 64);
    assert_ne!(id.claim("a"), id.claim("b"));
    assert_ne!(id.claim("a"), token(4).id().claim("a"));
    let p = t.presentation();
    let wire = Presentation::from_wire(p.id().as_str(), &p.secret_hex()).unwrap();
    assert_eq!(wire.id(), p.id());
    assert_eq!(format!("{p:?}"), "Presentation(..)");
    assert!(LinkId::parse("zz").is_err());
    assert!(LinkId::parse(&"A".repeat(64)).is_err());
    assert!(Presentation::from_wire("zz", &p.secret_hex()).is_err());
    assert!(Presentation::from_wire(p.id().as_str(), "zz").is_err());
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

fn issue(t: &Token, opts: Options) -> Link {
    Link::issue(
        &t.registration(),
        "c",
        "sponsor",
        Some("@sponsor"),
        opts,
        NOW,
    )
    .unwrap()
}

test!(issue_validates_fields {
    let t = token(4);
    let o = options(1, None);
    let r = t.registration();
    assert!(Link::issue(&r, "", "s", None, o, NOW).is_err());
    assert!(Link::issue(&r, "c", "", None, o, NOW).is_err());
    assert!(Link::issue(&r, &"x".repeat(129), "s", None, o, NOW).is_err());
    assert!(Link::issue(&r, "c", "s", Some(""), o, NOW).is_err());
    assert!(Link::issue(&r, "c", "s", None, o, u64::MAX).is_err());
    let link = issue(&t, o);
    assert_eq!(link.community(), "c");
    assert_eq!(link.issuer(), "sponsor");
    assert_eq!(link.issued_at(), NOW);
    assert_eq!(link.expires_at(), NOW + 500);
    assert_eq!(link.options(), &o);
    assert!(!link.revoked());
    assert_eq!(link.free(), 1);
    assert!(link.waiting().is_empty() && link.admitted().is_empty());
});

test!(single_use_without_signoff_admits_once {
    let t = token(5);
    let mut link = issue(&t, options(1, None));
    let p = t.presentation();
    assert_eq!(link.apply(&p, "alice", &NONCE, true, NOW).unwrap(), Outcome::Admitted);
    assert_eq!(link.admitted().len(), 1);
    assert_eq!(link.admitted()[0].sponsor.as_deref(), Some("@sponsor"));
    assert_eq!(link.free(), 0);
    assert!(link.apply(&p, "bob", &NONCE, false, NOW).is_err());
    assert_eq!(link.apply(&p, "alice", &NONCE, false, NOW).unwrap(), Outcome::Known);
    assert_eq!(link.admitted().len(), 1);
    link.revoke("sponsor").unwrap();
    assert_eq!(link.apply(&p, "alice", &NONCE, false, NOW + 9_999).unwrap(), Outcome::Known);
});

test!(request_wire_roundtrips_and_is_strict {
    let t = token(13);
    let request = Request::new(&t, &NONCE);
    let (presentation, nonce) = request.parts().unwrap();
    assert_eq!(presentation.id(), &t.id());
    assert_eq!(nonce, NONCE);
    assert_eq!(format!("{request:?}"), "Request(..)");
    for bad in ["", "zz", &"a".repeat(31), &"a".repeat(33), &"G".repeat(32)] {
        let mut broken = request.clone();
        broken.nonce = bad.to_owned();
        assert!(broken.parts().is_err());
    }
    let mut broken = request.clone();
    broken.id = "x".into();
    assert!(broken.parts().is_err());
});

test!(apply_rejects_wrong_secret_expiry_issuer_and_revocation {
    let t = token(6);
    let mut link = issue(&t, options(2, Some(false)));
    let other = token(8).presentation();
    assert!(link.apply(&other, "a", &NONCE, false, NOW).is_err());
    let forged = Presentation::from_wire(t.id().as_str(), &other.secret_hex()).unwrap();
    assert!(link.apply(&forged, "a", &NONCE, false, NOW).is_err());
    let p = t.presentation();
    assert!(link.apply(&p, "a", &NONCE, false, NOW + 500).is_err());
    assert!(link.apply(&p, "sponsor", &NONCE, false, NOW).is_err());
    assert!(link.apply(&p, "", &NONCE, false, NOW).is_err());
    assert!(link.apply(&p, "a", &NONCE, false, NOW + 499).is_ok());
    assert_eq!(link.revoke("sponsor").unwrap().len(), 0);
    assert!(link.revoked());
    assert!(link.apply(&p, "b", &NONCE, false, NOW).is_err());
    assert_eq!(link.admitted().len(), 1, "completed admissions stay");
});

test!(signoff_holds_a_slot_and_decline_spends_nothing {
    let t = token(9);
    let p = t.presentation();
    let mut link = issue(&t, options(2, None));
    assert!(link.options().signoff());
    assert_eq!(link.apply(&p, "a", &NONCE, false, NOW).unwrap(), Outcome::Waiting);
    assert_eq!(link.apply(&p, "a", &NONCE, false, NOW).unwrap(), Outcome::Waiting);
    assert_eq!(link.waiting().len(), 1);
    assert_eq!(link.free(), 1);
    assert_eq!(link.apply(&p, "b", &NONCE, false, NOW).unwrap(), Outcome::Waiting);
    assert_eq!(link.free(), 0);
    assert!(link.apply(&p, "c", &NONCE, false, NOW).is_err());
    assert!(link.decide("mallory", "a", true).is_err());
    assert!(link.decide("sponsor", "zed", true).is_err());
    assert_eq!(link.decide("sponsor", "a", false).unwrap(), None);
    assert_eq!(link.free(), 1);
    let entry = link.decide("sponsor", "b", true).unwrap().unwrap();
    assert_eq!(entry.member, "b");
    assert_eq!(link.admitted().len(), 1);
    assert_eq!(link.apply(&p, "b", &NONCE, false, NOW).unwrap(), Outcome::Known);
    assert!(link.decide("sponsor", "b", true).is_err());
    assert_eq!(link.apply(&p, "a", &NONCE, false, NOW).unwrap(), Outcome::Waiting);
});

test!(revoke_releases_waiting_and_checks_issuer {
    let t = token(10);
    let p = t.presentation();
    let mut link = issue(&t, options(3, None));
    link.apply(&p, "a", &NONCE, false, NOW).unwrap();
    assert!(link.revoke("mallory").is_err());
    let released = link.revoke("sponsor").unwrap();
    assert_eq!(released.len(), 1);
    assert!(link.waiting().is_empty());
    assert!(link.decide("sponsor", "a", true).is_err());
});

test!(rollback_removes_an_admission_or_a_waiter {
    let t = token(11);
    let p = t.presentation();
    let mut link = issue(&t, options(1, None));
    link.apply(&p, "a", &NONCE, false, NOW).unwrap();
    link.rollback("a");
    assert_eq!(link.free(), 1);
    let mut multi = issue(&t, options(2, None));
    multi.apply(&p, "a", &NONCE, false, NOW).unwrap();
    multi.rollback("a");
    assert_eq!(multi.free(), 2);
});

test!(link_serializes {
    let t = token(12);
    let link = issue(&t, options(2, None));
    let json = serde_json::to_string(&link).unwrap();
    assert!(!json.contains(&*t.presentation().secret_hex()));
    assert!(!json.contains(&*t.fragment()));
    assert_eq!(serde_json::from_str::<Link>(&json).unwrap(), link);
});

fn world(budget: u32) -> (MemoryLinks, MemoryAllowance) {
    let allowance = MemoryAllowance::default();
    allowance.grant("sponsor", budget);
    (MemoryLinks::default(), allowance)
}

test!(create_requires_right_to_issue_and_spends_nothing {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(20);
    let id = block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(2, None), NOW)).unwrap();
    assert_eq!(id, t.id());
    assert_eq!(allowance.left("sponsor"), 1);
    assert!(block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(2, None), NOW)).is_err());
    assert!(block(v.create(&token(21).registration(), "c", "nobody", None, options(1, None), NOW)).is_err());
    assert!(block(v.create(&token(22).registration(), "", "sponsor", None, options(1, None), NOW)).is_err());
    assert_eq!(block(store.issued_by("sponsor")).unwrap().len(), 1);
});

test!(redeem_without_signoff_spends_one_voucher {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(23);
    block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(2, Some(false)), NOW)).unwrap();
    let p = t.presentation();
    let seen = std::sync::Mutex::new(Vec::new());
    let label = |issuer: &str| {
        seen.lock().unwrap().push(issuer.to_owned());
        true
    };
    assert_eq!(block(v.redeem(&p, "c", "a", &NONCE, label, NOW)).unwrap(), Outcome::Admitted);
    assert_eq!(*seen.lock().unwrap(), vec!["sponsor".to_owned()]);
    assert_eq!(allowance.left("sponsor"), 0);
    let link = &block(store.issued_by("sponsor")).unwrap()[0];
    assert_eq!(link.admitted()[0].sponsor.as_deref(), Some("@h"));
    // the link stops when the issuer's allowance is used up
    assert!(block(v.redeem(&p, "c", "b", &NONCE, |_| false, NOW)).is_err());
    // the admitted person re-presenting learns the result without a second spend
    assert_eq!(block(v.redeem(&p, "c", "a", &NONCE, |_| false, NOW)).unwrap(), Outcome::Known);
});

test!(waiting_applicant_is_released_when_issuer_loses_the_right {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(29);
    block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(2, None), NOW)).unwrap();
    let p = t.presentation();
    block(v.redeem(&p, "c", "a", &NONCE, |_| false, NOW)).unwrap();
    allowance.grant("sponsor", 0);
    assert!(block(v.redeem(&p, "c", "b", &NONCE, |_| false, NOW)).is_err());
    assert_eq!(block(store.issued_by("sponsor")).unwrap()[0].waiting().len(), 1);
});

test!(redeem_rejects_wrong_community_unknown_link_and_bad_secret {
    let (store, allowance) = world(2);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(24);
    block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(1, None), NOW)).unwrap();
    let p = t.presentation();
    assert!(block(v.redeem(&p, "other", "a", &NONCE, |_| false, NOW)).is_err());
    assert!(block(v.redeem(&token(25).presentation(), "c", "a", &NONCE, |_| false, NOW)).is_err());
    let forged = Presentation::from_wire(t.id().as_str(), &token(25).presentation().secret_hex()).unwrap();
    assert!(block(v.redeem(&forged, "c", "a", &NONCE, |_| false, NOW)).is_err());
    assert_eq!(allowance.left("sponsor"), 2);
});

test!(signoff_flow_confirm_decline_and_revoke {
    let (store, allowance) = world(3);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(26);
    let id = block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(3, None), NOW)).unwrap();
    let p = t.presentation();
    for who in ["a", "b", "c1"] {
        assert_eq!(block(v.redeem(&p, "c", who, &NONCE, |_| false, NOW)).unwrap(), Outcome::Waiting);
    }
    assert_eq!(allowance.left("sponsor"), 3, "waiting spends nothing");
    assert!(!block(v.decide(&id, "sponsor", "a", false)).unwrap());
    assert_eq!(allowance.left("sponsor"), 3, "decline spends nothing");
    assert!(block(v.decide(&id, "mallory", "b", true)).is_err());
    assert!(block(v.decide(&id, "sponsor", "b", true)).unwrap());
    assert_eq!(allowance.left("sponsor"), 2);
    let released = block(v.revoke(&id, "sponsor")).unwrap();
    assert_eq!(released, vec!["c1".to_owned()]);
    assert!(block(v.revoke(&id, "mallory")).is_err());
    assert!(block(v.redeem(&p, "c", "z", &NONCE, |_| false, NOW)).is_err());
    assert_eq!(block(store.issued_by("sponsor")).unwrap()[0].admitted().len(), 1);
});

test!(confirm_refused_when_issuer_lost_the_right_or_spend_fails {
    let (store, allowance) = world(1);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(27);
    let id = block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(2, None), NOW)).unwrap();
    let p = t.presentation();
    block(v.redeem(&p, "c", "a", &NONCE, |_| false, NOW)).unwrap();
    allowance.grant("sponsor", 0);
    assert!(block(v.decide(&id, "sponsor", "a", true)).is_err());
    // spend fails after the right check (concurrent use): the admission is undone
    struct Racy(MemoryAllowance);
    impl Allowance for Racy {
        async fn can_issue(&self, _: &str) -> bool { true }
        async fn spend_on_admission(&self, _: &str, _: &str) -> Result<(), Error> { Err(Error::Rejected) }
        async fn bond_established(&self, side: BondSide, bond: &Bond) { self.0.bond_established(side, bond).await }
    }
    let racy = Racy(MemoryAllowance::default());
    let v = Vouching { store: &store, allowance: &racy };
    assert!(block(v.decide(&id, "sponsor", "a", true)).is_err());
    let link = &block(store.issued_by("sponsor")).unwrap()[0];
    assert!(link.admitted().is_empty() && link.waiting().is_empty());
    let single = token(28);
    block(v.create(&single.registration(), "c", "sponsor", Some("@h"), options(1, Some(false)), NOW)).unwrap();
    assert!(block(v.redeem(&single.presentation(), "c", "q", &NONCE, |_| false, NOW)).is_err());
    let kept = block(store.update(&single.id(), |l| Ok(l.free()))).unwrap();
    assert_eq!(kept, 1);
    block(racy.bond_established(BondSide::Sponsor, &Bond::from_bytes([1; 32])));
    assert_eq!(racy.0.bonds(), vec![(BondSide::Sponsor, [1; 32])]);
});

test!(memory_store_edges {
    let store = MemoryLinks::default();
    let t = token(30);
    let link = issue(&t, options(1, None));
    block(store.insert(link.clone())).unwrap();
    assert!(block(store.insert(link)).is_err());
    assert!(block(store.update(&token(31).id(), |_| Ok(()))).is_err());
    // a failing change leaves the stored link untouched
    let failed: Result<(), Error> = block(store.update(&t.id(), |l| {
        l.revoke("sponsor")?;
        Err(Error::Rejected)
    }));
    assert!(failed.is_err());
    assert!(!block(store.issued_by("sponsor")).unwrap()[0].revoked());
    let later = Link::issue(&token(32).registration(), "c", "sponsor", None, options(1, None), NOW + 10).unwrap();
    block(store.insert(later)).unwrap();
    let all = block(store.issued_by("sponsor")).unwrap();
    assert!(all[0].issued_at() > all[1].issued_at());
    assert!(block(store.issued_by("nobody")).unwrap().is_empty());
});

test!(memory_allowance_reports_bonds_and_exhaustion {
    let allowance = MemoryAllowance::default();
    assert!(!block(allowance.can_issue("x")));
    allowance.grant("x", 1);
    assert!(block(allowance.can_issue("x")));
    block(allowance.spend_on_admission("x", "y")).unwrap();
    assert!(block(allowance.spend_on_admission("x", "y")).is_err());
    assert!(block(allowance.spend_on_admission("nobody", "y")).is_err());
    block(allowance.bond_established(BondSide::Vouchee, &Bond::from_bytes([2; 32])));
    assert_eq!(allowance.bonds(), vec![(BondSide::Vouchee, [2; 32])]);
});

test!(sponsor_handle_is_recorded_only_while_visible_and_can_be_cleared {
    let (store, allowance) = world(5);
    let v = Vouching { store: &store, allowance: &allowance };
    let t = token(40);
    block(v.create(&t.registration(), "c", "sponsor", Some("@h"), options(3, Some(false)), NOW)).unwrap();
    let p = t.presentation();
    block(v.redeem(&p, "c", "hidden", &NONCE, |_| false, NOW)).unwrap();
    block(v.redeem(&p, "c", "shown", &NONCE, |_| true, NOW)).unwrap();
    let link = &block(store.issued_by("sponsor")).unwrap()[0];
    assert_eq!(link.handle(), Some("@h"));
    assert_eq!(link.admitted()[0].sponsor, None);
    assert_eq!(link.admitted()[1].sponsor.as_deref(), Some("@h"));
    block(store.clear_sponsors()).unwrap();
    let link = &block(store.issued_by("sponsor")).unwrap()[0];
    assert!(link.admitted().iter().all(|entry| entry.sponsor.is_none()));
    assert_eq!(link.handle(), Some("@h"));
    let mut waiting = issue(&token(41), options(2, None));
    waiting.apply(&token(41).presentation(), "w", &NONCE, true, NOW).unwrap();
    assert!(waiting.waiting()[0].sponsor.is_some());
    waiting.clear_sponsors();
    assert!(waiting.waiting()[0].sponsor.is_none());
});

test!(registration_wire_is_strict {
    let t = token(42);
    let r = t.registration();
    assert_eq!(r.id(), &t.id());
    let wire = Registration::from_wire(r.id().as_str(), r.verifier()).unwrap();
    assert_eq!(wire, r);
    assert!(Registration::from_wire("zz", r.verifier()).is_err());
    assert!(Registration::from_wire(r.id().as_str(), "zz").is_err());
    assert!(Registration::from_wire(r.id().as_str(), &r.verifier().to_uppercase()).is_ok() == r.verifier().chars().all(|c| c.is_ascii_digit()));
});
