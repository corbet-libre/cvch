use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::sync::{Arc, Mutex};
fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}
fn service() -> Service {
    Service::new(key().verifying_key(), "issuer".into(), vec![9; 32]).unwrap()
}
fn grant() -> Grant {
    let mut g = Grant {
        id: "opaque-voucher".into(),
        scope: "scope".into(),
        valid_from: 10,
        valid_until: 100,
        maximum: 3,
        recipient: Some("recipient".into()),
        entitlements: BTreeMap::from([
            ("level".into(), serde_json::json!("gold")),
            ("period".into(), serde_json::json!([10, 100])),
        ]),
        extensions: BTreeMap::from([("future".into(), serde_json::json!({"all":"available"}))]),
        signature: vec![],
    };
    sign(&mut g);
    g
}
fn sign(g: &mut Grant) {
    g.signature = key().sign(&signing_bytes(g)).to_bytes().to_vec();
}
fn request() -> Request<'static> {
    Request {
        scope: "scope",
        registration: "registration",
        recipient: "recipient",
        maximum: 2,
        fields: &["level"],
        complete: false,
    }
}
type Records = BTreeMap<String, (String, u64, Vec<String>)>;
#[derive(Clone, Default)]
struct Store(Arc<Mutex<Records>>);
impl Usage for Store {
    fn reserve(&mut self, c: Claim<'_>) -> bool {
        assert_eq!(c.key.len(), 64);
        assert_eq!(c.terms.len(), 64);
        assert_eq!(c.valid_until, 100);
        let mut state = self.0.lock().unwrap();
        let entry = state
            .entry(c.key.into())
            .or_insert_with(|| (c.terms.into(), c.maximum, vec![]));
        if entry.0 != c.terms || entry.1 != c.maximum {
            return false;
        }
        if entry.2.iter().any(|r| r == c.registration) {
            return true;
        }
        if entry.2.len() as u64 >= c.maximum {
            return false;
        }
        entry.2.push(c.registration.into());
        true
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn projection_rich_output_and_general_atomic_limits() {
    let svc = service();
    let g = grant();
    let mut store = Store::default();
    let minimal = svc.redeem(&g, &request(), &mut store, 20).unwrap();
    assert_eq!(
        *minimal.entitlements(),
        BTreeMap::from([("level".into(), serde_json::json!("gold"))])
    );
    assert!(minimal.complete().is_none());
    assert_eq!(minimal.period(), (10, 100));
    let rich = svc
        .redeem(
            &g,
            &Request {
                complete: true,
                ..request()
            },
            &mut store,
            20,
        )
        .unwrap();
    assert_eq!(
        rich.complete().unwrap().extensions["future"]["all"],
        "available"
    );
    assert!(
        svc.redeem(
            &g,
            &Request {
                registration: "second",
                ..request()
            },
            &mut store,
            20
        )
        .is_ok()
    );
    assert!(
        svc.redeem(
            &g,
            &Request {
                registration: "third",
                ..request()
            },
            &mut store,
            20
        )
        .is_err()
    );
    assert!(
        svc.redeem(
            &g,
            &Request {
                maximum: 3,
                ..request()
            },
            &mut store,
            20
        )
        .is_err()
    );
    let mut bearer = g.clone();
    bearer.id = "bearer".into();
    bearer.recipient = None;
    sign(&mut bearer);
    assert!(
        svc.redeem(
            &bearer,
            &Request {
                maximum: 9,
                ..request()
            },
            &mut store,
            20
        )
        .is_ok()
    );
    let encoded = serde_json::to_vec(&g).unwrap();
    let decoded: Grant = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(signing_bytes(&g), signing_bytes(&decoded));
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_distinct_registrations_never_exceed_two() {
    let store = Store::default();
    let threads: Vec<_> = (0..12)
        .map(|i| {
            let mut state = store.clone();
            std::thread::spawn(move || {
                service()
                    .redeem(
                        &grant(),
                        &Request {
                            registration: &format!("registration-{i}"),
                            ..request()
                        },
                        &mut state,
                        20,
                    )
                    .is_ok()
            })
        })
        .collect();
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|ok| *ok)
            .count(),
        2
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_grants_do_not_burn_usage() {
    let mut state = Store::default();
    let svc = service();
    let changes: [fn(&mut Grant); 10] = [
        |g| g.id.clear(),
        |g| g.id = "x".repeat(129),
        |g| g.scope = "other".into(),
        |g| g.maximum = 0,
        |g| g.valid_from = 21,
        |g| g.valid_until = 20,
        |g| g.recipient = Some("other".into()),
        |g| g.signature.clear(),
        |g| g.signature[0] ^= 1,
        |g| {
            g.extensions
                .insert("large".into(), serde_json::json!("x".repeat(65537)));
        },
    ];
    for change in changes {
        let mut g = grant();
        change(&mut g);
        assert!(svc.redeem(&g, &request(), &mut state, 20).is_err());
    }
    for r in [
        Request {
            scope: "",
            ..request()
        },
        Request {
            registration: "",
            ..request()
        },
        Request {
            maximum: 0,
            ..request()
        },
        Request {
            fields: &["missing"],
            ..request()
        },
    ] {
        assert!(svc.redeem(&grant(), &r, &mut state, 20).is_err());
    }
    assert!(state.0.lock().unwrap().is_empty());
    assert!(Service::new(key().verifying_key(), "".into(), vec![0; 32]).is_err());
    assert!(Service::new(key().verifying_key(), "issuer".into(), vec![0; 31]).is_err());
    assert_eq!(
        preview(
            Unit {
                code: "TEST".into(),
                scale: 0
            },
            "local".into(),
            100
        )
        .price
        .maximum()
        .unwrap()
        .atoms,
        0
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn simulation_uses_real_verification_and_projection_without_claiming() {
    let svc = service();
    for usage in [SimulatedUsage::Available, SimulatedUsage::IdenticalRetry] {
        let simulated = svc.simulate(&grant(), &request(), usage, 20).unwrap();
        assert_eq!(simulated.entitlements()["level"], "gold");
        assert_eq!(simulated.period(), (10, 100));
        assert!(simulated.complete().is_none());
    }
    let rich = svc
        .simulate(
            &grant(),
            &Request {
                complete: true,
                ..request()
            },
            SimulatedUsage::Available,
            20,
        )
        .unwrap();
    assert_eq!(
        rich.complete().unwrap().extensions["future"]["all"],
        "available"
    );
    assert!(
        svc.simulate(&grant(), &request(), SimulatedUsage::Rejected, 20)
            .is_err()
    );
    assert!(
        svc.simulate(&grant(), &request(), SimulatedUsage::Available, 100)
            .is_err()
    );
    let mut invalid = grant();
    invalid
        .entitlements
        .insert("level".into(), serde_json::json!("forged"));
    assert!(
        svc.simulate(&invalid, &request(), SimulatedUsage::Available, 20)
            .is_err()
    );
    assert!(
        svc.simulate(
            &grant(),
            &Request {
                fields: &["missing"],
                ..request()
            },
            SimulatedUsage::Available,
            20
        )
        .is_err()
    );
    assert!(
        svc.redeem(&grant(), &request(), &mut Store::default(), 20)
            .is_ok()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nested_encoding_and_blinding_namespaces_are_explicit() {
    let mut first = grant();
    first.extensions.insert(
        "nested".into(),
        serde_json::from_str(r#"{"z":{"b":2,"a":1},"a":18446744073709551615}"#).unwrap(),
    );
    let mut reordered = first.clone();
    reordered.extensions.insert(
        "nested".into(),
        serde_json::from_str(r#"{"a":18446744073709551615,"z":{"a":1,"b":2}}"#).unwrap(),
    );
    assert_eq!(signing_bytes(&first), signing_bytes(&reordered));
    assert!(
        String::from_utf8(signing_bytes(&first))
            .unwrap()
            .contains("18446744073709551615")
    );
    let baseline = service().blind("grant-identity", b"same");
    for alternate in [
        Service::new(key().verifying_key(), "other-issuer".into(), vec![9; 32]).unwrap(),
        Service::new(key().verifying_key(), "issuer".into(), vec![8; 32]).unwrap(),
    ] {
        assert_ne!(baseline, alternate.blind("grant-identity", b"same"));
    }
}
