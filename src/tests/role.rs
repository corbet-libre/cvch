use super::*;
use std::collections::BTreeSet;

#[derive(Default)]
struct Store(BTreeSet<String>);
impl SpendStore for Store {
    fn try_claim(&mut self, receipt: &str) -> bool {
        self.0.insert(receipt.into())
    }
}

fn signer(issuer: &str, seed: u8) -> csgn::Signer {
    csgn::Signer::new(
        issuer,
        csgn::SecretKey::from_seed(&mut [seed; 32]),
        900,
        3000,
    )
    .unwrap()
}

fn invitation<'a>(binding: &'a str, purpose: Purpose) -> Invitation<'a> {
    Invitation {
        id: "opaque-fixture-code",
        community: if purpose == Purpose::RootBoardMember {
            "root"
        } else {
            "garden"
        },
        member_binding: binding,
        purpose,
        issued_at: 1000,
        valid_until: 2000,
    }
}

fn signed(signer: &mut csgn::Signer, invitation: &Invitation<'_>) -> Vec<u8> {
    signer
        .sign(
            csgn::Kind::Credential,
            &issuance_bytes(invitation).unwrap(),
            invitation.issued_at,
            invitation.valid_until,
        )
        .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn original_receipt_binding_and_cose_support_the_two_operator_role_contexts() {
    let mut signer = signer("root", 7);
    let binding = member_binding(&receipt_id("opaque-fixture-code"), b"actual-member");
    for purpose in [Purpose::BootstrapRoot, Purpose::FounderAdmin] {
        let invitation = invitation(&binding, purpose);
        let cose = signed(&mut signer, &invitation);
        let context = Context {
            community: invitation.community,
            member: b"actual-member",
            purpose,
            now: 1000,
        };
        let verified = verify(&cose, signer.key_ring(), &context).unwrap();
        assert_eq!(verified.receipt(), receipt_id(invitation.id));
        assert_eq!(verified.binding(), binding);
        assert_eq!(verified.community(), invitation.community);
        assert_eq!(verified.purpose(), purpose);
        assert_eq!(verified.valid_until(), 2000);
        let mut store = Store::default();
        let redeemed = redeem(&mut store, &cose, signer.key_ring(), &context).unwrap();
        assert_eq!(redeemed.community(), invitation.community);
        assert_eq!(redeemed.purpose(), purpose);
        assert_eq!(redeemed.binding(), binding);
        assert_eq!(redeemed.valid_until(), 2000);
        assert!(matches!(
            redeem(&mut store, &cose, signer.key_ring(), &context),
            Err(Error::Rejected)
        ));
        // The same code already spent via the original voucher domain also
        // refuses v3, independent of a device or role/context substitution.
        assert_eq!(store.0.len(), 1);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_role_recipient_community_issuer_and_time_never_spend() {
    let mut signer = signer("root", 7);
    let wrong_signer = self::signer("root", 8);
    let binding = member_binding(&receipt_id("opaque-fixture-code"), b"actual-member");
    let invitation = invitation(&binding, Purpose::BootstrapRoot);
    let cose = signed(&mut signer, &invitation);
    let mut store = Store::default();
    for case in 0..7 {
        let mut context = Context {
            community: "garden",
            member: b"actual-member",
            purpose: Purpose::BootstrapRoot,
            now: 1000,
        };
        let mut ring = signer.key_ring();
        match case {
            0 => context.community = "another",
            1 => context.member = b"different-member",
            2 => context.purpose = Purpose::FounderAdmin,
            3 => context.now = 999,
            4 => context.now = 2000,
            5 => ring = wrong_signer.key_ring(),
            6 => context.member = b"",
            _ => unreachable!(),
        }
        assert!(matches!(
            redeem(&mut store, &cose, ring, &context),
            Err(Error::Rejected)
        ));
    }
    assert!(store.0.is_empty());
    let context = Context {
        community: "garden",
        member: b"actual-member",
        purpose: Purpose::BootstrapRoot,
        now: 1000,
    };
    let mut damaged = cose.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(verify(&damaged, signer.key_ring(), &context).is_err());
    assert!(verify(&vec![0; 4097], signer.key_ring(), &context).is_err());
    assert!(verify(&[], signer.key_ring(), &context).is_err());
    assert!(
        verify(
            &cose,
            signer.key_ring(),
            &Context {
                member: &[1; 1025],
                ..context
            }
        )
        .is_err()
    );
    assert!(store.0.is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_cose_cannot_change_role_purpose_or_protected_metadata() {
    let mut signer = signer("root", 7);
    let binding = member_binding(&receipt_id("opaque-fixture-code"), b"actual-member");
    let invitation = invitation(&binding, Purpose::BootstrapRoot);
    let payload = issuance_bytes(&invitation).unwrap();
    let context = Context {
        community: "garden",
        member: b"actual-member",
        purpose: Purpose::BootstrapRoot,
        now: 1000,
    };
    for case in 0..6 {
        // Preserve owner field order so metadata/refusal checks are reached,
        // rather than rejecting every case merely as noncanonical JSON.
        let value = String::from_utf8(payload.clone()).unwrap();
        let bytes = match case {
            0 => value.replace("\"role\":\"root\"", "\"role\":\"admin\""),
            1 => value.replace("cvch.role.v3", "cvch.attestation.v1"),
            2 => value.replace("\"issued_at\":1000", "\"issued_at\":999"),
            3 => value.replace("\"valid_until\":2000", "\"valid_until\":2001"),
            4 => value.replacen('{', "{\"source\":\"must-be-absent\",", 1),
            5 => value.replace(&binding, &"0".repeat(64)),
            _ => unreachable!(),
        };
        let cose = signer
            .sign(csgn::Kind::Credential, bytes.as_bytes(), 1000, 2000)
            .unwrap();
        assert!(verify(&cose, signer.key_ring(), &context).is_err());
    }
    let wrong_kind = signer
        .sign(csgn::Kind::SettingsSnapshot, &payload, 1000, 2000)
        .unwrap();
    assert!(verify(&wrong_kind, signer.key_ring(), &context).is_err());
    let noncanonical = signer
        .sign(
            csgn::Kind::Credential,
            &serde_json::to_vec_pretty(
                &serde_json::from_slice::<serde_json::Value>(&payload).unwrap(),
            )
            .unwrap(),
            1000,
            2000,
        )
        .unwrap();
    assert!(verify(&noncanonical, signer.key_ring(), &context).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn root_board_refuses_transferable_cose_even_without_source_fields() {
    let mut root = signer("root", 7);
    let mut source = signer("source-fixture", 8);
    let binding = member_binding(&receipt_id("opaque-fixture-code"), b"root-pseudonym");
    let invitation = invitation(&binding, Purpose::RootBoardMember);
    let payload = issuance_bytes(&invitation).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(value["community"], "root");
    assert_eq!(value["role"], "member");
    assert!(value.get("source").is_none());
    assert!(value.get("sponsor").is_none());
    let context = Context {
        community: "root",
        member: b"root-pseudonym",
        purpose: Purpose::RootBoardMember,
        now: 1500,
    };
    assert!(verify(&signed(&mut root, &invitation), root.key_ring(), &context).is_err());
    assert!(
        verify(
            &signed(&mut source, &invitation),
            source.key_ring(),
            &context
        )
        .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_issuance_is_refused_before_signing() {
    let binding = member_binding(&receipt_id("opaque-fixture-code"), b"actual-member");
    let long_id = "x".repeat(129);
    let long_community = "x".repeat(csgn::MAX_ISSUER_LEN + 1);
    let uppercase = "A".repeat(64);
    for case in 0..10 {
        let mut invitation = invitation(&binding, Purpose::FounderAdmin);
        match case {
            0 => invitation.id = "",
            1 => invitation.id = &long_id,
            2 => invitation.community = "",
            3 => invitation.community = &long_community,
            4 => invitation.community = "bad\0scope",
            5 => invitation.member_binding = "short",
            6 => invitation.member_binding = &uppercase,
            7 => invitation.issued_at = invitation.valid_until,
            8 => invitation.valid_until = u64::MAX,
            9 => invitation.purpose = Purpose::RootBoardMember,
            _ => unreachable!(),
        }
        assert!(issuance_bytes(&invitation).is_err());
    }
}
