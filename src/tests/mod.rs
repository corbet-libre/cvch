use super::*;
use ed25519_dalek::SigningKey;

fn sponsor() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    (sk, vk)
}

fn other_sponsor() -> VerifyingKey {
    SigningKey::from_bytes(&[9u8; 32]).verifying_key()
}

fn issue(sk: &SigningKey, id: &str, valid_until: u64, community: &str) -> Voucher {
    use ed25519_dalek::Signer;
    let binding = member_binding(&receipt_id(id), b"m1");
    let msg = issuance_bytes(id, valid_until, community, &binding);
    Voucher {
        id: id.into(),
        valid_until,
        member_binding: binding,
        signature: sk.sign(&msg).to_bytes().to_vec(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verify_roundtrip_and_expiry() {
    let (sk, vk) = sponsor();
    let v = issue(&sk, "v-1", 2000, "alpha");
    assert!(verify(&v, &vk, "alpha", b"m1", 1000).is_ok());
    assert_eq!(verify(&v, &vk, "alpha", b"m1", 2000), Err(Error::Rejected));
    assert_eq!(verify(&v, &vk, "beta", b"m1", 1000), Err(Error::Rejected));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rejects_malformed_and_forged() {
    let (sk, vk) = sponsor();
    let good = issue(&sk, "v-1", 2000, "alpha");
    // Empty and oversized ids.
    let mut bad = good.clone();
    bad.id = String::new();
    assert_eq!(
        verify(&bad, &vk, "alpha", b"m1", 1000),
        Err(Error::Rejected)
    );
    bad = good.clone();
    bad.id = "x".repeat(129);
    assert_eq!(
        verify(&bad, &vk, "alpha", b"m1", 1000),
        Err(Error::Rejected)
    );
    // Truncated, padded and garbage signatures.
    for sig in [vec![0u8; 63], vec![0u8; 65], vec![0xabu8; 64], vec![]] {
        bad = good.clone();
        bad.signature = sig;
        assert_eq!(
            verify(&bad, &vk, "alpha", b"m1", 1000),
            Err(Error::Rejected)
        );
    }
    // Valid signature under another sponsor key.
    assert_eq!(
        verify(&good, &other_sponsor(), "alpha", b"m1", 1000),
        Err(Error::Rejected)
    );
    // Bit-flipped voucher id under the original signature.
    bad = good.clone();
    bad.id = "v-2".into();
    assert_eq!(
        verify(&bad, &vk, "alpha", b"m1", 1000),
        Err(Error::Rejected)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn receipt_is_deterministic_and_distinct() {
    assert_eq!(receipt_id("v-1"), receipt_id("v-1"));
    assert_ne!(receipt_id("v-1"), receipt_id("v-2"));
    assert_eq!(receipt_id("v-1").len(), 64);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuance_is_community_scoped() {
    assert_ne!(
        issuance_bytes("v-1", 2000, "alpha", "binding"),
        issuance_bytes("v-1", 2000, "beta", "binding")
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn attestation_hides_sponsor_and_voucher() {
    let (sk, vk) = sponsor();
    let v = issue(&sk, "v-sensitive-id", 2000, "alpha");
    let receipt = receipt_id(&v.id);
    let binding = member_binding(&receipt, b"m1");
    let bytes = attestation_bytes(&binding, v.valid_until);
    let text = String::from_utf8(bytes).expect("attestation is JSON");
    assert!(text.contains(&binding), "binding must be present");
    assert!(
        !text.contains("v-sensitive-id"),
        "raw voucher id must not leak"
    );
    assert!(
        !text.contains(&hex(vk.as_bytes())),
        "sponsor key must not leak"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn binding_is_member_specific() {
    let r = receipt_id("v-1");
    assert_ne!(member_binding(&r, b"m1"), member_binding(&r, b"m2"));
}

/// Test-only store. Production hosts must implement `SpendStore`
/// durably (e.g. cvld's receipt domain); a process-local set would
/// re-arm vouchers on restart.
#[derive(Default)]
struct TestStore {
    spent: std::collections::HashSet<String>,
}

impl SpendStore for TestStore {
    fn try_claim(&mut self, receipt: &str) -> bool {
        self.spent.insert(receipt.to_owned())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn redeem_binds_member_and_wins_once() {
    let (sk, vk) = sponsor();
    let v = issue(&sk, "v-1", 2000, "alpha");
    let mut store = TestStore::default();
    let r = redeem(&mut store, &v, &vk, "alpha", b"m1", 1000).expect("first wins");
    assert_eq!(r.binding, member_binding(&receipt_id("v-1"), b"m1"));
    assert_eq!(r.valid_until, 2000);
    // Same member replay and another member's attempt both lose.
    assert_eq!(
        redeem(&mut store, &v, &vk, "alpha", b"m1", 1001),
        Err(Error::Rejected)
    );
    assert_eq!(
        redeem(&mut store, &v, &vk, "alpha", b"m2", 1001),
        Err(Error::Rejected)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn redeem_failure_burns_nothing() {
    let (sk, vk) = sponsor();
    let v = issue(&sk, "v-1", 2000, "alpha");
    let mut store = TestStore::default();
    // Wrong community fails before any claim; the voucher stays live.
    assert_eq!(
        redeem(&mut store, &v, &vk, "beta", b"m1", 1000),
        Err(Error::Rejected)
    );
    assert!(redeem(&mut store, &v, &vk, "alpha", b"m1", 1000).is_ok());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn interception_and_rebinding_fail_before_spending() {
    let (sk, vk) = sponsor();
    let v = issue(&sk, "intercepted", 2000, "alpha");
    let mut store = TestStore::default();
    assert_eq!(
        redeem(&mut store, &v, &vk, "alpha", b"attacker", 1000),
        Err(Error::Rejected)
    );
    let mut rebound = v.clone();
    rebound.member_binding = member_binding(&receipt_id(&v.id), b"attacker");
    assert_eq!(
        redeem(&mut store, &rebound, &vk, "alpha", b"attacker", 1000),
        Err(Error::Rejected)
    );
    assert!(redeem(&mut store, &v, &vk, "alpha", b"m1", 1000).is_ok());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn member_size_boundaries_are_checked_before_spending() {
    use ed25519_dalek::Signer;
    let (signer, key) = sponsor();
    let good = issue(&signer, "member-limit", 2000, "alpha");
    let mut store = TestStore::default();
    for member in [vec![], vec![7; 1025]] {
        assert_eq!(
            redeem(&mut store, &good, &key, "alpha", &member, 1000),
            Err(Error::Rejected)
        );
    }
    assert!(store.spent.is_empty());
    let member = vec![7; 1024];
    let mut boundary = good;
    boundary.member_binding = member_binding(&receipt_id(&boundary.id), &member);
    boundary.signature = signer
        .sign(&issuance_bytes(
            &boundary.id,
            2000,
            "alpha",
            &boundary.member_binding,
        ))
        .to_bytes()
        .to_vec();
    let encoded = serde_json::to_vec(&boundary).unwrap();
    let decoded: Voucher = serde_json::from_slice(&encoded).unwrap();
    assert!(redeem(&mut store, &decoded, &key, "alpha", &member, 1000).is_ok());
    assert_eq!(store.spent.len(), 1);
    assert_eq!(Error::Rejected.to_string(), "voucher rejected");
}

/// A small-order (identity) public key with the identity signature satisfies
/// the plain Ed25519 equation for every message; `verify_strict` must refuse it.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn weak_key_forgery_is_rejected() {
    use ed25519_dalek::{Signature, Verifier};
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = VerifyingKey::from_bytes(&identity).expect("identity point decodes");
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = identity, S = 0
    let binding = member_binding(&receipt_id("v-weak"), b"m1");
    let msg = issuance_bytes("v-weak", 2000, "alpha", &binding);
    // The non-strict check accepts this forgery, which is why it is not used.
    assert!(weak.verify(&msg, &Signature::from_bytes(&sig)).is_ok());
    let forged = Voucher {
        id: "v-weak".into(),
        valid_until: 2000,
        member_binding: binding,
        signature: sig.to_vec(),
    };
    assert_eq!(
        verify(&forged, &weak, "alpha", b"m1", 1000),
        Err(Error::Rejected)
    );
}

/// A non-canonical scalar S (S + L) is malleable; it must be refused.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn non_canonical_signature_is_rejected() {
    let (sk, vk) = sponsor();
    let mut v = issue(&sk, "v-nc", 2000, "alpha");
    assert!(verify(&v, &vk, "alpha", b"m1", 1000).is_ok());
    // Add the group order L to S (little-endian) to build a second encoding.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for (byte, l) in v.signature[32..].iter_mut().zip(L) {
        let t = u16::from(*byte) + u16::from(l) + carry;
        *byte = (t & 0xff) as u8;
        carry = t >> 8;
    }
    assert_eq!(verify(&v, &vk, "alpha", b"m1", 1000), Err(Error::Rejected));
}
