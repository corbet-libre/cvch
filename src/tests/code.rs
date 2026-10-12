use super::*;

const GOLDEN: &str = "cvch1.AQAAAABrSdIACXZvdWNoZXItMaurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw";

fn fixed() -> Voucher {
    Voucher {
        id: "voucher-1".into(),
        valid_until: 1_800_000_000,
        member_binding: "ab".repeat(32),
        signature: (0..64).collect(),
    }
}

#[test]
fn the_golden_vector_is_the_only_spelling() {
    assert_eq!(fixed().to_code().unwrap(), GOLDEN);
    let back = Voucher::from_code(GOLDEN).unwrap();
    assert_eq!(back.id, "voucher-1");
    assert_eq!(back.valid_until, 1_800_000_000);
    assert_eq!(back.member_binding, "ab".repeat(32));
    assert_eq!(back.signature, fixed().signature);
}

#[test]
fn a_signed_voucher_round_trips_and_still_verifies() {
    let (sk, vk) = sponsor();
    let voucher = issue(&sk, "v-roundtrip", 2_000_000_000, "alpha");
    let member = b"member";
    let mut voucher = voucher;
    voucher.member_binding = member_binding(&receipt_id(&voucher.id), member);
    let signature = {
        use ed25519_dalek::Signer;
        sk.sign(&issuance_bytes(
            &voucher.id,
            voucher.valid_until,
            "alpha",
            &voucher.member_binding,
        ))
        .to_bytes()
        .to_vec()
    };
    voucher.signature = signature;
    let decoded = Voucher::from_code(&voucher.to_code().unwrap()).unwrap();
    assert!(verify(&decoded, &vk, "alpha", member, 1).is_ok());
}

#[test]
fn every_deviation_from_the_canonical_text_is_rejected() {
    let body = GOLDEN.strip_prefix(crate::code::PREFIX).unwrap();
    let cases = [
        GOLDEN.replace("cvch1.", "cvch2."),
        GOLDEN.replace("cvch1.", "CVCH1."),
        GOLDEN.replace("cvch1.", ""),
        format!("{GOLDEN}="),
        format!("{GOLDEN} "),
        format!(" {GOLDEN}"),
        format!("{GOLDEN}\n"),
        format!("{GOLDEN}A"),
        GOLDEN[..GOLDEN.len() - 1].to_string(),
        GOLDEN.replace('-', "+"),
        format!("cvch1.{}", body.replace('A', "*")),
        "cvch1.".to_string(),
        format!("cvch1.{}", "A".repeat(1000)),
    ];
    for case in cases {
        assert!(Voucher::from_code(&case).is_err(), "{case}");
    }
    // Non-canonical final bits: the last character carries two unused bits.
    let mut loose = GOLDEN.to_string();
    loose.pop();
    loose.push('x');
    assert!(Voucher::from_code(&loose).is_err());
}

#[test]
fn unencodable_vouchers_are_refused() {
    let mut voucher = fixed();
    voucher.id = String::new();
    assert!(voucher.to_code().is_err());
    let mut voucher = fixed();
    voucher.member_binding = "AB".repeat(32);
    assert!(voucher.to_code().is_err());
    let mut voucher = fixed();
    voucher.signature = vec![0; 63];
    assert!(voucher.to_code().is_err());
    let mut voucher = fixed();
    voucher.id = "x".repeat(129);
    assert!(voucher.to_code().is_err());
    let mut voucher = fixed();
    voucher.member_binding = "ab".into();
    assert!(voucher.to_code().is_err());
}

fn payload(version: u8, id: &[u8], binding: usize, signature: usize) -> String {
    let mut bytes = vec![version];
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.push(u8::try_from(id.len()).unwrap());
    bytes.extend_from_slice(id);
    bytes.extend(vec![0xab; binding]);
    bytes.extend(vec![1; signature]);
    format!("{}{}", crate::code::PREFIX, crate::code::encode(&bytes))
}

#[test]
fn malformed_payloads_are_rejected_after_a_valid_decoding() {
    assert!(Voucher::from_code(&payload(1, b"id", 32, 64)).is_ok());
    for case in [
        payload(2, b"id", 32, 64),
        payload(1, b"", 32, 64),
        payload(1, &[b'x'; 129], 32, 64),
        payload(1, b"id", 31, 64),
        payload(1, b"id", 32, 65),
        payload(1, &[0xff], 32, 64),
        format!("{}{}", crate::code::PREFIX, crate::code::encode(&[1, 0, 0])),
        format!("{}{}", crate::code::PREFIX, crate::code::encode(&[])),
    ] {
        assert!(Voucher::from_code(&case).is_err(), "{case}");
    }
    assert!(Voucher::from_code(&payload(1, &[b'x'; 128], 32, 64)).is_ok_and(|v| v.id.len() == 128));
}
