use super::*;

mod link;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn receipt_is_deterministic_and_distinct() {
    assert_eq!(receipt_id("v-1"), receipt_id("v-1"));
    assert_ne!(receipt_id("v-1"), receipt_id("v-2"));
    assert_eq!(receipt_id("v-1").len(), 64);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn binding_is_member_specific() {
    let r = receipt_id("v-1");
    assert_ne!(member_binding(&r, b"m1"), member_binding(&r, b"m2"));
}
