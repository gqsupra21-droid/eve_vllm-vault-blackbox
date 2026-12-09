use std::slice;
use std::str;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[no_mangle]
pub unsafe extern "C" fn verify_hmac_rust(
    secret_hex_ptr: *const u8,
    secret_hex_len: usize,
    signing_string_ptr: *const u8,
    signing_string_len: usize,
    expected_sig_ptr: *const u8,
    expected_sig_len: usize,
) -> i32 {
    if secret_hex_ptr.is_null() || signing_string_ptr.is_null() || expected_sig_ptr.is_null() {
        return 0;
    }

    let secret_hex = match str::from_utf8(slice::from_raw_parts(secret_hex_ptr, secret_hex_len)) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let signing_string = slice::from_raw_parts(signing_string_ptr, signing_string_len);
    let expected_sig_hex = match str::from_utf8(slice::from_raw_parts(expected_sig_ptr, expected_sig_len)) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    // Strict size limits: 32-byte key (64 hex chars) and 32-byte SHA-256 HMAC (64 hex chars)
    if secret_hex.len() != 64 || expected_sig_hex.len() != 64 {
        return 0;
    }

    let secret_bytes = match hex::decode(secret_hex) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    let expected_bytes = match hex::decode(expected_sig_hex) {
        Ok(b) => b,
        Err(_) => return 0,
    };

    let mut mac = match HmacSha256::new_from_slice(&secret_bytes) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    mac.update(signing_string);

    // Constant-time tag verification via hmac::Mac::verify_slice
    if mac.verify_slice(&expected_bytes).is_ok() {
        1
    } else {
        0
    }
}