//! RSA 加密解密与签名验签页面。

mod encrypt;
mod sign;

pub(in crate::ui) use encrypt::{RsaEncryptField, RsaEncryptState};
pub(in crate::ui) use sign::{RsaSignField, RsaSignState};

const BITS: [u32; 3] = [2048, 3072, 4096];
const BITS_LABELS: [&str; 3] = ["2048", "3072", "4096"];
