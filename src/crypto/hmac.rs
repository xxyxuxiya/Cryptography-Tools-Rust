//! HMAC 计算工具。

use hmac::{EagerHash, Hmac as HmacInstance, KeyInit, Mac};

use crate::crypto::digest::DigestAlgorithm;

pub type HmacResult<T> = Result<T, String>;

pub struct Hmac;

impl Hmac {
    pub fn compute(algorithm: DigestAlgorithm, key: &[u8], data: &[u8]) -> HmacResult<Vec<u8>> {
        match algorithm {
            DigestAlgorithm::Md5 => compute_with::<md5::Md5>(key, data),
            DigestAlgorithm::Sha1 => compute_with::<sha1::Sha1>(key, data),
            DigestAlgorithm::Sha256 => compute_with::<sha2::Sha256>(key, data),
            DigestAlgorithm::Sha384 => compute_with::<sha2::Sha384>(key, data),
            DigestAlgorithm::Sha512 => compute_with::<sha2::Sha512>(key, data),
            DigestAlgorithm::Sm3 => compute_with::<sm3::Sm3>(key, data),
        }
    }
}

fn compute_with<D: EagerHash>(key: &[u8], data: &[u8]) -> HmacResult<Vec<u8>> {
    let mut mac =
        HmacInstance::<D>::new_from_slice(key).map_err(|e| format!("HMAC 密钥初始化失败: {e}"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hex_decode, hex_encode};

    #[test]
    fn hmac_known_vectors() {
        assert_eq!(
            hex_encode(&Hmac::compute(DigestAlgorithm::Md5, &[0x0b; 16], b"Hi There").unwrap()),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex_encode(&Hmac::compute(DigestAlgorithm::Sha1, &[0x0b; 20], b"Hi There").unwrap()),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex_encode(&Hmac::compute(DigestAlgorithm::Sha256, &[0x0b; 20], b"Hi There").unwrap()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        let sm3_key = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        assert_eq!(
            hex_encode(&Hmac::compute(DigestAlgorithm::Sm3, &sm3_key, b"Hi There").unwrap()),
            "64a2173ac3a9154b17cca766e1e063980b73a379812116206b6a5c19fc25e454"
        );
    }
}
