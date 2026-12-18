//! CMAC 计算工具：AES-128/192/256 与国密 SM4。

use cmac::{Cmac as CmacInstance, KeyInit, Mac};

pub type CmacResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CmacAlgorithm {
    Aes128,
    Aes192,
    Aes256,
    Sm4,
}

impl CmacAlgorithm {
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Sm4 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }
}

pub struct Cmac;

impl Cmac {
    pub fn compute(algorithm: CmacAlgorithm, key: &[u8], data: &[u8]) -> CmacResult<Vec<u8>> {
        let key_len = algorithm.key_len();
        if key.len() != key_len {
            return Err(format!(
                "CMAC 密钥长度需为 {key_len} 字节（{} 个 Hex 字符）",
                key_len * 2
            ));
        }
        macro_rules! compute_with {
            ($cipher:ty) => {{
                let mut mac = CmacInstance::<$cipher>::new_from_slice(key)
                    .map_err(|e| format!("CMAC 密钥初始化失败: {e}"))?;
                mac.update(data);
                Ok(mac.finalize().into_bytes().to_vec())
            }};
        }
        match algorithm {
            CmacAlgorithm::Aes128 => compute_with!(aes::Aes128),
            CmacAlgorithm::Aes192 => compute_with!(aes::Aes192),
            CmacAlgorithm::Aes256 => compute_with!(aes::Aes256),
            CmacAlgorithm::Sm4 => compute_with!(sm4::Sm4),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hex_decode, hex_encode};

    #[test]
    fn aes_128_cmac_known_vectors() {
        let key = hex_decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Aes128, &key, b"").unwrap()),
            "bb1d6929e95937287fa37d129b756746"
        );
        let message = hex_decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Aes128, &key, &message).unwrap()),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
    }

    #[test]
    fn aes_192_and_256_cmac_known_vectors() {
        let key_192 = hex_decode("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Aes192, &key_192, b"").unwrap()),
            "d17ddf46adaacde531cac483de7a9367"
        );
        let key_256 =
            hex_decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Aes256, &key_256, b"").unwrap()),
            "028962f61b7bf89efc6b551f4667d983"
        );
    }

    #[test]
    fn sm4_cmac_known_vectors() {
        let key = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Sm4, &key, b"").unwrap()),
            "29e154322e5c7bd8ee6a25ba549b24bc"
        );
        let message = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        assert_eq!(
            hex_encode(&Cmac::compute(CmacAlgorithm::Sm4, &key, &message).unwrap()),
            "492950917932f9852dd47d1ba1aeb534"
        );
    }

    #[test]
    fn rejects_invalid_key_length() {
        assert!(Cmac::compute(CmacAlgorithm::Aes128, &[0u8; 24], b"x").is_err());
        assert!(Cmac::compute(CmacAlgorithm::Sm4, &[0u8; 24], b"x").is_err());
    }
}
