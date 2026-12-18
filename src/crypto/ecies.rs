//! ECC 加密（ECIES）：HKDF + AES-256-GCM，以及 Java BC 旧版流异或格式。

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use subtle::ConstantTimeEq;

use crate::crypto::digest::{Digest, DigestAlgorithm};
use crate::crypto::ecc::{
    EccResult, EccTool, ops_p256, ops_p384, ops_p521, ops_secp256k1,
};
use crate::crypto::hmac::Hmac;
use crate::crypto::kdf::Kdf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EciesMode {
    HkdfAesGcm,
    JavaBc,
}

const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const BC_MAC_KEY_LEN: usize = 16;
const BC_MAC_LEN: usize = 20;
const BC_LENGTH_TAG: [u8; 8] = [0u8; 8];

fn fixed_secret(shared: &[u8], field_size: usize) -> Vec<u8> {
    let mut out = vec![0u8; field_size];
    if shared.len() >= field_size {
        out.copy_from_slice(&shared[shared.len() - field_size..]);
    } else {
        out[field_size - shared.len()..].copy_from_slice(shared);
    }
    out
}

fn x963_kdf_sha1(shared: &[u8], out_len: usize) -> EccResult<Vec<u8>> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        let mut input = Vec::with_capacity(shared.len() + 4);
        input.extend_from_slice(shared);
        input.extend_from_slice(&counter.to_be_bytes());
        let block = Digest::hash(DigestAlgorithm::Sha1, &input)?;
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    Ok(out)
}

fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> EccResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "ECIES-GCM 密钥初始化失败".to_string())?;
    let nonce = aes_gcm::Nonce::<aes::cipher::consts::U12>::try_from(nonce)
        .map_err(|_| "ECIES-GCM 随机数长度无效".to_string())?;
    cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad: b"" })
        .map_err(|_| "ECIES-GCM 加密失败".to_string())
}

fn aes_gcm_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> EccResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "ECIES-GCM 密钥初始化失败".to_string())?;
    let nonce = aes_gcm::Nonce::<aes::cipher::consts::U12>::try_from(nonce)
        .map_err(|_| "ECIES-GCM 随机数长度无效".to_string())?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: b"",
            },
        )
        .map_err(|_| "ECIES-GCM 解密失败".to_string())
}

fn encrypt_with_shared(
    mode: EciesMode,
    public_bytes: &[u8],
    shared: &[u8],
    field_size: usize,
    plaintext: &[u8],
) -> EccResult<Vec<u8>> {
    match mode {
        EciesMode::HkdfAesGcm => {
            let key = Kdf::hkdf(DigestAlgorithm::Sha256, shared, None, None, 32)?;
            let mut nonce = [0u8; GCM_NONCE_LEN];
            getrandom::fill(&mut nonce).map_err(|e| format!("随机数生成失败: {e}"))?;
            let ciphertext = aes_gcm_encrypt(&key, &nonce, plaintext)?;
            let mut out = public_bytes.to_vec();
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ciphertext);
            Ok(out)
        }
        EciesMode::JavaBc => {
            let z = fixed_secret(shared, field_size);
            let mut kdf_input = public_bytes.to_vec();
            kdf_input.extend_from_slice(&z);
            let material = x963_kdf_sha1(&kdf_input, BC_MAC_KEY_LEN + plaintext.len())?;
            let (mac_key, keystream) = material.split_at(BC_MAC_KEY_LEN);
            let ciphertext: Vec<u8> = plaintext
                .iter()
                .zip(keystream.iter())
                .map(|(p, k)| p ^ k)
                .collect();
            let mut mac_input = ciphertext.clone();
            mac_input.extend_from_slice(&BC_LENGTH_TAG);
            let tag = Hmac::compute(DigestAlgorithm::Sha1, mac_key, &mac_input)?;
            let mut out = public_bytes.to_vec();
            out.extend_from_slice(&ciphertext);
            out.extend_from_slice(&tag);
            Ok(out)
        }
    }
}

fn decrypt_with_shared(
    mode: EciesMode,
    public_bytes: &[u8],
    shared: &[u8],
    field_size: usize,
    rest: &[u8],
) -> EccResult<Vec<u8>> {
    match mode {
        EciesMode::HkdfAesGcm => {
            let (nonce, ciphertext) = rest.split_at(GCM_NONCE_LEN);
            let key = Kdf::hkdf(DigestAlgorithm::Sha256, shared, None, None, 32)?;
            aes_gcm_decrypt(&key, nonce, ciphertext)
        }
        EciesMode::JavaBc => {
            let data_len = rest
                .len()
                .checked_sub(BC_MAC_LEN)
                .ok_or_else(|| "密文长度不足".to_string())?;
            let (data, tag) = rest.split_at(data_len);
            let z = fixed_secret(shared, field_size);
            let mut kdf_input = public_bytes.to_vec();
            kdf_input.extend_from_slice(&z);
            let material = x963_kdf_sha1(&kdf_input, BC_MAC_KEY_LEN + data.len())?;
            let (mac_key, keystream) = material.split_at(BC_MAC_KEY_LEN);
            let mut mac_input = data.to_vec();
            mac_input.extend_from_slice(&BC_LENGTH_TAG);
            let expected = Hmac::compute(DigestAlgorithm::Sha1, mac_key, &mac_input)?;
            if !bool::from(expected.as_slice().ct_eq(tag)) {
                return Err("ECIES MAC 校验失败".into());
            }
            Ok(data
                .iter()
                .zip(keystream.iter())
                .map(|(c, k)| c ^ k)
                .collect())
        }
    }
}

macro_rules! ecies_curve_ops {
    ($mod_name:ident, $krate:ident, $field_size:expr) => {
        pub(crate) mod $mod_name {
            use super::*;
            use $krate::elliptic_curve::{Generate, sec1::ToSec1Point};
            use $krate::{PublicKey, SecretKey};
            use spki::DecodePublicKey;

            const FIELD_SIZE: usize = $field_size;
            const POINT_LEN: usize = 1 + 2 * FIELD_SIZE;

            pub(crate) fn encrypt(
                public_key_pem: &str,
                mode: EciesMode,
                plaintext: &[u8],
            ) -> EccResult<Vec<u8>> {
                let public_key = PublicKey::from_public_key_pem(public_key_pem.trim())
                    .map_err(|e| format!("ECC 公钥解析失败: {e}"))?;
                let ephemeral = SecretKey::generate();
                let public_bytes = ephemeral
                    .public_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .to_vec();
                let shared = ephemeral
                    .diffie_hellman(&public_key)
                    .raw_secret_bytes()
                    .to_vec();
                encrypt_with_shared(mode, &public_bytes, &shared, FIELD_SIZE, plaintext)
            }

            pub(crate) fn decrypt(
                private_key_pem: &str,
                mode: EciesMode,
                ciphertext: &[u8],
            ) -> EccResult<Vec<u8>> {
                let secret = SecretKey::from_pem(private_key_pem.trim())
                    .map_err(|e| format!("ECC 私钥解析失败: {e}"))?;
                let min_len = match mode {
                    EciesMode::HkdfAesGcm => POINT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN,
                    EciesMode::JavaBc => POINT_LEN + BC_MAC_LEN,
                };
                if ciphertext.len() < min_len {
                    return Err("密文长度不足".into());
                }
                let (public_bytes, rest) = ciphertext.split_at(POINT_LEN);
                let ephemeral_public = PublicKey::from_sec1_bytes(public_bytes)
                    .map_err(|e| format!("临时公钥解析失败: {e}"))?;
                let shared = secret
                    .diffie_hellman(&ephemeral_public)
                    .raw_secret_bytes()
                    .to_vec();
                decrypt_with_shared(mode, public_bytes, &shared, FIELD_SIZE, rest)
            }
        }
    };
}

ecies_curve_ops!(ecies_p256, p256, 32);
ecies_curve_ops!(ecies_p384, p384, 48);
ecies_curve_ops!(ecies_p521, p521, 66);
ecies_curve_ops!(ecies_secp256k1, k256, 32);

impl EccTool {
    pub fn encrypt(mode: EciesMode, public_key_pem: &str, plaintext: &[u8]) -> EccResult<Vec<u8>> {
        if ops_p256::parse_public(public_key_pem).is_ok() {
            ecies_p256::encrypt(public_key_pem, mode, plaintext)
        } else if ops_p384::parse_public(public_key_pem).is_ok() {
            ecies_p384::encrypt(public_key_pem, mode, plaintext)
        } else if ops_p521::parse_public(public_key_pem).is_ok() {
            ecies_p521::encrypt(public_key_pem, mode, plaintext)
        } else if ops_secp256k1::parse_public(public_key_pem).is_ok() {
            ecies_secp256k1::encrypt(public_key_pem, mode, plaintext)
        } else {
            Err("ECC 公钥解析失败: 不支持的曲线或密钥格式".into())
        }
    }

    pub fn decrypt(
        mode: EciesMode,
        private_key_pem: &str,
        ciphertext: &[u8],
    ) -> EccResult<Vec<u8>> {
        if ops_p256::parse_private(private_key_pem).is_ok() {
            ecies_p256::decrypt(private_key_pem, mode, ciphertext)
        } else if ops_p384::parse_private(private_key_pem).is_ok() {
            ecies_p384::decrypt(private_key_pem, mode, ciphertext)
        } else if ops_p521::parse_private(private_key_pem).is_ok() {
            ecies_p521::decrypt(private_key_pem, mode, ciphertext)
        } else if ops_secp256k1::parse_private(private_key_pem).is_ok() {
            ecies_secp256k1::decrypt(private_key_pem, mode, ciphertext)
        } else {
            Err("ECC 私钥解析失败: 不支持的曲线或密钥格式".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ecc::EcCurve;

    #[test]
    fn ecies_hkdf_gcm_roundtrip() {
        let keys = EccTool::generate_key_pair(EcCurve::P256).unwrap();
        let data = b"ecies gcm test";
        let ciphertext = EccTool::encrypt(EciesMode::HkdfAesGcm, &keys.public_key, data).unwrap();
        assert_eq!(
            EccTool::decrypt(EciesMode::HkdfAesGcm, &keys.private_key, &ciphertext).unwrap(),
            data
        );
        let mut tampered = ciphertext.clone();
        tampered[70] ^= 0x01;
        assert!(EccTool::decrypt(EciesMode::HkdfAesGcm, &keys.private_key, &tampered).is_err());
    }

    #[test]
    fn ecies_java_bc_roundtrip() {
        let keys = EccTool::generate_key_pair(EcCurve::P256).unwrap();
        let data = b"bc legacy ecies";
        let ciphertext = EccTool::encrypt(EciesMode::JavaBc, &keys.public_key, data).unwrap();
        assert_eq!(ciphertext.len(), 65 + data.len() + 20);
        assert_eq!(ciphertext[0], 0x04);
        assert_eq!(
            EccTool::decrypt(EciesMode::JavaBc, &keys.private_key, &ciphertext).unwrap(),
            data
        );
        let mut tampered = ciphertext.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(EccTool::decrypt(EciesMode::JavaBc, &keys.private_key, &tampered).is_err());
    }

    #[test]
    fn ecies_all_curves_roundtrip() {
        for curve in [
            EcCurve::P256,
            EcCurve::P384,
            EcCurve::P521,
            EcCurve::Secp256k1,
        ] {
            let keys = EccTool::generate_key_pair(curve).unwrap();
            let data = b"ecies all curves";
            for mode in [EciesMode::HkdfAesGcm, EciesMode::JavaBc] {
                let ciphertext = EccTool::encrypt(mode, &keys.public_key, data).unwrap();
                assert_eq!(
                    EccTool::decrypt(mode, &keys.private_key, &ciphertext).unwrap(),
                    data
                );
            }
        }
    }
}
