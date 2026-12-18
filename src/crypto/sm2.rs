//! 国密 SM2 工具：密钥对生成、签名验签、加解密。

use getrandom::SysRng;
use pkcs8::{EncodePrivateKey, LineEnding};
use sm2::dsa::{
    Signature as Sm2Signature, SigningKey, VerifyingKey,
    signature::{
        Signer, Verifier,
        hazmat::{PrehashSigner, PrehashVerifier},
    },
};
use sm2::elliptic_curve::Generate;
use sm2::pke::{DecryptingKey, EncryptingKey};
use sm2::{PublicKey, SecretKey};
use spki::{DecodePublicKey, EncodePublicKey};

use crate::crypto::keypair::KeyPair;

pub type Sm2Result<T> = Result<T, String>;

/// OpenSSL / GM/T 规定的 SM2 默认用户标识。
const DIST_ID: &str = "1234567812345678";

fn parse_private(private_key_pem: &str) -> Sm2Result<SecretKey> {
    SecretKey::from_pem(private_key_pem.trim()).map_err(|e| format!("SM2 私钥解析失败: {e}"))
}

fn parse_public(public_key_pem: &str) -> Sm2Result<PublicKey> {
    PublicKey::from_public_key_pem(public_key_pem.trim())
        .map_err(|e| format!("SM2 公钥解析失败: {e}"))
}

pub struct Sm2Tool;

impl Sm2Tool {
    pub fn generate_key_pair() -> Sm2Result<KeyPair> {
        let secret = SecretKey::generate();
        let private_key = secret
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("SM2 私钥导出失败: {e}"))?
            .to_string();
        let public_key = secret
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| format!("SM2 公钥导出失败: {e}"))?;
        Ok(KeyPair {
            private_key,
            public_key,
        })
    }

    pub fn sign(private_key_pem: &str, data: &[u8]) -> Sm2Result<Vec<u8>> {
        let secret = parse_private(private_key_pem)?;
        let signing_key =
            SigningKey::new(DIST_ID, &secret).map_err(|e| format!("SM2 签名初始化失败: {e}"))?;
        let signature = signing_key
            .try_sign(data)
            .map_err(|e| format!("SM2 签名计算失败: {e}"))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }

    pub fn verify(public_key_pem: &str, data: &[u8], signature: &[u8]) -> Sm2Result<bool> {
        let public = parse_public(public_key_pem)?;
        let verifier =
            VerifyingKey::new(DIST_ID, public).map_err(|e| format!("SM2 验签初始化失败: {e}"))?;
        let signature =
            Sm2Signature::from_der(signature).map_err(|e| format!("SM2 签名解析失败: {e}"))?;
        Ok(verifier.verify(data, &signature).is_ok())
    }

    pub fn sign_digest(private_key_pem: &str, digest_bytes: &[u8]) -> Sm2Result<Vec<u8>> {
        if digest_bytes.len() != 32 {
            return Err("SM2 摘要长度需为 32 字节".into());
        }
        let secret = parse_private(private_key_pem)?;
        let signing_key =
            SigningKey::new(DIST_ID, &secret).map_err(|e| format!("SM2 签名初始化失败: {e}"))?;
        let signature = signing_key
            .sign_prehash(digest_bytes)
            .map_err(|e| format!("SM2 签名计算失败: {e}"))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }

    pub fn verify_digest(
        public_key_pem: &str,
        digest_bytes: &[u8],
        signature: &[u8],
    ) -> Sm2Result<bool> {
        if digest_bytes.len() != 32 {
            return Err("SM2 摘要长度需为 32 字节".into());
        }
        let public = parse_public(public_key_pem)?;
        let verifier =
            VerifyingKey::new(DIST_ID, public).map_err(|e| format!("SM2 验签初始化失败: {e}"))?;
        let signature =
            Sm2Signature::from_der(signature).map_err(|e| format!("SM2 签名解析失败: {e}"))?;
        Ok(verifier.verify_prehash(digest_bytes, &signature).is_ok())
    }

    pub fn der_to_raw(der: &[u8]) -> Sm2Result<Vec<u8>> {
        crate::crypto::signature::der_to_raw(der, 32)
    }

    pub fn raw_to_der(raw: &[u8]) -> Sm2Result<Vec<u8>> {
        crate::crypto::signature::raw_to_der(raw, 32)
    }

    pub fn encrypt(public_key_pem: &str, data: &[u8]) -> Sm2Result<Vec<u8>> {
        let public = parse_public(public_key_pem)?;
        let encrypting_key = EncryptingKey::new(public);
        let mut rng = SysRng;
        encrypting_key
            .encrypt_der(&mut rng, data)
            .map_err(|e| format!("SM2 加密计算失败: {e}"))
    }

    pub fn decrypt(private_key_pem: &str, data: &[u8]) -> Sm2Result<Vec<u8>> {
        let secret = parse_private(private_key_pem)?;
        let decrypting_key = DecryptingKey::new(secret);
        decrypting_key
            .decrypt_der(data)
            .map_err(|e| format!("SM2 解密计算失败: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sm2_sign_verify_roundtrip() {
        let keys = Sm2Tool::generate_key_pair().unwrap();
        assert!(keys.private_key.contains("BEGIN PRIVATE KEY"));
        assert!(keys.public_key.contains("BEGIN PUBLIC KEY"));

        let data = b"sm2 sign test";
        let signature = Sm2Tool::sign(&keys.private_key, data).unwrap();
        assert!(Sm2Tool::verify(&keys.public_key, data, &signature).unwrap());
        assert!(!Sm2Tool::verify(&keys.public_key, b"tampered", &signature).unwrap());
    }

    #[test]
    fn sm2_prehashed_sign_verify() {
        let keys = Sm2Tool::generate_key_pair().unwrap();
        let digest = [0x22u8; 32];
        let sig = Sm2Tool::sign_digest(&keys.private_key, &digest).unwrap();
        assert!(Sm2Tool::verify_digest(&keys.public_key, &digest, &sig).unwrap());
        assert!(!Sm2Tool::verify_digest(&keys.public_key, &[0x33u8; 32], &sig).unwrap());
        assert!(Sm2Tool::sign_digest(&keys.private_key, b"short").is_err());
    }

    #[test]
    fn sm2_der_raw_conversion() {
        let keys = Sm2Tool::generate_key_pair().unwrap();
        let data = b"sm2 der raw conversion";
        let der = Sm2Tool::sign(&keys.private_key, data).unwrap();
        let raw = Sm2Tool::der_to_raw(&der).unwrap();
        assert_eq!(raw.len(), 64);
        let der2 = Sm2Tool::raw_to_der(&raw).unwrap();
        assert_eq!(der, der2);
        assert!(Sm2Tool::verify(&keys.public_key, data, &der2).unwrap());
        assert!(Sm2Tool::raw_to_der(&[0u8; 63]).is_err());

        let mut padded = [0u8; 64];
        padded[31] = 1;
        padded[63] = 2;
        let padded_der = Sm2Tool::raw_to_der(&padded).unwrap();
        assert_eq!(Sm2Tool::der_to_raw(&padded_der).unwrap(), padded);
    }

    #[test]
    fn sm2_encrypt_decrypt_roundtrip() {
        let keys = Sm2Tool::generate_key_pair().unwrap();
        let data = b"sm2 encrypt test";
        let ciphertext = Sm2Tool::encrypt(&keys.public_key, data).unwrap();
        assert_eq!(
            Sm2Tool::decrypt(&keys.private_key, &ciphertext).unwrap(),
            data
        );
        let mut tampered = ciphertext.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(Sm2Tool::decrypt(&keys.private_key, &tampered).is_err());
    }
}
