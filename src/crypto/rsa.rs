//! RSA 工具：密钥对生成、签名验签、加解密与密钥格式转换。

use base64::{Engine as _, engine::general_purpose::STANDARD};
use digest::{FixedOutputReset, const_oid::AssociatedOid};
use getrandom::SysRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rsa::{PrivateKey, PublicKey};

use crate::crypto::digest::{Digest, DigestAlgorithm};
use crate::crypto::keypair::KeyPair;
use crate::crypto::{hex_decode, hex_encode};

pub type RsaResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsaSignPadding {
    Pkcs1,
    Pss,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsaEncryptPadding {
    Pkcs1,
    OaepSha256,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsaPublicKeyFormat {
    Pem,
    DerBase64,
    DerHex,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsaPrivateKeyFormat {
    Pkcs1Pem,
    Pkcs8Pem,
    Pkcs1DerBase64,
    Pkcs8DerBase64,
    Pkcs1DerHex,
    Pkcs8DerHex,
}

fn decode_base64_key(input: &str) -> RsaResult<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Err("密钥内容为空".into());
    }
    STANDARD
        .decode(clean.as_bytes())
        .map_err(|e| format!("密钥 Base64 解码失败: {e}"))
}

fn parse_public_pem_any(input: &str) -> RsaResult<PublicKey> {
    let input = input.trim();
    PublicKey::from_public_key_pem(input)
        .or_else(|_| rsa::pkcs1::DecodeRsaPublicKey::from_pkcs1_pem(input))
        .map_err(|e| format!("公钥解析失败: {e}"))
}

fn parse_private_pem_any(input: &str) -> RsaResult<PrivateKey> {
    let input = input.trim();
    PrivateKey::from_pkcs8_pem(input)
        .or_else(|_| PrivateKey::from_pkcs1_pem(input))
        .map_err(|e| format!("私钥解析失败: {e}"))
}

fn parse_public_key(input: &str, format: RsaPublicKeyFormat) -> RsaResult<PublicKey> {
    match format {
        RsaPublicKeyFormat::Pem => parse_public_pem_any(input),
        RsaPublicKeyFormat::DerBase64 => {
            let der = decode_base64_key(input)?;
            PublicKey::from_public_key_der(&der).map_err(|e| format!("公钥解析失败: {e}"))
        }
        RsaPublicKeyFormat::DerHex => {
            let der = hex_decode(input.trim())?;
            PublicKey::from_public_key_der(&der).map_err(|e| format!("公钥解析失败: {e}"))
        }
    }
}

fn encode_public_key(key: &PublicKey, format: RsaPublicKeyFormat) -> RsaResult<String> {
    match format {
        RsaPublicKeyFormat::Pem => key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| format!("公钥 PEM 编码失败: {e}")),
        RsaPublicKeyFormat::DerBase64 => {
            let der = key
                .to_public_key_der()
                .map_err(|e| format!("公钥 DER 编码失败: {e}"))?;
            Ok(STANDARD.encode(der.as_bytes()))
        }
        RsaPublicKeyFormat::DerHex => {
            let der = key
                .to_public_key_der()
                .map_err(|e| format!("公钥 DER 编码失败: {e}"))?;
            Ok(hex_encode(der.as_bytes()))
        }
    }
}

fn parse_private_key(input: &str, format: RsaPrivateKeyFormat) -> RsaResult<PrivateKey> {
    match format {
        RsaPrivateKeyFormat::Pkcs1Pem => {
            PrivateKey::from_pkcs1_pem(input.trim()).map_err(|e| format!("私钥解析失败: {e}"))
        }
        RsaPrivateKeyFormat::Pkcs8Pem => {
            parse_private_pem_any(input).map_err(|e| format!("私钥解析失败: {e}"))
        }
        RsaPrivateKeyFormat::Pkcs1DerBase64 => {
            let der = decode_base64_key(input)?;
            PrivateKey::from_pkcs1_der(&der).map_err(|e| format!("私钥解析失败: {e}"))
        }
        RsaPrivateKeyFormat::Pkcs8DerBase64 => {
            let der = decode_base64_key(input)?;
            PrivateKey::from_pkcs8_der(&der).map_err(|e| format!("私钥解析失败: {e}"))
        }
        RsaPrivateKeyFormat::Pkcs1DerHex => {
            let der = hex_decode(input.trim())?;
            PrivateKey::from_pkcs1_der(&der).map_err(|e| format!("私钥解析失败: {e}"))
        }
        RsaPrivateKeyFormat::Pkcs8DerHex => {
            let der = hex_decode(input.trim())?;
            PrivateKey::from_pkcs8_der(&der).map_err(|e| format!("私钥解析失败: {e}"))
        }
    }
}

fn encode_private_key(key: &PrivateKey, format: RsaPrivateKeyFormat) -> RsaResult<String> {
    match format {
        RsaPrivateKeyFormat::Pkcs1Pem => key
            .to_pkcs1_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|e| format!("私钥 PEM 编码失败: {e}")),
        RsaPrivateKeyFormat::Pkcs8Pem => key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|e| format!("私钥 PEM 编码失败: {e}")),
        RsaPrivateKeyFormat::Pkcs1DerBase64 => {
            let der = key
                .to_pkcs1_der()
                .map_err(|e| format!("私钥 DER 编码失败: {e}"))?;
            Ok(STANDARD.encode(der.as_bytes()))
        }
        RsaPrivateKeyFormat::Pkcs8DerBase64 => {
            let der = key
                .to_pkcs8_der()
                .map_err(|e| format!("私钥 DER 编码失败: {e}"))?;
            Ok(STANDARD.encode(der.as_bytes()))
        }
        RsaPrivateKeyFormat::Pkcs1DerHex => {
            let der = key
                .to_pkcs1_der()
                .map_err(|e| format!("私钥 DER 编码失败: {e}"))?;
            Ok(hex_encode(der.as_bytes()))
        }
        RsaPrivateKeyFormat::Pkcs8DerHex => {
            let der = key
                .to_pkcs8_der()
                .map_err(|e| format!("私钥 DER 编码失败: {e}"))?;
            Ok(hex_encode(der.as_bytes()))
        }
    }
}

fn sign_digest_with<D>(
    key: &PrivateKey,
    padding: RsaSignPadding,
    digest_bytes: &[u8],
) -> RsaResult<Vec<u8>>
where
    D: digest::Digest + AssociatedOid + FixedOutputReset,
{
    match padding {
        RsaSignPadding::Pkcs1 => key
            .pkcs1v15_sign_prehash::<D>(digest_bytes)
            .map_err(|e| format!("RSA 签名计算失败: {e}")),
        RsaSignPadding::Pss => key
            .pss_sign_prehash::<D>(digest_bytes)
            .map_err(|e| format!("RSA 签名计算失败: {e}")),
    }
}

fn verify_digest_with<D>(
    key: &PublicKey,
    padding: RsaSignPadding,
    digest_bytes: &[u8],
    signature: &[u8],
) -> RsaResult<bool>
where
    D: digest::Digest + AssociatedOid + FixedOutputReset,
{
    let valid = match padding {
        RsaSignPadding::Pkcs1 => key
            .pkcs1v15_verify_prehash::<D>(digest_bytes, signature)
            .is_ok(),
        RsaSignPadding::Pss => key
            .pss_verify_prehash::<D>(digest_bytes, signature)
            .is_ok(),
    };
    Ok(valid)
}

fn sign_digest_by_algorithm(
    algorithm: DigestAlgorithm,
    key: &PrivateKey,
    padding: RsaSignPadding,
    digest_bytes: &[u8],
) -> RsaResult<Vec<u8>> {
    match algorithm {
        DigestAlgorithm::Md5 => sign_digest_with::<md5::Md5>(key, padding, digest_bytes),
        DigestAlgorithm::Sha1 => sign_digest_with::<sha1::Sha1>(key, padding, digest_bytes),
        DigestAlgorithm::Sha256 => sign_digest_with::<sha2::Sha256>(key, padding, digest_bytes),
        DigestAlgorithm::Sha384 => sign_digest_with::<sha2::Sha384>(key, padding, digest_bytes),
        DigestAlgorithm::Sha512 => sign_digest_with::<sha2::Sha512>(key, padding, digest_bytes),
        DigestAlgorithm::Sm3 => sign_digest_with::<sm3::Sm3>(key, padding, digest_bytes),
    }
}

fn verify_digest_by_algorithm(
    algorithm: DigestAlgorithm,
    key: &PublicKey,
    padding: RsaSignPadding,
    digest_bytes: &[u8],
    signature: &[u8],
) -> RsaResult<bool> {
    match algorithm {
        DigestAlgorithm::Md5 => {
            verify_digest_with::<md5::Md5>(key, padding, digest_bytes, signature)
        }
        DigestAlgorithm::Sha1 => {
            verify_digest_with::<sha1::Sha1>(key, padding, digest_bytes, signature)
        }
        DigestAlgorithm::Sha256 => {
            verify_digest_with::<sha2::Sha256>(key, padding, digest_bytes, signature)
        }
        DigestAlgorithm::Sha384 => {
            verify_digest_with::<sha2::Sha384>(key, padding, digest_bytes, signature)
        }
        DigestAlgorithm::Sha512 => {
            verify_digest_with::<sha2::Sha512>(key, padding, digest_bytes, signature)
        }
        DigestAlgorithm::Sm3 => {
            verify_digest_with::<sm3::Sm3>(key, padding, digest_bytes, signature)
        }
    }
}

pub struct RsaTool;

impl RsaTool {
    pub fn generate_key_pair(bits: u32) -> RsaResult<KeyPair> {
        let bits = usize::try_from(bits).map_err(|_| "RSA 密钥位数超出范围".to_string())?;
        let private = PrivateKey::new(&mut SysRng, bits)
            .map_err(|e| format!("RSA 密钥生成失败: {e}"))?;
        let private_key = private
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("RSA 私钥导出失败: {e}"))?
            .to_string();
        let public_key = private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| format!("RSA 公钥导出失败: {e}"))?;
        Ok(KeyPair {
            private_key,
            public_key,
        })
    }

    pub fn sign(
        private_key_pem: &str,
        digest: DigestAlgorithm,
        padding: RsaSignPadding,
        data: &[u8],
    ) -> RsaResult<Vec<u8>> {
        let key = parse_private_pem_any(private_key_pem)?;
        let digest_bytes = Digest::hash(digest, data)?;
        sign_digest_by_algorithm(digest, &key, padding, &digest_bytes)
    }

    pub fn verify(
        public_key_pem: &str,
        digest: DigestAlgorithm,
        padding: RsaSignPadding,
        data: &[u8],
        signature: &[u8],
    ) -> RsaResult<bool> {
        let key = parse_public_pem_any(public_key_pem)?;
        let digest_bytes = Digest::hash(digest, data)?;
        verify_digest_by_algorithm(digest, &key, padding, &digest_bytes, signature)
    }

    pub fn sign_digest(
        private_key_pem: &str,
        digest: DigestAlgorithm,
        padding: RsaSignPadding,
        digest_bytes: &[u8],
    ) -> RsaResult<Vec<u8>> {
        let expected = digest.output_size();
        if digest_bytes.len() != expected {
            return Err(format!("摘要长度需为 {expected} 字节"));
        }
        let key = parse_private_pem_any(private_key_pem)?;
        sign_digest_by_algorithm(digest, &key, padding, digest_bytes)
    }

    pub fn verify_digest(
        public_key_pem: &str,
        digest: DigestAlgorithm,
        padding: RsaSignPadding,
        digest_bytes: &[u8],
        signature: &[u8],
    ) -> RsaResult<bool> {
        let expected = digest.output_size();
        if digest_bytes.len() != expected {
            return Err(format!("摘要长度需为 {expected} 字节"));
        }
        let key = parse_public_pem_any(public_key_pem)?;
        verify_digest_by_algorithm(digest, &key, padding, digest_bytes, signature)
    }

    pub fn convert_public_key(
        input: &str,
        from: RsaPublicKeyFormat,
        to: RsaPublicKeyFormat,
    ) -> RsaResult<String> {
        let key = parse_public_key(input, from)?;
        encode_public_key(&key, to)
    }

    pub fn convert_private_key(
        input: &str,
        from: RsaPrivateKeyFormat,
        to: RsaPrivateKeyFormat,
    ) -> RsaResult<String> {
        let key = parse_private_key(input, from)?;
        encode_private_key(&key, to)
    }

    pub fn encrypt(
        public_key_pem: &str,
        padding: RsaEncryptPadding,
        data: &[u8],
    ) -> RsaResult<Vec<u8>> {
        let key = parse_public_pem_any(public_key_pem)?;
        match padding {
            RsaEncryptPadding::Pkcs1 => key
                .pkcs1v15_encrypt(data)
                .map_err(|e| format!("RSA 加密计算失败: {e}")),
            RsaEncryptPadding::OaepSha256 => key
                .oaep_encrypt::<sha2::Sha256>(data)
                .map_err(|e| format!("RSA 加密计算失败: {e}")),
        }
    }

    pub fn decrypt(
        private_key_pem: &str,
        padding: RsaEncryptPadding,
        data: &[u8],
    ) -> RsaResult<Vec<u8>> {
        let key = parse_private_pem_any(private_key_pem)?;
        match padding {
            RsaEncryptPadding::Pkcs1 => key
                .pkcs1v15_decrypt(data)
                .map_err(|e| format!("RSA 解密计算失败: {e}")),
            RsaEncryptPadding::OaepSha256 => key
                .oaep_decrypt::<sha2::Sha256>(data)
                .map_err(|e| format!("RSA 解密计算失败: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_sign_verify_and_encrypt_decrypt() {
        let keys = RsaTool::generate_key_pair(2048).unwrap();
        assert!(keys.private_key.contains("BEGIN PRIVATE KEY"));
        assert!(keys.public_key.contains("BEGIN PUBLIC KEY"));

        let data = b"rsa test message";
        for padding in [RsaSignPadding::Pkcs1, RsaSignPadding::Pss] {
            let sig =
                RsaTool::sign(&keys.private_key, DigestAlgorithm::Sha256, padding, data).unwrap();
            assert!(
                RsaTool::verify(
                    &keys.public_key,
                    DigestAlgorithm::Sha256,
                    padding,
                    data,
                    &sig
                )
                .unwrap()
            );
            assert!(
                !RsaTool::verify(
                    &keys.public_key,
                    DigestAlgorithm::Sha256,
                    padding,
                    b"tampered",
                    &sig
                )
                .unwrap()
            );
        }

        for padding in [RsaEncryptPadding::Pkcs1, RsaEncryptPadding::OaepSha256] {
            let ciphertext = RsaTool::encrypt(&keys.public_key, padding, data).unwrap();
            let plaintext = RsaTool::decrypt(&keys.private_key, padding, &ciphertext).unwrap();
            assert_eq!(plaintext, data);
        }
    }

    #[test]
    fn rsa_prehashed_sign_verify() {
        let keys = RsaTool::generate_key_pair(1024).unwrap();
        let data = b"prehashed rsa";
        let digest = Digest::hash(DigestAlgorithm::Sha256, data).unwrap();
        let wrong = [0u8; 32];
        for padding in [RsaSignPadding::Pkcs1, RsaSignPadding::Pss] {
            let sig =
                RsaTool::sign_digest(&keys.private_key, DigestAlgorithm::Sha256, padding, &digest)
                    .unwrap();
            assert!(
                RsaTool::verify_digest(
                    &keys.public_key,
                    DigestAlgorithm::Sha256,
                    padding,
                    &digest,
                    &sig
                )
                .unwrap()
            );
            assert!(
                !RsaTool::verify_digest(
                    &keys.public_key,
                    DigestAlgorithm::Sha256,
                    padding,
                    &wrong,
                    &sig
                )
                .unwrap()
            );
            assert!(
                RsaTool::verify(
                    &keys.public_key,
                    DigestAlgorithm::Sha256,
                    padding,
                    data,
                    &sig
                )
                .unwrap()
            );
        }
        assert!(
            RsaTool::sign_digest(
                &keys.private_key,
                DigestAlgorithm::Sha256,
                RsaSignPadding::Pkcs1,
                b"bad"
            )
            .is_err()
        );
    }

    #[test]
    fn rsa_key_format_conversions() {
        let keys = RsaTool::generate_key_pair(1024).unwrap();
        let public_formats = [
            RsaPublicKeyFormat::Pem,
            RsaPublicKeyFormat::DerBase64,
            RsaPublicKeyFormat::DerHex,
        ];
        for format in public_formats {
            let converted =
                RsaTool::convert_public_key(&keys.public_key, RsaPublicKeyFormat::Pem, format)
                    .unwrap();
            let back =
                RsaTool::convert_public_key(&converted, format, RsaPublicKeyFormat::Pem).unwrap();
            assert_eq!(back, keys.public_key);
        }
        let private_formats = [
            RsaPrivateKeyFormat::Pkcs1Pem,
            RsaPrivateKeyFormat::Pkcs8Pem,
            RsaPrivateKeyFormat::Pkcs1DerBase64,
            RsaPrivateKeyFormat::Pkcs8DerBase64,
            RsaPrivateKeyFormat::Pkcs1DerHex,
            RsaPrivateKeyFormat::Pkcs8DerHex,
        ];
        for format in private_formats {
            let converted = RsaTool::convert_private_key(
                &keys.private_key,
                RsaPrivateKeyFormat::Pkcs8Pem,
                format,
            )
            .unwrap();
            let back =
                RsaTool::convert_private_key(&converted, format, RsaPrivateKeyFormat::Pkcs8Pem)
                    .unwrap();
            assert_eq!(back, keys.private_key);
        }
        assert!(
            RsaTool::convert_public_key("bad", RsaPublicKeyFormat::Pem, RsaPublicKeyFormat::DerHex)
                .is_err()
        );
    }

    #[test]
    fn rsa_rejects_invalid_input() {
        assert!(RsaTool::generate_key_pair(0).is_err());
        let keys = RsaTool::generate_key_pair(1024).unwrap();
        let ciphertext =
            RsaTool::encrypt(&keys.public_key, RsaEncryptPadding::OaepSha256, b"x").unwrap();
        let other = RsaTool::generate_key_pair(1024).unwrap();
        assert!(
            RsaTool::decrypt(
                &other.private_key,
                RsaEncryptPadding::OaepSha256,
                &ciphertext
            )
            .is_err()
        );
    }
}
