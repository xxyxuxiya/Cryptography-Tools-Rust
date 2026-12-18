//! ECC 工具：密钥对生成、ECDSA 签名验签（P-256 / P-384 / P-521 / secp256k1）。

use pkcs8::{EncodePrivateKey, LineEnding};
use spki::{DecodePublicKey, EncodePublicKey};

use crate::crypto::digest::{Digest, DigestAlgorithm};
use crate::crypto::keypair::KeyPair;

pub type EccResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EcCurve {
    P256,
    P384,
    P521,
    Secp256k1,
}

impl EcCurve {
    pub fn component_len(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
}

macro_rules! curve_ops {
    ($mod_name:ident, $krate:ident) => {
        pub(crate) mod $mod_name {
            use super::*;
            use elliptic_curve::Generate;
            use $krate::ecdsa::{
                Signature, SigningKey, VerifyingKey,
                signature::hazmat::{PrehashSigner, PrehashVerifier},
            };
            use $krate::{PublicKey, SecretKey};

            pub(crate) fn generate_key_pair() -> EccResult<KeyPair> {
                let secret = SecretKey::generate();
                let private_key = secret
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| format!("ECC 私钥导出失败: {e}"))?
                    .to_string();
                let public_key = secret
                    .public_key()
                    .to_public_key_pem(LineEnding::LF)
                    .map_err(|e| format!("ECC 公钥导出失败: {e}"))?;
                Ok(KeyPair {
                    private_key,
                    public_key,
                })
            }

            pub(crate) fn parse_private(private_key_pem: &str) -> EccResult<SecretKey> {
                SecretKey::from_pem(private_key_pem.trim())
                    .map_err(|e| format!("ECC 私钥解析失败: {e}"))
            }

            pub(crate) fn parse_public(public_key_pem: &str) -> EccResult<PublicKey> {
                PublicKey::from_public_key_pem(public_key_pem.trim())
                    .map_err(|e| format!("ECC 公钥解析失败: {e}"))
            }

            pub(crate) fn sign_prehash(
                private_key_pem: &str,
                prehash: &[u8],
            ) -> EccResult<Vec<u8>> {
                if prehash.is_empty() {
                    return Err("摘要不能为空".into());
                }
                let secret = parse_private(private_key_pem)?;
                let signing_key = SigningKey::from(&secret);
                let signature: Signature = signing_key
                    .sign_prehash(prehash)
                    .map_err(|e| format!("ECC 签名计算失败: {e}"))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }

            pub(crate) fn verify_prehash(
                public_key_pem: &str,
                prehash: &[u8],
                signature_der: &[u8],
            ) -> EccResult<bool> {
                if prehash.is_empty() {
                    return Err("摘要不能为空".into());
                }
                let verifier = VerifyingKey::from_public_key_pem(public_key_pem.trim())
                    .map_err(|e| format!("ECC 公钥解析失败: {e}"))?;
                let signature = Signature::from_der(signature_der)
                    .map_err(|e| format!("ECC 签名解析失败: {e}"))?;
                Ok(verifier.verify_prehash(prehash, &signature).is_ok())
            }

            pub(crate) fn ecdh_shared(
                private_key_pem: &str,
                peer_public_key_pem: &str,
            ) -> EccResult<Vec<u8>> {
                let secret = parse_private(private_key_pem)?;
                let peer = parse_public(peer_public_key_pem)?;
                Ok(secret.diffie_hellman(&peer).raw_secret_bytes().to_vec())
            }
        }
    };
}

curve_ops!(ops_p256, p256);
curve_ops!(ops_p384, p384);
curve_ops!(ops_p521, p521);
curve_ops!(ops_secp256k1, k256);

pub(crate) enum CurveDispatch {
    P256,
    P384,
    P521,
    Secp256k1,
}

fn detect_private_curve(private_key_pem: &str) -> Option<CurveDispatch> {
    if ops_p256::parse_private(private_key_pem).is_ok() {
        Some(CurveDispatch::P256)
    } else if ops_p384::parse_private(private_key_pem).is_ok() {
        Some(CurveDispatch::P384)
    } else if ops_p521::parse_private(private_key_pem).is_ok() {
        Some(CurveDispatch::P521)
    } else if ops_secp256k1::parse_private(private_key_pem).is_ok() {
        Some(CurveDispatch::Secp256k1)
    } else {
        None
    }
}

fn detect_public_curve(public_key_pem: &str) -> Option<CurveDispatch> {
    if ops_p256::parse_public(public_key_pem).is_ok() {
        Some(CurveDispatch::P256)
    } else if ops_p384::parse_public(public_key_pem).is_ok() {
        Some(CurveDispatch::P384)
    } else if ops_p521::parse_public(public_key_pem).is_ok() {
        Some(CurveDispatch::P521)
    } else if ops_secp256k1::parse_public(public_key_pem).is_ok() {
        Some(CurveDispatch::Secp256k1)
    } else {
        None
    }
}

pub(crate) fn sign_prehash_with_curve(
    curve: CurveDispatch,
    private_key_pem: &str,
    prehash: &[u8],
) -> EccResult<Vec<u8>> {
    match curve {
        CurveDispatch::P256 => ops_p256::sign_prehash(private_key_pem, prehash),
        CurveDispatch::P384 => ops_p384::sign_prehash(private_key_pem, prehash),
        CurveDispatch::P521 => ops_p521::sign_prehash(private_key_pem, prehash),
        CurveDispatch::Secp256k1 => ops_secp256k1::sign_prehash(private_key_pem, prehash),
    }
}

pub(crate) fn verify_prehash_with_curve(
    curve: CurveDispatch,
    public_key_pem: &str,
    prehash: &[u8],
    signature_der: &[u8],
) -> EccResult<bool> {
    match curve {
        CurveDispatch::P256 => ops_p256::verify_prehash(public_key_pem, prehash, signature_der),
        CurveDispatch::P384 => ops_p384::verify_prehash(public_key_pem, prehash, signature_der),
        CurveDispatch::P521 => ops_p521::verify_prehash(public_key_pem, prehash, signature_der),
        CurveDispatch::Secp256k1 => {
            ops_secp256k1::verify_prehash(public_key_pem, prehash, signature_der)
        }
    }
}

pub struct EccTool;

impl EccTool {
    pub fn generate_key_pair(curve: EcCurve) -> EccResult<KeyPair> {
        match curve {
            EcCurve::P256 => ops_p256::generate_key_pair(),
            EcCurve::P384 => ops_p384::generate_key_pair(),
            EcCurve::P521 => ops_p521::generate_key_pair(),
            EcCurve::Secp256k1 => ops_secp256k1::generate_key_pair(),
        }
    }

    pub fn sign(private_key_pem: &str, digest: DigestAlgorithm, data: &[u8]) -> EccResult<Vec<u8>> {
        let prehash = Digest::hash(digest, data)?;
        let curve = detect_private_curve(private_key_pem)
            .ok_or_else(|| "ECC 私钥解析失败: 不支持的曲线或密钥格式".to_string())?;
        sign_prehash_with_curve(curve, private_key_pem, &prehash)
    }

    pub fn verify(
        public_key_pem: &str,
        digest: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> EccResult<bool> {
        let prehash = Digest::hash(digest, data)?;
        let curve = detect_public_curve(public_key_pem)
            .ok_or_else(|| "ECC 公钥解析失败: 不支持的曲线或密钥格式".to_string())?;
        verify_prehash_with_curve(curve, public_key_pem, &prehash, signature)
    }

    pub fn sign_digest(private_key_pem: &str, digest_bytes: &[u8]) -> EccResult<Vec<u8>> {
        if digest_bytes.is_empty() {
            return Err("摘要不能为空".into());
        }
        let curve = detect_private_curve(private_key_pem)
            .ok_or_else(|| "ECC 私钥解析失败: 不支持的曲线或密钥格式".to_string())?;
        sign_prehash_with_curve(curve, private_key_pem, digest_bytes)
    }

    pub fn verify_digest(
        public_key_pem: &str,
        digest_bytes: &[u8],
        signature: &[u8],
    ) -> EccResult<bool> {
        if digest_bytes.is_empty() {
            return Err("摘要不能为空".into());
        }
        let curve = detect_public_curve(public_key_pem)
            .ok_or_else(|| "ECC 公钥解析失败: 不支持的曲线或密钥格式".to_string())?;
        verify_prehash_with_curve(curve, public_key_pem, digest_bytes, signature)
    }

    pub fn der_to_raw(curve: EcCurve, der: &[u8]) -> EccResult<Vec<u8>> {
        crate::crypto::signature::der_to_raw(der, curve.component_len())
    }

    pub fn raw_to_der(curve: EcCurve, raw: &[u8]) -> EccResult<Vec<u8>> {
        crate::crypto::signature::raw_to_der(raw, curve.component_len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_sign_verify_roundtrip() {
        let keys = EccTool::generate_key_pair(EcCurve::P256).unwrap();
        assert!(keys.private_key.contains("BEGIN PRIVATE KEY"));
        assert!(keys.public_key.contains("BEGIN PUBLIC KEY"));

        let data = b"ecc sign test";
        let sig = EccTool::sign(&keys.private_key, DigestAlgorithm::Sha256, data).unwrap();
        assert!(EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, data, &sig).unwrap());
        assert!(
            !EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, b"tampered", &sig).unwrap()
        );
    }

    #[test]
    fn ecdsa_prehashed_sign_verify() {
        let keys = EccTool::generate_key_pair(EcCurve::P256).unwrap();
        let data = b"prehashed ecc";
        let digest = Digest::hash(DigestAlgorithm::Sha256, data).unwrap();
        let sig = EccTool::sign_digest(&keys.private_key, &digest).unwrap();
        assert!(EccTool::verify_digest(&keys.public_key, &digest, &sig).unwrap());
        assert!(EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, data, &sig).unwrap());
        assert!(!EccTool::verify_digest(&keys.public_key, &[0u8; 32], &sig).unwrap());
        let sig2 = EccTool::sign(&keys.private_key, DigestAlgorithm::Sha256, data).unwrap();
        assert!(EccTool::verify_digest(&keys.public_key, &digest, &sig2).unwrap());
    }

    #[test]
    fn ecdsa_der_raw_conversion() {
        let keys = EccTool::generate_key_pair(EcCurve::P256).unwrap();
        let data = b"der raw conversion";
        let der = EccTool::sign(&keys.private_key, DigestAlgorithm::Sha256, data).unwrap();
        let raw = EccTool::der_to_raw(EcCurve::P256, &der).unwrap();
        assert_eq!(raw.len(), 64);
        let der2 = EccTool::raw_to_der(EcCurve::P256, &raw).unwrap();
        assert_eq!(der, der2);
        assert!(EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, data, &der2).unwrap());
        assert!(EccTool::der_to_raw(EcCurve::P256, b"bad").is_err());
        assert!(EccTool::raw_to_der(EcCurve::P256, &[0u8; 63]).is_err());
    }

    #[test]
    fn all_curves_generate_key_pairs() {
        for curve in [
            EcCurve::P256,
            EcCurve::P384,
            EcCurve::P521,
            EcCurve::Secp256k1,
        ] {
            let keys = EccTool::generate_key_pair(curve).unwrap();
            assert!(keys.private_key.contains("BEGIN PRIVATE KEY"));
            assert!(keys.public_key.contains("BEGIN PUBLIC KEY"));
        }
    }

    #[test]
    fn all_curves_sign_verify() {
        for curve in [
            EcCurve::P256,
            EcCurve::P384,
            EcCurve::P521,
            EcCurve::Secp256k1,
        ] {
            let keys = EccTool::generate_key_pair(curve).unwrap();
            let data = b"all curves sign";
            let sig = EccTool::sign(&keys.private_key, DigestAlgorithm::Sha256, data).unwrap();
            assert!(
                EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, data, &sig).unwrap()
            );
            assert!(
                !EccTool::verify(&keys.public_key, DigestAlgorithm::Sha256, b"bad", &sig).unwrap()
            );
        }
    }
}
