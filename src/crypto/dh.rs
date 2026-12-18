//! 密钥交换工具：ECDH（P-256/P-384/P-521、secp256k1）、X25519。

use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::crypto::ecc::{
    EcCurve, EccResult, ops_p256, ops_p384, ops_p521, ops_secp256k1,
};
use crate::crypto::keypair::KeyPair;

pub type KeyExchangeResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyExchangeAlgorithm {
    X25519,
    Ecdh(EcCurve),
}

const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];
const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

fn encode_x25519_private(secret: &StaticSecret) -> KeyExchangeResult<String> {
    let mut der = Vec::with_capacity(X25519_PKCS8_PREFIX.len() + 32);
    der.extend_from_slice(&X25519_PKCS8_PREFIX);
    der.extend_from_slice(&secret.to_bytes());
    der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &der)
        .map_err(|e| format!("X25519 私钥导出失败: {e}"))
}

fn encode_x25519_public(public: &X25519PublicKey) -> KeyExchangeResult<String> {
    let mut der = Vec::with_capacity(X25519_SPKI_PREFIX.len() + 32);
    der.extend_from_slice(&X25519_SPKI_PREFIX);
    der.extend_from_slice(&public.to_bytes());
    der::pem::encode_string("PUBLIC KEY", der::pem::LineEnding::LF, &der)
        .map_err(|e| format!("X25519 公钥导出失败: {e}"))
}

fn parse_x25519_private(private_key_pem: &str) -> KeyExchangeResult<StaticSecret> {
    let (label, der) = der::pem::decode_vec(private_key_pem.trim().as_bytes())
        .map_err(|e| format!("X25519 私钥解析失败: {e}"))?;
    if label != "PRIVATE KEY"
        || der.len() != X25519_PKCS8_PREFIX.len() + 32
        || !der.starts_with(&X25519_PKCS8_PREFIX)
    {
        return Err("X25519 私钥解析失败: 密钥格式不符".into());
    }
    let bytes: [u8; 32] = der[X25519_PKCS8_PREFIX.len()..]
        .try_into()
        .map_err(|_| "X25519 私钥解析失败: 密钥长度不符".to_string())?;
    Ok(StaticSecret::from(bytes))
}

fn parse_x25519_public(public_key_pem: &str) -> KeyExchangeResult<X25519PublicKey> {
    let (label, der) = der::pem::decode_vec(public_key_pem.trim().as_bytes())
        .map_err(|e| format!("X25519 公钥解析失败: {e}"))?;
    if label != "PUBLIC KEY"
        || der.len() != X25519_SPKI_PREFIX.len() + 32
        || !der.starts_with(&X25519_SPKI_PREFIX)
    {
        return Err("X25519 公钥解析失败: 密钥格式不符".into());
    }
    let bytes: [u8; 32] = der[X25519_SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| "X25519 公钥解析失败: 密钥长度不符".to_string())?;
    Ok(X25519PublicKey::from(bytes))
}

pub struct KeyExchangeTool;

impl KeyExchangeTool {
    pub fn generate(algorithm: KeyExchangeAlgorithm) -> KeyExchangeResult<KeyPair> {
        match algorithm {
            KeyExchangeAlgorithm::X25519 => {
                let secret = StaticSecret::random();
                let public = X25519PublicKey::from(&secret);
                Ok(KeyPair {
                    private_key: encode_x25519_private(&secret)?,
                    public_key: encode_x25519_public(&public)?,
                })
            }
            KeyExchangeAlgorithm::Ecdh(curve) => {
                let result: EccResult<KeyPair> = match curve {
                    EcCurve::P256 => ops_p256::generate_key_pair(),
                    EcCurve::P384 => ops_p384::generate_key_pair(),
                    EcCurve::P521 => ops_p521::generate_key_pair(),
                    EcCurve::Secp256k1 => ops_secp256k1::generate_key_pair(),
                };
                result
            }
        }
    }

    pub fn derive_shared_secret(
        private_key_pem: &str,
        peer_public_key_pem: &str,
    ) -> KeyExchangeResult<Vec<u8>> {
        if let Ok(secret) = parse_x25519_private(private_key_pem) {
            let peer = parse_x25519_public(peer_public_key_pem)?;
            return Ok(secret.diffie_hellman(&peer).to_bytes().to_vec());
        }
        if ops_p256::parse_private(private_key_pem).is_ok() {
            return ops_p256::ecdh_shared(private_key_pem, peer_public_key_pem);
        }
        if ops_p384::parse_private(private_key_pem).is_ok() {
            return ops_p384::ecdh_shared(private_key_pem, peer_public_key_pem);
        }
        if ops_p521::parse_private(private_key_pem).is_ok() {
            return ops_p521::ecdh_shared(private_key_pem, peer_public_key_pem);
        }
        if ops_secp256k1::parse_private(private_key_pem).is_ok() {
            return ops_secp256k1::ecdh_shared(private_key_pem, peer_public_key_pem);
        }
        Err("私钥解析失败: 不支持的算法或密钥格式".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_key_exchange() {
        let a = KeyExchangeTool::generate(KeyExchangeAlgorithm::X25519).unwrap();
        let b = KeyExchangeTool::generate(KeyExchangeAlgorithm::X25519).unwrap();
        let ab = KeyExchangeTool::derive_shared_secret(&a.private_key, &b.public_key).unwrap();
        let ba = KeyExchangeTool::derive_shared_secret(&b.private_key, &a.public_key).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.len(), 32);
    }

    #[test]
    fn ecdh_key_exchange_all_curves() {
        for curve in [
            EcCurve::P256,
            EcCurve::P384,
            EcCurve::P521,
            EcCurve::Secp256k1,
        ] {
            let a = KeyExchangeTool::generate(KeyExchangeAlgorithm::Ecdh(curve)).unwrap();
            let b = KeyExchangeTool::generate(KeyExchangeAlgorithm::Ecdh(curve)).unwrap();
            let ab = KeyExchangeTool::derive_shared_secret(&a.private_key, &b.public_key).unwrap();
            let ba = KeyExchangeTool::derive_shared_secret(&b.private_key, &a.public_key).unwrap();
            assert_eq!(ab, ba);
            assert_eq!(ab.len(), curve.component_len());
        }
    }
}
