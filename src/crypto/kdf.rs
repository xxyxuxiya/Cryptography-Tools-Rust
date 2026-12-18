//! 密钥派生工具：PBKDF2 / HKDF / Scrypt。

use hkdf::hmac::EagerHash;
use hkdf::Hkdf;
use pbkdf2::hmac::EagerHash as Pbkdf2EagerHash;

use crate::crypto::digest::DigestAlgorithm;

pub type KdfResult<T> = Result<T, String>;

/// OpenSSL 兼容的 Scrypt 默认内存上限（32 MiB）。
const SCRYPT_DEFAULT_MAXMEM: u64 = 32 * 1024 * 1024;

pub struct Kdf;

impl Kdf {
    pub fn pbkdf2(
        algorithm: DigestAlgorithm,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        dk_len: usize,
    ) -> KdfResult<Vec<u8>> {
        if iterations == 0 || iterations > i32::MAX as u32 {
            return Err("PBKDF2 迭代次数需为 1~2147483647 的整数".into());
        }
        let mut key = vec![0u8; dk_len];
        match algorithm {
            DigestAlgorithm::Md5 => pbkdf2_with::<md5::Md5>(password, salt, iterations, &mut key),
            DigestAlgorithm::Sha1 => pbkdf2_with::<sha1::Sha1>(password, salt, iterations, &mut key),
            DigestAlgorithm::Sha256 => {
                pbkdf2_with::<sha2::Sha256>(password, salt, iterations, &mut key)
            }
            DigestAlgorithm::Sha384 => {
                pbkdf2_with::<sha2::Sha384>(password, salt, iterations, &mut key)
            }
            DigestAlgorithm::Sha512 => {
                pbkdf2_with::<sha2::Sha512>(password, salt, iterations, &mut key)
            }
            DigestAlgorithm::Sm3 => pbkdf2_with::<sm3::Sm3>(password, salt, iterations, &mut key),
        }
        Ok(key)
    }

    pub fn hkdf(
        algorithm: DigestAlgorithm,
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        dk_len: usize,
    ) -> KdfResult<Vec<u8>> {
        let mut key = vec![0u8; dk_len];
        let info = info.unwrap_or(&[]);
        match algorithm {
            DigestAlgorithm::Md5 => hkdf_with::<md5::Md5>(ikm, salt, info, &mut key),
            DigestAlgorithm::Sha1 => hkdf_with::<sha1::Sha1>(ikm, salt, info, &mut key),
            DigestAlgorithm::Sha256 => hkdf_with::<sha2::Sha256>(ikm, salt, info, &mut key),
            DigestAlgorithm::Sha384 => hkdf_with::<sha2::Sha384>(ikm, salt, info, &mut key),
            DigestAlgorithm::Sha512 => hkdf_with::<sha2::Sha512>(ikm, salt, info, &mut key),
            DigestAlgorithm::Sm3 => hkdf_with::<sm3::Sm3>(ikm, salt, info, &mut key),
        }?;
        Ok(key)
    }

    pub fn scrypt(
        password: &[u8],
        salt: &[u8],
        n: u64,
        r: u64,
        p: u64,
        maxmem: u64,
        dk_len: usize,
    ) -> KdfResult<Vec<u8>> {
        if !n.is_power_of_two() || n < 2 {
            return Err("Scrypt 的 N 必须为大于 1 的 2 的幂".into());
        }
        let log_n = n.trailing_zeros();
        if log_n > u8::MAX as u32 {
            return Err("Scrypt 的 N 超出范围".into());
        }
        let r = u32::try_from(r)
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| "Scrypt 的 r 需为正整数".to_string())?;
        let p = u32::try_from(p)
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| "Scrypt 的 p 需为正整数".to_string())?;

        let limit = if maxmem == 0 {
            SCRYPT_DEFAULT_MAXMEM
        } else {
            maxmem
        };
        let required = 128u64
            .checked_mul(r as u64)
            .and_then(|v| v.checked_mul(n.saturating_add(p as u64).saturating_add(2)))
            .ok_or_else(|| "Scrypt 内存需求溢出".to_string())?;
        if required > limit {
            return Err(format!(
                "Scrypt 内存需求 {required} 字节超过 maxmem 限制 {limit} 字节"
            ));
        }

        let params = scrypt::Params::new(log_n as u8, r, p)
            .map_err(|_| "Scrypt 参数无效".to_string())?;
        let mut key = vec![0u8; dk_len];
        scrypt::scrypt(password, salt, &params, &mut key)
            .map_err(|e| format!("Scrypt 密钥派生失败: {e}"))?;
        Ok(key)
    }
}

fn pbkdf2_with<D: Pbkdf2EagerHash>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key: &mut [u8],
) {
    pbkdf2::pbkdf2_hmac::<D>(password, salt, iterations, key);
}

fn hkdf_with<D: EagerHash>(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    key: &mut [u8],
) -> KdfResult<()> {
    let hkdf = Hkdf::<D>::new(salt, ikm);
    hkdf.expand(info, key)
        .map_err(|e| format!("HKDF 密钥派生失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hex_decode, hex_encode};

    #[test]
    fn pbkdf2_known_vectors() {
        let sha256 = Kdf::pbkdf2(DigestAlgorithm::Sha256, b"passwd", b"salt", 1, 16).unwrap();
        assert_eq!(hex_encode(&sha256), "55ac046e56e3089fec1691c22544b605");

        let sha1 = Kdf::pbkdf2(DigestAlgorithm::Sha1, b"password", b"salt", 1, 20).unwrap();
        assert_eq!(
            hex_encode(&sha1),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
    }

    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0b; 22];
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = Kdf::hkdf(DigestAlgorithm::Sha256, &ikm, Some(&salt), Some(&info), 42).unwrap();
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn scrypt_known_vectors() {
        let empty = Kdf::scrypt(b"", b"", 16, 1, 1, 0, 64).unwrap();
        assert_eq!(
            hex_encode(&empty),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        let sample = Kdf::scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 0, 64).unwrap();
        assert_eq!(
            hex_encode(&sample),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn rejects_invalid_parameters() {
        assert!(Kdf::pbkdf2(DigestAlgorithm::Sha256, b"p", b"s", 0, 16).is_err());
        assert!(Kdf::scrypt(b"p", b"s", 0, 1, 1, 0, 16).is_err());
    }
}
