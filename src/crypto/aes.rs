//! AES 加解密工具：ECB / CBC / CTR / GCM。

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, AesGcm,
    aead::{Aead, AeadCore, KeyInit, Payload},
};

use crate::crypto::block::{
    Padding, cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt, ecb_encrypt,
};

pub const BLOCK_SIZE: usize = 16;
pub const GCM_IV_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;

pub type AesResult<T> = Result<T, String>;

type Aes192Gcm = AesGcm<Aes192, aes::cipher::consts::U12>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AesMode {
    Ecb,
    Cbc,
    Ctr,
    Gcm,
}

impl AesMode {
    pub fn needs_padding(self) -> bool {
        matches!(self, Self::Ecb | Self::Cbc)
    }

    pub fn needs_iv(self) -> bool {
        !matches!(self, Self::Ecb)
    }

    pub fn needs_aad(self) -> bool {
        matches!(self, Self::Gcm)
    }
}

pub struct AesCipher {
    mode: AesMode,
    padding: Padding,
    key: Vec<u8>,
    iv: Option<Vec<u8>>,
    aad: Vec<u8>,
}

impl AesCipher {
    pub fn new(
        mode: AesMode,
        padding: Padding,
        key: &[u8],
        iv: Option<&[u8]>,
        aad: &[u8],
    ) -> AesResult<Self> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err("密钥长度需为 16/24/32 字节（32/48/64 个 Hex 字符）".into());
        }

        let iv = if mode.needs_iv() {
            let Some(iv) = iv else {
                return Err("当前工作模式需要 IV".into());
            };
            let expected = if mode == AesMode::Gcm {
                GCM_IV_LEN
            } else {
                BLOCK_SIZE
            };
            if iv.len() != expected {
                return Err(if mode == AesMode::Gcm {
                    "GCM 模式的 IV 需为 12 字节（24 个 Hex 字符）".into()
                } else {
                    "IV 需为 16 字节（32 个 Hex 字符）".into()
                });
            }
            Some(iv.to_vec())
        } else {
            None
        };

        let effective_padding = if mode.needs_padding() {
            padding
        } else {
            Padding::None
        };

        Ok(Self {
            mode,
            padding: effective_padding,
            key: key.to_vec(),
            iv,
            aad: if mode.needs_aad() {
                aad.to_vec()
            } else {
                Vec::new()
            },
        })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> AesResult<Vec<u8>> {
        match self.mode {
            AesMode::Gcm => {
                let iv = self.iv.as_deref().unwrap_or_default();
                match self.key.len() {
                    16 => gcm_encrypt::<Aes128Gcm>(&self.key, iv, &self.aad, plaintext),
                    24 => gcm_encrypt::<Aes192Gcm>(&self.key, iv, &self.aad, plaintext),
                    32 => gcm_encrypt::<Aes256Gcm>(&self.key, iv, &self.aad, plaintext),
                    _ => Err("不支持的 AES 密钥长度".into()),
                }
            }
            AesMode::Ecb | AesMode::Cbc => {
                let data = self.padding.apply(BLOCK_SIZE, plaintext)?;
                match (self.mode, self.key.len()) {
                    (AesMode::Ecb, 16) => ecb_encrypt::<Aes128>(&self.key, &data),
                    (AesMode::Ecb, 24) => ecb_encrypt::<Aes192>(&self.key, &data),
                    (AesMode::Ecb, 32) => ecb_encrypt::<Aes256>(&self.key, &data),
                    (AesMode::Cbc, 16) => {
                        cbc_encrypt::<Aes128>(&self.key, self.iv.as_deref().unwrap_or(&[]), &data)
                    }
                    (AesMode::Cbc, 24) => {
                        cbc_encrypt::<Aes192>(&self.key, self.iv.as_deref().unwrap_or(&[]), &data)
                    }
                    (AesMode::Cbc, 32) => {
                        cbc_encrypt::<Aes256>(&self.key, self.iv.as_deref().unwrap_or(&[]), &data)
                    }
                    _ => Err("不支持的 AES 密钥长度".into()),
                }
            }
            AesMode::Ctr => {
                let iv = self.iv.as_deref().unwrap_or(&[]);
                match self.key.len() {
                    16 => ctr_crypt::<Aes128>(&self.key, iv, plaintext),
                    24 => ctr_crypt::<Aes192>(&self.key, iv, plaintext),
                    32 => ctr_crypt::<Aes256>(&self.key, iv, plaintext),
                    _ => Err("不支持的 AES 密钥长度".into()),
                }
            }
        }
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> AesResult<Vec<u8>> {
        match self.mode {
            AesMode::Gcm => {
                if ciphertext.len() < GCM_TAG_LEN {
                    return Err("GCM 密文长度不足，缺少 16 字节认证标签".into());
                }
                let iv = self.iv.as_deref().unwrap_or_default();
                match self.key.len() {
                    16 => gcm_decrypt::<Aes128Gcm>(&self.key, iv, &self.aad, ciphertext),
                    24 => gcm_decrypt::<Aes192Gcm>(&self.key, iv, &self.aad, ciphertext),
                    32 => gcm_decrypt::<Aes256Gcm>(&self.key, iv, &self.aad, ciphertext),
                    _ => Err("不支持的 AES 密钥长度".into()),
                }
            }
            AesMode::Ecb | AesMode::Cbc => {
                if self.mode.needs_padding() && !ciphertext.len().is_multiple_of(BLOCK_SIZE) {
                    return Err("密文长度不是 16 字节的倍数".into());
                }
                let decrypted = match (self.mode, self.key.len()) {
                    (AesMode::Ecb, 16) => ecb_decrypt::<Aes128>(&self.key, ciphertext)?,
                    (AesMode::Ecb, 24) => ecb_decrypt::<Aes192>(&self.key, ciphertext)?,
                    (AesMode::Ecb, 32) => ecb_decrypt::<Aes256>(&self.key, ciphertext)?,
                    (AesMode::Cbc, 16) => cbc_decrypt::<Aes128>(
                        &self.key,
                        self.iv.as_deref().unwrap_or(&[]),
                        ciphertext,
                    )?,
                    (AesMode::Cbc, 24) => cbc_decrypt::<Aes192>(
                        &self.key,
                        self.iv.as_deref().unwrap_or(&[]),
                        ciphertext,
                    )?,
                    (AesMode::Cbc, 32) => cbc_decrypt::<Aes256>(
                        &self.key,
                        self.iv.as_deref().unwrap_or(&[]),
                        ciphertext,
                    )?,
                    _ => return Err("不支持的 AES 密钥长度".into()),
                };
                if self.mode.needs_padding() {
                    self.padding.remove(BLOCK_SIZE, &decrypted)
                } else {
                    Ok(decrypted)
                }
            }
            AesMode::Ctr => {
                let iv = self.iv.as_deref().unwrap_or(&[]);
                match self.key.len() {
                    16 => ctr_crypt::<Aes128>(&self.key, iv, ciphertext),
                    24 => ctr_crypt::<Aes192>(&self.key, iv, ciphertext),
                    32 => ctr_crypt::<Aes256>(&self.key, iv, ciphertext),
                    _ => Err("不支持的 AES 密钥长度".into()),
                }
            }
        }
    }
}

fn gcm_encrypt<C>(key: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> AesResult<Vec<u8>>
where
    C: Aead + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| "AES-GCM 密钥初始化失败".to_string())?;
    let nonce = aes_gcm::Nonce::<<C as AeadCore>::NonceSize>::try_from(iv)
        .map_err(|_| "GCM 模式的 IV 需为 12 字节（24 个 Hex 字符）".to_string())?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-GCM 加密失败".to_string())
}

fn gcm_decrypt<C>(key: &[u8], iv: &[u8], aad: &[u8], ciphertext: &[u8]) -> AesResult<Vec<u8>>
where
    C: Aead + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| "AES-GCM 密钥初始化失败".to_string())?;
    let nonce = aes_gcm::Nonce::<<C as AeadCore>::NonceSize>::try_from(iv)
        .map_err(|_| "GCM 模式的 IV 需为 12 字节（24 个 Hex 字符）".to_string())?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-GCM 解密失败（密钥/IV/AAD/认证标签不匹配）".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::block::{hex_decode, hex_encode};

    #[test]
    fn aes_128_ecb_known_vector() {
        let key = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plaintext = hex_decode("00112233445566778899aabbccddeeff").unwrap();
        let cipher = AesCipher::new(AesMode::Ecb, Padding::None, &key, None, &[]).unwrap();
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(hex_encode(&ciphertext), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn aes_128_cbc_known_vector() {
        let key = hex_decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plaintext = hex_decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let cipher = AesCipher::new(AesMode::Cbc, Padding::None, &key, Some(&iv), &[]).unwrap();
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(hex_encode(&ciphertext), "7649abac8119b246cee98e9b12e9197d");
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn aes_128_ctr_known_vector() {
        let key = hex_decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plaintext = hex_decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let cipher = AesCipher::new(AesMode::Ctr, Padding::None, &key, Some(&iv), &[]).unwrap();
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(hex_encode(&ciphertext), "3b3fd92eb72dad20333449f8e83cfb4a");
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn aes_128_gcm_known_vector() {
        let key = [0u8; 16];
        let iv = [0u8; GCM_IV_LEN];
        let plaintext = [0u8; 16];
        let cipher = AesCipher::new(AesMode::Gcm, Padding::None, &key, Some(&iv), &[]).unwrap();
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(
            hex_encode(&ciphertext),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn roundtrip_modes_and_paddings() {
        let key = hex_decode("00112233445566778899aabbccddeeff").unwrap();
        let iv = hex_decode("0f0e0d0c0b0a09080706050403020100").unwrap();
        let gcm_iv = hex_decode("0102030405060708090a0b0c").unwrap();
        let samples: [&[u8]; 6] = [
            b"",
            b"a",
            b"1234567890abcdef",
            b"hello world!",
            b"x",
            b"0123456789abcdef0",
        ];

        for padding in [
            Padding::Pkcs7,
            Padding::Pkcs5,
            Padding::Zeros,
            Padding::Iso9797M2,
        ] {
            for sample in samples {
                for mode in [AesMode::Ecb, AesMode::Cbc] {
                    let iv = (mode == AesMode::Cbc).then_some(iv.as_slice());
                    let cipher = AesCipher::new(mode, padding, &key, iv, &[]).unwrap();
                    let ciphertext = cipher.encrypt(sample).unwrap();
                    assert_eq!(cipher.decrypt(&ciphertext).unwrap(), sample);
                }
            }
        }

        for sample in samples {
            for mode in [AesMode::Ctr, AesMode::Gcm] {
                let iv = if mode == AesMode::Gcm {
                    Some(gcm_iv.as_slice())
                } else {
                    Some(iv.as_slice())
                };
                let aad = if mode == AesMode::Gcm {
                    b"aad".as_slice()
                } else {
                    b""
                };
                let cipher = AesCipher::new(mode, Padding::None, &key, iv, aad).unwrap();
                let ciphertext = cipher.encrypt(sample).unwrap();
                assert_eq!(cipher.decrypt(&ciphertext).unwrap(), sample);
            }
        }
    }

    #[test]
    fn no_padding_requires_block_multiple() {
        let key = [0u8; 16];
        let cipher = AesCipher::new(AesMode::Ecb, Padding::None, &key, None, &[]).unwrap();
        assert!(cipher.encrypt(b"short").is_err());
    }

    #[test]
    fn gcm_aad_mismatch_fails() {
        let key = [0u8; 16];
        let iv = [0u8; GCM_IV_LEN];
        let cipher = AesCipher::new(AesMode::Gcm, Padding::None, &key, Some(&iv), b"a").unwrap();
        let ciphertext = cipher.encrypt(b"secret").unwrap();
        let wrong = AesCipher::new(AesMode::Gcm, Padding::None, &key, Some(&iv), b"b").unwrap();
        assert!(wrong.decrypt(&ciphertext).is_err());
    }

    #[test]
    fn aes_192_and_256_gcm_roundtrip() {
        let iv = hex_decode("0102030405060708090a0b0c").unwrap();
        for key_len in [24, 32] {
            let key = vec![0x11u8; key_len];
            let cipher =
                AesCipher::new(AesMode::Gcm, Padding::None, &key, Some(&iv), b"aad").unwrap();
            let ciphertext = cipher.encrypt(b"aes gcm key lengths").unwrap();
            assert_eq!(cipher.decrypt(&ciphertext).unwrap(), b"aes gcm key lengths");
        }
    }
}
