//! 国密 SM4 加解密工具：ECB / CBC / CTR。

use sm4::Sm4;

use crate::crypto::block::{
    Padding, cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt, ecb_encrypt,
};

pub const BLOCK_SIZE: usize = 16;
pub const KEY_LEN: usize = 16;

pub type Sm4Result<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sm4Mode {
    Ecb,
    Cbc,
    Ctr,
}

impl Sm4Mode {
    pub fn needs_padding(self) -> bool {
        matches!(self, Self::Ecb | Self::Cbc)
    }

    pub fn needs_iv(self) -> bool {
        !matches!(self, Self::Ecb)
    }
}

pub struct Sm4Cipher {
    mode: Sm4Mode,
    padding: Padding,
    key: [u8; KEY_LEN],
    iv: Option<[u8; BLOCK_SIZE]>,
}

impl Sm4Cipher {
    pub fn new(mode: Sm4Mode, padding: Padding, key: &[u8], iv: Option<&[u8]>) -> Sm4Result<Self> {
        if key.len() != KEY_LEN {
            return Err("SM4 密钥长度必须为 16 字节（32 个 Hex 字符）".into());
        }
        let key: [u8; KEY_LEN] = key.try_into().unwrap();

        let iv = if mode.needs_iv() {
            let Some(iv) = iv else {
                return Err("当前工作模式需要 IV".into());
            };
            if iv.len() != BLOCK_SIZE {
                return Err("IV 需为 16 字节（32 个 Hex 字符）".into());
            }
            Some(iv.try_into().unwrap())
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
            key,
            iv,
        })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Sm4Result<Vec<u8>> {
        let iv = self.iv.as_ref().map(|iv| iv.as_slice()).unwrap_or(&[]);
        match self.mode {
            Sm4Mode::Ecb | Sm4Mode::Cbc => {
                let data = self.padding.apply(BLOCK_SIZE, plaintext)?;
                match self.mode {
                    Sm4Mode::Ecb => ecb_encrypt::<Sm4>(&self.key, &data),
                    Sm4Mode::Cbc => cbc_encrypt::<Sm4>(&self.key, iv, &data),
                    Sm4Mode::Ctr => unreachable!(),
                }
            }
            Sm4Mode::Ctr => ctr_crypt::<Sm4>(&self.key, iv, plaintext),
        }
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Sm4Result<Vec<u8>> {
        let iv = self.iv.as_ref().map(|iv| iv.as_slice()).unwrap_or(&[]);
        match self.mode {
            Sm4Mode::Ecb | Sm4Mode::Cbc => {
                if self.mode.needs_padding() && !ciphertext.len().is_multiple_of(BLOCK_SIZE) {
                    return Err("密文长度不是 16 字节的倍数".into());
                }
                let decrypted = match self.mode {
                    Sm4Mode::Ecb => ecb_decrypt::<Sm4>(&self.key, ciphertext)?,
                    Sm4Mode::Cbc => cbc_decrypt::<Sm4>(&self.key, iv, ciphertext)?,
                    Sm4Mode::Ctr => unreachable!(),
                };
                if self.mode.needs_padding() {
                    self.padding.remove(BLOCK_SIZE, &decrypted)
                } else {
                    Ok(decrypted)
                }
            }
            Sm4Mode::Ctr => ctr_crypt::<Sm4>(&self.key, iv, ciphertext),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::block::{hex_decode, hex_encode};

    #[test]
    fn sm4_ecb_known_vector() {
        let key = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        let plaintext = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        let cipher = Sm4Cipher::new(Sm4Mode::Ecb, Padding::None, &key, None).unwrap();
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(hex_encode(&ciphertext), "681edf34d206965e86b3e94f536e4246");
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn sm4_roundtrip_modes_and_paddings() {
        let key = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let samples: [&[u8]; 5] = [
            b"",
            b"a",
            b"1234567890abcdef",
            b"hello world!",
            b"0123456789abcdef0",
        ];

        for padding in [
            Padding::Pkcs7,
            Padding::Pkcs5,
            Padding::Zeros,
            Padding::Iso9797M2,
        ] {
            for sample in samples {
                for mode in [Sm4Mode::Ecb, Sm4Mode::Cbc] {
                    let iv = (mode == Sm4Mode::Cbc).then_some(iv.as_slice());
                    let cipher = Sm4Cipher::new(mode, padding, &key, iv).unwrap();
                    let ciphertext = cipher.encrypt(sample).unwrap();
                    assert_eq!(cipher.decrypt(&ciphertext).unwrap(), sample);
                }
            }
        }

        for sample in samples {
            let cipher = Sm4Cipher::new(Sm4Mode::Ctr, Padding::None, &key, Some(&iv)).unwrap();
            let ciphertext = cipher.encrypt(sample).unwrap();
            assert_eq!(cipher.decrypt(&ciphertext).unwrap(), sample);
        }
    }

    #[test]
    fn sm4_ctr_matches_openssl_vector() {
        let key = hex_decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let cipher = Sm4Cipher::new(Sm4Mode::Ctr, Padding::None, &key, Some(&iv)).unwrap();
        let ciphertext = cipher.encrypt(b"hello world!").unwrap();
        assert_eq!(hex_encode(&ciphertext), "6efdf00d52861fc258e193a3");
        assert_eq!(cipher.decrypt(&ciphertext).unwrap(), b"hello world!");
    }

    #[test]
    fn sm4_rejects_bad_key_length() {
        let key = [0u8; 24];
        assert!(Sm4Cipher::new(Sm4Mode::Ecb, Padding::None, &key, None).is_err());
    }
}
