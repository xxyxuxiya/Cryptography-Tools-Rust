//! 对称加解密：参数模型、状态与业务逻辑（AES / SM4）。

use gpui::Context;

mod view;

use super::RootView;
use crate::crypto::aes::{AesCipher, AesMode as CryptAesMode};
use crate::crypto::sm4::{Sm4Cipher, Sm4Mode as CryptSm4Mode};
use crate::crypto::{self as crypto_util, Padding as CryptPadding};
use crate::ui::format::{
    DataFormat, FORMAT_LABELS, convert_text, decode_input, encode_output, validate_input,
};
use crate::ui::input::InputState;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CipherMode {
    Ecb,
    Cbc,
    Ctr,
    Gcm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CipherKind {
    Aes,
    Sm4,
}

impl CipherKind {
    fn modes(self) -> &'static [CipherMode] {
        match self {
            Self::Aes => &CipherMode::ALL,
            Self::Sm4 => &CipherMode::SM4_ALL,
        }
    }

    fn key_lengths(self) -> &'static [usize] {
        match self {
            Self::Aes => &[16, 24, 32],
            Self::Sm4 => &[16],
        }
    }

    fn key_hint(self) -> &'static str {
        match self {
            Self::Aes => "Hex：16/24/32 字节（32/48/64 个字符）",
            Self::Sm4 => "Hex：16 字节（32 个字符）",
        }
    }

    fn key_length_error(self) -> &'static str {
        match self {
            Self::Aes => "密钥长度需为 16/24/32 字节（32/48/64 个 Hex 字符）",
            Self::Sm4 => "SM4 密钥长度需为 16 字节（32 个 Hex 字符）",
        }
    }
}

impl CipherMode {
    const ALL: [Self; 4] = [Self::Ecb, Self::Cbc, Self::Ctr, Self::Gcm];
    const SM4_ALL: [Self; 3] = [Self::Ecb, Self::Cbc, Self::Ctr];

    fn needs_padding(self) -> bool {
        matches!(self, Self::Ecb | Self::Cbc)
    }

    fn needs_iv(self) -> bool {
        !matches!(self, Self::Ecb)
    }

    fn needs_aad(self) -> bool {
        matches!(self, Self::Gcm)
    }

    fn to_aes_mode(self) -> CryptAesMode {
        match self {
            Self::Ecb => CryptAesMode::Ecb,
            Self::Cbc => CryptAesMode::Cbc,
            Self::Ctr => CryptAesMode::Ctr,
            Self::Gcm => CryptAesMode::Gcm,
        }
    }

    fn to_sm4_mode(self) -> Option<CryptSm4Mode> {
        match self {
            Self::Ecb => Some(CryptSm4Mode::Ecb),
            Self::Cbc => Some(CryptSm4Mode::Cbc),
            Self::Ctr => Some(CryptSm4Mode::Ctr),
            Self::Gcm => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Padding {
    Pkcs7,
    Pkcs5,
    Zeros,
    None,
    Iso9797M2,
}

impl Padding {
    const ALL: [Self; 5] = [
        Self::Pkcs7,
        Self::Pkcs5,
        Self::Zeros,
        Self::None,
        Self::Iso9797M2,
    ];

    fn to_crypto(self) -> CryptPadding {
        match self {
            Self::Pkcs7 => CryptPadding::Pkcs7,
            Self::Pkcs5 => CryptPadding::Pkcs5,
            Self::Zeros => CryptPadding::Zeros,
            Self::None => CryptPadding::None,
            Self::Iso9797M2 => CryptPadding::Iso9797M2,
        }
    }
}

const AES_MODE_LABELS: [&str; 4] = ["ECB", "CBC", "CTR", "GCM"];
const SM4_MODE_LABELS: [&str; 3] = ["ECB", "CBC", "CTR"];
const PADDING_LABELS: [&str; 5] = ["PKCS7", "PKCS5", "ZerosPadding", "NoPadding", "ISO9797-m2"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dropdown {
    Mode,
    Padding,
    PlainFormat,
    CipherFormat,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    Key,
    Iv,
    Aad,
    Plaintext,
    Ciphertext,
}

impl Field {
    pub(super) const ALL: [Self; 5] = [
        Self::Key,
        Self::Iv,
        Self::Aad,
        Self::Plaintext,
        Self::Ciphertext,
    ];

    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Key => "aes-key",
            Self::Iv => "aes-iv",
            Self::Aad => "aes-aad",
            Self::Plaintext => "aes-plaintext",
            Self::Ciphertext => "aes-ciphertext",
        }
    }

    pub(super) fn multiline(self) -> bool {
        matches!(self, Self::Plaintext | Self::Ciphertext)
    }

    pub(super) fn placeholder(self) -> &'static str {
        match self {
            Self::Key => "Hex 密钥",
            Self::Iv => "Hex IV",
            Self::Aad => "Hex AAD",
            Self::Plaintext => "请输入明文",
            Self::Ciphertext => "密文",
        }
    }
}

pub(super) struct CipherState {
    pub(super) kind: CipherKind,
    pub(super) mode: CipherMode,
    pub(super) padding: Padding,
    pub(super) plain_format: DataFormat,
    pub(super) cipher_format: DataFormat,
    open_dropdown: Option<Dropdown>,
    key: InputState,
    iv: InputState,
    aad: InputState,
    plaintext: InputState,
    ciphertext: InputState,
    message: String,
    message_is_error: bool,
}

impl CipherState {
    pub(super) fn new(kind: CipherKind, cx: &mut Context<RootView>) -> Self {
        Self {
            kind,
            mode: CipherMode::Cbc,
            padding: Padding::Pkcs7,
            plain_format: DataFormat::Ascii,
            cipher_format: DataFormat::Hex,
            open_dropdown: None,
            key: InputState::new(cx),
            iv: InputState::new(cx),
            aad: InputState::new(cx),
            plaintext: InputState::new(cx),
            ciphertext: InputState::new(cx),
            message: String::new(),
            message_is_error: false,
        }
    }

    fn process(&mut self, encrypt: bool, cx: &mut Context<RootView>) {
        match self.try_process(encrypt) {
            Ok(result) => {
                let target = if encrypt {
                    &mut self.ciphertext
                } else {
                    &mut self.plaintext
                };
                target.content = result;
                target.cursor = target.content.len();
                target.clear_selection();
                self.message = if encrypt {
                    "加密成功".into()
                } else {
                    "解密成功".into()
                };
                self.message_is_error = false;
            }
            Err(message) => {
                self.message = message;
                self.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn try_process(&self, encrypt: bool) -> Result<String, String> {
        let key_text = self.key.content.trim();
        if key_text.is_empty() {
            return Err("请输入密钥".into());
        }
        let key = crypto_util::hex_decode(key_text).map_err(|e| format!("密钥：{e}"))?;

        let iv = if self.mode.needs_iv() {
            let iv_text = self.iv.content.trim();
            if iv_text.is_empty() {
                return Err("请输入 IV".into());
            }
            Some(crypto_util::hex_decode(iv_text).map_err(|e| format!("IV：{e}"))?)
        } else {
            None
        };

        let aad = if self.mode.needs_aad() {
            let aad_text = self.aad.content.trim();
            if aad_text.is_empty() {
                Vec::new()
            } else {
                crypto_util::hex_decode(aad_text).map_err(|e| format!("AAD：{e}"))?
            }
        } else {
            Vec::new()
        };

        let (input_text, input_format, output_format) = if encrypt {
            (
                self.plaintext.content.as_str(),
                self.plain_format,
                self.cipher_format,
            )
        } else {
            (
                self.ciphertext.content.as_str(),
                self.cipher_format,
                self.plain_format,
            )
        };
        let input = decode_input(input_format, input_text)?;
        let output = match self.kind {
            CipherKind::Aes => {
                let cipher = AesCipher::new(
                    self.mode.to_aes_mode(),
                    self.padding.to_crypto(),
                    &key,
                    iv.as_deref(),
                    &aad,
                )?;
                if encrypt {
                    cipher.encrypt(&input)?
                } else {
                    cipher.decrypt(&input)?
                }
            }
            CipherKind::Sm4 => {
                let mode = self
                    .mode
                    .to_sm4_mode()
                    .ok_or_else(|| "SM4 不支持 GCM 模式".to_string())?;
                let cipher = Sm4Cipher::new(mode, self.padding.to_crypto(), &key, iv.as_deref())?;
                if encrypt {
                    cipher.encrypt(&input)?
                } else {
                    cipher.decrypt(&input)?
                }
            }
        };
        encode_output(output_format, &output)
    }

    pub(super) fn field(&self, field: Field) -> &InputState {
        match field {
            Field::Key => &self.key,
            Field::Iv => &self.iv,
            Field::Aad => &self.aad,
            Field::Plaintext => &self.plaintext,
            Field::Ciphertext => &self.ciphertext,
        }
    }

    pub(super) fn field_mut(&mut self, field: Field) -> &mut InputState {
        match field {
            Field::Key => &mut self.key,
            Field::Iv => &mut self.iv,
            Field::Aad => &mut self.aad,
            Field::Plaintext => &mut self.plaintext,
            Field::Ciphertext => &mut self.ciphertext,
        }
    }

    fn plaintext_error(&self) -> Option<&'static str> {
        validate_input(self.plain_format, &self.plaintext.content)
    }

    fn ciphertext_error(&self) -> Option<&'static str> {
        validate_input(self.cipher_format, &self.ciphertext.content)
    }

    fn key_error(&self) -> Option<&'static str> {
        let key = &self.key.content;
        if key.is_empty() {
            return None;
        }
        if !key.len().is_multiple_of(2) || !key.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("密钥必须为合法的 Hex 字符串");
        }
        if self.kind.key_lengths().contains(&(key.len() / 2)) {
            None
        } else {
            Some(self.kind.key_length_error())
        }
    }

    fn options(&self, dropdown: Dropdown) -> &'static [&'static str] {
        match dropdown {
            Dropdown::Mode => match self.kind {
                CipherKind::Aes => &AES_MODE_LABELS,
                CipherKind::Sm4 => &SM4_MODE_LABELS,
            },
            Dropdown::Padding => &PADDING_LABELS,
            Dropdown::PlainFormat | Dropdown::CipherFormat => &FORMAT_LABELS,
        }
    }

    fn current_index(&self, dropdown: Dropdown) -> usize {
        match dropdown {
            Dropdown::Mode => self
                .kind
                .modes()
                .iter()
                .position(|m| *m == self.mode)
                .unwrap(),
            Dropdown::Padding => Padding::ALL
                .iter()
                .position(|p| *p == self.padding)
                .unwrap(),
            Dropdown::PlainFormat => DataFormat::ALL
                .iter()
                .position(|f| *f == self.plain_format)
                .unwrap(),
            Dropdown::CipherFormat => DataFormat::ALL
                .iter()
                .position(|f| *f == self.cipher_format)
                .unwrap(),
        }
    }

    fn select(&mut self, dropdown: Dropdown, index: usize) {
        match dropdown {
            Dropdown::Mode => self.mode = self.kind.modes()[index],
            Dropdown::Padding => self.padding = Padding::ALL[index],
            Dropdown::PlainFormat | Dropdown::CipherFormat => {
                let is_plain = dropdown == Dropdown::PlainFormat;
                let new_format = DataFormat::ALL[index];
                let old_format = if is_plain {
                    self.plain_format
                } else {
                    self.cipher_format
                };
                if new_format != old_format {
                    let kind = if is_plain { "明文" } else { "密文" };
                    let conversion = {
                        let state = if is_plain {
                            &mut self.plaintext
                        } else {
                            &mut self.ciphertext
                        };
                        convert_text(state, old_format, new_format, kind)
                    };
                    match conversion {
                        Ok(()) => {
                            if is_plain {
                                self.plain_format = new_format;
                            } else {
                                self.cipher_format = new_format;
                            }
                            self.message = format!("{kind}已转换为 {} 格式", FORMAT_LABELS[index]);
                            self.message_is_error = false;
                        }
                        Err(message) => {
                            self.message = message;
                            self.message_is_error = true;
                        }
                    }
                }
            }
        }
        self.open_dropdown = None;
    }
}

impl RootView {
    pub(super) fn cipher(&self, kind: CipherKind) -> &CipherState {
        match kind {
            CipherKind::Aes => &self.aes,
            CipherKind::Sm4 => &self.sm4,
        }
    }

    pub(super) fn cipher_mut(&mut self, kind: CipherKind) -> &mut CipherState {
        match kind {
            CipherKind::Aes => &mut self.aes,
            CipherKind::Sm4 => &mut self.sm4,
        }
    }
}
