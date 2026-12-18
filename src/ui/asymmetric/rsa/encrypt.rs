//! RSA 加密解密页面。

use gpui::{Context, Div, Pixels, Window, div, prelude::*, px};

use super::super::widgets::{
    KEY_BOX_HEIGHT, data_col_width, render_select, render_status_bar, set_content,
};
use super::{BITS, BITS_LABELS};
use crate::crypto::rsa::{RsaEncryptPadding, RsaPrivateKeyFormat, RsaPublicKeyFormat, RsaTool};
use crate::ui::format::{self, DataFormat, FORMAT_LABELS};
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

const ENCRYPT_PADDING_LABELS: [&str; 2] = ["PKCS#1 v1.5", "OAEP-SHA256"];
const PRIVATE_FORMAT_LABELS: [&str; 6] = [
    "PKCS#1 PEM",
    "PKCS#8 PEM",
    "PKCS#1 DER (Base64)",
    "PKCS#8 DER (Base64)",
    "PKCS#1 DER (Hex)",
    "PKCS#8 DER (Hex)",
];
const PUBLIC_FORMAT_LABELS: [&str; 3] = ["PEM", "DER (Base64)", "DER (Hex)"];

fn private_format_at(index: usize) -> RsaPrivateKeyFormat {
    match index {
        0 => RsaPrivateKeyFormat::Pkcs1Pem,
        1 => RsaPrivateKeyFormat::Pkcs8Pem,
        2 => RsaPrivateKeyFormat::Pkcs1DerBase64,
        3 => RsaPrivateKeyFormat::Pkcs8DerBase64,
        4 => RsaPrivateKeyFormat::Pkcs1DerHex,
        _ => RsaPrivateKeyFormat::Pkcs8DerHex,
    }
}

fn private_format_index(format: RsaPrivateKeyFormat) -> usize {
    match format {
        RsaPrivateKeyFormat::Pkcs1Pem => 0,
        RsaPrivateKeyFormat::Pkcs8Pem => 1,
        RsaPrivateKeyFormat::Pkcs1DerBase64 => 2,
        RsaPrivateKeyFormat::Pkcs8DerBase64 => 3,
        RsaPrivateKeyFormat::Pkcs1DerHex => 4,
        RsaPrivateKeyFormat::Pkcs8DerHex => 5,
    }
}

fn public_format_at(index: usize) -> RsaPublicKeyFormat {
    match index {
        0 => RsaPublicKeyFormat::Pem,
        1 => RsaPublicKeyFormat::DerBase64,
        _ => RsaPublicKeyFormat::DerHex,
    }
}

fn public_format_index(format: RsaPublicKeyFormat) -> usize {
    match format {
        RsaPublicKeyFormat::Pem => 0,
        RsaPublicKeyFormat::DerBase64 => 1,
        RsaPublicKeyFormat::DerHex => 2,
    }
}

fn encrypt_padding_at(index: usize) -> RsaEncryptPadding {
    if index == 0 {
        RsaEncryptPadding::Pkcs1
    } else {
        RsaEncryptPadding::OaepSha256
    }
}

fn encrypt_padding_index(padding: RsaEncryptPadding) -> usize {
    match padding {
        RsaEncryptPadding::Pkcs1 => 0,
        RsaEncryptPadding::OaepSha256 => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum RsaEncryptField {
    PublicKey,
    PrivateKey,
    Plaintext,
    Ciphertext,
}

impl RsaEncryptField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::Plaintext,
        Self::Ciphertext,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "rsa-enc-public-key",
            Self::PrivateKey => "rsa-enc-private-key",
            Self::Plaintext => "rsa-enc-plaintext",
            Self::Ciphertext => "rsa-enc-ciphertext",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        true
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::PublicKey => "公钥",
            Self::PrivateKey => "私钥",
            Self::Plaintext => "请输入明文",
            Self::Ciphertext => "密文",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncryptDropdown {
    Bits,
    Padding,
    PrivateFormat,
    PublicFormat,
    PlainFormat,
    CipherFormat,
}

pub(in crate::ui) struct RsaEncryptState {
    bits_index: usize,
    padding: RsaEncryptPadding,
    private_format: RsaPrivateKeyFormat,
    public_format: RsaPublicKeyFormat,
    plain_format: DataFormat,
    cipher_format: DataFormat,
    open_dropdown: Option<EncryptDropdown>,
    public_key: InputState,
    private_key: InputState,
    plaintext: InputState,
    ciphertext: InputState,
    message: String,
    message_is_error: bool,
}

impl RsaEncryptState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
            bits_index: 0,
            padding: RsaEncryptPadding::Pkcs1,
            private_format: RsaPrivateKeyFormat::Pkcs8Pem,
            public_format: RsaPublicKeyFormat::Pem,
            plain_format: DataFormat::Ascii,
            cipher_format: DataFormat::Hex,
            open_dropdown: None,
            public_key: InputState::new(cx),
            private_key: InputState::new(cx),
            plaintext: InputState::new(cx),
            ciphertext: InputState::new(cx),
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: RsaEncryptField) -> &InputState {
        match field {
            RsaEncryptField::PublicKey => &self.public_key,
            RsaEncryptField::PrivateKey => &self.private_key,
            RsaEncryptField::Plaintext => &self.plaintext,
            RsaEncryptField::Ciphertext => &self.ciphertext,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: RsaEncryptField) -> &mut InputState {
        match field {
            RsaEncryptField::PublicKey => &mut self.public_key,
            RsaEncryptField::PrivateKey => &mut self.private_key,
            RsaEncryptField::Plaintext => &mut self.plaintext,
            RsaEncryptField::Ciphertext => &mut self.ciphertext,
        }
    }

    fn toggle(&mut self, dropdown: EncryptDropdown) {
        self.open_dropdown = if self.open_dropdown == Some(dropdown) {
            None
        } else {
            Some(dropdown)
        };
    }

    fn select(&mut self, dropdown: EncryptDropdown, index: usize) {
        match dropdown {
            EncryptDropdown::Bits => self.bits_index = index,
            EncryptDropdown::Padding => self.padding = encrypt_padding_at(index),
            EncryptDropdown::PrivateFormat => self.select_private_format(index),
            EncryptDropdown::PublicFormat => self.select_public_format(index),
            EncryptDropdown::PlainFormat => self.select_format(true, index),
            EncryptDropdown::CipherFormat => self.select_format(false, index),
        }
        self.open_dropdown = None;
    }

    fn select_private_format(&mut self, index: usize) {
        let new_format = private_format_at(index);
        if new_format == self.private_format {
            return;
        }
        let content = self.private_key.content.trim().to_owned();
        if content.is_empty() {
            self.private_format = new_format;
            return;
        }
        match RsaTool::convert_private_key(&content, self.private_format, new_format) {
            Ok(converted) => {
                set_content(&mut self.private_key, converted);
                self.private_format = new_format;
                self.message = format!("私钥已转换为 {} 格式", PRIVATE_FORMAT_LABELS[index]);
                self.message_is_error = false;
            }
            Err(error) => {
                self.message = format!(
                    "私钥无法转换为 {} 格式：{error}",
                    PRIVATE_FORMAT_LABELS[index]
                );
                self.message_is_error = true;
            }
        }
    }

    fn select_public_format(&mut self, index: usize) {
        let new_format = public_format_at(index);
        if new_format == self.public_format {
            return;
        }
        let content = self.public_key.content.trim().to_owned();
        if content.is_empty() {
            self.public_format = new_format;
            return;
        }
        match RsaTool::convert_public_key(&content, self.public_format, new_format) {
            Ok(converted) => {
                set_content(&mut self.public_key, converted);
                self.public_format = new_format;
                self.message = format!("公钥已转换为 {} 格式", PUBLIC_FORMAT_LABELS[index]);
                self.message_is_error = false;
            }
            Err(error) => {
                self.message = format!(
                    "公钥无法转换为 {} 格式：{error}",
                    PUBLIC_FORMAT_LABELS[index]
                );
                self.message_is_error = true;
            }
        }
    }

    fn select_format(&mut self, is_plain: bool, index: usize) {
        let new_format = DataFormat::ALL[index];
        let old_format = if is_plain {
            self.plain_format
        } else {
            self.cipher_format
        };
        if new_format == old_format {
            return;
        }
        let kind = if is_plain { "明文" } else { "密文" };
        let target = if is_plain {
            &mut self.plaintext
        } else {
            &mut self.ciphertext
        };
        match format::convert_text(target, old_format, new_format, kind) {
            Ok(()) => {
                if is_plain {
                    self.plain_format = new_format;
                } else {
                    self.cipher_format = new_format;
                }
                self.message = format!("{kind}已转换为 {} 格式", FORMAT_LABELS[index]);
                self.message_is_error = false;
            }
            Err(error) => {
                self.message = error;
                self.message_is_error = true;
            }
        }
    }

    fn try_process(&self, encrypt: bool) -> Result<String, String> {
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
        let input = format::decode_input(input_format, input_text)?;
        let output = if encrypt {
            let key = self.public_key.content.trim();
            if key.is_empty() {
                return Err("请输入公钥".into());
            }
            let pem =
                RsaTool::convert_public_key(key, self.public_format, RsaPublicKeyFormat::Pem)?;
            RsaTool::encrypt(&pem, self.padding, &input)?
        } else {
            let key = self.private_key.content.trim();
            if key.is_empty() {
                return Err("请输入私钥".into());
            }
            let pem = RsaTool::convert_private_key(
                key,
                self.private_format,
                RsaPrivateKeyFormat::Pkcs8Pem,
            )?;
            RsaTool::decrypt(&pem, self.padding, &input)?
        };
        format::encode_output(output_format, &output)
    }
}

impl RootView {
    fn generate_rsa_encrypt_keys(&mut self, cx: &mut Context<Self>) {
        let bits = BITS[self.rsa_encrypt.bits_index];
        match RsaTool::generate_key_pair(bits) {
            Ok(pair) => {
                set_content(&mut self.rsa_encrypt.public_key, pair.public_key);
                set_content(&mut self.rsa_encrypt.private_key, pair.private_key);
                self.rsa_encrypt.public_format = RsaPublicKeyFormat::Pem;
                self.rsa_encrypt.private_format = RsaPrivateKeyFormat::Pkcs8Pem;
                self.rsa_encrypt.message = format!("已生成 {bits} 位 RSA 密钥对");
                self.rsa_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.rsa_encrypt.message = error;
                self.rsa_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn process_rsa_encrypt(&mut self, encrypt: bool, cx: &mut Context<Self>) {
        match self.rsa_encrypt.try_process(encrypt) {
            Ok(result) => {
                let target = if encrypt {
                    &mut self.rsa_encrypt.ciphertext
                } else {
                    &mut self.rsa_encrypt.plaintext
                };
                set_content(target, result);
                self.rsa_encrypt.message = if encrypt {
                    "加密成功"
                } else {
                    "解密成功"
                }
                .into();
                self.rsa_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.rsa_encrypt.message = error;
                self.rsa_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_rsa_encrypt(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = data_col_width(window);
        let state = &self.rsa_encrypt;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_rsa_encrypt_params(palette, cx))
            .child(self.render_rsa_encrypt_key_formats(palette, cx))
            .child(self.render_rsa_encrypt_keys(window, palette, cx))
            .child(self.render_rsa_encrypt_formats(col_width, palette, cx))
            .child(self.render_rsa_encrypt_data(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_rsa_encrypt_params(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.rsa_encrypt;
        div()
            .flex_none()
            .flex()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-enc-bits",
                "密钥位数",
                &BITS_LABELS,
                state.bits_index,
                state.open_dropdown == Some(EncryptDropdown::Bits),
                px(180.),
                |view| view.rsa_encrypt.toggle(EncryptDropdown::Bits),
                |view, index| view.rsa_encrypt.select(EncryptDropdown::Bits, index),
            )))
            .child(div().w(px(220.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-enc-padding",
                "填充模式",
                &ENCRYPT_PADDING_LABELS,
                encrypt_padding_index(state.padding),
                state.open_dropdown == Some(EncryptDropdown::Padding),
                px(220.),
                |view| view.rsa_encrypt.toggle(EncryptDropdown::Padding),
                |view, index| view.rsa_encrypt.select(EncryptDropdown::Padding, index),
            )))
            .child(self.render_primary_button(
                "rsa-encrypt-generate",
                "生成密钥对",
                palette,
                cx,
                |view, cx| view.generate_rsa_encrypt_keys(cx),
            ))
    }

    fn render_rsa_encrypt_key_formats(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.rsa_encrypt;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(div().flex_1().min_w(px(200.)).child(render_select(
                palette,
                cx,
                "rsa-enc-private-format",
                "私钥格式",
                &PRIVATE_FORMAT_LABELS,
                private_format_index(state.private_format),
                state.open_dropdown == Some(EncryptDropdown::PrivateFormat),
                px(320.),
                |view| view.rsa_encrypt.toggle(EncryptDropdown::PrivateFormat),
                |view, index| {
                    view.rsa_encrypt
                        .select(EncryptDropdown::PrivateFormat, index)
                },
            )))
            .child(div().flex_1().min_w(px(200.)).child(render_select(
                palette,
                cx,
                "rsa-enc-public-format",
                "公钥格式",
                &PUBLIC_FORMAT_LABELS,
                public_format_index(state.public_format),
                state.open_dropdown == Some(EncryptDropdown::PublicFormat),
                px(250.),
                |view| view.rsa_encrypt.toggle(EncryptDropdown::PublicFormat),
                |view, index| {
                    view.rsa_encrypt
                        .select(EncryptDropdown::PublicFormat, index)
                },
            )))
    }

    fn render_rsa_encrypt_keys(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .h(KEY_BOX_HEIGHT)
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::RsaEncrypt(RsaEncryptField::PrivateKey),
                    "私钥",
                    None,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
            .child(
                self.render_asym_field(
                    InputTarget::RsaEncrypt(RsaEncryptField::PublicKey),
                    "公钥",
                    None,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
    }

    fn render_rsa_encrypt_formats(
        &self,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.rsa_encrypt;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "rsa-enc-plain-format",
                    "明文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.plain_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::PlainFormat),
                    col_width,
                    |view| view.rsa_encrypt.toggle(EncryptDropdown::PlainFormat),
                    |view, index| view.rsa_encrypt.select(EncryptDropdown::PlainFormat, index),
                )),
            )
            .child(div().w(px(140.)).flex_none())
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "rsa-enc-cipher-format",
                    "密文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.cipher_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::CipherFormat),
                    col_width,
                    |view| view.rsa_encrypt.toggle(EncryptDropdown::CipherFormat),
                    |view, index| {
                        view.rsa_encrypt
                            .select(EncryptDropdown::CipherFormat, index)
                    },
                )),
            )
    }

    fn render_rsa_encrypt_data(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.rsa_encrypt;
        let plain_error = format::validate_input(state.plain_format, &state.plaintext.content);
        let cipher_error = format::validate_input(state.cipher_format, &state.ciphertext.content);
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::RsaEncrypt(RsaEncryptField::Plaintext),
                    "明文",
                    plain_error,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .justify_center()
                    .items_center()
                    .gap(px(8.))
                    .child(self.render_primary_button(
                        "rsa-encrypt-encrypt",
                        "加密",
                        palette,
                        cx,
                        |view, cx| view.process_rsa_encrypt(true, cx),
                    ))
                    .child(self.render_primary_button(
                        "rsa-encrypt-decrypt",
                        "解密",
                        palette,
                        cx,
                        |view, cx| view.process_rsa_encrypt(false, cx),
                    )),
            )
            .child(
                self.render_asym_field(
                    InputTarget::RsaEncrypt(RsaEncryptField::Ciphertext),
                    "密文",
                    cipher_error,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
    }
}
