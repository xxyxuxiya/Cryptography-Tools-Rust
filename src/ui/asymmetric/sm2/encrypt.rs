//! 国密 SM2 加密解密页面。

use gpui::{Context, Div, Pixels, Window, div, prelude::*, px};

use super::super::widgets::{data_col_width, render_select, render_status_bar, set_content};
use crate::crypto::sm2::Sm2Tool;
use crate::ui::format::{self, DataFormat, FORMAT_LABELS};
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum Sm2EncryptField {
    PublicKey,
    PrivateKey,
    Plaintext,
    Ciphertext,
}

impl Sm2EncryptField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::Plaintext,
        Self::Ciphertext,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "sm2-enc-public-key",
            Self::PrivateKey => "sm2-enc-private-key",
            Self::Plaintext => "sm2-enc-plaintext",
            Self::Ciphertext => "sm2-enc-ciphertext",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        true
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::PublicKey => "公钥（PEM）",
            Self::PrivateKey => "私钥（PEM）",
            Self::Plaintext => "请输入明文",
            Self::Ciphertext => "密文",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncryptDropdown {
    PlainFormat,
    CipherFormat,
}

pub(in crate::ui) struct Sm2EncryptState {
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

impl Sm2EncryptState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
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

    pub(in crate::ui) fn field(&self, field: Sm2EncryptField) -> &InputState {
        match field {
            Sm2EncryptField::PublicKey => &self.public_key,
            Sm2EncryptField::PrivateKey => &self.private_key,
            Sm2EncryptField::Plaintext => &self.plaintext,
            Sm2EncryptField::Ciphertext => &self.ciphertext,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: Sm2EncryptField) -> &mut InputState {
        match field {
            Sm2EncryptField::PublicKey => &mut self.public_key,
            Sm2EncryptField::PrivateKey => &mut self.private_key,
            Sm2EncryptField::Plaintext => &mut self.plaintext,
            Sm2EncryptField::Ciphertext => &mut self.ciphertext,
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
            EncryptDropdown::PlainFormat => self.select_format(true, index),
            EncryptDropdown::CipherFormat => self.select_format(false, index),
        }
        self.open_dropdown = None;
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
            Sm2Tool::encrypt(key, &input)?
        } else {
            let key = self.private_key.content.trim();
            if key.is_empty() {
                return Err("请输入私钥".into());
            }
            Sm2Tool::decrypt(key, &input)?
        };
        format::encode_output(output_format, &output)
    }
}


impl RootView {
    fn generate_sm2_encrypt_keys(&mut self, cx: &mut Context<Self>) {
        match Sm2Tool::generate_key_pair() {
            Ok(pair) => {
                set_content(&mut self.sm2_encrypt.public_key, pair.public_key);
                set_content(&mut self.sm2_encrypt.private_key, pair.private_key);
                self.sm2_encrypt.message = "已生成 SM2 密钥对".into();
                self.sm2_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.sm2_encrypt.message = error;
                self.sm2_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn process_sm2_encrypt(&mut self, encrypt: bool, cx: &mut Context<Self>) {
        match self.sm2_encrypt.try_process(encrypt) {
            Ok(result) => {
                let target = if encrypt {
                    &mut self.sm2_encrypt.ciphertext
                } else {
                    &mut self.sm2_encrypt.plaintext
                };
                set_content(target, result);
                self.sm2_encrypt.message = if encrypt {
                    "加密成功"
                } else {
                    "解密成功"
                }
                .into();
                self.sm2_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.sm2_encrypt.message = error;
                self.sm2_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_sm2_encrypt(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = data_col_width(window);
        let state = &self.sm2_encrypt;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(div().flex_none().flex().items_end().gap(px(16.)).child(
                self.render_primary_button(
                    "sm2-encrypt-generate",
                    "生成密钥对",
                    palette,
                    cx,
                    |view, cx| view.generate_sm2_encrypt_keys(cx),
                ),
            ))
            .child(self.render_key_pair_row(
                InputTarget::Sm2Encrypt(Sm2EncryptField::PublicKey),
                InputTarget::Sm2Encrypt(Sm2EncryptField::PrivateKey),
                window,
                palette,
                cx,
            ))
            .child(self.render_sm2_encrypt_formats(col_width, palette, cx))
            .child(self.render_sm2_encrypt_data(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_sm2_encrypt_formats(
        &self,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.sm2_encrypt;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "sm2-enc-plain-format",
                    "明文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.plain_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::PlainFormat),
                    col_width,
                    |view| view.sm2_encrypt.toggle(EncryptDropdown::PlainFormat),
                    |view, index| view.sm2_encrypt.select(EncryptDropdown::PlainFormat, index),
                )),
            )
            .child(div().w(px(140.)).flex_none())
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "sm2-enc-cipher-format",
                    "密文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.cipher_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::CipherFormat),
                    col_width,
                    |view| view.sm2_encrypt.toggle(EncryptDropdown::CipherFormat),
                    |view, index| {
                        view.sm2_encrypt
                            .select(EncryptDropdown::CipherFormat, index)
                    },
                )),
            )
    }

    fn render_sm2_encrypt_data(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.sm2_encrypt;
        let plain_error = format::validate_input(state.plain_format, &state.plaintext.content);
        let cipher_error = format::validate_input(state.cipher_format, &state.ciphertext.content);
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::Sm2Encrypt(Sm2EncryptField::Plaintext),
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
                        "sm2-encrypt-encrypt",
                        "加密",
                        palette,
                        cx,
                        |view, cx| view.process_sm2_encrypt(true, cx),
                    ))
                    .child(self.render_primary_button(
                        "sm2-encrypt-decrypt",
                        "解密",
                        palette,
                        cx,
                        |view, cx| view.process_sm2_encrypt(false, cx),
                    )),
            )
            .child(
                self.render_asym_field(
                    InputTarget::Sm2Encrypt(Sm2EncryptField::Ciphertext),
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
