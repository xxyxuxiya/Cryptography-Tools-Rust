//! ECC 加密解密（ECIES）页面。

use gpui::{Context, Div, Pixels, Window, div, prelude::*, px};

use super::super::widgets::{
    CURVE_LABELS, curve_at, curve_index, data_col_width, render_select, render_status_bar,
    set_content,
};
use crate::crypto::ecc::{EcCurve, EccTool};
use crate::crypto::ecies::EciesMode;
use crate::ui::format::{self, DataFormat, FORMAT_LABELS};
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

const MODE_LABELS: [&str; 2] = ["HKDF-SHA256 + AES-256-GCM", "Java BC 默认 ECIES"];

fn mode_at(index: usize) -> EciesMode {
    if index == 0 {
        EciesMode::HkdfAesGcm
    } else {
        EciesMode::JavaBc
    }
}

fn mode_index(mode: EciesMode) -> usize {
    match mode {
        EciesMode::HkdfAesGcm => 0,
        EciesMode::JavaBc => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum EccEncryptField {
    PublicKey,
    PrivateKey,
    Plaintext,
    Ciphertext,
}

impl EccEncryptField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::Plaintext,
        Self::Ciphertext,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "ecc-enc-public-key",
            Self::PrivateKey => "ecc-enc-private-key",
            Self::Plaintext => "ecc-enc-plaintext",
            Self::Ciphertext => "ecc-enc-ciphertext",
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
    Curve,
    Mode,
    PlainFormat,
    CipherFormat,
}

pub(in crate::ui) struct EccEncryptState {
    curve: EcCurve,
    mode: EciesMode,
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

impl EccEncryptState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
            curve: EcCurve::P256,
            mode: EciesMode::HkdfAesGcm,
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

    pub(in crate::ui) fn field(&self, field: EccEncryptField) -> &InputState {
        match field {
            EccEncryptField::PublicKey => &self.public_key,
            EccEncryptField::PrivateKey => &self.private_key,
            EccEncryptField::Plaintext => &self.plaintext,
            EccEncryptField::Ciphertext => &self.ciphertext,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: EccEncryptField) -> &mut InputState {
        match field {
            EccEncryptField::PublicKey => &mut self.public_key,
            EccEncryptField::PrivateKey => &mut self.private_key,
            EccEncryptField::Plaintext => &mut self.plaintext,
            EccEncryptField::Ciphertext => &mut self.ciphertext,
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
            EncryptDropdown::Curve => self.curve = curve_at(index),
            EncryptDropdown::Mode => self.mode = mode_at(index),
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
            EccTool::encrypt(self.mode, key, &input)?
        } else {
            let key = self.private_key.content.trim();
            if key.is_empty() {
                return Err("请输入私钥".into());
            }
            EccTool::decrypt(self.mode, key, &input)?
        };
        format::encode_output(output_format, &output)
    }
}

impl RootView {
    fn generate_ecc_encrypt_keys(&mut self, cx: &mut Context<Self>) {
        let curve = self.ecc_encrypt.curve;
        match EccTool::generate_key_pair(curve) {
            Ok(pair) => {
                set_content(&mut self.ecc_encrypt.public_key, pair.public_key);
                set_content(&mut self.ecc_encrypt.private_key, pair.private_key);
                self.ecc_encrypt.message = "已生成 ECC 密钥对".into();
                self.ecc_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.ecc_encrypt.message = error;
                self.ecc_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn process_ecc_encrypt(&mut self, encrypt: bool, cx: &mut Context<Self>) {
        match self.ecc_encrypt.try_process(encrypt) {
            Ok(result) => {
                let target = if encrypt {
                    &mut self.ecc_encrypt.ciphertext
                } else {
                    &mut self.ecc_encrypt.plaintext
                };
                set_content(target, result);
                self.ecc_encrypt.message = if encrypt {
                    "加密成功"
                } else {
                    "解密成功"
                }
                .into();
                self.ecc_encrypt.message_is_error = false;
            }
            Err(error) => {
                self.ecc_encrypt.message = error;
                self.ecc_encrypt.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_ecc_encrypt(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = data_col_width(window);
        let state = &self.ecc_encrypt;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_ecc_encrypt_params(palette, cx))
            .child(self.render_key_pair_row(
                InputTarget::EccEncrypt(EccEncryptField::PublicKey),
                InputTarget::EccEncrypt(EccEncryptField::PrivateKey),
                window,
                palette,
                cx,
            ))
            .child(self.render_ecc_encrypt_formats(col_width, palette, cx))
            .child(self.render_ecc_encrypt_data(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_ecc_encrypt_params(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.ecc_encrypt;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(200.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-enc-curve",
                "曲线",
                &CURVE_LABELS,
                curve_index(state.curve),
                state.open_dropdown == Some(EncryptDropdown::Curve),
                px(200.),
                |view| view.ecc_encrypt.toggle(EncryptDropdown::Curve),
                |view, index| view.ecc_encrypt.select(EncryptDropdown::Curve, index),
            )))
            .child(div().w(px(300.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-enc-mode",
                "ECIES 模式",
                &MODE_LABELS,
                mode_index(state.mode),
                state.open_dropdown == Some(EncryptDropdown::Mode),
                px(300.),
                |view| view.ecc_encrypt.toggle(EncryptDropdown::Mode),
                |view, index| view.ecc_encrypt.select(EncryptDropdown::Mode, index),
            )))
            .child(self.render_primary_button(
                "ecc-encrypt-generate",
                "生成密钥对",
                palette,
                cx,
                |view, cx| view.generate_ecc_encrypt_keys(cx),
            ))
    }

    fn render_ecc_encrypt_formats(
        &self,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.ecc_encrypt;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "ecc-enc-plain-format",
                    "明文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.plain_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::PlainFormat),
                    col_width,
                    |view| view.ecc_encrypt.toggle(EncryptDropdown::PlainFormat),
                    |view, index| view.ecc_encrypt.select(EncryptDropdown::PlainFormat, index),
                )),
            )
            .child(div().w(px(140.)).flex_none())
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "ecc-enc-cipher-format",
                    "密文数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.cipher_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(EncryptDropdown::CipherFormat),
                    col_width,
                    |view| view.ecc_encrypt.toggle(EncryptDropdown::CipherFormat),
                    |view, index| {
                        view.ecc_encrypt
                            .select(EncryptDropdown::CipherFormat, index)
                    },
                )),
            )
    }

    fn render_ecc_encrypt_data(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.ecc_encrypt;
        let plain_error = format::validate_input(state.plain_format, &state.plaintext.content);
        let cipher_error = format::validate_input(state.cipher_format, &state.ciphertext.content);
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::EccEncrypt(EccEncryptField::Plaintext),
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
                        "ecc-encrypt-encrypt",
                        "加密",
                        palette,
                        cx,
                        |view, cx| view.process_ecc_encrypt(true, cx),
                    ))
                    .child(self.render_primary_button(
                        "ecc-encrypt-decrypt",
                        "解密",
                        palette,
                        cx,
                        |view, cx| view.process_ecc_encrypt(false, cx),
                    )),
            )
            .child(
                self.render_asym_field(
                    InputTarget::EccEncrypt(EccEncryptField::Ciphertext),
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
