//! RSA 签名验签页面。

use gpui::{Context, Div, Pixels, Window, div, prelude::*, px};

use super::super::widgets::{
    DIGEST_LABELS, SIGN_INPUT_LABELS, SignInput, data_col_width, digest_at, digest_index,
    render_select, render_status_bar, set_content,
};
use super::{BITS, BITS_LABELS};
use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::rsa::{RsaSignPadding, RsaTool};
use crate::ui::format::{self, BINARY_FORMAT_LABELS, BINARY_FORMATS, DataFormat, FORMAT_LABELS};
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

const SIGN_PADDING_LABELS: [&str; 2] = ["PKCS#1 v1.5", "PSS"];

fn sign_padding_at(index: usize) -> RsaSignPadding {
    if index == 0 {
        RsaSignPadding::Pkcs1
    } else {
        RsaSignPadding::Pss
    }
}

fn sign_padding_index(padding: RsaSignPadding) -> usize {
    match padding {
        RsaSignPadding::Pkcs1 => 0,
        RsaSignPadding::Pss => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum RsaSignField {
    PublicKey,
    PrivateKey,
    Data,
    Signature,
}

impl RsaSignField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::Data,
        Self::Signature,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "rsa-sign-public-key",
            Self::PrivateKey => "rsa-sign-private-key",
            Self::Data => "rsa-sign-data",
            Self::Signature => "rsa-sign-signature",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        true
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::PublicKey => "公钥（PEM）",
            Self::PrivateKey => "私钥（PEM）",
            Self::Data => "原文或摘要",
            Self::Signature => "签名",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignDropdown {
    Bits,
    Digest,
    Padding,
    InputMode,
    DataFormat,
    SignatureFormat,
}

pub(in crate::ui) struct RsaSignState {
    bits_index: usize,
    digest: DigestAlgorithm,
    padding: RsaSignPadding,
    input_mode: SignInput,
    data_format: DataFormat,
    signature_format: DataFormat,
    open_dropdown: Option<SignDropdown>,
    public_key: InputState,
    private_key: InputState,
    data: InputState,
    signature: InputState,
    message: String,
    message_is_error: bool,
}

impl RsaSignState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
            bits_index: 0,
            digest: DigestAlgorithm::Sha256,
            padding: RsaSignPadding::Pkcs1,
            input_mode: SignInput::Message,
            data_format: DataFormat::Ascii,
            signature_format: DataFormat::Hex,
            open_dropdown: None,
            public_key: InputState::new(cx),
            private_key: InputState::new(cx),
            data: InputState::new(cx),
            signature: InputState::new(cx),
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: RsaSignField) -> &InputState {
        match field {
            RsaSignField::PublicKey => &self.public_key,
            RsaSignField::PrivateKey => &self.private_key,
            RsaSignField::Data => &self.data,
            RsaSignField::Signature => &self.signature,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: RsaSignField) -> &mut InputState {
        match field {
            RsaSignField::PublicKey => &mut self.public_key,
            RsaSignField::PrivateKey => &mut self.private_key,
            RsaSignField::Data => &mut self.data,
            RsaSignField::Signature => &mut self.signature,
        }
    }

    fn toggle(&mut self, dropdown: SignDropdown) {
        self.open_dropdown = if self.open_dropdown == Some(dropdown) {
            None
        } else {
            Some(dropdown)
        };
    }

    fn select(&mut self, dropdown: SignDropdown, index: usize) {
        match dropdown {
            SignDropdown::Bits => self.bits_index = index,
            SignDropdown::Digest => self.digest = digest_at(index),
            SignDropdown::Padding => self.padding = sign_padding_at(index),
            SignDropdown::InputMode => self.input_mode = SignInput::from_index(index),
            SignDropdown::DataFormat => self.select_format(true, index),
            SignDropdown::SignatureFormat => self.select_format(false, index),
        }
        self.open_dropdown = None;
    }

    fn select_format(&mut self, is_data: bool, index: usize) {
        let (new_format, label) = if is_data {
            (DataFormat::ALL[index], FORMAT_LABELS[index])
        } else {
            (BINARY_FORMATS[index], BINARY_FORMAT_LABELS[index])
        };
        let old_format = if is_data {
            self.data_format
        } else {
            self.signature_format
        };
        if new_format == old_format {
            return;
        }
        let kind = if is_data { "数据" } else { "签名" };
        let target = if is_data {
            &mut self.data
        } else {
            &mut self.signature
        };
        match format::convert_text(target, old_format, new_format, kind) {
            Ok(()) => {
                if is_data {
                    self.data_format = new_format;
                } else {
                    self.signature_format = new_format;
                }
                self.message = format!("{kind}已转换为 {label} 格式");
                self.message_is_error = false;
            }
            Err(error) => {
                self.message = error;
                self.message_is_error = true;
            }
        }
    }

    fn try_sign(&self) -> Result<String, String> {
        let private = self.private_key.content.trim();
        if private.is_empty() {
            return Err("请输入私钥".into());
        }
        let data = format::decode_input(self.data_format, &self.data.content)?;
        let signature = match self.input_mode {
            SignInput::Message => RsaTool::sign(private, self.digest, self.padding, &data)?,
            SignInput::Digest => RsaTool::sign_digest(private, self.digest, self.padding, &data)?,
        };
        format::encode_output(self.signature_format, &signature)
    }

    fn try_verify(&self) -> Result<bool, String> {
        let public = self.public_key.content.trim();
        if public.is_empty() {
            return Err("请输入公钥".into());
        }
        let data = format::decode_input(self.data_format, &self.data.content)?;
        let signature = format::decode_input(self.signature_format, &self.signature.content)?;
        match self.input_mode {
            SignInput::Message => {
                RsaTool::verify(public, self.digest, self.padding, &data, &signature)
            }
            SignInput::Digest => {
                RsaTool::verify_digest(public, self.digest, self.padding, &data, &signature)
            }
        }
    }
}

impl RootView {
    fn generate_rsa_sign_keys(&mut self, cx: &mut Context<Self>) {
        let bits = BITS[self.rsa_sign.bits_index];
        match RsaTool::generate_key_pair(bits) {
            Ok(pair) => {
                set_content(&mut self.rsa_sign.public_key, pair.public_key);
                set_content(&mut self.rsa_sign.private_key, pair.private_key);
                self.rsa_sign.message = format!("已生成 {bits} 位 RSA 密钥对");
                self.rsa_sign.message_is_error = false;
            }
            Err(error) => {
                self.rsa_sign.message = error;
                self.rsa_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn sign_rsa(&mut self, cx: &mut Context<Self>) {
        match self.rsa_sign.try_sign() {
            Ok(signature) => {
                set_content(&mut self.rsa_sign.signature, signature);
                self.rsa_sign.message = "签名成功".into();
                self.rsa_sign.message_is_error = false;
            }
            Err(error) => {
                self.rsa_sign.message = error;
                self.rsa_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn verify_rsa(&mut self, cx: &mut Context<Self>) {
        match self.rsa_sign.try_verify() {
            Ok(true) => {
                self.rsa_sign.message = "验签通过".into();
                self.rsa_sign.message_is_error = false;
            }
            Ok(false) => {
                self.rsa_sign.message = "验签失败".into();
                self.rsa_sign.message_is_error = true;
            }
            Err(error) => {
                self.rsa_sign.message = error;
                self.rsa_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_rsa_sign(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = data_col_width(window);
        let state = &self.rsa_sign;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_rsa_sign_params(palette, cx))
            .child(self.render_key_pair_row(
                InputTarget::RsaSign(RsaSignField::PublicKey),
                InputTarget::RsaSign(RsaSignField::PrivateKey),
                window,
                palette,
                cx,
            ))
            .child(self.render_rsa_sign_formats(col_width, palette, cx))
            .child(self.render_rsa_sign_data(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_rsa_sign_params(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.rsa_sign;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-sign-bits",
                "密钥位数",
                &BITS_LABELS,
                state.bits_index,
                state.open_dropdown == Some(SignDropdown::Bits),
                px(180.),
                |view| view.rsa_sign.toggle(SignDropdown::Bits),
                |view, index| view.rsa_sign.select(SignDropdown::Bits, index),
            )))
            .child(div().w(px(200.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-sign-digest",
                "摘要算法",
                &DIGEST_LABELS,
                digest_index(state.digest),
                state.open_dropdown == Some(SignDropdown::Digest),
                px(200.),
                |view| view.rsa_sign.toggle(SignDropdown::Digest),
                |view, index| view.rsa_sign.select(SignDropdown::Digest, index),
            )))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-sign-padding",
                "签名填充",
                &SIGN_PADDING_LABELS,
                sign_padding_index(state.padding),
                state.open_dropdown == Some(SignDropdown::Padding),
                px(180.),
                |view| view.rsa_sign.toggle(SignDropdown::Padding),
                |view, index| view.rsa_sign.select(SignDropdown::Padding, index),
            )))
            .child(div().w(px(200.)).flex_none().child(render_select(
                palette,
                cx,
                "rsa-sign-input-mode",
                "输入模式",
                &SIGN_INPUT_LABELS,
                state.input_mode.index(),
                state.open_dropdown == Some(SignDropdown::InputMode),
                px(200.),
                |view| view.rsa_sign.toggle(SignDropdown::InputMode),
                |view, index| view.rsa_sign.select(SignDropdown::InputMode, index),
            )))
            .child(self.render_primary_button(
                "rsa-sign-generate",
                "生成密钥对",
                palette,
                cx,
                |view, cx| view.generate_rsa_sign_keys(cx),
            ))
    }

    fn render_rsa_sign_formats(
        &self,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.rsa_sign;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "rsa-sign-data-format",
                    "数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.data_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(SignDropdown::DataFormat),
                    col_width,
                    |view| view.rsa_sign.toggle(SignDropdown::DataFormat),
                    |view, index| view.rsa_sign.select(SignDropdown::DataFormat, index),
                )),
            )
            .child(div().w(px(140.)).flex_none())
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "rsa-sign-signature-format",
                    "签名格式",
                    &BINARY_FORMAT_LABELS,
                    BINARY_FORMATS
                        .iter()
                        .position(|f| *f == state.signature_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(SignDropdown::SignatureFormat),
                    col_width,
                    |view| view.rsa_sign.toggle(SignDropdown::SignatureFormat),
                    |view, index| view.rsa_sign.select(SignDropdown::SignatureFormat, index),
                )),
            )
    }

    fn render_rsa_sign_data(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.rsa_sign;
        let data_error = format::validate_input(state.data_format, &state.data.content);
        let signature_error =
            format::validate_input(state.signature_format, &state.signature.content);
        let data_label = match state.input_mode {
            SignInput::Message => "原文",
            SignInput::Digest => "摘要（Hex/Base64）",
        };
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::RsaSign(RsaSignField::Data),
                    data_label,
                    data_error,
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
                        "rsa-sign-sign",
                        "签名",
                        palette,
                        cx,
                        |view, cx| view.sign_rsa(cx),
                    ))
                    .child(self.render_primary_button(
                        "rsa-sign-verify",
                        "验签",
                        palette,
                        cx,
                        |view, cx| view.verify_rsa(cx),
                    )),
            )
            .child(
                self.render_asym_field(
                    InputTarget::RsaSign(RsaSignField::Signature),
                    "签名",
                    signature_error,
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
