//! ECC 签名验签页面。

use gpui::{Context, Div, Pixels, Window, div, prelude::*, px};

use super::super::widgets::{
    CURVE_LABELS, DIGEST_LABELS, SIG_STRUCTURE_LABELS, SIGN_INPUT_LABELS, SigStructure, SignInput,
    curve_at, curve_index, data_col_width, digest_at, digest_index, render_select,
    render_status_bar, set_content,
};
use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::ecc::{EcCurve, EccTool};
use crate::ui::format::{self, BINARY_FORMAT_LABELS, BINARY_FORMATS, DataFormat, FORMAT_LABELS};
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum EccSignField {
    PublicKey,
    PrivateKey,
    Data,
    Signature,
}

impl EccSignField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::Data,
        Self::Signature,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "ecc-sign-public-key",
            Self::PrivateKey => "ecc-sign-private-key",
            Self::Data => "ecc-sign-data",
            Self::Signature => "ecc-sign-signature",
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
    Curve,
    Digest,
    InputMode,
    Structure,
    DataFormat,
    SignatureFormat,
}

pub(in crate::ui) struct EccSignState {
    curve: EcCurve,
    digest: DigestAlgorithm,
    input_mode: SignInput,
    structure: SigStructure,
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

impl EccSignState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha256,
            input_mode: SignInput::Message,
            structure: SigStructure::Der,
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

    pub(in crate::ui) fn field(&self, field: EccSignField) -> &InputState {
        match field {
            EccSignField::PublicKey => &self.public_key,
            EccSignField::PrivateKey => &self.private_key,
            EccSignField::Data => &self.data,
            EccSignField::Signature => &self.signature,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: EccSignField) -> &mut InputState {
        match field {
            EccSignField::PublicKey => &mut self.public_key,
            EccSignField::PrivateKey => &mut self.private_key,
            EccSignField::Data => &mut self.data,
            EccSignField::Signature => &mut self.signature,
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
            SignDropdown::Curve => self.curve = curve_at(index),
            SignDropdown::Digest => self.digest = digest_at(index),
            SignDropdown::InputMode => self.input_mode = SignInput::from_index(index),
            SignDropdown::Structure => self.structure = SigStructure::from_index(index),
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
        let der = match self.input_mode {
            SignInput::Message => EccTool::sign(private, self.digest, &data)?,
            SignInput::Digest => EccTool::sign_digest(private, &data)?,
        };
        let signature = match self.structure {
            SigStructure::Der => der,
            SigStructure::Raw => EccTool::der_to_raw(self.curve, &der)?,
        };
        format::encode_output(self.signature_format, &signature)
    }

    fn try_verify(&self) -> Result<bool, String> {
        let public = self.public_key.content.trim();
        if public.is_empty() {
            return Err("请输入公钥".into());
        }
        let data = format::decode_input(self.data_format, &self.data.content)?;
        let encoded = format::decode_input(self.signature_format, &self.signature.content)?;
        let signature = match self.structure {
            SigStructure::Der => encoded,
            SigStructure::Raw => EccTool::raw_to_der(self.curve, &encoded)?,
        };
        match self.input_mode {
            SignInput::Message => EccTool::verify(public, self.digest, &data, &signature),
            SignInput::Digest => EccTool::verify_digest(public, &data, &signature),
        }
    }
}

impl RootView {
    fn generate_ecc_sign_keys(&mut self, cx: &mut Context<Self>) {
        let curve = self.ecc_sign.curve;
        match EccTool::generate_key_pair(curve) {
            Ok(pair) => {
                set_content(&mut self.ecc_sign.public_key, pair.public_key);
                set_content(&mut self.ecc_sign.private_key, pair.private_key);
                self.ecc_sign.message = "已生成 ECC 密钥对".into();
                self.ecc_sign.message_is_error = false;
            }
            Err(error) => {
                self.ecc_sign.message = error;
                self.ecc_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn sign_ecc(&mut self, cx: &mut Context<Self>) {
        match self.ecc_sign.try_sign() {
            Ok(signature) => {
                set_content(&mut self.ecc_sign.signature, signature);
                self.ecc_sign.message = "签名成功".into();
                self.ecc_sign.message_is_error = false;
            }
            Err(error) => {
                self.ecc_sign.message = error;
                self.ecc_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn verify_ecc(&mut self, cx: &mut Context<Self>) {
        match self.ecc_sign.try_verify() {
            Ok(true) => {
                self.ecc_sign.message = "验签通过".into();
                self.ecc_sign.message_is_error = false;
            }
            Ok(false) => {
                self.ecc_sign.message = "验签失败".into();
                self.ecc_sign.message_is_error = true;
            }
            Err(error) => {
                self.ecc_sign.message = error;
                self.ecc_sign.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_ecc_sign(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = data_col_width(window);
        let state = &self.ecc_sign;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_ecc_sign_params(palette, cx))
            .child(self.render_key_pair_row(
                InputTarget::EccSign(EccSignField::PublicKey),
                InputTarget::EccSign(EccSignField::PrivateKey),
                window,
                palette,
                cx,
            ))
            .child(self.render_ecc_sign_formats(col_width, palette, cx))
            .child(self.render_ecc_sign_data(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_ecc_sign_params(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.ecc_sign;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(200.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-sign-curve",
                "曲线",
                &CURVE_LABELS,
                curve_index(state.curve),
                state.open_dropdown == Some(SignDropdown::Curve),
                px(200.),
                |view| view.ecc_sign.toggle(SignDropdown::Curve),
                |view, index| view.ecc_sign.select(SignDropdown::Curve, index),
            )))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-sign-digest",
                "摘要算法",
                &DIGEST_LABELS,
                digest_index(state.digest),
                state.open_dropdown == Some(SignDropdown::Digest),
                px(180.),
                |view| view.ecc_sign.toggle(SignDropdown::Digest),
                |view, index| view.ecc_sign.select(SignDropdown::Digest, index),
            )))
            .child(div().w(px(200.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-sign-input-mode",
                "输入模式",
                &SIGN_INPUT_LABELS,
                state.input_mode.index(),
                state.open_dropdown == Some(SignDropdown::InputMode),
                px(200.),
                |view| view.ecc_sign.toggle(SignDropdown::InputMode),
                |view, index| view.ecc_sign.select(SignDropdown::InputMode, index),
            )))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "ecc-sign-structure",
                "签名结构",
                &SIG_STRUCTURE_LABELS,
                state.structure.index(),
                state.open_dropdown == Some(SignDropdown::Structure),
                px(180.),
                |view| view.ecc_sign.toggle(SignDropdown::Structure),
                |view, index| view.ecc_sign.select(SignDropdown::Structure, index),
            )))
            .child(self.render_primary_button(
                "ecc-sign-generate",
                "生成密钥对",
                palette,
                cx,
                |view, cx| view.generate_ecc_sign_keys(cx),
            ))
    }

    fn render_ecc_sign_formats(
        &self,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.ecc_sign;
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "ecc-sign-data-format",
                    "数据格式",
                    &FORMAT_LABELS,
                    DataFormat::ALL
                        .iter()
                        .position(|f| *f == state.data_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(SignDropdown::DataFormat),
                    col_width,
                    |view| view.ecc_sign.toggle(SignDropdown::DataFormat),
                    |view, index| view.ecc_sign.select(SignDropdown::DataFormat, index),
                )),
            )
            .child(div().w(px(140.)).flex_none())
            .child(
                div().flex_1().min_w(px(200.)).child(render_select(
                    palette,
                    cx,
                    "ecc-sign-signature-format",
                    "签名格式",
                    &BINARY_FORMAT_LABELS,
                    BINARY_FORMATS
                        .iter()
                        .position(|f| *f == state.signature_format)
                        .unwrap_or(0),
                    state.open_dropdown == Some(SignDropdown::SignatureFormat),
                    col_width,
                    |view| view.ecc_sign.toggle(SignDropdown::SignatureFormat),
                    |view, index| view.ecc_sign.select(SignDropdown::SignatureFormat, index),
                )),
            )
    }

    fn render_ecc_sign_data(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.ecc_sign;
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
                    InputTarget::EccSign(EccSignField::Data),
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
                        "ecc-sign-sign",
                        "签名",
                        palette,
                        cx,
                        |view, cx| view.sign_ecc(cx),
                    ))
                    .child(self.render_primary_button(
                        "ecc-sign-verify",
                        "验签",
                        palette,
                        cx,
                        |view, cx| view.verify_ecc(cx),
                    )),
            )
            .child(
                self.render_asym_field(
                    InputTarget::EccSign(EccSignField::Signature),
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
