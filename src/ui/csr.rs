//! CSR 生产页面（PKCS#10 证书签名请求）。

use gpui::{Context, Div, Window, div, prelude::*, px};

use super::Palette;
use super::RootView;
use super::asymmetric::{render_select, render_status_bar, section_label, set_content};
use super::input::InputState;
use super::input_target::InputTarget;
use crate::crypto::csr::{CsrAlgorithm, CsrOptions, CsrOutput, CsrSubject, CsrTool};
use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::ecc::EcCurve;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CsrDropdown {
    CertType,
    Algorithm,
    Digest,
    Param,
}

const CERT_TYPE_LABELS: [&str; 2] = ["SSL证书", "代码签名证书"];
const ALGORITHM_LABELS: [&str; 3] = ["RSA", "ECDSA", "SM2"];
const CSR_ALGORITHMS: [CsrAlgorithm; 3] =
    [CsrAlgorithm::Rsa, CsrAlgorithm::Ecdsa, CsrAlgorithm::Sm2];
const CSR_DIGEST_LABELS: [&str; 4] = ["SHA-256", "SHA-384", "SHA-512", "SHA-1"];
const CSR_DIGESTS: [DigestAlgorithm; 4] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sha1,
];
const SM2_DIGEST_LABELS: [&str; 1] = ["SM3"];
const RSA_BITS: [u32; 3] = [2048, 3072, 4096];
const RSA_BITS_LABELS: [&str; 3] = ["2048", "3072", "4096"];
const CSR_CURVES: [EcCurve; 3] = [EcCurve::P256, EcCurve::P384, EcCurve::P521];
const CSR_CURVE_LABELS: [&str; 3] = ["P-256", "P-384", "P-521"];
const SM2_CURVE_LABELS: [&str; 1] = ["SM2"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum CsrField {
    CommonName,
    Organization,
    OrganizationalUnit,
    State,
    Locality,
    Country,
    Email,
    San,
    Password,
    Csr,
    PrivateKey,
}

impl CsrField {
    pub(in crate::ui) const ALL: [Self; 11] = [
        Self::CommonName,
        Self::Organization,
        Self::OrganizationalUnit,
        Self::State,
        Self::Locality,
        Self::Country,
        Self::Email,
        Self::San,
        Self::Password,
        Self::Csr,
        Self::PrivateKey,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::CommonName => "csr-common-name",
            Self::Organization => "csr-organization",
            Self::OrganizationalUnit => "csr-organizational-unit",
            Self::State => "csr-state",
            Self::Locality => "csr-locality",
            Self::Country => "csr-country",
            Self::Email => "csr-email",
            Self::San => "csr-san",
            Self::Password => "csr-password",
            Self::Csr => "csr-output",
            Self::PrivateKey => "csr-private-key",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        matches!(self, Self::Csr | Self::PrivateKey)
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::CommonName => "例如：example.com",
            Self::Organization => "例如：xxxx公司",
            Self::OrganizationalUnit => "例如：IT Dept",
            Self::State => "例如：Shanghai",
            Self::Locality => "例如：Shanghai",
            Self::Country => "ISO 2 位国家码",
            Self::Email => "例如：admin@example.com",
            Self::San => "多个用逗号隔开，如 example.com,www.example.com,1.2.3.4",
            Self::Password => "留空表示不加密私钥",
            Self::Csr => "CSR（PEM）",
            Self::PrivateKey => "私钥（PEM）",
        }
    }
}

pub(in crate::ui) struct CsrState {
    cert_type: usize,
    algorithm_index: usize,
    digest_index: usize,
    bits_index: usize,
    curve_index: usize,
    open_dropdown: Option<CsrDropdown>,
    common_name: InputState,
    organization: InputState,
    organizational_unit: InputState,
    state: InputState,
    locality: InputState,
    country: InputState,
    email: InputState,
    san: InputState,
    password: InputState,
    csr: InputState,
    private_key: InputState,
    message: String,
    message_is_error: bool,
}

impl CsrState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        let mut country = InputState::new(cx);
        country.content = "CN".into();
        country.cursor = country.content.len();
        let mut csr = InputState::new(cx);
        csr.read_only = true;
        let mut private_key = InputState::new(cx);
        private_key.read_only = true;
        Self {
            cert_type: 0,
            algorithm_index: 0,
            digest_index: 0,
            bits_index: 0,
            curve_index: 0,
            open_dropdown: None,
            common_name: InputState::new(cx),
            organization: InputState::new(cx),
            organizational_unit: InputState::new(cx),
            state: InputState::new(cx),
            locality: InputState::new(cx),
            country,
            email: InputState::new(cx),
            san: InputState::new(cx),
            password: InputState::new(cx),
            csr,
            private_key,
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: CsrField) -> &InputState {
        match field {
            CsrField::CommonName => &self.common_name,
            CsrField::Organization => &self.organization,
            CsrField::OrganizationalUnit => &self.organizational_unit,
            CsrField::State => &self.state,
            CsrField::Locality => &self.locality,
            CsrField::Country => &self.country,
            CsrField::Email => &self.email,
            CsrField::San => &self.san,
            CsrField::Password => &self.password,
            CsrField::Csr => &self.csr,
            CsrField::PrivateKey => &self.private_key,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: CsrField) -> &mut InputState {
        match field {
            CsrField::CommonName => &mut self.common_name,
            CsrField::Organization => &mut self.organization,
            CsrField::OrganizationalUnit => &mut self.organizational_unit,
            CsrField::State => &mut self.state,
            CsrField::Locality => &mut self.locality,
            CsrField::Country => &mut self.country,
            CsrField::Email => &mut self.email,
            CsrField::San => &mut self.san,
            CsrField::Password => &mut self.password,
            CsrField::Csr => &mut self.csr,
            CsrField::PrivateKey => &mut self.private_key,
        }
    }

    fn algorithm(&self) -> CsrAlgorithm {
        CSR_ALGORITHMS[self.algorithm_index]
    }

    fn toggle(&mut self, dropdown: CsrDropdown) {
        self.open_dropdown = if self.open_dropdown == Some(dropdown) {
            None
        } else {
            Some(dropdown)
        };
    }

    fn select(&mut self, dropdown: CsrDropdown, index: usize) {
        match dropdown {
            CsrDropdown::CertType => self.cert_type = index,
            CsrDropdown::Algorithm => self.algorithm_index = index,
            CsrDropdown::Digest => {
                if self.algorithm() != CsrAlgorithm::Sm2 {
                    self.digest_index = index;
                }
            }
            CsrDropdown::Param => match self.algorithm() {
                CsrAlgorithm::Rsa => self.bits_index = index,
                CsrAlgorithm::Ecdsa => self.curve_index = index,
                CsrAlgorithm::Sm2 => {}
            },
        }
        self.open_dropdown = None;
    }

    fn digest_labels(&self) -> &'static [&'static str] {
        if self.algorithm() == CsrAlgorithm::Sm2 {
            &SM2_DIGEST_LABELS
        } else {
            &CSR_DIGEST_LABELS
        }
    }

    fn digest_selected_index(&self) -> usize {
        if self.algorithm() == CsrAlgorithm::Sm2 {
            0
        } else {
            self.digest_index
        }
    }

    fn param_label(&self) -> &'static str {
        if self.algorithm() == CsrAlgorithm::Rsa {
            "密钥强度"
        } else {
            "密钥曲线"
        }
    }

    fn param_labels(&self) -> &'static [&'static str] {
        match self.algorithm() {
            CsrAlgorithm::Rsa => &RSA_BITS_LABELS,
            CsrAlgorithm::Ecdsa => &CSR_CURVE_LABELS,
            CsrAlgorithm::Sm2 => &SM2_CURVE_LABELS,
        }
    }

    fn param_selected_index(&self) -> usize {
        match self.algorithm() {
            CsrAlgorithm::Rsa => self.bits_index,
            CsrAlgorithm::Ecdsa => self.curve_index,
            CsrAlgorithm::Sm2 => 0,
        }
    }

    fn options(&self) -> CsrOptions {
        let digest = if self.algorithm() == CsrAlgorithm::Sm2 {
            DigestAlgorithm::Sm3
        } else {
            CSR_DIGESTS[self.digest_index]
        };
        CsrOptions {
            algorithm: self.algorithm(),
            rsa_bits: RSA_BITS[self.bits_index],
            curve: CSR_CURVES[self.curve_index],
            digest,
            subject: CsrSubject {
                common_name: self.common_name.content.clone(),
                organization: self.organization.content.trim().to_string(),
                organizational_unit: self.organizational_unit.content.trim().to_string(),
                state: self.state.content.trim().to_string(),
                locality: self.locality.content.trim().to_string(),
                country: self.country.content.trim().to_string(),
                email: self.email.content.trim().to_string(),
            },
            san: self.san.content.clone(),
            password: self.password.content.clone(),
        }
    }

    fn generate(&self) -> Result<CsrOutput, String> {
        CsrTool::generate(&self.options())
    }
}

impl RootView {
    fn generate_csr(&mut self, cx: &mut Context<Self>) {
        match self.csr.generate() {
            Ok(output) => {
                set_content(&mut self.csr.csr, output.csr_pem);
                set_content(&mut self.csr.private_key, output.private_key_pem);
                self.csr.message = "CSR 生成成功".into();
                self.csr.message_is_error = false;
            }
            Err(error) => {
                self.csr.message = error;
                self.csr.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn render_csr_field(
        &self,
        field: CsrField,
        label: &'static str,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(section_label(label, palette))
            .child(self.render_input(
                InputTarget::Csr(field),
                false,
                false,
                window,
                palette,
                cx,
            ))
    }

    pub(in crate::ui) fn render_csr(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let state = &self.csr;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_csr_identity_row(window, palette, cx))
            .child(self.render_csr_subject_row(window, palette, cx))
            .child(self.render_csr_params_row(palette, cx))
            .child(self.render_csr_extra_row(window, palette, cx))
            .child(self.render_csr_output_row(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_csr_identity_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = &self.csr;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "csr-cert-type",
                "证书类型",
                &CERT_TYPE_LABELS,
                state.cert_type,
                state.open_dropdown == Some(CsrDropdown::CertType),
                px(180.),
                |view| view.csr.toggle(CsrDropdown::CertType),
                |view, index| view.csr.select(CsrDropdown::CertType, index),
            )))
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_csr_field(
                        CsrField::CommonName,
                        "通用名称 CN *",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_csr_field(
                        CsrField::Organization,
                        "企业/单位名称 O",
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_csr_subject_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .gap(px(16.))
            .child(
                div()
                    .flex_1()
                    .min_w(px(140.))
                    .child(self.render_csr_field(
                        CsrField::State,
                        "省份 S",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(140.))
                    .child(self.render_csr_field(
                        CsrField::Locality,
                        "城市 L",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .w(px(130.))
                    .flex_none()
                    .child(self.render_csr_field(
                        CsrField::Country,
                        "国家 C",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(140.))
                    .child(self.render_csr_field(
                        CsrField::OrganizationalUnit,
                        "部门 OU",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(180.))
                    .child(self.render_csr_field(
                        CsrField::Email,
                        "邮箱 E",
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_csr_params_row(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.csr;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(160.)).flex_none().child(render_select(
                palette,
                cx,
                "csr-algorithm",
                "密钥算法",
                &ALGORITHM_LABELS,
                state.algorithm_index,
                state.open_dropdown == Some(CsrDropdown::Algorithm),
                px(160.),
                |view| view.csr.toggle(CsrDropdown::Algorithm),
                |view, index| view.csr.select(CsrDropdown::Algorithm, index),
            )))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "csr-digest",
                "签名哈希算法",
                state.digest_labels(),
                state.digest_selected_index(),
                state.open_dropdown == Some(CsrDropdown::Digest),
                px(180.),
                |view| view.csr.toggle(CsrDropdown::Digest),
                |view, index| view.csr.select(CsrDropdown::Digest, index),
            )))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                "csr-param",
                state.param_label(),
                state.param_labels(),
                state.param_selected_index(),
                state.open_dropdown == Some(CsrDropdown::Param),
                px(180.),
                |view| view.csr.toggle(CsrDropdown::Param),
                |view, index| view.csr.select(CsrDropdown::Param, index),
            )))
            .child(self.render_primary_button(
                "csr-generate",
                "生成 CSR",
                palette,
                cx,
                |view, cx| view.generate_csr(cx),
            ))
    }

    fn render_csr_extra_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_csr_field(
                        CsrField::San,
                        "备用名称 SAN",
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .w(px(260.))
                    .flex_none()
                    .child(self.render_csr_field(
                        CsrField::Password,
                        "私钥密码",
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_csr_output_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(
                self.render_csr_field(CsrField::Csr, "CSR（PEM）", window, palette, cx)
                    .flex_1()
                    .min_w(px(200.))
                    .min_h(px(0.)),
            )
            .child(
                self.render_csr_field(CsrField::PrivateKey, "私钥（PEM）", window, palette, cx)
                    .flex_1()
                    .min_w(px(200.))
                    .min_h(px(0.)),
            )
    }
}
