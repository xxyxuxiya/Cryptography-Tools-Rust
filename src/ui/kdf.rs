//! 密钥派生工作界面（PBKDF2 / HKDF / Scrypt）。

use gpui::{
    AnchoredPositionMode, Context, Div, ParentElement, Window, anchored, deferred, div, point,
    prelude::*, px, rgb,
};

use super::Palette;
use super::RootView;
use super::input::InputState;
use super::input_target::InputTarget;
use super::input_view::{CONTROL_HEIGHT, ERROR_COLOR};
use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::hex_encode;
use crate::crypto::kdf::Kdf;

#[derive(Clone, Copy, PartialEq, Eq)]
enum KdfAlgorithm {
    Pbkdf2,
    Hkdf,
    Scrypt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KdfDropdown {
    Algorithm,
    Digest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KdfField {
    Password,
    Salt,
    Info,
    Iterations,
    N,
    R,
    P,
    Maxmem,
    DkLen,
    Result,
}

impl KdfField {
    pub(super) const ALL: [Self; 10] = [
        Self::Password,
        Self::Salt,
        Self::Info,
        Self::Iterations,
        Self::N,
        Self::R,
        Self::P,
        Self::Maxmem,
        Self::DkLen,
        Self::Result,
    ];

    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Password => "kdf-password",
            Self::Salt => "kdf-salt",
            Self::Info => "kdf-info",
            Self::Iterations => "kdf-iterations",
            Self::N => "kdf-n",
            Self::R => "kdf-r",
            Self::P => "kdf-p",
            Self::Maxmem => "kdf-maxmem",
            Self::DkLen => "kdf-dk-len",
            Self::Result => "kdf-result",
        }
    }

    pub(super) fn placeholder(self) -> &'static str {
        match self {
            Self::Password => "密码 / IKM",
            Self::Salt => "盐（Salt）",
            Self::Info => "Info（可留空）",
            Self::Iterations => "迭代次数",
            Self::N => "N",
            Self::R => "r",
            Self::P => "p",
            Self::Maxmem => "maxmem",
            Self::DkLen => "派生长度（字节）",
            Self::Result => "计算结果",
        }
    }
}

const KDF_ALGORITHMS: [KdfAlgorithm; 3] = [
    KdfAlgorithm::Pbkdf2,
    KdfAlgorithm::Hkdf,
    KdfAlgorithm::Scrypt,
];
const KDF_ALGORITHM_LABELS: [&str; 3] = ["PBKDF2", "HKDF", "Scrypt"];
const DIGEST_ALGORITHMS: [DigestAlgorithm; 6] = [
    DigestAlgorithm::Md5,
    DigestAlgorithm::Sha1,
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sm3,
];
const DIGEST_LABELS: [&str; 6] = ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SM3"];

pub(super) struct KdfState {
    algorithm: KdfAlgorithm,
    digest: DigestAlgorithm,
    password: InputState,
    salt: InputState,
    info: InputState,
    iterations: InputState,
    n: InputState,
    r: InputState,
    p: InputState,
    maxmem: InputState,
    dk_len: InputState,
    result: InputState,
    open_dropdown: Option<KdfDropdown>,
}

impl KdfState {
    pub(super) fn new(cx: &mut Context<RootView>) -> Self {
        let mut result = InputState::new(cx);
        result.read_only = true;
        let mut iterations = InputState::new(cx);
        iterations.content = "100000".into();
        iterations.cursor = iterations.content.len();
        let mut n = InputState::new(cx);
        n.content = "16384".into();
        n.cursor = n.content.len();
        let mut r = InputState::new(cx);
        r.content = "8".into();
        r.cursor = r.content.len();
        let mut p = InputState::new(cx);
        p.content = "1".into();
        p.cursor = p.content.len();
        let mut maxmem = InputState::new(cx);
        maxmem.content = "0".into();
        maxmem.cursor = maxmem.content.len();
        let mut dk_len = InputState::new(cx);
        dk_len.content = "32".into();
        dk_len.cursor = dk_len.content.len();
        Self {
            algorithm: KdfAlgorithm::Pbkdf2,
            digest: DigestAlgorithm::Sha256,
            password: InputState::new(cx),
            salt: InputState::new(cx),
            info: InputState::new(cx),
            iterations,
            n,
            r,
            p,
            maxmem,
            dk_len,
            result,
            open_dropdown: None,
        }
    }

    pub(super) fn field(&self, field: KdfField) -> &InputState {
        match field {
            KdfField::Password => &self.password,
            KdfField::Salt => &self.salt,
            KdfField::Info => &self.info,
            KdfField::Iterations => &self.iterations,
            KdfField::N => &self.n,
            KdfField::R => &self.r,
            KdfField::P => &self.p,
            KdfField::Maxmem => &self.maxmem,
            KdfField::DkLen => &self.dk_len,
            KdfField::Result => &self.result,
        }
    }

    pub(super) fn field_mut(&mut self, field: KdfField) -> &mut InputState {
        match field {
            KdfField::Password => &mut self.password,
            KdfField::Salt => &mut self.salt,
            KdfField::Info => &mut self.info,
            KdfField::Iterations => &mut self.iterations,
            KdfField::N => &mut self.n,
            KdfField::R => &mut self.r,
            KdfField::P => &mut self.p,
            KdfField::Maxmem => &mut self.maxmem,
            KdfField::DkLen => &mut self.dk_len,
            KdfField::Result => &mut self.result,
        }
    }

    fn options(&self, dropdown: KdfDropdown) -> &'static [&'static str] {
        match dropdown {
            KdfDropdown::Algorithm => &KDF_ALGORITHM_LABELS,
            KdfDropdown::Digest => &DIGEST_LABELS,
        }
    }

    fn current_index(&self, dropdown: KdfDropdown) -> usize {
        match dropdown {
            KdfDropdown::Algorithm => KDF_ALGORITHMS
                .iter()
                .position(|candidate| *candidate == self.algorithm)
                .unwrap(),
            KdfDropdown::Digest => DIGEST_ALGORITHMS
                .iter()
                .position(|candidate| *candidate == self.digest)
                .unwrap(),
        }
    }

    fn select(&mut self, dropdown: KdfDropdown, index: usize) {
        match dropdown {
            KdfDropdown::Algorithm => self.algorithm = KDF_ALGORITHMS[index],
            KdfDropdown::Digest => self.digest = DIGEST_ALGORITHMS[index],
        }
        self.open_dropdown = None;
    }

    fn digest_disabled(&self, dropdown: KdfDropdown) -> bool {
        dropdown == KdfDropdown::Digest && self.algorithm == KdfAlgorithm::Scrypt
    }

    fn derive(&self) -> Result<String, String> {
        let password = self.password.content.as_bytes();
        let salt = self.salt.content.as_bytes();
        match self.algorithm {
            KdfAlgorithm::Pbkdf2 => {
                if password.is_empty() || salt.is_empty() {
                    return Ok(String::new());
                }
                let iterations = parse_iterations(&self.iterations.content)
                    .ok_or_else(|| "迭代次数需为 1~2147483647 的整数".to_string())?;
                let dk_len = parse_dk_len(&self.dk_len.content)
                    .ok_or_else(|| "派生长度需为正整数".to_string())?;
                let key = Kdf::pbkdf2(self.digest, password, salt, iterations, dk_len)?;
                Ok(hex_encode(&key))
            }
            KdfAlgorithm::Hkdf => {
                if password.is_empty() {
                    return Ok(String::new());
                }
                let dk_len = parse_dk_len(&self.dk_len.content)
                    .ok_or_else(|| "派生长度需为正整数".to_string())?;
                let salt = if self.salt.content.is_empty() {
                    None
                } else {
                    Some(self.salt.content.as_bytes())
                };
                let info = if self.info.content.is_empty() {
                    None
                } else {
                    Some(self.info.content.as_bytes())
                };
                let key = Kdf::hkdf(self.digest, password, salt, info, dk_len)?;
                Ok(hex_encode(&key))
            }
            KdfAlgorithm::Scrypt => {
                if password.is_empty() || salt.is_empty() {
                    return Ok(String::new());
                }
                let n = parse_positive_u64(&self.n.content)
                    .ok_or_else(|| "N 需为正整数".to_string())?;
                let r = parse_positive_u64(&self.r.content)
                    .ok_or_else(|| "r 需为正整数".to_string())?;
                let p = parse_positive_u64(&self.p.content)
                    .ok_or_else(|| "p 需为正整数".to_string())?;
                let maxmem = parse_nonneg_u64(&self.maxmem.content)
                    .ok_or_else(|| "maxmem 需为非负整数".to_string())?;
                let dk_len = parse_dk_len(&self.dk_len.content)
                    .ok_or_else(|| "派生长度需为正整数".to_string())?;
                let key = Kdf::scrypt(password, salt, n, r, p, maxmem, dk_len)?;
                Ok(hex_encode(&key))
            }
        }
    }
}

fn parse_iterations(text: &str) -> Option<u32> {
    text.trim()
        .parse::<u32>()
        .ok()
        .filter(|value| *value > 0 && *value <= i32::MAX as u32)
}

fn parse_positive_u64(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok().filter(|value| *value > 0)
}

fn parse_nonneg_u64(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

fn parse_dk_len(text: &str) -> Option<usize> {
    text.trim().parse::<usize>().ok().filter(|value| *value > 0)
}

fn section_label(text: &'static str, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text)
}

impl RootView {
    fn calculate_kdf(&mut self, cx: &mut Context<Self>) {
        let computed = match self.kdf.derive() {
            Ok(value) => value,
            Err(error) => format!("派生失败: {error}"),
        };
        if self.kdf.result.content != computed {
            let result = &mut self.kdf.result;
            result.content = computed;
            result.cursor = result.content.len();
            result.clear_selection();
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_kdf(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_kdf_algorithm_row(window, palette, cx))
            .child(self.render_kdf_secret_row(window, palette, cx))
            .child(self.render_kdf_params_row(window, palette, cx))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_end()
                    .gap(px(16.))
                    .child(div().flex_1().child(self.render_kdf_input_column(
                        KdfField::Result,
                        "计算结果",
                        None,
                        window,
                        palette,
                        cx,
                    )))
                    .child(self.render_primary_button(
                        "kdf-calculate",
                        "计算",
                        palette,
                        cx,
                        |view, cx| view.calculate_kdf(cx),
                    )),
            )
    }

    fn render_kdf_algorithm_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let dk_len_error = parse_dk_len(&self.kdf.dk_len.content)
            .is_none()
            .then_some("需为正整数");
        div()
            .flex()
            .gap(px(16.))
            .child(div().w(px(250.)).flex_none().child(self.render_kdf_select(
                KdfDropdown::Algorithm,
                palette,
                cx,
            )))
            .child(div().w(px(250.)).flex_none().child(self.render_kdf_select(
                KdfDropdown::Digest,
                palette,
                cx,
            )))
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_kdf_input_column(
                        KdfField::DkLen,
                        "派生长度（字节）",
                        dk_len_error,
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_kdf_secret_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let password_label = match self.kdf.algorithm {
            KdfAlgorithm::Hkdf => "输入密钥材料（IKM）",
            _ => "密码",
        };
        let salt_label = if self.kdf.algorithm == KdfAlgorithm::Hkdf {
            "盐（Salt，可留空）"
        } else {
            "盐（Salt）"
        };
        div()
            .flex()
            .gap(px(16.))
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_kdf_input_column(
                        KdfField::Password,
                        password_label,
                        None,
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.))
                    .child(self.render_kdf_input_column(
                        KdfField::Salt,
                        salt_label,
                        None,
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_kdf_params_row(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        match self.kdf.algorithm {
            KdfAlgorithm::Pbkdf2 => {
                let error = parse_iterations(&self.kdf.iterations.content)
                    .is_none()
                    .then_some("需为 1~2147483647 的整数");
                div().flex().child(div().w(px(250.)).flex_none().child(
                    self.render_kdf_input_column(
                        KdfField::Iterations,
                        "迭代次数",
                        error,
                        window,
                        palette,
                        cx,
                    ),
                ))
            }
            KdfAlgorithm::Hkdf => div().flex().child(div().flex_1().min_w(px(200.)).child(
                self.render_kdf_input_column(
                    KdfField::Info,
                    "Info（可留空）",
                    None,
                    window,
                    palette,
                    cx,
                ),
            )),
            KdfAlgorithm::Scrypt => {
                let n_error = parse_positive_u64(&self.kdf.n.content)
                    .is_none()
                    .then_some("需为正整数");
                let r_error = parse_positive_u64(&self.kdf.r.content)
                    .is_none()
                    .then_some("需为正整数");
                let p_error = parse_positive_u64(&self.kdf.p.content)
                    .is_none()
                    .then_some("需为正整数");
                let maxmem_error = parse_nonneg_u64(&self.kdf.maxmem.content)
                    .is_none()
                    .then_some("需为非负整数");
                div()
                    .flex()
                    .gap(px(16.))
                    .child(self.render_kdf_param(KdfField::N, "N", n_error, window, palette, cx))
                    .child(self.render_kdf_param(KdfField::R, "r", r_error, window, palette, cx))
                    .child(self.render_kdf_param(KdfField::P, "p", p_error, window, palette, cx))
                    .child(self.render_kdf_param(
                        KdfField::Maxmem,
                        "maxmem（0=默认）",
                        maxmem_error,
                        window,
                        palette,
                        cx,
                    ))
            }
        }
    }

    fn render_kdf_param(
        &self,
        field: KdfField,
        label: &'static str,
        error: Option<&'static str>,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_1()
            .min_w(px(140.))
            .child(self.render_kdf_input_column(field, label, error, window, palette, cx))
    }

    fn render_kdf_input_column(
        &self,
        field: KdfField,
        label: &'static str,
        error: Option<&'static str>,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let label_row = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(section_label(label, palette))
            .when_some(error, |this, error| {
                this.child(div().text_sm().text_color(rgb(ERROR_COLOR)).child(error))
            });
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(label_row)
            .child(self.render_input(
                InputTarget::Kdf(field),
                false,
                error.is_some(),
                window,
                palette,
                cx,
            ))
    }

    fn render_kdf_select(
        &self,
        dropdown: KdfDropdown,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let disabled = self.kdf.digest_disabled(dropdown);
        let open = self.kdf.open_dropdown == Some(dropdown) && !disabled;
        let current_index = self.kdf.current_index(dropdown);
        let options = self.kdf.options(dropdown);
        let id = if dropdown == KdfDropdown::Algorithm {
            "kdf-algorithm"
        } else {
            "kdf-digest"
        };
        let label = if dropdown == KdfDropdown::Algorithm {
            "派生算法"
        } else {
            "摘要算法"
        };
        let trigger = div()
            .id((id, 0usize))
            .w_full()
            .h(CONTROL_HEIGHT)
            .px_3()
            .flex()
            .items_center()
            .justify_between()
            .rounded_md()
            .border_1()
            .border_color(if open { palette.accent } else { palette.border })
            .bg(palette.input_bg)
            .line_height(px(20.))
            .text_size(px(14.))
            .text_color(palette.fg)
            .when(disabled, |this| this.opacity(0.55))
            .when(!disabled, |this| {
                this.cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.kdf.open_dropdown = if open { None } else { Some(dropdown) };
                        cx.notify();
                    }))
            })
            .child(options[current_index])
            .child(div().text_xs().text_color(palette.muted).child("▾"));

        let popup = div()
            .id((id, 100usize))
            .flex()
            .flex_col()
            .w(px(250.))
            .p(px(4.))
            .bg(palette.popup_bg)
            .rounded_md()
            .border_1()
            .border_color(palette.border)
            .shadow_lg()
            .on_mouse_down_out(cx.listener(move |this, _, _, cx| {
                this.kdf.open_dropdown = None;
                cx.notify();
            }))
            .children(options.iter().enumerate().map(|(index, option)| {
                div()
                    .id((id, index + 1))
                    .w_full()
                    .px_2()
                    .py(px(6.))
                    .rounded_sm()
                    .cursor_pointer()
                    .text_sm()
                    .text_color(palette.fg)
                    .when(index == current_index, |this| this.bg(palette.selected_bg))
                    .hover(|style| style.bg(palette.selected_bg))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.kdf.select(dropdown, index);
                        cx.notify();
                    }))
                    .child(*option)
            }));

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(section_label(label, palette))
            .child(div().relative().w_full().child(trigger).when(open, |this| {
                this.child(deferred(
                    anchored()
                        .position(point(px(0.), px(4.)))
                        .position_mode(AnchoredPositionMode::Local)
                        .snap_to_window_with_margin(px(8.))
                        .child(popup),
                ))
            }))
    }
}
