//! 非对称算法页面共用控件与常量。

use std::rc::Rc;

use gpui::{
    AnchoredPositionMode, Context, Div, ParentElement, Pixels, Window, anchored, deferred, div,
    point, prelude::*, px, rgb,
};

use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::ecc::EcCurve;
use crate::ui::Palette;
use crate::ui::RootView;
use crate::ui::input::InputState;
use crate::ui::input_view::{CONTROL_HEIGHT, ERROR_COLOR};

type ViewCallback = Rc<dyn Fn(&mut RootView)>;
type ViewPickCallback = Rc<dyn Fn(&mut RootView, usize)>;

pub(super) const KEY_BOX_HEIGHT: Pixels = px(128.);

pub(super) const DIGEST_LABELS: [&str; 6] =
    ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SM3"];

pub(super) fn digest_index(digest: DigestAlgorithm) -> usize {
    match digest {
        DigestAlgorithm::Md5 => 0,
        DigestAlgorithm::Sha1 => 1,
        DigestAlgorithm::Sha256 => 2,
        DigestAlgorithm::Sha384 => 3,
        DigestAlgorithm::Sha512 => 4,
        DigestAlgorithm::Sm3 => 5,
    }
}

pub(super) fn digest_at(index: usize) -> DigestAlgorithm {
    match index {
        0 => DigestAlgorithm::Md5,
        1 => DigestAlgorithm::Sha1,
        2 => DigestAlgorithm::Sha256,
        3 => DigestAlgorithm::Sha384,
        4 => DigestAlgorithm::Sha512,
        _ => DigestAlgorithm::Sm3,
    }
}

pub(super) const CURVE_LABELS: [&str; 4] = ["P-256", "P-384", "P-521", "secp256k1"];

pub(super) fn curve_index(curve: EcCurve) -> usize {
    match curve {
        EcCurve::P256 => 0,
        EcCurve::P384 => 1,
        EcCurve::P521 => 2,
        EcCurve::Secp256k1 => 3,
    }
}

pub(super) fn curve_at(index: usize) -> EcCurve {
    match index {
        0 => EcCurve::P256,
        1 => EcCurve::P384,
        2 => EcCurve::P521,
        _ => EcCurve::Secp256k1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SignInput {
    Message,
    Digest,
}

pub(super) const SIGN_INPUT_LABELS: [&str; 2] = ["原文", "摘要（预摘要）"];

impl SignInput {
    pub(super) fn from_index(index: usize) -> Self {
        if index == 0 {
            Self::Message
        } else {
            Self::Digest
        }
    }

    pub(super) fn index(self) -> usize {
        match self {
            Self::Message => 0,
            Self::Digest => 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SigStructure {
    Der,
    Raw,
}

pub(super) const SIG_STRUCTURE_LABELS: [&str; 2] = ["ASN.1 DER", "R||S（定长）"];

impl SigStructure {
    pub(super) fn from_index(index: usize) -> Self {
        if index == 0 { Self::Der } else { Self::Raw }
    }

    pub(super) fn index(self) -> usize {
        match self {
            Self::Der => 0,
            Self::Raw => 1,
        }
    }
}

pub(in crate::ui) fn section_label(text: &'static str, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text)
}

pub(in crate::ui) fn set_content(state: &mut InputState, content: String) {
    if state.content != content {
        state.content = content;
        state.cursor = state.content.len();
        state.clear_selection();
        state.reset_scroll();
    }
}

pub(in crate::ui) fn render_status_bar(message: &str, is_error: bool, palette: Palette) -> Div {
    div()
        .h(px(18.))
        .flex_none()
        .text_sm()
        .text_color(if is_error {
            rgb(ERROR_COLOR)
        } else {
            palette.muted
        })
        .child(message.to_owned())
}

pub(super) fn data_col_width(window: &Window) -> Pixels {
    px((window.viewport_size().width.as_f32() - 220. - 40. - 32. - 140.) * 0.5)
}

#[allow(clippy::too_many_arguments)]
pub(in crate::ui) fn render_select(
    palette: Palette,
    cx: &mut Context<RootView>,
    id: &'static str,
    label: &'static str,
    options: &'static [&'static str],
    current_index: usize,
    open: bool,
    popup_width: Pixels,
    on_toggle: impl Fn(&mut RootView) + 'static,
    on_pick: impl Fn(&mut RootView, usize) + 'static,
) -> Div {
    let on_toggle: ViewCallback = Rc::new(on_toggle);
    let toggle = Rc::clone(&on_toggle);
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
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            toggle(this);
            cx.notify();
        }))
        .child(options[current_index])
        .child(div().text_xs().text_color(palette.muted).child("▾"));

    let on_pick: ViewPickCallback = Rc::new(on_pick);
    let close = on_toggle;

    let popup = div()
        .id((id, 100usize))
        .flex()
        .flex_col()
        .w(popup_width)
        .p(px(4.))
        .bg(palette.popup_bg)
        .rounded_md()
        .border_1()
        .border_color(palette.border)
        .shadow_lg()
        .on_mouse_down_out(cx.listener(move |this, _, _, cx| {
            close(this);
            cx.notify();
        }))
        .children(options.iter().enumerate().map(|(index, option)| {
            let on_pick = Rc::clone(&on_pick);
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
                    on_pick(this, index);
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
