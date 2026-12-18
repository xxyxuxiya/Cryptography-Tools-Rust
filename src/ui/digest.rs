//! 摘要算法工作界面。

use gpui::{
    AnchoredPositionMode, Context, Div, ParentElement, Window, anchored, deferred, div, point,
    prelude::*, px,
};

use super::Palette;
use super::RootView;
use super::input::InputState;
use super::input_target::InputTarget;
use super::input_view::CONTROL_HEIGHT;
use crate::crypto::digest::{Digest, DigestAlgorithm};
use crate::crypto::hex_encode;

const OPTIONS: [(&str, DigestAlgorithm); 6] = [
    ("MD5", DigestAlgorithm::Md5),
    ("SHA-1", DigestAlgorithm::Sha1),
    ("SHA-256", DigestAlgorithm::Sha256),
    ("SHA-384", DigestAlgorithm::Sha384),
    ("SHA-512", DigestAlgorithm::Sha512),
    ("SM3", DigestAlgorithm::Sm3),
];

pub(super) struct DigestState {
    algorithm: DigestAlgorithm,
    pub(super) source: InputState,
    pub(super) result: InputState,
    open_dropdown: bool,
}

impl DigestState {
    pub(super) fn new(cx: &mut Context<RootView>) -> Self {
        let mut result = InputState::new(cx);
        result.read_only = true;
        Self {
            algorithm: DigestAlgorithm::Md5,
            source: InputState::new(cx),
            result,
            open_dropdown: false,
        }
    }
}

fn section_label(text: &'static str, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text)
}

impl RootView {
    fn calculate_digest(&mut self, cx: &mut Context<Self>) {
        let computed = if self.digest.source.content.is_empty() {
            String::new()
        } else {
            match Digest::hash(self.digest.algorithm, self.digest.source.content.as_bytes()) {
                Ok(bytes) => hex_encode(&bytes),
                Err(error) => format!("计算失败: {error}"),
            }
        };
        if self.digest.result.content != computed {
            let result = &mut self.digest.result;
            result.content = computed;
            result.cursor = result.content.len();
            result.clear_selection();
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_digest(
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
            .child(self.render_digest_select(cx, palette))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(section_label("原文", palette))
                    .child(self.render_input(
                        InputTarget::DigestSource,
                        false,
                        false,
                        window,
                        palette,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_end()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(section_label("计算结果", palette))
                            .child(self.render_input(
                                InputTarget::DigestResult,
                                false,
                                false,
                                window,
                                palette,
                                cx,
                            )),
                    )
                    .child(self.render_primary_button(
                        "digest-calculate",
                        "计算",
                        palette,
                        cx,
                        |view, cx| view.calculate_digest(cx),
                    )),
            )
    }

    fn render_digest_select(&self, cx: &mut Context<Self>, palette: Palette) -> Div {
        let open = self.digest.open_dropdown;
        let current_index = OPTIONS
            .iter()
            .position(|(_, algorithm)| *algorithm == self.digest.algorithm)
            .unwrap_or(0);
        let trigger = div()
            .id("digest-algorithm")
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
                this.digest.open_dropdown = !open;
                cx.notify();
            }))
            .child(OPTIONS[current_index].0)
            .child(div().text_xs().text_color(palette.muted).child("▾"));

        let popup = div()
            .id(("digest-algorithm-popup", 0usize))
            .flex()
            .flex_col()
            .w(px(250.))
            .p(px(4.))
            .bg(palette.popup_bg)
            .rounded_md()
            .border_1()
            .border_color(palette.border)
            .shadow_lg()
            .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                this.digest.open_dropdown = false;
                cx.notify();
            }))
            .children(
                OPTIONS
                    .iter()
                    .enumerate()
                    .map(|(index, (label, algorithm))| {
                        let algorithm = *algorithm;
                        div()
                            .id(("digest-algorithm-option", index))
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
                                this.digest.algorithm = algorithm;
                                this.digest.open_dropdown = false;
                                cx.notify();
                            }))
                            .child(*label)
                    }),
            );

        div()
            .w(px(250.))
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(section_label("摘要算法", palette))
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
