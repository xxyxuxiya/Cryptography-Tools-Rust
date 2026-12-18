//! MAC 计算工作界面（HMAC / CMAC）。

use gpui::{
    AnchoredPositionMode, Context, Div, ParentElement, Window, anchored, deferred, div, point,
    prelude::*, px, rgb,
};

use super::Palette;
use super::RootView;
use super::input::InputState;
use super::input_target::InputTarget;
use super::input_view::{CONTROL_HEIGHT, ERROR_COLOR};
use crate::crypto::cmac::{Cmac, CmacAlgorithm};
use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::hmac::Hmac;
use crate::crypto::{hex_decode, hex_encode};

#[derive(Clone, Copy, PartialEq, Eq)]
enum MacAlgorithm {
    Hmac(DigestAlgorithm),
    Cmac(CmacAlgorithm),
}

const OPTIONS: [(&str, MacAlgorithm); 10] = [
    ("HMAC-MD5", MacAlgorithm::Hmac(DigestAlgorithm::Md5)),
    ("HMAC-SHA-1", MacAlgorithm::Hmac(DigestAlgorithm::Sha1)),
    ("HMAC-SHA-256", MacAlgorithm::Hmac(DigestAlgorithm::Sha256)),
    ("HMAC-SHA-384", MacAlgorithm::Hmac(DigestAlgorithm::Sha384)),
    ("HMAC-SHA-512", MacAlgorithm::Hmac(DigestAlgorithm::Sha512)),
    ("HMAC-SM3", MacAlgorithm::Hmac(DigestAlgorithm::Sm3)),
    ("CMAC-AES-128", MacAlgorithm::Cmac(CmacAlgorithm::Aes128)),
    ("CMAC-AES-192", MacAlgorithm::Cmac(CmacAlgorithm::Aes192)),
    ("CMAC-AES-256", MacAlgorithm::Cmac(CmacAlgorithm::Aes256)),
    ("CMAC-SM4", MacAlgorithm::Cmac(CmacAlgorithm::Sm4)),
];

pub(super) struct MacState {
    algorithm: MacAlgorithm,
    pub(super) key: InputState,
    pub(super) data: InputState,
    pub(super) result: InputState,
    open_dropdown: bool,
}

impl MacState {
    pub(super) fn new(cx: &mut Context<RootView>) -> Self {
        let mut result = InputState::new(cx);
        result.read_only = true;
        Self {
            algorithm: MacAlgorithm::Hmac(DigestAlgorithm::Sha256),
            key: InputState::new(cx),
            data: InputState::new(cx),
            result,
            open_dropdown: false,
        }
    }

    fn key_error(&self) -> Option<String> {
        let key = self.key.content.trim();
        if key.is_empty() {
            return None;
        }
        if !key.len().is_multiple_of(2) || !key.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("密钥必须为合法的 Hex 字符串".into());
        }
        if let MacAlgorithm::Cmac(cmac) = self.algorithm {
            let expected = cmac.key_len();
            if key.len() / 2 != expected {
                return Some(format!(
                    "CMAC 密钥长度需为 {expected} 字节（{} 个 Hex 字符）",
                    expected * 2
                ));
            }
        }
        None
    }

    fn key_hint(&self) -> String {
        match self.algorithm {
            MacAlgorithm::Hmac(_) => "Hex（长度不限）".into(),
            MacAlgorithm::Cmac(cmac) => {
                let len = cmac.key_len();
                format!("Hex：{len} 字节（{} 个字符）", len * 2)
            }
        }
    }
}

fn section_label(text: &'static str, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text)
}

impl RootView {
    fn calculate_mac(&mut self, cx: &mut Context<Self>) {
        let key_error = self.mac.key_error();
        let computed = if key_error.is_some()
            || self.mac.key.content.trim().is_empty()
            || self.mac.data.content.is_empty()
        {
            String::new()
        } else {
            let key = match hex_decode(self.mac.key.content.trim()) {
                Ok(key) => key,
                Err(error) => return self.set_mac_result(format!("计算失败: {error}")),
            };
            let data = self.mac.data.content.as_bytes();
            let result = match self.mac.algorithm {
                MacAlgorithm::Hmac(digest) => Hmac::compute(digest, &key, data),
                MacAlgorithm::Cmac(cmac) => Cmac::compute(cmac, &key, data),
            };
            match result {
                Ok(bytes) => hex_encode(&bytes),
                Err(error) => format!("计算失败: {error}"),
            }
        };
        self.set_mac_result(computed);
        cx.notify();
    }

    fn set_mac_result(&mut self, computed: String) {
        if self.mac.result.content != computed {
            let result = &mut self.mac.result;
            result.content = computed;
            result.cursor = result.content.len();
            result.clear_selection();
        }
    }

    pub(in crate::ui) fn render_mac(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let key_error = self.mac.key_error();
        let key_bytes = self.mac.key.content.trim().len() / 2;
        let hint = match &key_error {
            Some(error) => format!("{error}；已输入 {key_bytes} 字节"),
            None => format!("{}；已输入 {key_bytes} 字节", self.mac.key_hint()),
        };
        let hint_color = if key_error.is_some() {
            rgb(ERROR_COLOR)
        } else {
            palette.muted
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(
                div()
                    .flex()
                    .gap(px(16.))
                    .child(
                        div()
                            .w(px(250.))
                            .flex_none()
                            .child(self.render_mac_select(cx, palette)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(200.))
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(section_label("密钥", palette))
                                    .child(div().text_sm().text_color(hint_color).child(hint)),
                            )
                            .child(self.render_input(
                                InputTarget::MacKey,
                                false,
                                key_error.is_some(),
                                window,
                                palette,
                                cx,
                            )),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(section_label("原文", palette))
                    .child(self.render_input(
                        InputTarget::MacData,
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
                                InputTarget::MacResult,
                                false,
                                false,
                                window,
                                palette,
                                cx,
                            )),
                    )
                    .child(self.render_primary_button(
                        "mac-calculate",
                        "计算",
                        palette,
                        cx,
                        |view, cx| view.calculate_mac(cx),
                    )),
            )
    }

    fn render_mac_select(&self, cx: &mut Context<Self>, palette: Palette) -> Div {
        let open = self.mac.open_dropdown;
        let current_index = OPTIONS
            .iter()
            .position(|(_, algorithm)| *algorithm == self.mac.algorithm)
            .unwrap_or(0);
        let trigger = div()
            .id("mac-algorithm")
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
                this.mac.open_dropdown = !open;
                cx.notify();
            }))
            .child(OPTIONS[current_index].0)
            .child(div().text_xs().text_color(palette.muted).child("▾"));

        let popup = div()
            .id(("mac-algorithm-popup", 0usize))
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
                this.mac.open_dropdown = false;
                cx.notify();
            }))
            .children(
                OPTIONS
                    .iter()
                    .enumerate()
                    .map(|(index, (label, algorithm))| {
                        let algorithm = *algorithm;
                        div()
                            .id(("mac-algorithm-option", index))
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
                                this.mac.algorithm = algorithm;
                                this.mac.open_dropdown = false;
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
            .child(section_label("MAC 算法", palette))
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
