//! 对称加解密页面布局与控件渲染。

use gpui::{
    AnchoredPositionMode, Context, Div, ParentElement, Pixels, Stateful, Styled, Window, anchored,
    deferred, div, point, prelude::*, px, rgb,
};

use super::{CipherKind, CipherState, Dropdown, Field};
use crate::ui::input_target::InputTarget;
use crate::ui::input_view::{CONTROL_HEIGHT, ERROR_COLOR};
use crate::ui::{Palette, RootView};

fn section_label(text: &'static str, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text)
}

impl RootView {
    pub(in crate::ui) fn render_cipher(
        &self,
        kind: CipherKind,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let col_width = px((window.viewport_size().width.as_f32() - 220. - 40. - 32. - 140.) * 0.5);
        let state = self.cipher(kind);
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_params_row(kind, window, palette, cx))
            .child(self.render_iv_aad_row(kind, window, palette, cx))
            .child(self.render_format_row(kind, col_width, palette, cx))
            .child(self.render_data_row(kind, window, palette, cx))
            .child(self.render_status_bar(state, palette))
    }

    fn render_params_row(
        &self,
        kind: CipherKind,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.cipher(kind);
        let key_error = state.key_error();
        let key_bytes = state.key.content.trim().len() / 2;
        let key_hint = match key_error {
            Some(error) => format!("{error}；已输入 {key_bytes} 字节"),
            None => format!("{}；已输入 {key_bytes} 字节", state.kind.key_hint()),
        };
        let padding_disabled = !state.mode.needs_padding();
        div()
            .flex()
            .gap(px(16.))
            .child(div().w(px(250.)).flex_none().child(self.render_select(
                kind,
                "aes-mode",
                "工作模式",
                Dropdown::Mode,
                false,
                px(250.),
                palette,
                cx,
            )))
            .child(div().w(px(250.)).flex_none().child(self.render_select(
                kind,
                "aes-padding",
                "补位算法",
                Dropdown::Padding,
                padding_disabled,
                px(250.),
                palette,
                cx,
            )))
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
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(if key_error.is_some() {
                                        rgb(ERROR_COLOR)
                                    } else {
                                        palette.muted
                                    })
                                    .child(key_hint),
                            ),
                    )
                    .child(self.render_input(
                        InputTarget::Cipher(kind, Field::Key),
                        false,
                        key_error.is_some(),
                        window,
                        palette,
                        cx,
                    )),
            )
    }

    fn render_iv_aad_row(
        &self,
        kind: CipherKind,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.cipher(kind);
        let iv_disabled = !state.mode.needs_iv();
        let aad_disabled = !state.mode.needs_aad();
        div()
            .flex()
            .gap(px(16.))
            .child(self.render_field_column(
                kind,
                Field::Iv,
                "IV",
                None,
                iv_disabled,
                false,
                window,
                palette,
                cx,
            ))
            .child(self.render_field_column(
                kind,
                Field::Aad,
                "AAD",
                None,
                aad_disabled,
                false,
                window,
                palette,
                cx,
            ))
    }

    fn render_format_row(
        &self,
        kind: CipherKind,
        col_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .gap(px(16.))
            .child(div().flex_1().min_w(px(200.)).child(self.render_select(
                kind,
                "aes-plain-format",
                "明文数据格式",
                Dropdown::PlainFormat,
                false,
                col_width,
                palette,
                cx,
            )))
            .child(div().w(px(140.)).flex_none())
            .child(div().flex_1().min_w(px(200.)).child(self.render_select(
                kind,
                "aes-cipher-format",
                "密文数据格式",
                Dropdown::CipherFormat,
                false,
                col_width,
                palette,
                cx,
            )))
    }

    fn render_data_row(
        &self,
        kind: CipherKind,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.cipher(kind);
        let plain_error = state.plaintext_error();
        let cipher_error = state.ciphertext_error();
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .gap(px(16.))
            .child(self.render_field_column(
                kind,
                Field::Plaintext,
                "明文",
                plain_error,
                false,
                true,
                window,
                palette,
                cx,
            ))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .justify_center()
                    .items_center()
                    .gap(px(8.))
                    .child(self.render_action_button(
                        kind,
                        "aes-encrypt",
                        "加密",
                        true,
                        palette,
                        cx,
                    ))
                    .child(self.render_action_button(
                        kind,
                        "aes-decrypt",
                        "解密",
                        false,
                        palette,
                        cx,
                    )),
            )
            .child(self.render_field_column(
                kind,
                Field::Ciphertext,
                "密文",
                cipher_error,
                false,
                true,
                window,
                palette,
                cx,
            ))
    }

    #[allow(clippy::too_many_arguments)]
    fn render_field_column(
        &self,
        kind: CipherKind,
        field: Field,
        label: &'static str,
        error: Option<&'static str>,
        disabled: bool,
        fill_height: bool,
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
            .flex_1()
            .min_w(px(200.))
            .when(fill_height, |this| this.min_h(px(0.)))
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(label_row)
            .child(self.render_input(
                InputTarget::Cipher(kind, field),
                disabled,
                error.is_some(),
                window,
                palette,
                cx,
            ))
    }

    fn render_status_bar(&self, state: &CipherState, palette: Palette) -> Div {
        div()
            .h(px(18.))
            .flex_none()
            .text_sm()
            .text_color(if state.message_is_error {
                rgb(ERROR_COLOR)
            } else {
                palette.muted
            })
            .child(state.message.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn render_select(
        &self,
        kind: CipherKind,
        id: &'static str,
        label: &'static str,
        dropdown: Dropdown,
        disabled: bool,
        popup_width: Pixels,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.cipher(kind);
        let open = state.open_dropdown == Some(dropdown) && !disabled;
        let current_index = state.current_index(dropdown);
        let options = state.options(dropdown);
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
                        this.cipher_mut(kind).open_dropdown =
                            if open { None } else { Some(dropdown) };
                        cx.notify();
                    }))
            })
            .child(options[current_index])
            .child(div().text_xs().text_color(palette.muted).child("▾"));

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
                this.cipher_mut(kind).open_dropdown = None;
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
                        this.cipher_mut(kind).select(dropdown, index);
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

    fn render_action_button(
        &self,
        kind: CipherKind,
        id: &'static str,
        label: &'static str,
        encrypt: bool,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .w(px(140.))
            .h(px(36.))
            .flex()
            .items_center()
            .justify_center()
            .rounded_md()
            .bg(palette.accent)
            .text_color(rgb(0xffffff))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.cipher_mut(kind).process(encrypt, cx);
            }))
            .child(label)
    }
}
