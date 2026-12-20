//! 非对称算法页面。

mod ecc;
mod key_exchange;
mod rsa;
mod sm2;
mod widgets;

use gpui::{Context, Div, ParentElement, Window, div, prelude::*, px, rgb};

use crate::ui::Palette;
use crate::ui::RootView;
use crate::ui::input_target::InputTarget;
use crate::ui::input_view::ERROR_COLOR;
use widgets::KEY_BOX_HEIGHT;

pub(in crate::ui) use ecc::{EccEncryptField, EccEncryptState, EccSignField, EccSignState};
pub(in crate::ui) use key_exchange::{KeyExchangeField, KeyExchangeState};
pub(in crate::ui) use rsa::{RsaEncryptField, RsaEncryptState, RsaSignField, RsaSignState};
pub(in crate::ui) use sm2::{Sm2EncryptField, Sm2EncryptState, Sm2SignField, Sm2SignState};
pub(in crate::ui) use widgets::{render_select, render_status_bar, section_label, set_content};

impl RootView {
    fn render_asym_field(
        &self,
        target: InputTarget,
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
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(label_row)
            .child(self.render_input(target, false, error.is_some(), window, palette, cx))
    }

    fn render_key_pair_row(
        &self,
        public_target: InputTarget,
        private_target: InputTarget,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .h(KEY_BOX_HEIGHT)
            .flex_none()
            .flex()
            .gap(px(16.))
            .child(
                self.render_asym_field(public_target, "公钥（PEM）", None, window, palette, cx)
                    .flex_1()
                    .min_w(px(200.))
                    .min_h(px(0.)),
            )
            .child(
                self.render_asym_field(private_target, "私钥（PEM）", None, window, palette, cx)
                    .flex_1()
                    .min_w(px(200.))
                    .min_h(px(0.)),
            )
    }
}
