//! 密钥交换页面（ECDH / X25519）。

use gpui::{Context, Div, Window, div, prelude::*, px};

use super::widgets::{KEY_BOX_HEIGHT, render_select, render_status_bar, set_content};
use crate::crypto::dh::{KeyExchangeAlgorithm, KeyExchangeTool};
use crate::crypto::ecc::EcCurve;
use crate::crypto::hex_encode;
use crate::ui::input::InputState;
use crate::ui::input_target::InputTarget;
use crate::ui::{Palette, RootView};

const ALGORITHM_LABELS: [&str; 5] = [
    "ECDH P-256",
    "ECDH P-384",
    "ECDH P-521",
    "ECDH secp256k1",
    "X25519",
];

const ALGORITHMS: [KeyExchangeAlgorithm; 5] = [
    KeyExchangeAlgorithm::Ecdh(EcCurve::P256),
    KeyExchangeAlgorithm::Ecdh(EcCurve::P384),
    KeyExchangeAlgorithm::Ecdh(EcCurve::P521),
    KeyExchangeAlgorithm::Ecdh(EcCurve::Secp256k1),
    KeyExchangeAlgorithm::X25519,
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum KeyExchangeField {
    PublicKey,
    PrivateKey,
    PeerPublicKey,
    SharedSecret,
}

impl KeyExchangeField {
    pub(in crate::ui) const ALL: [Self; 4] = [
        Self::PublicKey,
        Self::PrivateKey,
        Self::PeerPublicKey,
        Self::SharedSecret,
    ];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::PublicKey => "key-exchange-public-key",
            Self::PrivateKey => "key-exchange-private-key",
            Self::PeerPublicKey => "key-exchange-peer-public-key",
            Self::SharedSecret => "key-exchange-shared-secret",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        !matches!(self, Self::SharedSecret)
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::PublicKey => "本方公钥（PEM）",
            Self::PrivateKey => "本方私钥（PEM）",
            Self::PeerPublicKey => "对方公钥（PEM）",
            Self::SharedSecret => "共享密钥（Hex）",
        }
    }
}

pub(in crate::ui) struct KeyExchangeState {
    algorithm_index: usize,
    open_dropdown: bool,
    public_key: InputState,
    private_key: InputState,
    peer_public_key: InputState,
    shared_secret: InputState,
    message: String,
    message_is_error: bool,
}

impl KeyExchangeState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        let mut shared_secret = InputState::new(cx);
        shared_secret.read_only = true;
        Self {
            algorithm_index: 0,
            open_dropdown: false,
            public_key: InputState::new(cx),
            private_key: InputState::new(cx),
            peer_public_key: InputState::new(cx),
            shared_secret,
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: KeyExchangeField) -> &InputState {
        match field {
            KeyExchangeField::PublicKey => &self.public_key,
            KeyExchangeField::PrivateKey => &self.private_key,
            KeyExchangeField::PeerPublicKey => &self.peer_public_key,
            KeyExchangeField::SharedSecret => &self.shared_secret,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: KeyExchangeField) -> &mut InputState {
        match field {
            KeyExchangeField::PublicKey => &mut self.public_key,
            KeyExchangeField::PrivateKey => &mut self.private_key,
            KeyExchangeField::PeerPublicKey => &mut self.peer_public_key,
            KeyExchangeField::SharedSecret => &mut self.shared_secret,
        }
    }
}

impl RootView {
    fn generate_key_exchange_keys(&mut self, cx: &mut Context<Self>) {
        let algorithm = ALGORITHMS[self.key_exchange.algorithm_index];
        match KeyExchangeTool::generate(algorithm) {
            Ok(pair) => {
                set_content(&mut self.key_exchange.public_key, pair.public_key);
                set_content(&mut self.key_exchange.private_key, pair.private_key);
                self.key_exchange.message = "已生成密钥对".into();
                self.key_exchange.message_is_error = false;
            }
            Err(error) => {
                self.key_exchange.message = error;
                self.key_exchange.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn derive_key_exchange(&mut self, cx: &mut Context<Self>) {
        let private = self.key_exchange.private_key.content.trim();
        if private.is_empty() {
            self.key_exchange.message = "请输入或生成本方私钥".into();
            self.key_exchange.message_is_error = true;
            cx.notify();
            return;
        }
        let peer = self.key_exchange.peer_public_key.content.trim();
        if peer.is_empty() {
            self.key_exchange.message = "请输入对方公钥".into();
            self.key_exchange.message_is_error = true;
            cx.notify();
            return;
        }
        match KeyExchangeTool::derive_shared_secret(private, peer) {
            Ok(shared) => {
                set_content(&mut self.key_exchange.shared_secret, hex_encode(&shared));
                self.key_exchange.message = "共享密钥计算成功".into();
                self.key_exchange.message_is_error = false;
            }
            Err(error) => {
                self.key_exchange.message = error;
                self.key_exchange.message_is_error = true;
            }
        }
        cx.notify();
    }

    pub(in crate::ui) fn render_key_exchange(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let state = &self.key_exchange;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .p(px(20.))
            .child(self.render_key_exchange_params(palette, cx))
            .child(self.render_key_exchange_keys(window, palette, cx))
            .child(self.render_key_exchange_peer(window, palette, cx))
            .child(self.render_key_exchange_result(window, palette, cx))
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_key_exchange_params(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.key_exchange;
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(250.)).flex_none().child(render_select(
                palette,
                cx,
                "key-exchange-algorithm",
                "密钥交换算法",
                &ALGORITHM_LABELS,
                state.algorithm_index,
                state.open_dropdown,
                px(250.),
                |view| view.key_exchange.open_dropdown = !view.key_exchange.open_dropdown,
                |view, index| {
                    view.key_exchange.algorithm_index = index;
                    view.key_exchange.open_dropdown = false;
                },
            )))
            .child(self.render_primary_button(
                "key-exchange-generate",
                "生成密钥对",
                palette,
                cx,
                |view, cx| view.generate_key_exchange_keys(cx),
            ))
    }

    fn render_key_exchange_keys(
        &self,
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
                self.render_asym_field(
                    InputTarget::KeyExchange(KeyExchangeField::PublicKey),
                    "本方公钥（PEM）",
                    None,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
            .child(
                self.render_asym_field(
                    InputTarget::KeyExchange(KeyExchangeField::PrivateKey),
                    "本方私钥（PEM）",
                    None,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.))
                .min_h(px(0.)),
            )
    }

    fn render_key_exchange_peer(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div().h(KEY_BOX_HEIGHT).flex_none().flex().child(
            self.render_asym_field(
                InputTarget::KeyExchange(KeyExchangeField::PeerPublicKey),
                "对方公钥（PEM）",
                None,
                window,
                palette,
                cx,
            )
            .flex_1()
            .min_w(px(200.))
            .min_h(px(0.)),
        )
    }

    fn render_key_exchange_result(
        &self,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_none()
            .flex()
            .items_end()
            .gap(px(16.))
            .child(
                self.render_asym_field(
                    InputTarget::KeyExchange(KeyExchangeField::SharedSecret),
                    "共享密钥（Hex）",
                    None,
                    window,
                    palette,
                    cx,
                )
                .flex_1()
                .min_w(px(200.)),
            )
            .child(self.render_primary_button(
                "key-exchange-derive",
                "计算共享密钥",
                palette,
                cx,
                |view, cx| view.derive_key_exchange(cx),
            ))
    }
}
