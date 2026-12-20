//! GPUI 界面模块：窗口与根视图。

use std::sync::Arc;

use gpui::{
    App, Bounds, Context, Div, KeyBinding, Rgba, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, svg,
};
use gpui_platform::application;

use crate::crypto;

mod asymmetric;
mod cert_chain;
mod cert_parse;
mod csr;
mod digest;
mod format;
mod input;
mod input_target;
mod input_view;
mod kdf;
mod mac;
mod platform;
mod symmetric;

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub(super) bg: Rgba,
    pub(super) fg: Rgba,
    pub(super) sidebar_bg: Rgba,
    pub(super) border: Rgba,
    pub(super) muted: Rgba,
    pub(super) selected_bg: Rgba,
    pub(super) input_bg: Rgba,
    pub(super) popup_bg: Rgba,
    pub(super) accent: Rgba,
}

impl Palette {
    fn new(dark: bool) -> Self {
        if dark {
            Self {
                bg: rgb(0x1e1e1e),
                fg: rgb(0xe0e0e0),
                sidebar_bg: rgb(0x252526),
                border: rgb(0x2e2e2e),
                muted: rgb(0x9a9a9a),
                selected_bg: rgb(0x2d2d30),
                input_bg: rgb(0x2a2a2c),
                popup_bg: rgb(0x252526),
                accent: rgb(0x3b82f6),
            }
        } else {
            Self {
                bg: rgb(0xf5f5f5),
                fg: rgb(0x1e1e1e),
                sidebar_bg: rgb(0xebebeb),
                border: rgb(0xd6d6d6),
                muted: rgb(0x606060),
                selected_bg: rgb(0xe0e0e0),
                input_bg: rgb(0xffffff),
                popup_bg: rgb(0xffffff),
                accent: rgb(0x2563eb),
            }
        }
    }
}

const SUN_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>"#;

const MOON_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>"#;

const MINIMIZE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/></svg>"#;

const MAXIMIZE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="18" x="3" y="3" rx="2"/></svg>"#;

const RESTORE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>"#;

const CLOSE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>"#;

const LOGO_SVG: &[u8] = include_bytes!("../../assets/icon.svg");

const MENU: [(&str, &[&str]); 4] = [
    ("摘要算法", &["摘要计算"]),
    (
        "对称密钥算法",
        &["AES加解密", "国密SM4加解密", "MAC计算", "密钥派生"],
    ),
    (
        "非对称密钥算法",
        &[
            "RSA加密解密",
            "RSA签名验签",
            "ECC加密解密",
            "ECC签名验签",
            "国密SM2加密解密",
            "国密SM2签名验签",
            "密钥交换",
        ],
    ),
    (
        "证书工具",
        &[
            "CSR生产",
            "CSR解析",
            "证书解析",
            "证书链下载",
            "域名SSL检测",
        ],
    ),
];

struct RootView {
    crypto_backend: &'static str,
    dark: bool,
    expanded: [bool; 4],
    selected: Option<&'static str>,
    aes: symmetric::CipherState,
    sm4: symmetric::CipherState,
    digest: digest::DigestState,
    mac: mac::MacState,
    kdf: kdf::KdfState,
    rsa_encrypt: asymmetric::RsaEncryptState,
    rsa_sign: asymmetric::RsaSignState,
    ecc_encrypt: asymmetric::EccEncryptState,
    ecc_sign: asymmetric::EccSignState,
    sm2_encrypt: asymmetric::Sm2EncryptState,
    sm2_sign: asymmetric::Sm2SignState,
    key_exchange: asymmetric::KeyExchangeState,
    csr: csr::CsrState,
    csr_parse: cert_parse::ParseState,
    certificate_parse: cert_parse::ParseState,
    cert_chain: cert_chain::ChainState,
}

impl Render for RootView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::new(self.dark);
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p.bg)
            .text_color(p.fg)
            .child(self.render_titlebar(window, p, cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .child(self.render_sidebar(p, cx))
                    .child(self.render_workspace(window, p, cx)),
            )
    }
}

impl RootView {
    fn render_sidebar(&self, p: Palette, cx: &mut Context<Self>) -> Div {
        div()
            .w(px(220.))
            .h_full()
            .flex_none()
            .flex()
            .flex_col()
            .py(px(8.))
            .bg(p.sidebar_bg)
            .border_r_1()
            .border_color(p.border)
            .children(
                MENU.iter()
                    .enumerate()
                    .map(|(group_index, (title, items))| {
                        let open = self.expanded[group_index];
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .px_3()
                                    .py(px(6.))
                                    .cursor_pointer()
                                    .id(("menu-group", group_index))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.expanded[group_index] = !this.expanded[group_index];
                                        cx.notify();
                                    }))
                                    .child(div().text_sm().text_color(p.muted).child(*title))
                                    .child(div().text_xs().text_color(p.muted).child(if open {
                                        "▾"
                                    } else {
                                        "▸"
                                    })),
                            )
                            .when(open, |this| {
                                this.children(items.iter().enumerate().map(|(item_index, item)| {
                                    let item = *item;
                                    let is_selected = self.selected == Some(item);
                                    div()
                                        .w_full()
                                        .pl(px(24.))
                                        .pr(px(12.))
                                        .py(px(5.))
                                        .cursor_pointer()
                                        .id(("menu-item", group_index * 100 + item_index))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.selected = Some(item);
                                            cx.notify();
                                        }))
                                        .when(is_selected, |this| {
                                            this.bg(p.selected_bg).text_color(p.fg)
                                        })
                                        .text_sm()
                                        .text_color(p.fg)
                                        .child(item)
                                }))
                            })
                    }),
            )
    }

    fn render_workspace(&self, window: &Window, p: Palette, cx: &mut Context<Self>) -> Div {
        match self.selected {
            Some("摘要计算") => self.render_digest(window, cx, p),
            Some("MAC计算") => self.render_mac(window, cx, p),
            Some("密钥派生") => self.render_kdf(window, cx, p),
            Some("AES加解密") => self.render_cipher(symmetric::CipherKind::Aes, window, cx, p),
            Some("国密SM4加解密") => {
                self.render_cipher(symmetric::CipherKind::Sm4, window, cx, p)
            }
            Some("RSA加密解密") => self.render_rsa_encrypt(window, cx, p),
            Some("RSA签名验签") => self.render_rsa_sign(window, cx, p),
            Some("ECC加密解密") => self.render_ecc_encrypt(window, cx, p),
            Some("ECC签名验签") => self.render_ecc_sign(window, cx, p),
            Some("国密SM2加密解密") => self.render_sm2_encrypt(window, cx, p),
            Some("国密SM2签名验签") => self.render_sm2_sign(window, cx, p),
            Some("密钥交换") => self.render_key_exchange(window, cx, p),
            Some("CSR生产") => self.render_csr(window, cx, p),
            Some("CSR解析") => self.render_csr_parse(window, cx, p),
            Some("证书解析") => self.render_certificate_parse(window, cx, p),
            Some("证书链下载") => self.render_cert_chain(window, cx, p),
            _ => div()
                .flex_1()
                .h_full()
                .flex()
                .flex_col()
                .gap_3()
                .justify_center()
                .items_center()
                .child(svg().data(LOGO_SVG).size(px(64.)).text_color(p.fg))
                .child("Cryptography Tools")
                .child(format!("Crypto Backend: {}", self.crypto_backend)),
        }
    }

    pub(super) fn input_state(&self, target: input_target::InputTarget) -> &input::InputState {
        match target {
            input_target::InputTarget::Cipher(kind, field) => self.cipher(kind).field(field),
            input_target::InputTarget::DigestSource => &self.digest.source,
            input_target::InputTarget::DigestResult => &self.digest.result,
            input_target::InputTarget::MacKey => &self.mac.key,
            input_target::InputTarget::MacData => &self.mac.data,
            input_target::InputTarget::MacResult => &self.mac.result,
            input_target::InputTarget::Kdf(field) => self.kdf.field(field),
            input_target::InputTarget::RsaEncrypt(field) => self.rsa_encrypt.field(field),
            input_target::InputTarget::RsaSign(field) => self.rsa_sign.field(field),
            input_target::InputTarget::EccEncrypt(field) => self.ecc_encrypt.field(field),
            input_target::InputTarget::EccSign(field) => self.ecc_sign.field(field),
            input_target::InputTarget::Sm2Encrypt(field) => self.sm2_encrypt.field(field),
            input_target::InputTarget::Sm2Sign(field) => self.sm2_sign.field(field),
            input_target::InputTarget::KeyExchange(field) => self.key_exchange.field(field),
            input_target::InputTarget::Csr(field) => self.csr.field(field),
            input_target::InputTarget::Parse(kind, field) => self.parse_state(kind).field(field),
            input_target::InputTarget::Chain(field) => self.cert_chain.field(field),
        }
    }

    pub(super) fn input_state_mut(
        &mut self,
        target: input_target::InputTarget,
    ) -> &mut input::InputState {
        match target {
            input_target::InputTarget::Cipher(kind, field) => {
                self.cipher_mut(kind).field_mut(field)
            }
            input_target::InputTarget::DigestSource => &mut self.digest.source,
            input_target::InputTarget::DigestResult => &mut self.digest.result,
            input_target::InputTarget::MacKey => &mut self.mac.key,
            input_target::InputTarget::MacData => &mut self.mac.data,
            input_target::InputTarget::MacResult => &mut self.mac.result,
            input_target::InputTarget::Kdf(field) => self.kdf.field_mut(field),
            input_target::InputTarget::RsaEncrypt(field) => self.rsa_encrypt.field_mut(field),
            input_target::InputTarget::RsaSign(field) => self.rsa_sign.field_mut(field),
            input_target::InputTarget::EccEncrypt(field) => self.ecc_encrypt.field_mut(field),
            input_target::InputTarget::EccSign(field) => self.ecc_sign.field_mut(field),
            input_target::InputTarget::Sm2Encrypt(field) => self.sm2_encrypt.field_mut(field),
            input_target::InputTarget::Sm2Sign(field) => self.sm2_sign.field_mut(field),
            input_target::InputTarget::KeyExchange(field) => self.key_exchange.field_mut(field),
            input_target::InputTarget::Csr(field) => self.csr.field_mut(field),
            input_target::InputTarget::Parse(kind, field) => {
                self.parse_state_mut(kind).field_mut(field)
            }
            input_target::InputTarget::Chain(field) => self.cert_chain.field_mut(field),
        }
    }

    pub(super) fn focused_input(&self, window: &Window) -> Option<input_target::InputTarget> {
        for kind in [symmetric::CipherKind::Aes, symmetric::CipherKind::Sm4] {
            for field in symmetric::Field::ALL {
                let target = input_target::InputTarget::Cipher(kind, field);
                if self.input_state(target).focus.is_focused(window) {
                    return Some(target);
                }
            }
        }
        if self.digest.source.focus.is_focused(window) {
            return Some(input_target::InputTarget::DigestSource);
        }
        if self.digest.result.focus.is_focused(window) {
            return Some(input_target::InputTarget::DigestResult);
        }
        if self.mac.key.focus.is_focused(window) {
            return Some(input_target::InputTarget::MacKey);
        }
        if self.mac.data.focus.is_focused(window) {
            return Some(input_target::InputTarget::MacData);
        }
        if self.mac.result.focus.is_focused(window) {
            return Some(input_target::InputTarget::MacResult);
        }
        for field in kdf::KdfField::ALL {
            if self.kdf.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::Kdf(field));
            }
        }
        for field in asymmetric::RsaEncryptField::ALL {
            if self.rsa_encrypt.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::RsaEncrypt(field));
            }
        }
        for field in asymmetric::RsaSignField::ALL {
            if self.rsa_sign.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::RsaSign(field));
            }
        }
        for field in asymmetric::EccEncryptField::ALL {
            if self.ecc_encrypt.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::EccEncrypt(field));
            }
        }
        for field in asymmetric::EccSignField::ALL {
            if self.ecc_sign.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::EccSign(field));
            }
        }
        for field in asymmetric::Sm2EncryptField::ALL {
            if self.sm2_encrypt.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::Sm2Encrypt(field));
            }
        }
        for field in asymmetric::Sm2SignField::ALL {
            if self.sm2_sign.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::Sm2Sign(field));
            }
        }
        for field in asymmetric::KeyExchangeField::ALL {
            if self.key_exchange.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::KeyExchange(field));
            }
        }
        for field in csr::CsrField::ALL {
            if self.csr.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::Csr(field));
            }
        }
        for kind in [
            cert_parse::ParseKind::Csr,
            cert_parse::ParseKind::Certificate,
        ] {
            for field in cert_parse::ParseField::ALL {
                if self.parse_state(kind).field(field).focus.is_focused(window) {
                    return Some(input_target::InputTarget::Parse(kind, field));
                }
            }
        }
        for field in cert_chain::ChainField::ALL {
            if self.cert_chain.field(field).focus.is_focused(window) {
                return Some(input_target::InputTarget::Chain(field));
            }
        }
        None
    }
}

pub fn run() {
    application().run(|cx: &mut App| {
        cx.set_app_identity("xxyxuxiya.CryptographyToolsRust", "Cryptography Tools");
        cx.bind_keys([
            KeyBinding::new("backspace", input::Backspace, None),
            KeyBinding::new("delete", input::Delete, None),
            KeyBinding::new("left", input::Left, None),
            KeyBinding::new("right", input::Right, None),
            KeyBinding::new("home", input::Home, None),
            KeyBinding::new("end", input::End, None),
            KeyBinding::new("enter", input::Enter, None),
            KeyBinding::new("ctrl-a", input::SelectAll, None),
            KeyBinding::new("ctrl-c", input::Copy, None),
            KeyBinding::new("ctrl-v", input::Paste, None),
            KeyBinding::new("ctrl-x", input::Cut, None),
        ]);
        let window_size = platform::initial_window_size(cx);
        let bounds = Bounds::centered(None, window_size, cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    appears_transparent: true,
                    ..Default::default()
                }),
                app_id: Some("cryptography-tools-rust".into()),
                icon: window_icon(),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|cx| RootView {
                    crypto_backend: crypto::backend_version(),
                    dark: true,
                    expanded: [true; 4],
                    selected: Some("AES加解密"),
                    aes: symmetric::CipherState::new(symmetric::CipherKind::Aes, cx),
                    sm4: symmetric::CipherState::new(symmetric::CipherKind::Sm4, cx),
                    digest: digest::DigestState::new(cx),
                    mac: mac::MacState::new(cx),
                    kdf: kdf::KdfState::new(cx),
                    rsa_encrypt: asymmetric::RsaEncryptState::new(cx),
                    rsa_sign: asymmetric::RsaSignState::new(cx),
                    ecc_encrypt: asymmetric::EccEncryptState::new(cx),
                    ecc_sign: asymmetric::EccSignState::new(cx),
                    sm2_encrypt: asymmetric::Sm2EncryptState::new(cx),
                    sm2_sign: asymmetric::Sm2SignState::new(cx),
                    key_exchange: asymmetric::KeyExchangeState::new(cx),
                    csr: csr::CsrState::new(cx),
                    csr_parse: cert_parse::ParseState::new(cx, cert_parse::ParseKind::Csr),
                    certificate_parse: cert_parse::ParseState::new(
                        cx,
                        cert_parse::ParseKind::Certificate,
                    ),
                    cert_chain: cert_chain::ChainState::new(cx),
                })
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

fn window_icon() -> Option<Arc<image::RgbaImage>> {
    image::load_from_memory(include_bytes!("../../assets/icon.png"))
        .ok()
        .map(|icon| Arc::new(icon.to_rgba8()))
}
