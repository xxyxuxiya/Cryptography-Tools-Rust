//! 证书链下载页面。

use std::path::PathBuf;

use gpui::{Context, Div, Stateful, Window, div, prelude::*, px, rgb};

use super::Palette;
use super::RootView;
use super::asymmetric::{render_status_bar, section_label, set_content};
use super::input::InputState;
use super::input_target::InputTarget;
use super::input_view::CONTROL_HEIGHT;
use crate::crypto::cert_chain::CertificateChain;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum ChainField {
    Domain,
    Detail,
}

impl ChainField {
    pub(in crate::ui) const ALL: [Self; 2] = [Self::Domain, Self::Detail];

    pub(in crate::ui) fn id(self) -> &'static str {
        match self {
            Self::Domain => "chain-domain",
            Self::Detail => "chain-detail",
        }
    }

    pub(in crate::ui) fn multiline(self) -> bool {
        self == Self::Detail
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::Domain => "例如：example.com",
            Self::Detail => "证书详情",
        }
    }
}

pub(in crate::ui) struct ChainState {
    domain: InputState,
    detail: InputState,
    separate_files: bool,
    chain: Option<CertificateChain>,
    active_sheet: usize,
    message: String,
    message_is_error: bool,
}

impl ChainState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>) -> Self {
        let mut detail = InputState::new(cx);
        detail.read_only = true;
        Self {
            domain: InputState::new(cx),
            detail,
            separate_files: false,
            chain: None,
            active_sheet: 0,
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: ChainField) -> &InputState {
        match field {
            ChainField::Domain => &self.domain,
            ChainField::Detail => &self.detail,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: ChainField) -> &mut InputState {
        match field {
            ChainField::Domain => &mut self.domain,
            ChainField::Detail => &mut self.detail,
        }
    }

    fn select_sheet(&mut self, index: usize) {
        let Some(chain) = &self.chain else { return };
        let Some(sheet) = chain.sheets.get(index) else {
            return;
        };
        self.active_sheet = index;
        let detail = sheet.detail.clone();
        set_content(&mut self.detail, detail);
    }

    fn download_payload(&self) -> Result<(Vec<u8>, String), String> {
        let chain = self
            .chain
            .as_ref()
            .ok_or_else(|| "请先获取证书链".to_string())?;
        let host = sanitize_domain(&self.domain.content);
        if self.separate_files {
            Ok((chain.to_zip()?, format!("{host}-chain.zip")))
        } else {
            Ok((
                chain.bundle_pem.as_bytes().to_vec(),
                format!("{host}-chain.pem"),
            ))
        }
    }
}

fn sanitize_domain(input: &str) -> String {
    let value = input.trim();
    let value = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value);
    let value = value.split('/').next().unwrap_or(value);
    let value = value.split(':').next().unwrap_or(value);
    let cleaned: String = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.chars().all(|ch| ch == '_') {
        "certificate".into()
    } else {
        cleaned
    }
}

fn default_save_directory() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

impl RootView {
    fn fetch_cert_chain(&mut self, cx: &mut Context<Self>) {
        let domain = self.cert_chain.domain.content.clone();
        self.cert_chain.message = "正在获取证书链...".into();
        self.cert_chain.message_is_error = false;
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { CertificateChain::fetch(&domain) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| {
                view.apply_cert_chain(result);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn apply_cert_chain(&mut self, result: Result<CertificateChain, String>) {
        match result {
            Ok(chain) => {
                let count = chain.sheets.len();
                let detail = chain
                    .sheets
                    .first()
                    .map(|sheet| sheet.detail.clone())
                    .unwrap_or_default();
                set_content(&mut self.cert_chain.detail, detail);
                self.cert_chain.active_sheet = 0;
                self.cert_chain.chain = Some(chain);
                self.cert_chain.message = format!("证书链获取成功，共 {count} 张证书");
                self.cert_chain.message_is_error = false;
            }
            Err(error) => {
                self.cert_chain.chain = None;
                self.cert_chain.active_sheet = 0;
                set_content(&mut self.cert_chain.detail, String::new());
                self.cert_chain.message = error;
                self.cert_chain.message_is_error = true;
            }
        }
    }

    fn download_cert_chain(&mut self, cx: &mut Context<Self>) {
        let (bytes, suggested_name) = match self.cert_chain.download_payload() {
            Ok(payload) => payload,
            Err(error) => {
                self.cert_chain.message = error;
                self.cert_chain.message_is_error = true;
                cx.notify();
                return;
            }
        };
        let directory = default_save_directory();
        let receiver = cx.prompt_for_new_path(&directory, Some(suggested_name.as_str()));
        cx.spawn(async move |this, cx| {
            let outcome = match receiver.await {
                Ok(Ok(Some(path))) => std::fs::write(&path, &bytes)
                    .map_err(|e| format!("保存文件失败: {e}"))
                    .map(|()| Some(path)),
                Ok(Ok(None)) => Ok(None),
                Ok(Err(error)) => Err(format!("保存文件对话框失败: {error}")),
                Err(_) => Err("保存文件对话框已关闭".into()),
            };
            this.update(cx, |view, cx| {
                match outcome {
                    Ok(Some(path)) => {
                        view.cert_chain.message = format!("已保存: {}", path.display());
                        view.cert_chain.message_is_error = false;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        view.cert_chain.message = error;
                        view.cert_chain.message_is_error = true;
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn render_chain_input(
        &self,
        field: ChainField,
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
            .child(self.render_input(InputTarget::Chain(field), false, false, window, palette, cx))
    }

    fn render_chain_checkbox(&self, palette: Palette, cx: &mut Context<Self>) -> Stateful<Div> {
        let checked = self.cert_chain.separate_files;
        div()
            .flex()
            .items_center()
            .gap(px(8.))
            .h(CONTROL_HEIGHT)
            .cursor_pointer()
            .id("chain-separate")
            .on_click(cx.listener(|view, _, _, cx| {
                view.cert_chain.separate_files = !view.cert_chain.separate_files;
                cx.notify();
            }))
            .child(
                div()
                    .w(px(16.))
                    .h(px(16.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_sm()
                    .border_1()
                    .border_color(if checked {
                        palette.accent
                    } else {
                        palette.border
                    })
                    .bg(if checked {
                        palette.accent
                    } else {
                        palette.input_bg
                    })
                    .text_xs()
                    .text_color(rgb(0xffffff))
                    .child(if checked { "✓" } else { "" }),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(palette.fg)
                    .child("分文件打包（ZIP）"),
            )
    }

    fn render_chain_sheets(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let state = &self.cert_chain;
        let Some(chain) = &state.chain else {
            return div();
        };
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .children(chain.sheets.iter().enumerate().map(|(index, sheet)| {
                let active = index == state.active_sheet;
                div()
                    .id(("chain-sheet", index))
                    .px_3()
                    .py(px(6.))
                    .rounded_md()
                    .border_1()
                    .border_color(if active {
                        palette.accent
                    } else {
                        palette.border
                    })
                    .bg(if active {
                        palette.selected_bg
                    } else {
                        palette.input_bg
                    })
                    .cursor_pointer()
                    .text_sm()
                    .text_color(palette.fg)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.cert_chain.select_sheet(index);
                        cx.notify();
                    }))
                    .child(sheet.role.clone())
            }))
    }

    pub(in crate::ui) fn render_cert_chain(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let state = &self.cert_chain;
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(20.))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .flex_wrap()
                    .items_end()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.))
                            .child(self.render_chain_input(
                                ChainField::Domain,
                                "域名",
                                window,
                                palette,
                                cx,
                            )),
                    )
                    .child(self.render_primary_button(
                        "chain-fetch",
                        "获取",
                        palette,
                        cx,
                        |view, cx| view.fetch_cert_chain(cx),
                    ))
                    .child(self.render_primary_button(
                        "chain-download",
                        "下载",
                        palette,
                        cx,
                        |view, cx| view.download_cert_chain(cx),
                    ))
                    .child(self.render_chain_checkbox(palette, cx)),
            )
            .child(self.render_chain_sheets(palette, cx))
            .child(
                self.render_chain_input(ChainField::Detail, "证书详情", window, palette, cx)
                    .flex_1()
                    .min_h(px(0.)),
            )
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }
}
