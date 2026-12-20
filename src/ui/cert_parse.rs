//! 证书解析与 CSR 解析页面。

use std::path::Path;

use gpui::{Context, Div, PathPromptOptions, Window, div, prelude::*, px};

use super::Palette;
use super::RootView;
use super::asymmetric::{render_select, render_status_bar, section_label, set_content};
use super::input::InputState;
use super::input_target::InputTarget;
use crate::crypto::cert::{CertInputFormat, CertParseOutput, CertParser};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::ui) enum ParseKind {
    Csr,
    Certificate,
}

impl ParseKind {
    fn is_csr(self) -> bool {
        self == Self::Csr
    }

    fn parse(self, format: CertInputFormat, input: &str) -> Result<CertParseOutput, String> {
        match self {
            Self::Csr => CertParser::parse_csr(format, input),
            Self::Certificate => CertParser::parse_certificate(format, input),
        }
    }
}

const FORMAT_LABELS: [&str; 3] = ["PEM", "DER Base64", "DER Hex"];
const FORMATS: [CertInputFormat; 3] = [
    CertInputFormat::Pem,
    CertInputFormat::DerBase64,
    CertInputFormat::DerHex,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::ui) enum ParseField {
    Input,
    Output,
}

impl ParseField {
    pub(in crate::ui) const ALL: [Self; 2] = [Self::Input, Self::Output];

    pub(in crate::ui) fn id(self, kind: ParseKind) -> &'static str {
        match (kind, self) {
            (ParseKind::Csr, Self::Input) => "csr-parse-input",
            (ParseKind::Csr, Self::Output) => "csr-parse-output",
            (ParseKind::Certificate, Self::Input) => "cert-parse-input",
            (ParseKind::Certificate, Self::Output) => "cert-parse-output",
        }
    }

    pub(in crate::ui) fn placeholder(self) -> &'static str {
        match self {
            Self::Input => "粘贴 PEM / DER Base64 / DER Hex 内容，或点击“打开文件”",
            Self::Output => "解析结果",
        }
    }
}

pub(in crate::ui) struct ParseState {
    kind: ParseKind,
    format_index: usize,
    open_dropdown: bool,
    input: InputState,
    output: InputState,
    message: String,
    message_is_error: bool,
}

impl ParseState {
    pub(in crate::ui) fn new(cx: &mut Context<RootView>, kind: ParseKind) -> Self {
        let mut output = InputState::new(cx);
        output.read_only = true;
        Self {
            kind,
            format_index: 0,
            open_dropdown: false,
            input: InputState::new(cx),
            output,
            message: String::new(),
            message_is_error: false,
        }
    }

    pub(in crate::ui) fn field(&self, field: ParseField) -> &InputState {
        match field {
            ParseField::Input => &self.input,
            ParseField::Output => &self.output,
        }
    }

    pub(in crate::ui) fn field_mut(&mut self, field: ParseField) -> &mut InputState {
        match field {
            ParseField::Input => &mut self.input,
            ParseField::Output => &mut self.output,
        }
    }

    fn toggle(&mut self) {
        self.open_dropdown = !self.open_dropdown;
    }

    fn select_format(&mut self, index: usize) {
        self.format_index = index;
        self.open_dropdown = false;
    }

    fn parse(&self) -> Result<CertParseOutput, String> {
        let format = FORMATS[self.format_index];
        self.kind.parse(format, &self.input.content)
    }

    fn set_file_content(&mut self, format_index: usize, content: String) {
        self.format_index = format_index;
        self.open_dropdown = false;
        set_content(&mut self.input, content);
    }
}

struct LoadedFile {
    format_index: usize,
    content: String,
    name: String,
}

fn load_parse_file(path: &Path) -> Result<LoadedFile, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取文件失败: {e}"))?;
    let (format, content) = CertParser::prepare_file_input(&bytes)?;
    let format_index = FORMATS
        .iter()
        .position(|candidate| *candidate == format)
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    Ok(LoadedFile {
        format_index,
        content,
        name,
    })
}

impl RootView {
    pub(in crate::ui) fn parse_state(&self, kind: ParseKind) -> &ParseState {
        match kind {
            ParseKind::Csr => &self.csr_parse,
            ParseKind::Certificate => &self.certificate_parse,
        }
    }

    pub(in crate::ui) fn parse_state_mut(&mut self, kind: ParseKind) -> &mut ParseState {
        match kind {
            ParseKind::Csr => &mut self.csr_parse,
            ParseKind::Certificate => &mut self.certificate_parse,
        }
    }

    fn parse_cert_page(&mut self, kind: ParseKind, cx: &mut Context<Self>) {
        let state = self.parse_state_mut(kind);
        match state.parse() {
            Ok(output) => {
                set_content(&mut state.output, output.to_text());
                state.message = if kind.is_csr() {
                    "CSR 解析成功".into()
                } else {
                    "证书解析成功".into()
                };
                state.message_is_error = false;
            }
            Err(error) => {
                set_content(&mut state.output, String::new());
                state.message = error;
                state.message_is_error = true;
            }
        }
        cx.notify();
    }

    fn open_parse_file(&mut self, kind: ParseKind, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("打开".into()),
        });
        cx.spawn(async move |this, cx| {
            let outcome = match receiver.await {
                Ok(Ok(Some(paths))) => match paths.first() {
                    Some(path) => load_parse_file(path).map(Some),
                    None => Ok(None),
                },
                Ok(Ok(None)) => Ok(None),
                Ok(Err(error)) => Err(format!("打开文件失败: {error}")),
                Err(_) => Err("文件选择对话框已关闭".into()),
            };
            this.update(cx, |view, cx| match outcome {
                Ok(Some(file)) => {
                    {
                        let state = view.parse_state_mut(kind);
                        state.set_file_content(file.format_index, file.content);
                        state.message = format!("已读取文件: {}", file.name);
                        state.message_is_error = false;
                    }
                    view.parse_cert_page(kind, cx);
                }
                Ok(None) => {}
                Err(error) => {
                    let state = view.parse_state_mut(kind);
                    state.message = error;
                    state.message_is_error = true;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(in crate::ui) fn render_csr_parse(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        self.render_parse_page(ParseKind::Csr, window, cx, palette)
    }

    pub(in crate::ui) fn render_certificate_parse(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        self.render_parse_page(ParseKind::Certificate, window, cx, palette)
    }

    fn render_parse_page(
        &self,
        kind: ParseKind,
        window: &Window,
        cx: &mut Context<Self>,
        palette: Palette,
    ) -> Div {
        let state = self.parse_state(kind);
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(20.))
            .child(self.render_parse_toolbar(kind, palette, cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .gap(px(16.))
                    .child(
                        self.render_parse_field(
                            kind,
                            ParseField::Input,
                            "输入内容（PEM / DER Base64 / DER Hex）",
                            window,
                            palette,
                            cx,
                        )
                        .flex_1()
                        .min_w(px(220.))
                        .min_h(px(0.)),
                    )
                    .child(
                        self.render_parse_field(
                            kind,
                            ParseField::Output,
                            "解析结果",
                            window,
                            palette,
                            cx,
                        )
                        .flex_1()
                        .min_w(px(220.))
                        .min_h(px(0.)),
                    ),
            )
            .child(render_status_bar(
                &state.message,
                state.message_is_error,
                palette,
            ))
    }

    fn render_parse_toolbar(
        &self,
        kind: ParseKind,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.parse_state(kind);
        let (format_id, open_id, parse_id) = if kind.is_csr() {
            ("csr-parse-format", "csr-parse-open", "csr-parse-action")
        } else {
            ("cert-parse-format", "cert-parse-open", "cert-parse-action")
        };
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(16.))
            .child(div().w(px(180.)).flex_none().child(render_select(
                palette,
                cx,
                format_id,
                "输入格式",
                &FORMAT_LABELS,
                state.format_index,
                state.open_dropdown,
                px(180.),
                move |view| view.parse_state_mut(kind).toggle(),
                move |view, index| view.parse_state_mut(kind).select_format(index),
            )))
            .child(self.render_primary_button(
                open_id,
                "打开文件",
                palette,
                cx,
                move |view, cx| view.open_parse_file(kind, cx),
            ))
            .child(
                self.render_primary_button(parse_id, "解析", palette, cx, move |view, cx| {
                    view.parse_cert_page(kind, cx)
                }),
            )
    }

    fn render_parse_field(
        &self,
        kind: ParseKind,
        field: ParseField,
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
                InputTarget::Parse(kind, field),
                false,
                false,
                window,
                palette,
                cx,
            ))
    }
}
