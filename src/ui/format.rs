//! 明文 / 密文数据格式：校验与编解码转换。

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::crypto as crypto_util;
use crate::ui::input::InputState;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum DataFormat {
    Ascii,
    Hex,
    Base64,
}

impl DataFormat {
    pub(in crate::ui) const ALL: [Self; 3] = [Self::Ascii, Self::Hex, Self::Base64];
}

pub(super) const FORMAT_LABELS: [&str; 3] = ["ASCII", "Hex", "Base64"];

pub(in crate::ui) const BINARY_FORMATS: [DataFormat; 2] = [DataFormat::Hex, DataFormat::Base64];
pub(in crate::ui) const BINARY_FORMAT_LABELS: [&str; 2] = ["Hex", "Base64"];

fn base64_is_valid(clean: &str) -> bool {
    if !clean.len().is_multiple_of(4)
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    {
        return false;
    }
    if let Some(pos) = clean.find('=')
        && (!clean[pos..].chars().all(|c| c == '=') || clean.len() - pos > 2)
    {
        return false;
    }
    STANDARD.decode(clean.as_bytes()).is_ok()
}

fn format_label(format: DataFormat) -> &'static str {
    FORMAT_LABELS[DataFormat::ALL
        .iter()
        .position(|candidate| *candidate == format)
        .unwrap()]
}

pub(in crate::ui) fn convert_text(
    state: &mut InputState,
    old_format: DataFormat,
    new_format: DataFormat,
    kind: &str,
) -> Result<(), String> {
    let content = state.content.clone();
    if content.is_empty() {
        return Ok(());
    }
    let old_label = format_label(old_format);
    let new_label = format_label(new_format);
    let bytes = decode_input(old_format, &content)
        .map_err(|e| format!("当前{kind}内容不是合法的 {old_label} 数据，未切换格式：{e}"))?;
    let converted = encode_output(new_format, &bytes)
        .map_err(|e| format!("当前{kind}内容无法转换为 {new_label}，未切换格式：{e}"))?;
    state.content = converted;
    state.cursor = state.content.len();
    state.clear_selection();
    Ok(())
}

pub(in crate::ui) fn validate_input(format: DataFormat, text: &str) -> Option<&'static str> {
    match format {
        DataFormat::Ascii => None,
        DataFormat::Hex => {
            if text.trim().is_empty() {
                None
            } else if crypto_util::hex_decode(text).is_err() {
                Some("不是合法的 Hex 字符串")
            } else {
                None
            }
        }
        DataFormat::Base64 => {
            let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if clean.is_empty() || base64_is_valid(&clean) {
                None
            } else {
                Some("不是合法的 Base64 字符串")
            }
        }
    }
}

pub(in crate::ui) fn decode_input(format: DataFormat, text: &str) -> Result<Vec<u8>, String> {
    match format {
        DataFormat::Ascii => Ok(text.as_bytes().to_vec()),
        DataFormat::Hex => crypto_util::hex_decode(text).map_err(|e| format!("输入数据：{e}")),
        DataFormat::Base64 => {
            let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if clean.is_empty() {
                return Ok(Vec::new());
            }
            if !base64_is_valid(&clean) {
                return Err("输入数据不是合法的 Base64 字符串".into());
            }
            STANDARD
                .decode(clean.as_bytes())
                .map_err(|_| "输入数据 Base64 解码失败".into())
        }
    }
}

pub(in crate::ui) fn encode_output(format: DataFormat, data: &[u8]) -> Result<String, String> {
    match format {
        DataFormat::Ascii => String::from_utf8(data.to_vec()).map_err(|_| {
            "结果不是合法的 UTF-8/ASCII 文本，请将对应数据格式改为 Hex 或 Base64".into()
        }),
        DataFormat::Hex => Ok(crypto_util::hex_encode(data)),
        DataFormat::Base64 => Ok(STANDARD.encode(data)),
    }
}
