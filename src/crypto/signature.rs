//! DSA / EC / SM2 签名格式转换：ASN.1 DER 与定长 r||s。

pub type SignatureResult<T> = Result<T, String>;

fn read_tlv(input: &[u8], expected_tag: u8) -> SignatureResult<(&[u8], &[u8])> {
    let Some(&tag) = input.first() else {
        return Err("DER 签名解析失败: 数据为空".into());
    };
    if tag != expected_tag {
        return Err(format!(
            "DER 签名解析失败: 期望标签 0x{expected_tag:02x}，实际 0x{tag:02x}"
        ));
    }
    let (len, header_len) = parse_length(&input[1..])?;
    let content_start = 1 + header_len;
    let content_end = content_start
        .checked_add(len)
        .ok_or_else(|| "DER 签名解析失败: 长度溢出".to_string())?;
    if content_end > input.len() {
        return Err("DER 签名解析失败: 数据长度不足".into());
    }
    Ok((&input[content_start..content_end], &input[content_end..]))
}

fn parse_length(bytes: &[u8]) -> SignatureResult<(usize, usize)> {
    let Some(&first) = bytes.first() else {
        return Err("DER 签名解析失败: 缺少长度".into());
    };
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return Err("DER 签名解析失败: 非法长度编码".into());
    }
    if bytes[1] == 0 {
        return Err("DER 签名解析失败: 非最小长度编码".into());
    }
    let mut len = 0usize;
    for &byte in &bytes[1..1 + count] {
        len = (len << 8) | byte as usize;
    }
    if len < 0x80 {
        return Err("DER 签名解析失败: 非最小长度编码".into());
    }
    Ok((len, 1 + count))
}

fn parse_unsigned_integer(bytes: &[u8]) -> SignatureResult<Vec<u8>> {
    let Some(&first) = bytes.first() else {
        return Err("DER 签名解析失败: INTEGER 为空".into());
    };
    if first & 0x80 != 0 {
        return Err("DER 签名解析失败: INTEGER 为负数".into());
    }
    let mut value = bytes;
    while value.len() > 1 && value[0] == 0 {
        value = &value[1..];
    }
    Ok(value.to_vec())
}

fn parse_der(der: &[u8]) -> SignatureResult<(Vec<u8>, Vec<u8>)> {
    let (seq, rest) = read_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return Err("DER 签名解析失败: 末尾含多余数据".into());
    }
    let (r, rest) = read_tlv(seq, 0x02)?;
    let (s, rest) = read_tlv(rest, 0x02)?;
    if !rest.is_empty() {
        return Err("DER 签名解析失败: SEQUENCE 中含多余数据".into());
    }
    Ok((
        parse_unsigned_integer(r)?,
        parse_unsigned_integer(s)?,
    ))
}

fn pad_component(value: &[u8], component_len: usize) -> SignatureResult<Vec<u8>> {
    if value.len() > component_len {
        return Err(format!("签名分量长度超过 {component_len} 字节"));
    }
    let mut out = vec![0u8; component_len];
    out[component_len - value.len()..].copy_from_slice(value);
    Ok(out)
}

fn encode_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first_nonzero = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
    let significant = &bytes[first_nonzero..];
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
}

fn encode_integer(out: &mut Vec<u8>, value: &[u8]) {
    let mut start = 0;
    while start + 1 < value.len() && value[start] == 0 {
        start += 1;
    }
    let value = &value[start..];
    let needs_zero = value[0] & 0x80 != 0;
    out.push(0x02);
    encode_length(out, value.len() + usize::from(needs_zero));
    if needs_zero {
        out.push(0);
    }
    out.extend_from_slice(value);
}

pub fn der_to_raw(der: &[u8], component_len: usize) -> SignatureResult<Vec<u8>> {
    if component_len == 0 {
        return Err("签名分量长度必须大于 0".into());
    }
    let (r, s) = parse_der(der)?;
    let r = pad_component(&r, component_len)?;
    let s = pad_component(&s, component_len)?;
    let mut out = Vec::with_capacity(component_len * 2);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

pub fn raw_to_der(raw: &[u8], component_len: usize) -> SignatureResult<Vec<u8>> {
    if component_len == 0 || raw.len() != component_len * 2 {
        return Err(format!("r||s 长度需为 {} 字节", component_len * 2));
    }
    let r = &raw[..component_len];
    let s = &raw[component_len..];
    let mut body = Vec::new();
    encode_integer(&mut body, r);
    encode_integer(&mut body, s);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    encode_length(&mut out, body.len());
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_raw_roundtrip() {
        let mut raw = vec![0u8; 64];
        raw[31] = 1;
        raw[63] = 2;
        let der = raw_to_der(&raw, 32).unwrap();
        assert_eq!(der_to_raw(&der, 32).unwrap(), raw);
    }

    #[test]
    fn rejects_bad_der() {
        assert!(der_to_raw(b"bad", 32).is_err());
        assert!(raw_to_der(&[0u8; 63], 32).is_err());
        assert!(der_to_raw(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01], 32).is_err());
    }
}
