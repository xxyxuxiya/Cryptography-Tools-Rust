//! 证书（X.509 / DER / PEM）与 CSR（PKCS#10）解析。

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use der::Decode;
use der::Encode;
use der::asn1::ObjectIdentifier;
use rsa::traits::PublicKeyParts;
use spki::DecodePublicKey;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage,
    KeyUsage, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, Extensions};
use x509_cert::request::CertReq;
use x509_cert::{Certificate, SubjectPublicKeyInfo, Version};

use crate::crypto::digest::{Digest, DigestAlgorithm};
use crate::crypto::ecc::EccTool;
use crate::crypto::rsa::{RsaSignPadding, RsaTool};
use crate::crypto::sm2::Sm2Tool;

pub type CertResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CertInputFormat {
    Pem,
    DerBase64,
    DerHex,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertParseOutput {
    pub overview: String,
    pub subject: String,
    pub issuer: String,
    pub validity: String,
    pub public_key: String,
    pub extensions: String,
    pub fingerprints: String,
    pub signature: String,
}

impl CertParseOutput {
    /// 拼装为单块可读文本；空字段（如 CSR 没有 Issuer / 有效期）不展示。
    pub fn to_text(&self) -> String {
        let entries = [
            ("概览", &self.overview),
            ("主体（Subject）", &self.subject),
            ("颁发者（Issuer）", &self.issuer),
            ("有效期", &self.validity),
            ("公钥", &self.public_key),
            ("扩展", &self.extensions),
            ("指纹", &self.fingerprints),
            ("签名", &self.signature),
        ];
        entries
            .into_iter()
            .filter(|(_, content)| !content.trim().is_empty())
            .map(|(title, content)| format!("【{title}】\n{content}"))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

pub struct CertParser;

impl CertParser {
    pub fn prepare_file_input(bytes: &[u8]) -> CertResult<(CertInputFormat, String)> {
        if bytes.is_empty() {
            return Err("文件内容为空".into());
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if trimmed.contains("-----BEGIN ") {
                    return Ok((CertInputFormat::Pem, trimmed.to_string()));
                }
                if let Ok(der) = decode_hex(trimmed)
                    && der.first() == Some(&0x30)
                {
                    return Ok((CertInputFormat::DerHex, trimmed.to_string()));
                }
                if let Ok(der) = decode_base64(trimmed)
                    && der.first() == Some(&0x30)
                {
                    return Ok((CertInputFormat::DerBase64, trimmed.to_string()));
                }
            }
        }
        if bytes.first() == Some(&0x30) {
            return Ok((CertInputFormat::DerBase64, STANDARD.encode(bytes)));
        }
        Err("无法识别文件格式（支持 PEM / DER / DER Base64 / DER Hex）".into())
    }

    pub fn parse_certificate(format: CertInputFormat, input: &str) -> CertResult<CertParseOutput> {
        let der = decode_input(format, input, "CERTIFICATE")?;
        Self::parse_certificate_der(&der)
    }

    pub fn parse_certificate_der(der: &[u8]) -> CertResult<CertParseOutput> {
        let certificate = Certificate::from_der(der).map_err(|e| format!("证书解析失败: {e}"))?;
        let tbs = certificate.tbs_certificate();
        let (public_key_text, public_pem) = public_key_info(tbs.subject_public_key_info())?;
        let signature_oid = certificate.signature_algorithm().oid.to_string();
        let signature_name = describe_signature_algorithm(&signature_oid);
        let signature = certificate.signature().as_bytes().unwrap_or_default();
        let verification = if tbs.issuer() == tbs.subject() {
            let tbs_der = tbs.to_der().map_err(|e| format!("TBS 证书编码失败: {e}"))?;
            verify_signature_text(&signature_oid, &public_pem, &tbs_der, signature)
        } else {
            "未校验（非自签证书，需要颁发者公钥）".into()
        };
        let extensions = tbs
            .extensions()
            .map(|items| format_extensions(items))
            .unwrap_or_default();
        let validity = tbs.validity();
        Ok(CertParseOutput {
            overview: format!(
                "版本: {}\n序列号: {}\n签名算法: {}",
                version_name(tbs.version()),
                colon_hex_upper(tbs.serial_number().as_bytes()),
                signature_name
            ),
            subject: format_name(tbs.subject()),
            issuer: format_name(tbs.issuer()),
            validity: format!(
                "生效时间: {}\n过期时间: {}",
                validity.not_before, validity.not_after
            ),
            public_key: public_key_text,
            extensions,
            fingerprints: fingerprints(der),
            signature: format!("签名算法: {signature_name}\n签名校验: {verification}"),
        })
    }

    pub fn parse_csr(format: CertInputFormat, input: &str) -> CertResult<CertParseOutput> {
        let der = decode_input(format, input, "CERTIFICATE REQUEST")?;
        let csr = CertReq::from_der(&der).map_err(|e| format!("CSR 解析失败: {e}"))?;
        let (public_key_text, public_pem) = public_key_info(&csr.info.public_key)?;
        let signature_oid = csr.algorithm.oid.to_string();
        let signature_name = describe_signature_algorithm(&signature_oid);
        let info_der = csr
            .info
            .to_der()
            .map_err(|e| format!("CSR 信息编码失败: {e}"))?;
        let signature = csr.signature.as_bytes().unwrap_or_default();
        let verification = verify_signature_text(&signature_oid, &public_pem, &info_der, signature);
        let extensions = csr_extensions(&csr.info.attributes);
        Ok(CertParseOutput {
            overview: format!("版本: v1\n签名算法: {signature_name}"),
            subject: format_name(&csr.info.subject),
            issuer: String::new(),
            validity: String::new(),
            public_key: public_key_text,
            extensions: format_extensions(&extensions),
            fingerprints: fingerprints(&der),
            signature: format!("签名算法: {signature_name}\n签名校验: {verification}"),
        })
    }
}

fn decode_input(format: CertInputFormat, input: &str, pem_label: &str) -> CertResult<Vec<u8>> {
    if input.trim().is_empty() {
        return Err("输入内容为空".into());
    }
    match format {
        CertInputFormat::Pem => decode_pem(input, pem_label),
        CertInputFormat::DerBase64 => decode_base64(input),
        CertInputFormat::DerHex => decode_hex(input),
    }
}

fn decode_pem(input: &str, label: &str) -> CertResult<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let start = input
        .find(&begin)
        .ok_or_else(|| format!("未找到 PEM 起始标记: {begin}"))?;
    let body_start = start + begin.len();
    let end_marker = format!("-----END {label}-----");
    let end = input[body_start..]
        .find(&end_marker)
        .ok_or_else(|| format!("未找到 PEM 结束标记: {end_marker}"))?;
    let body = &input[body_start..body_start + end];
    decode_base64(body)
}

fn decode_base64(input: &str) -> CertResult<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Err("输入内容为空".into());
    }
    STANDARD
        .decode(clean.as_bytes())
        .map_err(|e| format!("Base64 解码失败: {e}"))
}

fn decode_hex(input: &str) -> CertResult<Vec<u8>> {
    let trimmed = input.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if clean.is_empty() {
        return Err("输入内容为空".into());
    }
    crate::crypto::hex_decode(&clean).map_err(|e| format!("Hex 解码失败: {e}"))
}

fn version_name(version: Version) -> &'static str {
    match version {
        Version::V1 => "v1",
        Version::V2 => "v2",
        Version::V3 => "v3",
    }
}

fn format_name(name: &x509_cert::name::Name) -> String {
    let text = name.to_string();
    if text.is_empty() {
        "(空)".into()
    } else {
        text
    }
}

fn public_key_info(spki: &SubjectPublicKeyInfo) -> CertResult<(String, String)> {
    let der = spki
        .to_der()
        .map_err(|e| format!("公钥 DER 编码失败: {e}"))?;
    let pem = encode_pem("PUBLIC KEY", &der);
    let description = describe_public_key(spki, &der)?;
    Ok((format!("算法: {description}\nPEM:\n{pem}"), pem))
}

fn describe_public_key(spki: &SubjectPublicKeyInfo, der: &[u8]) -> CertResult<String> {
    let oid = spki.algorithm.oid.to_string();
    if oid == "1.2.840.113549.1.1.1" {
        let key = rsa::PublicKey::from_public_key_der(der)
            .map_err(|e| format!("RSA 公钥解析失败: {e}"))?;
        return Ok(format!("RSA {} 位", key.n().bit_width()));
    }
    if oid == "1.2.840.10045.2.1" {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
            .map(|curve_oid| curve_oid.to_string());
        return Ok(curve_name(curve.as_deref()).to_string());
    }
    Ok(format!("未知算法（OID {oid}）"))
}

fn curve_name(curve_oid: Option<&str>) -> &'static str {
    match curve_oid {
        Some("1.2.840.10045.3.1.7") => "ECDSA P-256（prime256v1）",
        Some("1.3.132.0.34") => "ECDSA P-384（secp384r1）",
        Some("1.3.132.0.35") => "ECDSA P-521（secp521r1）",
        Some("1.3.132.0.10") => "ECDSA secp256k1",
        Some("1.2.156.10197.1.301") => "SM2（SM2 曲线）",
        Some(_) => "ECC（未知曲线 OID）",
        None => "ECC（未指定曲线）",
    }
}

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        output.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        output.push('\n');
    }
    output.push_str(&format!("-----END {label}-----"));
    output
}

fn describe_signature_algorithm(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.4" => "MD5 with RSA",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA",
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.10045.4.1" => "SHA-1 with ECDSA",
        "1.2.840.10045.4.3.2" => "SHA-256 with ECDSA",
        "1.2.840.10045.4.3.3" => "SHA-384 with ECDSA",
        "1.2.840.10045.4.3.4" => "SHA-512 with ECDSA",
        "1.2.156.10197.1.501" => "SM3 with SM2",
        _ => return format!("未知签名算法（OID {oid}）"),
    };
    format!("{name}（{oid}）")
}

fn verify_signature_text(oid: &str, public_pem: &str, data: &[u8], signature: &[u8]) -> String {
    if signature.is_empty() {
        return "失败（签名为空）".into();
    }
    match verify_signature(oid, public_pem, data, signature) {
        Ok(true) => "通过".into(),
        Ok(false) => "失败（签名不匹配）".into(),
        Err(error) => format!("无法校验（{error}）"),
    }
}

fn verify_signature(
    oid: &str,
    public_pem: &str,
    data: &[u8],
    signature: &[u8],
) -> CertResult<bool> {
    if oid == "1.2.156.10197.1.501" {
        return Sm2Tool::verify(public_pem, data, signature);
    }
    let digest = match oid {
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => DigestAlgorithm::Sha1,
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => DigestAlgorithm::Sha256,
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => DigestAlgorithm::Sha384,
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => DigestAlgorithm::Sha512,
        _ => return Err(format!("不支持的签名算法 OID: {oid}")),
    };
    if oid.starts_with("1.2.840.113549.1.1.") {
        RsaTool::verify(public_pem, digest, RsaSignPadding::Pkcs1, data, signature)
    } else {
        EccTool::verify(public_pem, digest, data, signature)
    }
}

fn fingerprints(der: &[u8]) -> String {
    let mut lines = Vec::new();
    for (label, algorithm) in [
        ("SHA-256", DigestAlgorithm::Sha256),
        ("SHA-1", DigestAlgorithm::Sha1),
        ("MD5", DigestAlgorithm::Md5),
    ] {
        let digest = Digest::hash(algorithm, der).unwrap_or_default();
        lines.push(format!("{label}: {}", colon_hex_upper(&digest)));
    }
    lines.join("\n")
}

fn colon_hex_upper(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn csr_extensions(attributes: &x509_cert::attr::Attributes) -> Vec<Extension> {
    let mut result = Vec::new();
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != "1.2.840.113549.1.9.14" {
            continue;
        }
        for value in attribute.values.iter() {
            if let Ok(extensions) = value.decode_as::<Extensions>() {
                result.extend(extensions);
            }
        }
    }
    result
}

fn format_extensions(extensions: &[Extension]) -> String {
    if extensions.is_empty() {
        return String::new();
    }
    extensions
        .iter()
        .map(format_extension)
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_extension(extension: &Extension) -> String {
    let critical = if extension.critical {
        " [critical]"
    } else {
        ""
    };
    let oid = extension.extn_id.to_string();
    let value = extension.extn_value.as_bytes();
    match oid.as_str() {
        "2.5.29.19" => format!(
            "Basic Constraints{critical}: {}",
            decode_basic_constraints(value)
        ),
        "2.5.29.15" => format!("Key Usage{critical}: {}", decode_key_usage(value)),
        "2.5.29.37" => format!("Extended Key Usage{critical}: {}", decode_eku(value)),
        "2.5.29.17" => format!("Subject Alternative Name{critical}: {}", decode_san(value)),
        "2.5.29.14" => format!("Subject Key Identifier{critical}: {}", decode_ski(value)),
        "2.5.29.35" => format!("Authority Key Identifier{critical}: {}", decode_aki(value)),
        "1.3.6.1.5.5.7.1.1" => format!(
            "Authority Information Access{critical}: {}",
            decode_aia(value)
        ),
        _ => format!(
            "未知扩展{critical}: OID {oid}, 值 {}",
            colon_hex_upper(value)
        ),
    }
}

fn decode_basic_constraints(value: &[u8]) -> String {
    match BasicConstraints::from_der(value) {
        Ok(constraints) => {
            let mut parts = vec![format!(
                "CA={}",
                if constraints.ca { "TRUE" } else { "FALSE" }
            )];
            if let Some(path_len) = constraints.path_len_constraint {
                parts.push(format!("pathLen={path_len}"));
            }
            parts.join(", ")
        }
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_key_usage(value: &[u8]) -> String {
    match KeyUsage::from_der(value) {
        Ok(usage) => {
            let mut names = Vec::new();
            if usage.digital_signature() {
                names.push("Digital Signature");
            }
            if usage.non_repudiation() {
                names.push("Non Repudiation");
            }
            if usage.key_encipherment() {
                names.push("Key Encipherment");
            }
            if usage.data_encipherment() {
                names.push("Data Encipherment");
            }
            if usage.key_agreement() {
                names.push("Key Agreement");
            }
            if usage.key_cert_sign() {
                names.push("Certificate Sign");
            }
            if usage.crl_sign() {
                names.push("CRL Sign");
            }
            if usage.encipher_only() {
                names.push("Encipher Only");
            }
            if usage.decipher_only() {
                names.push("Decipher Only");
            }
            if names.is_empty() {
                "（无）".into()
            } else {
                names.join(", ")
            }
        }
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_eku(value: &[u8]) -> String {
    match ExtendedKeyUsage::from_der(value) {
        Ok(usage) => usage
            .0
            .iter()
            .map(|oid| match oid.to_string().as_str() {
                "1.3.6.1.5.5.7.3.1" => "TLS Web Server Authentication".to_string(),
                "1.3.6.1.5.5.7.3.2" => "TLS Web Client Authentication".to_string(),
                "1.3.6.1.5.5.7.3.3" => "Code Signing".to_string(),
                "1.3.6.1.5.5.7.3.4" => "E-mail Protection".to_string(),
                "1.3.6.1.5.5.7.3.8" => "Time Stamping".to_string(),
                "1.3.6.1.5.5.7.3.9" => "OCSP Signing".to_string(),
                "2.5.29.37.0" => "Any Extended Key Usage".to_string(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_san(value: &[u8]) -> String {
    match SubjectAltName::from_der(value) {
        Ok(san) => san
            .0
            .iter()
            .map(format_general_name)
            .collect::<Vec<_>>()
            .join(", "),
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_ski(value: &[u8]) -> String {
    match SubjectKeyIdentifier::from_der(value) {
        Ok(identifier) => colon_hex_upper(identifier.0.as_bytes()),
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_aki(value: &[u8]) -> String {
    match AuthorityKeyIdentifier::from_der(value) {
        Ok(identifier) => {
            let mut parts = Vec::new();
            if let Some(key_id) = identifier.key_identifier {
                parts.push(format!("keyid: {}", colon_hex_upper(key_id.as_bytes())));
            }
            if let Some(issuer) = identifier.authority_cert_issuer {
                let names = issuer
                    .iter()
                    .map(format_general_name)
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!("issuer: {names}"));
            }
            if let Some(serial) = identifier.authority_cert_serial_number {
                parts.push(format!("serial: {}", colon_hex_upper(serial.as_bytes())));
            }
            if parts.is_empty() {
                "（空）".into()
            } else {
                parts.join(", ")
            }
        }
        Err(error) => format!("解析失败: {error}"),
    }
}

fn decode_aia(value: &[u8]) -> String {
    match AuthorityInfoAccessSyntax::from_der(value) {
        Ok(access) => access
            .0
            .iter()
            .map(|description| {
                let method = match description.access_method.to_string().as_str() {
                    "1.3.6.1.5.5.7.48.1" => "OCSP",
                    "1.3.6.1.5.5.7.48.2" => "CA Issuers",
                    _ => "访问方法",
                };
                format!(
                    "{method}: {}",
                    format_general_name(&description.access_location)
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
        Err(error) => format!("解析失败: {error}"),
    }
}

fn format_general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::OtherName(_) => "OtherName".into(),
        GeneralName::Rfc822Name(value) => format!("email: {}", value.as_str()),
        GeneralName::DnsName(value) => format!("DNS: {}", value.as_str()),
        GeneralName::DirectoryName(value) => format!("DirName: {value}"),
        GeneralName::EdiPartyName(_) => "EdiPartyName".into(),
        GeneralName::UniformResourceIdentifier(value) => format!("URI: {}", value.as_str()),
        GeneralName::IpAddress(value) => format!("IP: {}", format_ip(value.as_bytes())),
        GeneralName::RegisteredId(oid) => format!("RID: {oid}"),
    }
}

fn format_ip(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Ipv6Addr::from(octets).to_string()
        }
        _ => colon_hex_upper(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::csr::{CsrAlgorithm, CsrOptions, CsrSubject, CsrTool};
    use crate::crypto::ecc::EcCurve;

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIEGDCCAwCgAwIBAgIUG4TF+HTcWx3DGbbdUKnXi9AISWswDQYJKoZIhvcNAQEL
BQAwcTELMAkGA1UEBhMCQ04xETAPBgNVBAgMCFNoYW5naGFpMREwDwYDVQQHDAhT
aGFuZ2hhaTEUMBIGA1UECgwLRXhhbXBsZSBJbmMxEDAOBgNVBAsMB0lUIERlcHQx
FDASBgNVBAMMC2V4YW1wbGUuY29tMB4XDTI2MTIyMDA1NDA0NFoXDTI3MTIyMDA1
NDA0NFowcTELMAkGA1UEBhMCQ04xETAPBgNVBAgMCFNoYW5naGFpMREwDwYDVQQH
DAhTaGFuZ2hhaTEUMBIGA1UECgwLRXhhbXBsZSBJbmMxEDAOBgNVBAsMB0lUIERl
cHQxFDASBgNVBAMMC2V4YW1wbGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAsWfkTxzh/oMSmCoXPRtWPnv1u2oO2IRwICkVGBzPnFsRRdXmaLOO
mHMToFNnnUjiGwj2ikvHrWuSvmwB4W8TxTxXgPQFIcrGYHgIMNvPQQ7ZLiQp4bmI
SMjjS1hVoelinAYUOEZxk+yVudN/6POoWDQLeX5JHPEVPy0BoidXF4gxndgbiNxR
Wej8AsNKwv3IM+k+zXyVrhw9HAXe0EngkX6cuQYPaQn/psuwyeIyQkQBntfpu4xL
QwBruvc5ql0LVOir3SopF93MPyjxNbRrVhH66kW6NoZMrNFR47MqBmEQI7bCNPcg
fXF8ZzEaqTpmEteOcnhnYFtj6N4RcZZ2CwIDAQABo4GnMIGkMEAGA1UdEQQ5MDeC
C2V4YW1wbGUuY29tgg93d3cuZXhhbXBsZS5jb22HBMAAAgGBEWFkbWluQGV4YW1w
bGUuY29tMA4GA1UdDwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYB
BQUHAwIwEgYDVR0TAQH/BAgwBgEB/wIBATAdBgNVHQ4EFgQU0/VrgOOWbM2CQ6DH
9BNgWYi2SLQwDQYJKoZIhvcNAQELBQADggEBAIienkuqxDWutS/mWxhATCljXerM
VqTvAB+wK7njdP0cR51QPcNekPASIlYw3LyVRzAGwKoPrh4m2tZev+KfbYcI3biO
pFDKHnPQXiHmeAp3DfMRML/CpFuFRuWQk6bBJJ7rh7m6xf2poN8mCgCbcsDlZ/pU
bBvmdtQVPNimM85fP3w0CV08Fk1SJZ554aXaxmfD3AwaPFFmy9h2rackTcjijUPh
/o/lyyhTRlYCUf9fQDAisOipnB5hBcFhjbmRT1tP/fhc7J+JD4vGLDsqMj9+Cel5
73bC3E93aLz9CWMZA3JvbWOftCOy68dxR3Z8/a1GZr09XJebxc1KkhjN0jk=
-----END CERTIFICATE-----";

    fn sample_subject() -> CsrSubject {
        CsrSubject {
            common_name: "example.com".into(),
            organization: "Example Inc".into(),
            organizational_unit: "IT Dept".into(),
            state: "Shanghai".into(),
            locality: "Shanghai".into(),
            country: "CN".into(),
            email: "admin@example.com".into(),
        }
    }

    fn assert_certificate_output(output: &CertParseOutput) {
        assert!(output.overview.contains("版本: v3"));
        assert!(output.overview.contains("1B:84:C5:F8"));
        assert!(output.overview.contains("SHA-256 with RSA"));
        assert!(output.subject.contains("CN=example.com"));
        assert!(output.subject.contains("O=Example Inc"));
        assert!(output.subject.contains("C=CN"));
        assert_eq!(output.subject, output.issuer);
        assert!(output.validity.contains("生效时间:"));
        assert!(output.validity.contains("过期时间:"));
        assert!(output.public_key.contains("算法: RSA 2048"));
        assert!(output.public_key.contains("BEGIN PUBLIC KEY"));
        assert_certificate_extensions(&output.extensions);
        assert_certificate_fingerprints(&output.fingerprints);
        assert!(output.signature.contains("SHA-256 with RSA"));
        assert!(output.signature.contains("签名校验: 通过"));
        let text = output.to_text();
        assert!(text.contains("【概览】"));
        assert!(text.contains("【颁发者（Issuer）】"));
        assert!(text.contains("【有效期】"));
    }

    fn assert_certificate_extensions(extensions: &str) {
        assert!(extensions.contains("DNS: example.com"));
        assert!(extensions.contains("IP: 192.0.2.1"));
        assert!(extensions.contains("email: admin@example.com"));
        assert!(extensions.contains("Key Usage [critical]"));
        assert!(extensions.contains("Digital Signature"));
        assert!(extensions.contains("CA=TRUE, pathLen=1"));
        assert!(extensions.contains("TLS Web Server Authentication"));
        assert!(extensions.contains("Subject Key Identifier"));
    }

    fn assert_certificate_fingerprints(fingerprints: &str) {
        assert!(fingerprints.contains(
            "SHA-256: D1:B9:4E:EC:45:7A:34:EE:D1:2E:CD:19:B6:1E:89:99:50:58:22:0C:AB:4B:D4:31:AC:89:5E:BA:C7:B1:94:46"
        ));
        assert!(
            fingerprints
                .contains("SHA-1: 2E:51:9F:1D:0B:CD:31:F4:02:12:E9:23:55:87:61:E2:E0:00:B7:7A")
        );
        assert!(fingerprints.contains("MD5: 5E:D4:44:DB:42:89:3F:83:BC:F6:6F:29:F1:5D:97:EB"));
    }

    #[test]
    fn parse_certificate_all_encodings() {
        let der = decode_input(CertInputFormat::Pem, TEST_CERT_PEM, "CERTIFICATE").unwrap();
        let base64_input = STANDARD.encode(&der);
        let hex_input = crate::crypto::hex_encode(&der);
        for (format, input) in [
            (CertInputFormat::Pem, TEST_CERT_PEM.to_string()),
            (CertInputFormat::DerBase64, base64_input),
            (CertInputFormat::DerHex, hex_input),
        ] {
            let output = CertParser::parse_certificate(format, &input).unwrap();
            assert_certificate_output(&output);
        }
    }

    #[test]
    fn parse_csr_all_algorithms_and_encodings() {
        let base = |algorithm, curve, digest| CsrOptions {
            algorithm,
            rsa_bits: 2048,
            curve,
            digest,
            subject: sample_subject(),
            san: "example.com, 192.0.2.1".into(),
            password: String::new(),
        };

        let rsa = CsrTool::generate(&base(
            CsrAlgorithm::Rsa,
            EcCurve::P256,
            DigestAlgorithm::Sha256,
        ))
        .unwrap();
        let output = CertParser::parse_csr(CertInputFormat::Pem, &rsa.csr_pem).unwrap();
        assert!(output.overview.contains("签名算法: SHA-256 with RSA"));
        assert!(output.subject.contains("CN=example.com"));
        assert!(output.public_key.contains("算法: RSA 2048"));
        assert!(output.extensions.contains("DNS: example.com"));
        assert!(output.extensions.contains("IP: 192.0.2.1"));
        assert!(output.signature.contains("签名校验: 通过"));
        assert!(output.issuer.is_empty());
        assert!(output.validity.is_empty());
        let text = output.to_text();
        assert!(text.contains("【主体（Subject）】"));
        assert!(!text.contains("颁发者"));
        assert!(!text.contains("有效期"));

        let ecdsa = CsrTool::generate(&base(
            CsrAlgorithm::Ecdsa,
            EcCurve::P384,
            DigestAlgorithm::Sha384,
        ))
        .unwrap();
        let der =
            decode_input(CertInputFormat::Pem, &ecdsa.csr_pem, "CERTIFICATE REQUEST").unwrap();
        let output =
            CertParser::parse_csr(CertInputFormat::DerBase64, &STANDARD.encode(&der)).unwrap();
        assert!(output.public_key.contains("算法: ECDSA P-384"));
        assert!(output.signature.contains("SHA-384 with ECDSA"));
        assert!(output.signature.contains("签名校验: 通过"));

        let sm2 = CsrTool::generate(&base(
            CsrAlgorithm::Sm2,
            EcCurve::P256,
            DigestAlgorithm::Sm3,
        ))
        .unwrap();
        let der = decode_input(CertInputFormat::Pem, &sm2.csr_pem, "CERTIFICATE REQUEST").unwrap();
        let output =
            CertParser::parse_csr(CertInputFormat::DerHex, &crate::crypto::hex_encode(&der))
                .unwrap();
        assert!(output.public_key.contains("算法: SM2"));
        assert!(output.signature.contains("SM3 with SM2"));
        assert!(output.signature.contains("签名校验: 通过"));
    }

    #[test]
    fn prepare_file_input_recognizes_formats() {
        let der = decode_input(CertInputFormat::Pem, TEST_CERT_PEM, "CERTIFICATE").unwrap();

        let (format, content) = CertParser::prepare_file_input(TEST_CERT_PEM.as_bytes()).unwrap();
        assert_eq!(format, CertInputFormat::Pem);
        assert!(content.starts_with("-----BEGIN CERTIFICATE-----"));

        let (format, content) = CertParser::prepare_file_input(&der).unwrap();
        assert_eq!(format, CertInputFormat::DerBase64);
        assert_eq!(STANDARD.decode(content).unwrap(), der);

        let base64_bytes = STANDARD.encode(&der).into_bytes();
        let (format, _) = CertParser::prepare_file_input(&base64_bytes).unwrap();
        assert_eq!(format, CertInputFormat::DerBase64);

        let hex_bytes = crate::crypto::hex_encode(&der).into_bytes();
        let (format, _) = CertParser::prepare_file_input(&hex_bytes).unwrap();
        assert_eq!(format, CertInputFormat::DerHex);

        assert!(CertParser::prepare_file_input(b"not a certificate").is_err());
        assert!(CertParser::prepare_file_input(b"").is_err());
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(CertParser::parse_certificate(CertInputFormat::Pem, "abc").is_err());
        assert!(CertParser::parse_certificate(CertInputFormat::DerBase64, "!!!").is_err());
        assert!(CertParser::parse_certificate(CertInputFormat::DerHex, "zz").is_err());
        assert!(CertParser::parse_csr(CertInputFormat::Pem, TEST_CERT_PEM).is_err());
        assert!(CertParser::parse_certificate(CertInputFormat::Pem, TEST_CERT_PEM).is_ok());
    }
}
