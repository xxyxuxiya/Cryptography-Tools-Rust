//! CSR（PKCS#10 证书签名请求）生成：RSA / ECDSA / SM2。

use std::net::IpAddr;
use std::str::FromStr;

use der::asn1::{Any, BitString, Ia5String, ObjectIdentifier};
use der::{Decode, Encode, EncodePem};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::attr::{Attribute, Attributes};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};

use crate::crypto::digest::DigestAlgorithm;
use crate::crypto::ecc::{EcCurve, EccTool};
use crate::crypto::keypair::KeyPair;
use crate::crypto::rsa::{RsaSignPadding, RsaTool};
use crate::crypto::sm2::Sm2Tool;

pub type CsrResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CsrAlgorithm {
    Rsa,
    Ecdsa,
    Sm2,
}

#[derive(Clone, Debug, Default)]
pub struct CsrSubject {
    pub common_name: String,
    pub organization: String,
    pub organizational_unit: String,
    pub state: String,
    pub locality: String,
    pub country: String,
    pub email: String,
}

#[derive(Clone, Debug)]
pub struct CsrOptions {
    pub algorithm: CsrAlgorithm,
    pub rsa_bits: u32,
    pub curve: EcCurve,
    pub digest: DigestAlgorithm,
    pub subject: CsrSubject,
    pub san: String,
    pub password: String,
}

#[derive(Clone, Debug)]
pub struct CsrOutput {
    pub csr_pem: String,
    pub private_key_pem: String,
}

pub struct CsrTool;

impl CsrTool {
    pub fn generate(options: &CsrOptions) -> CsrResult<CsrOutput> {
        let subject = build_subject(&options.subject)?;
        let san = parse_san(&options.san)?;
        let keypair = generate_key_pair(options)?;
        let info = build_info(subject, san, &keypair.public_key)?;
        let info_der = info
            .to_der()
            .map_err(|e| format!("CSR 信息编码失败: {e}"))?;
        let (signature, algorithm) = sign_info(options, &keypair.private_key, &info_der)?;
        let request = CertReq {
            info,
            algorithm,
            signature: BitString::new(0, signature)
                .map_err(|e| format!("CSR 签名编码失败: {e}"))?,
        };
        let csr_pem = request
            .to_pem(LineEnding::LF)
            .map_err(|e| format!("CSR PEM 编码失败: {e}"))?;
        let private_key_pem = export_private_key(options, &keypair.private_key)?;
        Ok(CsrOutput {
            csr_pem,
            private_key_pem,
        })
    }
}

fn generate_key_pair(options: &CsrOptions) -> CsrResult<KeyPair> {
    match options.algorithm {
        CsrAlgorithm::Rsa => RsaTool::generate_key_pair(options.rsa_bits),
        CsrAlgorithm::Ecdsa => EccTool::generate_key_pair(options.curve),
        CsrAlgorithm::Sm2 => Sm2Tool::generate_key_pair(),
    }
}

fn build_info(
    subject: Name,
    san: Vec<GeneralName>,
    public_key_pem: &str,
) -> CsrResult<CertReqInfo> {
    let (_, document) =
        der::Document::from_pem(public_key_pem).map_err(|e| format!("公钥 PEM 解析失败: {e}"))?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(document.as_bytes())
        .map_err(|e| format!("公钥编码解析失败: {e}"))?;

    let mut attributes = Attributes::default();
    if !san.is_empty() {
        let extension: Extension = (&SubjectAltName(san))
            .to_extension(&subject, &[])
            .map_err(|e| format!("SAN 扩展编码失败: {e}"))?;
        let attribute: Attribute = ExtensionReq(vec![extension])
            .try_into()
            .map_err(|e| format!("扩展请求属性编码失败: {e}"))?;
        attributes
            .insert(attribute)
            .map_err(|e| format!("CSR 属性集合编码失败: {e}"))?;
    }

    Ok(CertReqInfo {
        version: Version::V1,
        subject,
        public_key,
        attributes,
    })
}

fn sign_info(
    options: &CsrOptions,
    private_key_pem: &str,
    info_der: &[u8],
) -> CsrResult<(Vec<u8>, AlgorithmIdentifierOwned)> {
    match options.algorithm {
        CsrAlgorithm::Rsa => {
            let signature = RsaTool::sign(
                private_key_pem,
                options.digest,
                RsaSignPadding::Pkcs1,
                info_der,
            )?;
            let algorithm = AlgorithmIdentifierOwned {
                oid: rsa_signature_oid(options.digest)?,
                parameters: Some(Any::null()),
            };
            Ok((signature, algorithm))
        }
        CsrAlgorithm::Ecdsa => {
            let signature = EccTool::sign(private_key_pem, options.digest, info_der)?;
            let algorithm = AlgorithmIdentifierOwned {
                oid: ecdsa_signature_oid(options.digest)?,
                parameters: None,
            };
            Ok((signature, algorithm))
        }
        CsrAlgorithm::Sm2 => {
            let signature = Sm2Tool::sign(private_key_pem, info_der)?;
            let algorithm = AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.156.10197.1.501"),
                parameters: None,
            };
            Ok((signature, algorithm))
        }
    }
}

fn rsa_signature_oid(digest: DigestAlgorithm) -> CsrResult<ObjectIdentifier> {
    let oid = match digest {
        DigestAlgorithm::Sha1 => "1.2.840.113549.1.1.5",
        DigestAlgorithm::Sha256 => "1.2.840.113549.1.1.11",
        DigestAlgorithm::Sha384 => "1.2.840.113549.1.1.12",
        DigestAlgorithm::Sha512 => "1.2.840.113549.1.1.13",
        DigestAlgorithm::Md5 | DigestAlgorithm::Sm3 => {
            return Err("RSA CSR 签名哈希仅支持 SHA-1 / SHA-256 / SHA-384 / SHA-512".into());
        }
    };
    Ok(ObjectIdentifier::new_unwrap(oid))
}

fn ecdsa_signature_oid(digest: DigestAlgorithm) -> CsrResult<ObjectIdentifier> {
    let oid = match digest {
        DigestAlgorithm::Sha1 => "1.2.840.10045.4.1",
        DigestAlgorithm::Sha256 => "1.2.840.10045.4.3.2",
        DigestAlgorithm::Sha384 => "1.2.840.10045.4.3.3",
        DigestAlgorithm::Sha512 => "1.2.840.10045.4.3.4",
        DigestAlgorithm::Md5 | DigestAlgorithm::Sm3 => {
            return Err("ECDSA CSR 签名哈希仅支持 SHA-1 / SHA-256 / SHA-384 / SHA-512".into());
        }
    };
    Ok(ObjectIdentifier::new_unwrap(oid))
}

fn build_subject(subject: &CsrSubject) -> CsrResult<Name> {
    let common_name = clean_domain(&subject.common_name);
    if common_name.is_empty() {
        return Err("通用名称 CN 不能为空".into());
    }
    let country = subject.country.trim().to_ascii_uppercase();
    if !country.is_empty()
        && !(country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err("国家代码 C 必须为 2 位字母（如 CN）".into());
    }
    let email = subject.email.trim();
    if !email.is_ascii() {
        return Err("邮箱 E 只能包含 ASCII 字符".into());
    }

    // RFC 4514 字符串从最具体到最一般，解析后反转得到 DER 顺序 C, ST, L, O, OU, CN, E
    let mut parts: Vec<String> = Vec::new();
    if !email.is_empty() {
        parts.push(format!("1.2.840.113549.1.9.1={}", escape_dn_value(email)));
    }
    parts.push(format!("CN={}", escape_dn_value(common_name)));
    push_dn_part(&mut parts, "OU", &subject.organizational_unit);
    push_dn_part(&mut parts, "O", &subject.organization);
    push_dn_part(&mut parts, "L", &subject.locality);
    push_dn_part(&mut parts, "ST", &subject.state);
    if !country.is_empty() {
        parts.push(format!("C={country}"));
    }
    Name::from_str(&parts.join(",")).map_err(|e| format!("Subject 解析失败: {e}"))
}

fn push_dn_part(parts: &mut Vec<String>, key: &str, value: &str) {
    let value = value.trim();
    if !value.is_empty() {
        parts.push(format!("{key}={}", escape_dn_value(value)));
    }
}

fn clean_domain(input: &str) -> &str {
    let value = input.trim();
    let value = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value);
    let value = value.split('/').next().unwrap_or(value);
    value.trim()
}

fn escape_dn_value(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut output = String::with_capacity(value.len());
    for (index, ch) in chars.iter().enumerate() {
        match ch {
            '#' if index == 0 => output.push_str("\\#"),
            ' ' if index == 0 || index + 1 == chars.len() => output.push_str("\\ "),
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => {
                output.push('\\');
                output.push(*ch);
            }
            ch if ch.is_control() => {
                for byte in ch.to_string().bytes() {
                    output.push_str(&format!("\\{byte:02x}"));
                }
            }
            ch => output.push(*ch),
        }
    }
    output
}

fn parse_san(input: &str) -> CsrResult<Vec<GeneralName>> {
    let mut names = Vec::new();
    for item in input.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Ok(ip) = item.parse::<IpAddr>() {
            names.push(GeneralName::from(ip));
            continue;
        }
        if item.contains('@') {
            let value = Ia5String::new(item)
                .map_err(|_| format!("备用名称不是有效的 ASCII 字符串: {item}"))?;
            names.push(GeneralName::Rfc822Name(value));
            continue;
        }
        let domain = clean_domain(item);
        if domain.is_empty() {
            continue;
        }
        if let Ok(ip) = domain.parse::<IpAddr>() {
            names.push(GeneralName::from(ip));
            continue;
        }
        let value = Ia5String::new(domain)
            .map_err(|_| format!("备用名称不是有效的 ASCII 字符串: {item}"))?;
        names.push(GeneralName::DnsName(value));
    }
    Ok(names)
}

fn export_private_key(options: &CsrOptions, private_key_pem: &str) -> CsrResult<String> {
    if options.password.is_empty() {
        return Ok(private_key_pem.to_string());
    }
    let password = options.password.as_bytes();
    let encrypted = match options.algorithm {
        CsrAlgorithm::Rsa => {
            let key = rsa::PrivateKey::from_pkcs8_pem(private_key_pem)
                .map_err(|e| format!("私钥解析失败: {e}"))?;
            key.to_pkcs8_encrypted_pem(password, LineEnding::LF)
        }
        CsrAlgorithm::Ecdsa => match options.curve {
            EcCurve::P256 => p256::SecretKey::from_pem(private_key_pem)
                .map_err(|e| format!("私钥解析失败: {e}"))?
                .to_pkcs8_encrypted_pem(password, LineEnding::LF),
            EcCurve::P384 => p384::SecretKey::from_pem(private_key_pem)
                .map_err(|e| format!("私钥解析失败: {e}"))?
                .to_pkcs8_encrypted_pem(password, LineEnding::LF),
            EcCurve::P521 => p521::SecretKey::from_pem(private_key_pem)
                .map_err(|e| format!("私钥解析失败: {e}"))?
                .to_pkcs8_encrypted_pem(password, LineEnding::LF),
            EcCurve::Secp256k1 => k256::SecretKey::from_pem(private_key_pem)
                .map_err(|e| format!("私钥解析失败: {e}"))?
                .to_pkcs8_encrypted_pem(password, LineEnding::LF),
        },
        CsrAlgorithm::Sm2 => sm2::SecretKey::from_pem(private_key_pem)
            .map_err(|e| format!("私钥解析失败: {e}"))?
            .to_pkcs8_encrypted_pem(password, LineEnding::LF),
    };
    encrypted
        .map(|pem| pem.to_string())
        .map_err(|e| format!("私钥加密失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;
    use spki::EncodePublicKey;
    use x509_cert::ext::pkix::name::DirectoryString;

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

    fn parse_csr(output: &CsrOutput) -> CertReq {
        CertReq::from_pem(&output.csr_pem).unwrap()
    }

    fn csr_info_der(csr: &CertReq) -> Vec<u8> {
        csr.info.to_der().unwrap()
    }

    #[test]
    fn rsa_csr_verifies_and_contains_subject() {
        let options = CsrOptions {
            algorithm: CsrAlgorithm::Rsa,
            rsa_bits: 2048,
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha256,
            subject: sample_subject(),
            san: "example.com, www.example.com, 192.0.2.1".into(),
            password: String::new(),
        };
        let output = CsrTool::generate(&options).unwrap();
        assert!(output.csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(output.private_key_pem.contains("BEGIN PRIVATE KEY"));

        let csr = parse_csr(&output);
        assert_eq!(csr.algorithm.oid.to_string(), "1.2.840.113549.1.1.11");
        let cn = csr.info.subject.common_name().unwrap().unwrap();
        assert!(matches!(cn, DirectoryString::Utf8String(value) if value == "example.com"));
        assert_eq!(csr.info.attributes.len(), 1);

        let private_key = rsa::PrivateKey::from_pkcs8_pem(&output.private_key_pem).unwrap();
        let public_pem = private_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let signature = csr.signature.as_bytes().unwrap();
        let info_der = csr_info_der(&csr);
        assert!(
            RsaTool::verify(
                &public_pem,
                DigestAlgorithm::Sha256,
                RsaSignPadding::Pkcs1,
                &info_der,
                signature
            )
            .unwrap()
        );
    }

    #[test]
    fn ecdsa_csr_supports_any_digest() {
        let options = CsrOptions {
            algorithm: CsrAlgorithm::Ecdsa,
            rsa_bits: 2048,
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha384,
            subject: sample_subject(),
            san: String::new(),
            password: String::new(),
        };
        let output = CsrTool::generate(&options).unwrap();
        let csr = parse_csr(&output);
        assert_eq!(csr.algorithm.oid.to_string(), "1.2.840.10045.4.3.3");
        assert!(csr.info.attributes.is_empty());

        let secret = p256::SecretKey::from_pem(&output.private_key_pem).unwrap();
        let public_pem = secret
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let signature = csr.signature.as_bytes().unwrap();
        let info_der = csr_info_der(&csr);
        assert!(
            EccTool::verify(&public_pem, DigestAlgorithm::Sha384, &info_der, signature).unwrap()
        );
    }

    #[test]
    fn sm2_csr_verifies() {
        let options = CsrOptions {
            algorithm: CsrAlgorithm::Sm2,
            rsa_bits: 2048,
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sm3,
            subject: sample_subject(),
            san: "example.com, admin@example.com".into(),
            password: String::new(),
        };
        let output = CsrTool::generate(&options).unwrap();
        let csr = parse_csr(&output);
        assert_eq!(csr.algorithm.oid.to_string(), "1.2.156.10197.1.501");

        let secret = sm2::SecretKey::from_pem(&output.private_key_pem).unwrap();
        let public_pem = secret
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let signature = csr.signature.as_bytes().unwrap();
        let info_der = csr_info_der(&csr);
        assert!(Sm2Tool::verify(&public_pem, &info_der, signature).unwrap());
    }

    #[test]
    fn csr_encrypts_private_key_with_password() {
        let options = CsrOptions {
            algorithm: CsrAlgorithm::Rsa,
            rsa_bits: 2048,
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha256,
            subject: sample_subject(),
            san: String::new(),
            password: "test-password".into(),
        };
        let output = CsrTool::generate(&options).unwrap();
        assert!(
            output
                .private_key_pem
                .contains("BEGIN ENCRYPTED PRIVATE KEY")
        );
        assert!(
            rsa::PrivateKey::from_pkcs8_encrypted_pem(
                &output.private_key_pem,
                "test-password".as_bytes()
            )
            .is_ok()
        );
        assert!(
            rsa::PrivateKey::from_pkcs8_encrypted_pem(
                &output.private_key_pem,
                "wrong-password".as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn csr_rejects_invalid_subject_and_digest() {
        let mut options = CsrOptions {
            algorithm: CsrAlgorithm::Ecdsa,
            rsa_bits: 2048,
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha256,
            subject: CsrSubject::default(),
            san: String::new(),
            password: String::new(),
        };
        assert!(CsrTool::generate(&options).is_err());

        options.subject.common_name = "example.com".into();
        options.subject.country = "CHN".into();
        assert!(CsrTool::generate(&options).is_err());

        options.subject.country = "CN".into();
        options.algorithm = CsrAlgorithm::Sm2;
        options.digest = DigestAlgorithm::Md5;
        // SM2 固定使用 SM3，忽略其他摘要设置
        assert!(CsrTool::generate(&options).is_ok());

        options.algorithm = CsrAlgorithm::Rsa;
        assert!(CsrTool::generate(&options).is_err());
    }
}
