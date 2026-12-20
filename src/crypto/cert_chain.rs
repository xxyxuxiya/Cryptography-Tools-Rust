//! 证书链获取（TLS 握手）与 PEM / ZIP 导出。

use std::io::{Cursor, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use x509_cert::Certificate;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::crypto::cert::{CertParser, encode_pem};

pub type ChainResult<T> = Result<T, String>;

#[derive(Clone, Debug)]
pub struct CertificateSheet {
    pub role: String,
    pub file_name: String,
    pub pem: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct CertificateChain {
    pub sheets: Vec<CertificateSheet>,
    pub bundle_pem: String,
}

#[derive(Clone, Debug)]
struct ChainEntry {
    der: Vec<u8>,
    subject: String,
    issuer: String,
    self_signed: bool,
}

impl CertificateChain {
    pub fn fetch(domain: &str) -> ChainResult<Self> {
        let (host, port) = parse_domain(domain)?;
        let ders = fetch_tls_chain(&host, port)?;
        if ders.is_empty() {
            return Err("服务器未提供证书".into());
        }
        let entries = ders
            .iter()
            .map(|der| parse_entry(der))
            .collect::<ChainResult<Vec<_>>>()?;
        build_chain(order_chain(entries))
    }

    pub fn to_zip(&self) -> ChainResult<Vec<u8>> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for sheet in &self.sheets {
            writer
                .start_file(sheet.file_name.as_str(), options)
                .map_err(|e| format!("ZIP 打包失败: {e}"))?;
            writer
                .write_all(sheet.pem.as_bytes())
                .map_err(|e| format!("ZIP 写入失败: {e}"))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("ZIP 写入失败: {e}"))?;
        }
        let cursor = writer.finish().map_err(|e| format!("ZIP 写入失败: {e}"))?;
        Ok(cursor.into_inner())
    }
}

fn parse_domain(input: &str) -> ChainResult<(String, u16)> {
    let value = input.trim();
    if value.is_empty() {
        return Err("请输入域名".into());
    }
    let value = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value);
    let value = value.split('/').next().unwrap_or(value).trim();
    if value.is_empty() {
        return Err("域名不能为空".into());
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("端口格式无效: {port}"))?;
            (host.to_string(), port)
        }
        _ => (value.to_string(), 443),
    };
    Ok((host, port))
}

fn fetch_tls_chain(host: &str, port: u16) -> ChainResult<Vec<Vec<u8>>> {
    let mut stream = connect_tcp(host, port)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("设置读超时失败: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("设置写超时失败: {e}"))?;

    let provider = Arc::new(ring_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS 配置失败: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
        .with_no_client_auth();
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| format!("域名格式无效: {host}"))?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS 初始化失败: {e}"))?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut stream)
            .map_err(|e| format!("TLS 握手失败: {e}"))?;
    }
    let certificates = connection
        .peer_certificates()
        .ok_or_else(|| "服务器未提供证书".to_string())?;
    Ok(certificates
        .iter()
        .map(|certificate| certificate.as_ref().to_vec())
        .collect())
}

fn connect_tcp(host: &str, port: u16) -> ChainResult<TcpStream> {
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("域名解析失败: {e}"))?;
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(format!("连接 {host}:{port} 失败: {error}")),
        None => Err(format!("无法解析域名: {host}")),
    }
}

fn parse_entry(der: &[u8]) -> ChainResult<ChainEntry> {
    let certificate = Certificate::from_der(der).map_err(|e| format!("证书解析失败: {e}"))?;
    let tbs = certificate.tbs_certificate();
    let subject = tbs.subject().to_string();
    let issuer = tbs.issuer().to_string();
    let self_signed = subject == issuer;
    Ok(ChainEntry {
        der: der.to_vec(),
        subject,
        issuer,
        self_signed,
    })
}

fn order_chain(entries: Vec<ChainEntry>) -> Vec<ChainEntry> {
    if entries.len() <= 1 {
        return entries;
    }
    let top = (0..entries.len())
        .find(|&index| entries[index].self_signed && is_top_entry(&entries, index))
        .or_else(|| (0..entries.len()).find(|&index| is_top_entry(&entries, index)))
        .unwrap_or(entries.len() - 1);

    let mut ordered = Vec::with_capacity(entries.len());
    let mut used = vec![false; entries.len()];
    let mut current = top;
    loop {
        used[current] = true;
        ordered.push(entries[current].clone());
        let next = (0..entries.len())
            .find(|&index| !used[index] && entries[index].issuer == entries[current].subject);
        match next {
            Some(index) => current = index,
            None => break,
        }
    }
    for (index, entry) in entries.into_iter().enumerate() {
        if !used[index] {
            ordered.push(entry);
        }
    }
    ordered
}

fn is_top_entry(entries: &[ChainEntry], index: usize) -> bool {
    entries
        .iter()
        .enumerate()
        .all(|(other_index, other)| other_index == index || other.subject != entries[index].issuer)
}

fn build_chain(ordered: Vec<ChainEntry>) -> ChainResult<CertificateChain> {
    let total = ordered.len();
    let mut sheets = Vec::with_capacity(total);
    let mut used_names: Vec<String> = Vec::new();
    let mut intermediate_index = 0usize;
    for (index, entry) in ordered.iter().enumerate() {
        let role = if index == 0 && entry.self_signed {
            "Root".to_string()
        } else if index + 1 == total {
            "Leaf".to_string()
        } else {
            intermediate_index += 1;
            format!("Intermediate {intermediate_index}")
        };
        let detail = CertParser::parse_certificate_der(&entry.der)
            .map_err(|e| format!("证书详情解析失败: {e}"))?
            .to_text();
        let pem = encode_pem("CERTIFICATE", &entry.der);
        let file_name = unique_file_name(&role, index, &mut used_names);
        sheets.push(CertificateSheet {
            role,
            file_name,
            pem,
            detail,
        });
    }
    let mut bundle_pem = String::new();
    for sheet in &sheets {
        bundle_pem.push_str(&sheet.pem);
        bundle_pem.push('\n');
    }
    Ok(CertificateChain { sheets, bundle_pem })
}

fn unique_file_name(role: &str, index: usize, used: &mut Vec<String>) -> String {
    let base = match role {
        "Root" => "root.pem".to_string(),
        "Leaf" => "leaf.pem".to_string(),
        other => format!("{}.pem", other.to_ascii_lowercase().replace(' ', "-")),
    };
    let mut name = base;
    if used.contains(&name) {
        let stem = name.trim_end_matches(".pem").to_string();
        name = format!("{stem}-{}.pem", index + 1);
    }
    used.push(name.clone());
    name
}

#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)] // ring provider 未启用后量子算法，但无需额外构建依赖
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn entry(subject: &str, issuer: &str) -> ChainEntry {
        ChainEntry {
            der: Vec::new(),
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            self_signed: subject == issuer,
        }
    }

    #[test]
    fn orders_chain_root_first() {
        let leaf = entry("CN=leaf", "CN=inter");
        let inter = entry("CN=inter", "CN=root");
        let root = entry("CN=root", "CN=root");
        let ordered = order_chain(vec![leaf, inter, root]);
        let subjects: Vec<&str> = ordered.iter().map(|item| item.subject.as_str()).collect();
        assert_eq!(subjects, ["CN=root", "CN=inter", "CN=leaf"]);

        let leaf = entry("CN=leaf", "CN=inter");
        let inter = entry("CN=inter", "CN=root-missing");
        let ordered = order_chain(vec![leaf, inter]);
        let subjects: Vec<&str> = ordered.iter().map(|item| item.subject.as_str()).collect();
        assert_eq!(subjects, ["CN=inter", "CN=leaf"]);
    }

    #[test]
    fn parses_domains() {
        assert_eq!(
            parse_domain("example.com").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_domain(" https://example.com/path ").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_domain("example.com:8443").unwrap(),
            ("example.com".into(), 8443)
        );
        assert!(parse_domain("").is_err());
        assert!(parse_domain("example.com:bad").is_err());
    }

    #[test]
    fn zip_contains_ordered_files() {
        let chain = CertificateChain {
            sheets: vec![
                CertificateSheet {
                    role: "Root".into(),
                    file_name: "root.pem".into(),
                    pem: "ROOT".into(),
                    detail: String::new(),
                },
                CertificateSheet {
                    role: "Leaf".into(),
                    file_name: "leaf.pem".into(),
                    pem: "LEAF".into(),
                    detail: String::new(),
                },
            ],
            bundle_pem: "ROOT\nLEAF\n".into(),
        };
        let bytes = chain.to_zip().unwrap();
        assert_eq!(&bytes[..2], b"PK");
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert_eq!(archive.len(), 2);
        {
            let mut root = archive.by_name("root.pem").unwrap();
            let mut content = String::new();
            root.read_to_string(&mut content).unwrap();
            assert_eq!(content, "ROOT\n");
        }
        {
            let mut leaf = archive.by_name("leaf.pem").unwrap();
            let mut content = String::new();
            leaf.read_to_string(&mut content).unwrap();
            assert_eq!(content, "LEAF\n");
        }
    }
}
