//! 密码学核心模块：纯 Rust 实现（RustCrypto 生态）。

pub mod aes;
pub mod block;
pub mod cert;
pub mod cert_chain;
pub mod cmac;
pub mod csr;
pub mod dh;
pub mod digest;
pub mod ecc;
pub mod ecies;
pub mod hmac;
pub mod kdf;
pub mod keypair;
pub mod rsa;
pub mod signature;
pub mod sm2;
pub mod sm4;

pub use block::{Padding, hex_decode, hex_encode};

/// 返回当前使用的密码学后端描述。
pub fn backend_version() -> &'static str {
    "RustCrypto (pure Rust)"
}
