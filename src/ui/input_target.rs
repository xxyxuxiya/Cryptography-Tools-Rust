//! 输入框目标：把通用输入控件路由到各页面的输入状态。

use super::asymmetric::{
    EccEncryptField, EccSignField, KeyExchangeField, RsaEncryptField, RsaSignField,
    Sm2EncryptField, Sm2SignField,
};
use super::cert_chain::ChainField;
use super::cert_parse::{ParseField, ParseKind};
use super::csr::CsrField;
use super::kdf::KdfField;
use super::symmetric::{CipherKind, Field};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InputTarget {
    Cipher(CipherKind, Field),
    DigestSource,
    DigestResult,
    MacKey,
    MacData,
    MacResult,
    Kdf(KdfField),
    RsaEncrypt(RsaEncryptField),
    RsaSign(RsaSignField),
    EccEncrypt(EccEncryptField),
    EccSign(EccSignField),
    Sm2Encrypt(Sm2EncryptField),
    Sm2Sign(Sm2SignField),
    KeyExchange(KeyExchangeField),
    Csr(CsrField),
    Parse(ParseKind, ParseField),
    Chain(ChainField),
}

impl InputTarget {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Cipher(_, field) => field.id(),
            Self::DigestSource => "digest-source",
            Self::DigestResult => "digest-result",
            Self::MacKey => "mac-key",
            Self::MacData => "mac-data",
            Self::MacResult => "mac-result",
            Self::Kdf(field) => field.id(),
            Self::RsaEncrypt(field) => field.id(),
            Self::RsaSign(field) => field.id(),
            Self::EccEncrypt(field) => field.id(),
            Self::EccSign(field) => field.id(),
            Self::Sm2Encrypt(field) => field.id(),
            Self::Sm2Sign(field) => field.id(),
            Self::KeyExchange(field) => field.id(),
            Self::Csr(field) => field.id(),
            Self::Parse(kind, field) => field.id(kind),
            Self::Chain(field) => field.id(),
        }
    }

    pub(super) fn multiline(self) -> bool {
        match self {
            Self::Cipher(_, field) => field.multiline(),
            Self::DigestSource | Self::MacData => true,
            Self::DigestResult | Self::MacKey | Self::MacResult | Self::Kdf(_) => false,
            Self::RsaEncrypt(field) => field.multiline(),
            Self::RsaSign(field) => field.multiline(),
            Self::EccEncrypt(field) => field.multiline(),
            Self::EccSign(field) => field.multiline(),
            Self::Sm2Encrypt(field) => field.multiline(),
            Self::Sm2Sign(field) => field.multiline(),
            Self::KeyExchange(field) => field.multiline(),
            Self::Csr(field) => field.multiline(),
            Self::Parse(_, _) => true,
            Self::Chain(field) => field.multiline(),
        }
    }

    pub(super) fn placeholder(self) -> &'static str {
        match self {
            Self::Cipher(_, field) => field.placeholder(),
            Self::DigestSource => "请输入原文",
            Self::DigestResult | Self::MacResult => "计算结果",
            Self::MacKey => "Hex 密钥",
            Self::MacData => "请输入原文",
            Self::Kdf(field) => field.placeholder(),
            Self::RsaEncrypt(field) => field.placeholder(),
            Self::RsaSign(field) => field.placeholder(),
            Self::EccEncrypt(field) => field.placeholder(),
            Self::EccSign(field) => field.placeholder(),
            Self::Sm2Encrypt(field) => field.placeholder(),
            Self::Sm2Sign(field) => field.placeholder(),
            Self::KeyExchange(field) => field.placeholder(),
            Self::Csr(field) => field.placeholder(),
            Self::Parse(_, field) => field.placeholder(),
            Self::Chain(field) => field.placeholder(),
        }
    }
}
