//! 分组密码公共工具：补位算法、模式封装与 Hex 编码。

use cipher::{
    Block, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt,
    BlockSizeUser, KeyInit, KeyIvInit, StreamCipher,
};

pub type BlockResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Padding {
    Pkcs7,
    Pkcs5,
    Zeros,
    None,
    Iso9797M2,
}

impl Padding {
    pub fn apply(self, block_size: usize, data: &[u8]) -> BlockResult<Vec<u8>> {
        match self {
            Padding::Pkcs7 | Padding::Pkcs5 => {
                let pad_len = block_size - (data.len() % block_size);
                let mut out = data.to_vec();
                out.resize(out.len() + pad_len, pad_len as u8);
                Ok(out)
            }
            Padding::Zeros => {
                let rem = data.len() % block_size;
                let mut out = data.to_vec();
                if rem != 0 {
                    out.resize(out.len() + (block_size - rem), 0);
                }
                Ok(out)
            }
            Padding::Iso9797M2 => {
                let mut out = data.to_vec();
                out.push(0x80);
                while !out.len().is_multiple_of(block_size) {
                    out.push(0);
                }
                Ok(out)
            }
            Padding::None => {
                if data.len().is_multiple_of(block_size) {
                    Ok(data.to_vec())
                } else {
                    Err(format!(
                        "NoPadding 模式下数据长度必须为 {block_size} 字节的倍数"
                    ))
                }
            }
        }
    }

    pub fn remove(self, block_size: usize, data: &[u8]) -> BlockResult<Vec<u8>> {
        match self {
            Padding::Pkcs7 | Padding::Pkcs5 => {
                let Some(&last) = data.last() else {
                    return Err("密文解密结果为空，无法去除 PKCS7 填充".into());
                };
                let pad_len = last as usize;
                if pad_len == 0
                    || pad_len > block_size
                    || pad_len > data.len()
                    || !data[data.len() - pad_len..].iter().all(|b| *b == last)
                {
                    return Err("PKCS7 填充无效".into());
                }
                Ok(data[..data.len() - pad_len].to_vec())
            }
            Padding::Zeros => {
                let end = data
                    .iter()
                    .rposition(|b| *b != 0)
                    .map(|i| i + 1)
                    .unwrap_or(0);
                Ok(data[..end].to_vec())
            }
            Padding::Iso9797M2 => {
                let mut end = data.len();
                while end > 0 && data[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 || data[end - 1] != 0x80 {
                    return Err("ISO9797-m2 填充无效".into());
                }
                Ok(data[..end - 1].to_vec())
            }
            Padding::None => Ok(data.to_vec()),
        }
    }
}

fn to_blocks<C: BlockSizeUser>(data: &[u8]) -> BlockResult<Vec<Block<C>>> {
    let block_size = C::block_size();
    if !data.len().is_multiple_of(block_size) {
        return Err(format!("数据长度必须为 {block_size} 字节的倍数"));
    }
    data.chunks_exact(block_size)
        .map(|chunk| {
            Block::<C>::try_from(chunk)
                .map_err(|_| format!("数据长度必须为 {block_size} 字节的倍数"))
        })
        .collect()
}

fn blocks_to_vec<C: BlockSizeUser>(blocks: &[Block<C>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks.len() * C::block_size());
    for block in blocks {
        out.extend_from_slice(&block[..]);
    }
    out
}

pub(crate) fn ecb_encrypt<C>(key: &[u8], data: &[u8]) -> BlockResult<Vec<u8>>
where
    C: BlockCipherEncrypt + KeyInit,
{
    let cipher =
        C::new_from_slice(key).map_err(|_| "加密算法初始化失败: 密钥长度无效".to_string())?;
    let mut blocks = to_blocks::<C>(data)?;
    BlockCipherEncrypt::encrypt_blocks(&cipher, &mut blocks);
    Ok(blocks_to_vec::<C>(&blocks))
}

pub(crate) fn ecb_decrypt<C>(key: &[u8], data: &[u8]) -> BlockResult<Vec<u8>>
where
    C: BlockCipherDecrypt + KeyInit,
{
    let cipher =
        C::new_from_slice(key).map_err(|_| "加密算法初始化失败: 密钥长度无效".to_string())?;
    let mut blocks = to_blocks::<C>(data)?;
    BlockCipherDecrypt::decrypt_blocks(&cipher, &mut blocks);
    Ok(blocks_to_vec::<C>(&blocks))
}

pub(crate) fn cbc_encrypt<C>(key: &[u8], iv: &[u8], data: &[u8]) -> BlockResult<Vec<u8>>
where
    C: BlockCipherEncrypt + KeyInit,
{
    let mut cipher = cbc::Encryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| "加密算法初始化失败: 密钥或 IV 长度无效".to_string())?;
    let mut blocks = to_blocks::<C>(data)?;
    BlockModeEncrypt::encrypt_blocks(&mut cipher, &mut blocks);
    Ok(blocks_to_vec::<C>(&blocks))
}

pub(crate) fn cbc_decrypt<C>(key: &[u8], iv: &[u8], data: &[u8]) -> BlockResult<Vec<u8>>
where
    C: BlockCipherDecrypt + KeyInit,
{
    let mut cipher = cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| "加密算法初始化失败: 密钥或 IV 长度无效".to_string())?;
    let mut blocks = to_blocks::<C>(data)?;
    BlockModeDecrypt::decrypt_blocks(&mut cipher, &mut blocks);
    Ok(blocks_to_vec::<C>(&blocks))
}

pub(crate) fn ctr_crypt<C>(key: &[u8], iv: &[u8], data: &[u8]) -> BlockResult<Vec<u8>>
where
    C: BlockCipherEncrypt + KeyInit + BlockSizeUser<BlockSize = cipher::consts::U16>,
{
    let mut cipher = ctr::Ctr128BE::<C>::new_from_slices(key, iv)
        .map_err(|_| "加密算法初始化失败: 密钥或 IV 长度无效".to_string())?;
    let mut out = data.to_vec();
    cipher.apply_keystream(&mut out);
    Ok(out)
}

pub fn hex_decode(input: &str) -> BlockResult<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("不是合法的 Hex 字符串".into());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        out.push((hex_value(pair[0]) << 4) | hex_value(pair[1]));
    }
    Ok(out)
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_helpers() {
        assert_eq!(hex_decode("00ffAa\n10").unwrap(), vec![0, 255, 170, 0x10]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert_eq!(hex_encode(&[0, 255]), "00ff");
    }

    #[test]
    fn padding_roundtrips() {
        for padding in [
            Padding::Pkcs7,
            Padding::Pkcs5,
            Padding::Zeros,
            Padding::Iso9797M2,
        ] {
            for sample in [b"".as_slice(), b"a", b"1234567890abcdef", b"hello world!"] {
                let padded = padding.apply(16, sample).unwrap();
                assert_eq!(padding.remove(16, &padded).unwrap(), sample);
            }
        }
        assert!(Padding::None.apply(16, b"short").is_err());
    }
}
