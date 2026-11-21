//! zstd 压缩与有界解压。
//!
//! 压缩只作用于帧 payload；握手帧禁止压缩，业务帧只有在 zstd 能力协商后
//! 才允许置 `flags.bit0`。解压必须在上限内完成，避免压缩炸弹。

use crate::{Error, Result};

/// 压缩等级：与常用 CLI 默认值接近，低 CPU、对隧道流量足够。
const LEVEL: i32 = 3;

/// 压缩 payload。
pub fn compress(input: &[u8]) -> Result<Vec<u8>> {
    zstd::bulk::compress(input, LEVEL).map_err(|_| Error::Crypto("zstd 压缩失败"))
}

/// 解压 payload，输出不得超过 `max_output`。
pub fn decompress(input: &[u8], max_output: u32) -> Result<Vec<u8>> {
    let mut output = zstd::bulk::decompress(input, max_output as usize)
        .map_err(|_| Error::Malformed("zstd 解压失败"))?;
    if output.len() > max_output as usize {
        output.clear();
        return Err(Error::FrameTooLarge {
            len: u32::MAX,
            max: max_output,
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let input = b"hello hello hello hello hello hello";
        let compressed = compress(input).expect("压缩");
        let output = decompress(&compressed, 1024).expect("解压");
        assert_eq!(output, input);
    }

    #[test]
    fn output_limit_is_enforced() {
        let input = vec![b'a'; 4096];
        let compressed = compress(&input).expect("压缩");
        assert!(decompress(&compressed, 16).is_err());
    }
}
