//! `srcp-server keygen` / `token` 辅助命令。

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::{IdentityKey, TokenSecret, hex_lower};

/// 生成身份密钥对，返回 `(私钥路径, 公钥路径)`。
pub fn generate(out: &Path) -> Result<(PathBuf, PathBuf)> {
    let rng = SystemRandom::new();
    let (key, pkcs8) = IdentityKey::generate(&rng).context("生成 ECDSA P-256 密钥失败")?;
    let private_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8));
    let public_pem = key.public().to_pem();

    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录 {} 失败", parent.display()))?;
    }
    std::fs::write(out, private_pem).with_context(|| format!("写私钥 {} 失败", out.display()))?;
    let public = public_path(out);
    std::fs::write(&public, public_pem)
        .with_context(|| format!("写公钥 {} 失败", public.display()))?;
    println!("私钥：{}", out.display());
    println!("公钥：{}", public.display());
    println!("key_id：{}", hex_lower(&key.public().key_id()));
    Ok((out.to_path_buf(), public))
}

fn public_path(private: &Path) -> PathBuf {
    let mut path = private.to_path_buf();
    let name = private
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("server.key");
    let stem = name
        .strip_suffix(".key")
        .or_else(|| name.strip_suffix(".pem"))
        .unwrap_or(name);
    path.set_file_name(format!("{stem}.pub"));
    path
}

/// 生成一个 32 字节 token，打印配置字符串与指纹。
pub fn generate_token() -> Result<()> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("随机数生成失败"))?;
    let token = TokenSecret::new(bytes.to_vec())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    println!("secret = \"base64:{encoded}\"");
    println!("# token_id = {}", token.token_id_hex());
    Ok(())
}

/// 解析 `keygen --out PATH`。
pub fn keygen_cli(args: &[String]) -> Result<()> {
    let mut out = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--out" => {
                let value = iter.next().context("--out 需要一个路径")?;
                out = Some(PathBuf::from(value));
            }
            other => bail!("未知参数：{other}"),
        }
    }
    let out = out.context("用法：srcp-server keygen --out keys/server-k1.key")?;
    generate(&out)?;
    Ok(())
}
