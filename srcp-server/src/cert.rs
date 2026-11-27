//! QUIC 自签证书生成。
//!
//! 证书直接复用 identity 的 ECDSA P-256 私钥（ADR-0016）：SPKI 不变，
//! 因此客户端 pin 不受服务端重启影响；每次启动可生成新证书。
//! 证书只服务 TLS 握手与 SNI 选择，认证由 SPKI pin + 应用层 `sig_s` 完成。

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::PrivatePkcs8KeyDer;
use time::OffsetDateTime;
use x509_cert::der::{Decode, Encode};

use crate::config::Identity;

/// 证书有效期（10 年）。
const VALIDITY_SECS: i64 = 10 * 365 * 24 * 60 * 60;
/// `notBefore` 提前量，抵消时钟偏差。
const NOT_BEFORE_SKEW_SECS: i64 = 24 * 60 * 60;

/// 一个 identity 对应的 QUIC 证书与私钥。
pub struct IdentityCert {
    /// SNI 名称，`<key_id_hex>.srcp`。
    pub server_name: String,
    /// 证书 DER。
    pub cert_der: Vec<u8>,
    /// 与证书匹配的 PKCS#8 私钥 DER。
    pub key_der: Vec<u8>,
}

/// identity 的默认 SNI 名称。
pub fn server_name(identity: &Identity) -> String {
    format!("{}.srcp", identity.public.key_id_hex())
}

/// 用 identity 私钥生成自签 X.509v3 证书。
pub fn identity_cert(identity: &Identity) -> Result<IdentityCert> {
    if let Some(path) = &identity.cert {
        return external_cert(identity, path);
    }
    let private = PrivatePkcs8KeyDer::from(identity.key.pkcs8_der());
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&private, &PKCS_ECDSA_P256_SHA256)
        .with_context(|| format!("identity {} 的私钥无法用于 QUIC 证书", identity.id))?;

    let server_name = server_name(identity);
    let mut params = CertificateParams::new(vec![server_name.clone()])
        .with_context(|| format!("identity {} 的证书 SAN 非法", identity.id))?;
    params
        .distinguished_name
        .push(DnType::CommonName, server_name.clone());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("系统时间早于 UNIX 纪元")?
        .as_secs() as i64;
    params.not_before = OffsetDateTime::from_unix_timestamp(now - NOT_BEFORE_SKEW_SECS)
        .context("计算证书 notBefore 失败")?;
    params.not_after = OffsetDateTime::from_unix_timestamp(now + VALIDITY_SECS)
        .context("计算证书 notAfter 失败")?;

    let certificate = params
        .self_signed(&key_pair)
        .with_context(|| format!("identity {} 自签证书失败", identity.id))?;
    Ok(IdentityCert {
        server_name,
        cert_der: certificate.der().to_vec(),
        key_der: identity.key.pkcs8_der().to_vec(),
    })
}

/// 从配置的 PEM 读取外部证书；私钥仍来自 identity，证书必须与之匹配。
fn external_cert(identity: &Identity, path: &std::path::Path) -> Result<IdentityCert> {
    let bytes = std::fs::read(path).with_context(|| {
        format!(
            "读取 identity {} 的 QUIC 证书 {} 失败",
            identity.id,
            path.display()
        )
    })?;
    let pem = pem::parse(&bytes).with_context(|| {
        format!(
            "解析 identity {} 的 QUIC 证书 {} 失败",
            identity.id,
            path.display()
        )
    })?;
    if pem.tag() != "CERTIFICATE" {
        anyhow::bail!(
            "identity {} 的 QUIC 证书 {} 标签必须是 CERTIFICATE",
            identity.id,
            path.display()
        );
    }
    // 启动时 rustls 还会校验一次；这里提前给出可读错误，避免 `cert gen`
    // 导出与 identity 不匹配的证书却打印正确的 pin。
    let certificate = x509_cert::Certificate::from_der(pem.contents()).with_context(|| {
        format!(
            "identity {} 的 QUIC 证书 {} 不是有效 X.509",
            identity.id,
            path.display()
        )
    })?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .with_context(|| {
            format!(
                "identity {} 的 QUIC 证书 {} SPKI 编码失败",
                identity.id,
                path.display()
            )
        })?;
    if spki.as_slice() != identity.public.spki().as_slice() {
        anyhow::bail!(
            "identity {} 的 QUIC 证书 {} 公钥与 identity 公钥不匹配",
            identity.id,
            path.display()
        );
    }
    Ok(IdentityCert {
        server_name: server_name(identity),
        cert_der: pem.contents().to_vec(),
        key_der: identity.key.pkcs8_der().to_vec(),
    })
}

/// 把证书写成 PEM，供检查或给其他 QUIC 栈使用；私钥不导出。
pub fn write_cert_pem(identity: &Identity, out: &std::path::Path) -> Result<()> {
    let cert = identity_cert(identity)?;
    let pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert.cert_der));
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录 {} 失败", parent.display()))?;
    }
    std::fs::write(out, pem).with_context(|| format!("写证书 {} 失败", out.display()))?;
    println!("证书：{}", out.display());
    println!("SNI：{}", cert.server_name);
    println!("SPKI pin：{}", pin_hex(identity));
    Ok(())
}

/// SPKI `SHA-256` 的小写十六进制。
pub fn pin_hex(identity: &Identity) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, identity.public.spki());
    srcp_core::crypto::hex_lower(digest.as_ref())
}

/// 解析 `cert gen --config <toml> --identity <alias> --out <pem>`。
pub fn cert_cli(args: &[String]) -> Result<()> {
    let Some(command) = args.first() else {
        anyhow::bail!("用法：srcp-server cert gen --config <toml> --identity <alias> --out <pem>");
    };
    if command != "gen" {
        anyhow::bail!("未知 cert 子命令：{command}（只支持 gen）");
    }
    let mut config = None;
    let mut identity = None;
    let mut out = None;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => {
                config = Some(std::path::PathBuf::from(
                    iter.next().context("--config 需要路径")?,
                ))
            }
            "--identity" => identity = Some(iter.next().context("--identity 需要别名")?.clone()),
            "--out" => {
                out = Some(std::path::PathBuf::from(
                    iter.next().context("--out 需要路径")?,
                ))
            }
            other => anyhow::bail!("未知参数：{other}"),
        }
    }
    let config = config.context("缺少 --config")?;
    let identity = identity.context("缺少 --identity")?;
    let out = out.context("缺少 --out")?;
    let config = crate::config::Config::load(&config)?;
    let identity = config
        .identities
        .iter()
        .find(|candidate| candidate.id == identity)
        .with_context(|| format!("配置中没有 identity：{identity}"))?;
    write_cert_pem(identity, &out)
}
