#![cfg_attr(not(feature = "tokio-backend"), allow(dead_code))]

//! `srcp-client` 入口。
//!
//! P3 启用 Tokio + TCP/QUIC；Compio 构建保留骨架，真正的 Compio 实现从 P5 开始。

mod config;

#[cfg(feature = "tokio-backend")]
mod runtime;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

const USAGE: &str = "\
用法：
  srcp-client --config srcp-client.toml
  srcp-client --version
";

fn main() {
    if let Err(error) = run() {
        eprintln!("srcp-client: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!(
                "srcp-client {} (backend = {})",
                env!("CARGO_PKG_VERSION"),
                srcp_transport::BACKEND
            );
            Ok(())
        }
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some("--config") => {
            let path = args
                .get(1)
                .map(PathBuf::from)
                .context("--config 需要一个路径")?;
            if args.len() != 2 {
                bail!("--config 只接受一个路径");
            }
            let config = config::Config::load(&path)?;
            run_client(config)
        }
        Some(other) => bail!("未知参数：{other}\n\n{USAGE}"),
    }
}

#[cfg(feature = "tokio-backend")]
fn run_client(config: config::Config) -> Result<()> {
    runtime::run(config)
}

#[cfg(not(feature = "tokio-backend"))]
fn run_client(_config: config::Config) -> Result<()> {
    bail!("P3 只实现 Tokio 后端；Compio 后端从 P5 开始")
}
