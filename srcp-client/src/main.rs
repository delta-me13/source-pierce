//! `srcp-client` 入口。
//!
//! 骨架阶段只验证 workspace 装配与后端选择；隧道注册、连接池与本地
//! 转发在 P1 接入。一个二进制只包含一个后端，换后端必须换构建。

fn main() {
    println!(
        "srcp-client {} (backend = {})",
        env!("CARGO_PKG_VERSION"),
        srcp_transport::BACKEND
    );
    println!("骨架阶段：客户端功能尚未接入，见 docs/adr/0010-roadmap.md");
}
