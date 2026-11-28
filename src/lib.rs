//! iris 库入口：供集成测试与后续使用者复用各模块。
//! 二进制入口仍在 `src/main.rs`，两者共享同一套模块源码。

pub mod client;
pub mod config;
pub mod dns;
pub mod proto;
pub mod run;
pub mod server;
pub mod util;
