//! 协议层：addr / frame / handshake。
//! Task 5+ 接线进 main 前 dead_code 必然存在（二进制 crate 按可达性判），故模块级豁免，接线后撤除。
#![allow(dead_code)]

pub mod addr;
pub mod frame;
pub mod handshake;
