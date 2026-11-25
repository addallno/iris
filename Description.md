# iris

把自己的当前网络作为中转，向外暴露 HTTP / SOCKS5 代理（单端口自适应），并配套
client（run/shell 用户态接管、M3 tun 全局接管）。musl 静态，Linux aarch64 + x86_64。

## 构建
- 本地验证：cargo build && cargo test
- 发版：git tag -f v* → GitHub Actions musl 双矩阵 → release

## 命令
- iris serve --password <pw>        启动服务端（默认 0.0.0.0:18888）
- iris run [--server host:port] -- <cmd> [args...]   子进程环境走代理执行
- iris shell                        走代理的交互 shell
- iris keygen [--set]               生成密码（--set 写入配置）
- iris config                       显示配置
- iris version                      显示版本

## 依赖
tokio / clap / x25519-dalek / chacha20poly1305 / hkdf；preload .so 用 musl-gcc 编。

## 设计文档
docs/superpowers/specs/2026-11-25-iris-design.md
