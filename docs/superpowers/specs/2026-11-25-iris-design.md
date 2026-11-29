# iris 设计文档

- 日期：2026-11-25
- 状态：待用户审阅
- 形态：musl 静态单二进制，server + client 一体，Linux CLI，aarch64 + x86_64

---

## 1. 背景与目标

把一台机器当前的网络作为中转，向外暴露代理；配套 client 接入后，把本机流量经中转出网（VPN 语义）。server 与 client 做在同一个程序里，通过子命令区分角色。

**已拍板决策**（来源 m0001–m0033）：

| 项 | 决策 |
|---|---|
| 语言/形态 | Rust，musl static，单二进制 |
| 项目名 | `iris`（彩虹女神伊里斯=天地之桥众神信使；iris=虹膜暗合认证） |
| 链路安全 | 加密 + 认证（共享密码 PSK） |
| 端口形态 | 单端口双协议自适应：本项目 client 走加密握手；标准 SOCKS5/HTTP 客户端走明文 + 强制密码认证 |
| 流量协议 | TCP + UDP 全做（UDP over 隧道，M3 落地） |
| client 接管方式 | 四种：run/shell（LD_PRELOAD 进程包装）、env（环境变量）、tun（全局特权态） |
| 推进方式 | 方案 A 里程碑递进：M1 中转核心 → M2 用户态矩阵 → M3 特权态 |
| CLI | sub commands 顶层平铺，按任务分组（fqdt HELP-DESIGN 规范） |
| DNS | musl 静态跨系统问题前置设计，吸收 ncm-rs/fqdt 既有方案 |
| 交互标准 | C/c = Continue；中文输出、`  err `/`  ok ` 前缀、无 emoji |

**非目标**：流量混淆成 HTTPS（防深度检测）；多用户计费/账号体系；NAT 打洞/中继穿透（server 需可被 client 直连）；Windows/macOS。

---

## 2. 架构总览

### 2.1 子命令结构

```
服务    serve              启动中转服务，单端口双协议自适应
接管    run -- <cmd>       LD_PRELOAD 包装单条命令走代理（M1）
        shell              开交互 shell，整棵进程树走代理（M1）
        env                输出 shell 导出语句并管理本地入口（M2）
        tun                TUN 网卡全局接管，需特权（M3）
管理    keygen             生成连接密码
        config             配置读写
        doctor             环境诊断：DNS / TUN 权限 / 端口 / userns
其他    version / help
```

client 侧各模式共享 `-s <host:port>` + `-k <密码>`，缺省从 `~/.config/iris/config.toml` 读。

### 2.2 模块结构

```
src/
├── main.rs       clap 入口 + 分组顶层 help（手写 render_top_help）
├── proto/
│   ├── mod.rs      协议层 re-export
│   ├── addr.rs     目标地址 SOCKS5 风格编解码
│   ├── frame.rs    帧编解码 + AEAD 加解密
│   └── handshake.rs 握手与会话密钥派生
├── server.rs     serve：单端口监听、协议分流、转发
├── client.rs     Tunnel 高阶层：拨号、握手、重连、心跳、流管理
├── dns.rs        内置 DNS 回退链（搬 ncm-rs dns.rs，环境变量 IRIS_DNS）
├── run.rs        run/shell：内嵌 preload .so 释放 + 本地 SOCKS 入口 + exec
├── env.rs        env：本地 HTTP+SOCKS 组合入口守护 + 环境变量输出（M2）
├── tun.rs        TUN：smoltcp 用户态栈 + 路由接管 + DNS 劫持（M3）
├── config.rs     config.toml 读写
└── util.rs       颜色常量 / err·ok 输出 / 工具
preload/
└── iris_preload.c    connect/getaddrinfo 劫持 .so（musl-gcc 双架构编译，内嵌）
```

分层遵循 fqdt 三层原则：`proto` 原子（纯编解码）→ `client::Tunnel` 高阶（重连/心跳/流管理包装）→ `run/env/tun` 工作流（消费 Tunnel 接口）。

### 2.3 运行时

tokio（async）。单进程需同时扛：监听 socket、多条隧道、每流两条出站、心跳定时器，async 最贴合。tokio musl 静态编译成熟。

---

## 3. 协议（iris 隧道协议 v1）

### 3.1 单端口分流

server accept 后读首字节：

| 首字节 | 走向 |
|---|---|
| `0x49 0x52`（"IR" 魔数） | 加密隧道（本项目 client） |
| `0x05` | 明文 SOCKS5，认证只留 `0x02` 用户名/密码，密码=共享密码 |
| ASCII 属 HTTP 方法首字母 | 明文 HTTP 代理，强制 `Proxy-Authorization`，无则 407 |
| 其他 | 断开 |

三者首字节互不冲突。SOCKS5/HTTP 认证失败 5 次封来源 IP 60s（进程内存计数）。

### 3.2 加密握手（等价 Noise NNpsk0，两轮）

1. client → server：`magic(2B) + X25519 临时公钥(32B) + AEAD(PSK, nonce=0, 时间戳+随机数)`
2. server → client：`X25519 临时公钥(32B) + AEAD(PSK, 本端确认)`

- PSK 由共享密码经 HKDF-SHA256 派生
- 双方临时 X25519 公钥做 ECDH → 每方向独立 ChaCha20-Poly1305 密钥
- 提供：加密（无密码不可解密）、认证（冒充方过不了 PSK 确认）、临时密钥前向保密
- 实现：rustcrypto 三件套（x25519-hkdf + chacha20poly1305）手写约 200 行，不引 snow，依赖最小化

### 3.3 帧层（单隧道多路复用）

```
| len: u32 BE | type: u8 | stream_id: u32 | payload |
```

| type | 含义 |
|---|---|
| 0x01 OPEN | 新建流，payload = 目标地址（SOCKS5 ATYP 格式） |
| 0x02 DATA | 流数据 |
| 0x03 FIN | 半关 |
| 0x04 RST | 流错误重置 |
| 0x05 UDP_DGRAM | UDP 数据报（地址+数据），M3 实现，字段先占位 |
| 0x06 PING / 0x07 PONG | 保活 |

- stream_id：client 发起取奇数递增；每条 OPEN 对应 server 侧一条真实 TCP 出站
- 整帧在 AEAD 内，每方向独立 8 字节递增 nonce，天然防重放
- UDP：`UDP_DGRAM` 每帧一个数据报；server 按目标地址维护 UDP socket 池，空闲 60s 回收，回包同封装

### 3.4 保活与重连

- PING 每 30s，连续 3 次无 PONG 判死
- client 指数退避重连 1s → 60s 封顶
- 重连后旧流全部 RST（流迁移不做，留 TODO）

### 3.5 明文侧

SOCKS5/HTTP 连接不做加密，server 直接用本机网络出站；安全边界靠密码认证。供 curl/浏览器直连使用。

---

## 4. server 实现（`iris serve`）

**启动流程**：读配置/flag → 校验密码非空 → 监听 `<bind>:<port>`（默认 `0.0.0.0:18888`）→ 每连接 spawn 处理任务。

**连接处理**：
1. 读首字节缓冲，分流：加密隧道 / SOCKS5 / HTTP
2. 加密路：完成握手 → 帧循环；`OPEN` → 向目标 `TcpStream::connect`（超时 10s，失败回 RST）→ 双向 copy 到帧层；任一端关 → FIN，错误 → RST
3. 明文路：解析目标 → 直连 → 双向裸转发
4. 连接级错误进日志（`-v` 才镜像 stderr），不刷屏

**资源上限**：单进程默认最多 4096 并发流，超限新 OPEN 直接 RST；流表 HashMap 关闭即摘除。

**输出**：启动一行收据 `  ok 监听 0.0.0.0:18888 · 隧道/双协议`；退出打印连接数/字节统计。

---

## 5. client 实现

### 5.1 Tunnel 接口（四模式共用）

- `open_stream(target) -> AsyncRead/Write`：TCP 代理用
- `send_datagram(target, bytes)` / `recv_datagram()`：M3 UDP 用
- 断线时 open_stream 立即报错、已开会话收 RST，上层按需重拨

### 5.2 run / shell（M1，无需特权）

1. 释放内嵌 preload `.so` 到 `$XDG_RUNTIME_DIR/iris/preload-<arch>.so`
2. 起本地 SOCKS5 入口（127.0.0.1 随机端口，经隧道转发）
3. `exec` 目标，挂 `LD_PRELOAD` + `IRIS_ENTRY=127.0.0.1:<port>`
4. `.so` 劫持：
   - `getaddrinfo`：对外域名返回假 IP 段（240.0.0.0/4，不可路由），内存记 fake-ip → 域名映射
   - `connect`：目标是 fake-ip 或非本地地址 → 改连本地入口，完成 SOCKS5 协商（携带还原域名），随后裸 relay
   - proxychains-ng 标准做法；UDP/ICMP 不劫持（run/shell 模式**长期**不做 UDP 劫持，UDP 能力只在 tun 模式提供）；只影响该进程树
5. `shell` = `run $SHELL`，提示符加 `[iris] ` 前缀

**.so 分发**：musl-gcc `-shared -fPIC` 按 CI 矩阵双架构编译，`include_bytes!` 内嵌进主二进制——保住单二进制形态。

### 5.3 env（M2）

`eval "$(iris env)"` 一条命令两件事：
- stdout 打印 `http_proxy` / `https_proxy` / `all_proxy` 导出语句
- 同时后台拉起本地 HTTP+SOCKS 组合入口（PID 文件 `~/.config/iris/entry.pid`）
- `iris env --down` 关闭入口并清理

对尊重环境变量的程序（curl/wget/浏览器等）生效。

### 5.4 tun（M3，需 CAP_NET_ADMIN）

- 建 TUN 网卡 + 低优先默认路由（`ip route add default dev iris0 metric 50`，原路由保留）
- 用户态网络栈 smoltcp（纯 Rust）：TCP 流 → `Tunnel::open_stream`，UDP → `send_datagram`
- DNS：劫持 53 → 内置 DNS 服务 → 查询**经隧道 UDP** 发上游
- 退出：还原路由、删网卡、关入口；Ctrl-C 与 SIGTERM 走同一清理函数
- 权限：root 或 `setcap cap_net_admin+ep`

---

## 6. DNS（musl 静态跨系统）

**问题**：musl 静态二进制在 Termux/Android 无 `/etc/resolv.conf`，系统 `getaddrinfo` 报 `Try again`。

**方案**（搬 ncm-rs `src/dns.rs`）：
- nameserver 回退链：`IRIS_DNS` 环境变量（`ip`/`ip:port` 逗号分隔）→ Termux `$PREFIX/etc/resolv.conf` → `/etc/resolv.conf` → 内置公共 DNS（223.5.5.5 / 8.8.8.8）
- 手写 UDP A 查询，多 nameserver 依次询问，跟随 CNAME 链，60s 缓存
- 挂 reqwest/自用解析入口，系统解析成功即短路，失败走回退

**各模式覆盖**：
- server 出站、明文 SOCKS5/HTTP 目标解析、env 入口：用上述回退链
- run/shell：fake-ip 方案让域名不经本地 DNS，直接以域名形态进 SOCKS5——Android 上天然少一个坑
- tun：DNS 劫持进内置服务，查询经隧道发出

---

## 7. CLI 与 help

- 项目根放 `HELP-DESIGN.md`（从 fqdt 母版裁剪）+ `TUI.md`
- 四层 help、顶层按任务分组、去括号、动词化摘要 ≤20 字、`Subcommands:` 段标题
- `  err `/`  ok ` 前缀、全中文、无 emoji、stdout 只给数据
- 新增子命令走 fqdt HELP-DESIGN §3.3 checklist

---

## 8. 错误与诊断

- 错误信息 = `  err ` + 可执行的下一步，不自哀：
  - `  err 密码认证失败 · 检查 -k 或 config 中的 password`
  - `  err 无法创建 TUN · 需要 root 或 setcap cap_net_admin+ep`
- `iris doctor` 逐项检查：
  - DNS 可用性（按回退链逐级实测）
  - config 完整性（server 地址、密码是否已配）
  - 监听端口占用
  - `/dev/net/tun` 存在 + CAP_NET_ADMIN
  - unprivileged userns 开关（M2 userns 方式前置检查）

---

## 9. 测试

- **单测**（proto.rs 为主）：握手字节向量、帧编解码 roundtrip、nonce 递增、坏包/截断包拒绝、DNS nameserver 解析
- **集成测试**（CI loopback，不依赖外网）：
  - 起 server → client 开流连本地 echo → 断言字节往返
  - 错误密码 → 握手失败
  - SOCKS5 明文认证成功/失败、HTTP 407 路径
- **三绿门**：`cargo fmt` / `cargo clippy -- -D warnings` / `cargo test`

---

## 10. CI 与发版

- 搬 fqdt `build.yml`：GitHub Actions musl 双矩阵（x86_64 native + aarch64 cross），static-pie + strip
- preload `.so`：musl-gcc `-shared -fPIC` 随矩阵编双架构，`include_bytes!` 嵌入
- 发版链沿用既定规则：三绿 → 中文 commit push → 直接 tag → release 资产 + `gzip -t` →（可选）scp 远端验证 `--version`

---

## 11. 里程碑

### M1 中转核心（可用的 VPN 雏形）

- [x] 项目骨架：clap 子命令 + 分组顶层 help + HELP-DESIGN.md/TUI.md 落地
- [x] proto.rs：握手 + 帧编解码 + 单测
- [x] server：单端口三协议分流 + 加密路转发 + SOCKS5/HTTP 明文认证
- [x] client Tunnel：拨号/心跳/重连/流管理
- [x] run/shell：内嵌 .so + fake-ip + 本地 SOCKS 入口 + exec
- [x] dns.rs 回退链
- [x] keygen / config / version
- [x] 集成测试 + 三绿 + CI 双架构
- **验收证据**：CI 绿；本地 `iris run -- curl https://example.com` 实测出网输出（curl 自身无需任何代理配置）；集成测试通过列表

### M2 用户态矩阵

- [ ] env 模式（组合入口守护 + 导出语句 + `--down`）
- [ ] userns+TUN 可行性评估（unprivileged userns 发行版差异）→ 结论进 doctor / 文档
- [ ] doctor 完整化

### M3 特权态

- [ ] tun：smoltcp 栈 + 路由接管 + 清理恢复
- [ ] UDP_DGRAM 帧实现 + UDP socket 池
- [ ] tun 内 DNS 劫持经隧道出站
- [ ] 透明代理可选（nftables REDIRECT/TPROXY，视评估结果决定做否）

---

## 12. 已知风险与开放问题

| 风险 | 缓解 |
|---|---|
| LD_PRELOAD 对 Go/static 程序无效（musl 静态程序无动态链接器） | doctor 检测目标类型并提示；此类程序走 tun/env |
| fake-ip 段与真实网络冲突 | 240.0.0.0/4 保留段；启动时检查路由冲突 |
| smoltcp TCP 栈成熟度 | M3 前置小规模压测；不达标则评估替代栈 |
| 明文侧被扫端口爆破密码 | 失败计数封 IP + 密码强制非空；后续可加 fail2ban 式日志 |
| 单隧道断线影响全部流 | RST 明确告知上层 + 指数退避重连；流迁移留 TODO |
