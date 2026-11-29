# iris CLI 大改：多级子命令 + 照搬 fqdt 格式化 help

> 依据：m0169 用户原话「大幅重写命令的方式，我希望是命令的子，命令的子，命令的子，命令这种。我甚至觉得很多地方都可以照搬fq，因为比如说他写了格式化的help输出。」
> 参照：`~/openwork/fqdt/HELP-DESIGN.md` + `fqdt/src/main.rs`（render_top_help / render_sub_help / HELP_TAILS / FLAG_HELP）+ `fqdt/AGENTS.md`

## 1. 命令树（多级嵌套）

```
iris
├── serve [flags]                # 服务端
├── client                       # 客户端组（二级）
│   ├── run <cmd...>             # 原 iris run
│   ├── shell                    # 原 iris shell
│   ├── env ...                  # M2 预留
│   └── tun ...                  # M3 预留
├── config                       # 配置组（二级，本轮在途）
│   ├── get <key> | -a
│   ├── set <key> <value>
│   ├── unset <key>
│   └── init [--force]
├── keygen [--set]
├── doctor                       # M2 预留
├── version
└── help [subcommands...]         # 任意深度路径 help
```

- 三级深度在 M2/M3 自然出现（如 `iris client tun set <key>`、`iris config get <key>` 是二级+位置参数）；机制先行——渲染器支持任意深度 path，不为凑深度造命令
- `run`/`shell` 归入 `client` 组属 breaking，pre-1.0 可做；`iris run/shell` 顶层保留与否：**保留别名**（deprecated 隐藏），避免文档/脚本即刻失效

## 2. help 体系（照搬 fqdt 四层）

| 层 | 触发 | iris 落点 |
|---|---|---|
| 顶层 | `iris` / `--help` / `help` | 手写 `render_top_help`（已有，扩展分组 + TITLE 样式） |
| 子命令 | `iris <path...> --help` / `iris help <path...>` | 新增 `render_sub_help(path)`：`Cli::command()` 沿 `find_subcommand` 链下钻，渲染 about → `Usage:` → Arguments → Subcommand(s) → Option(s) → HELP_TAILS 示例 |
| flag 详情 | `iris <path> <flag> --help` | FLAG_HELP 三元组表（YAGNI：M1 flags 少，先留接口不实现） |
| config 键详情 | `iris config get <key>` | config 模块内 KEY_HELP |

硬约束继承 HELP-DESIGN §2：禁圆括号（`<>` `[…]` `[default: …]` 合法）、英文段标题 `Usage:`/`Option(s):`/`Arguments:`/`Subcommand(s):`（TITLE 加粗下划线）、动词化摘要 ≤20 字、不教 help、示例真实可跑（`ui.help_examples` 开关 YAGNI——iris 无配置 UI，示例恒开或按 fqdt 默认关，**定：恒开**，M1 命令少）、简体中文、`  ok`/`  err` 前缀。

## 3. 实施步骤（每步一验）

1. **util::TITLE/样式**：`TITLE`（BOLD+UNDERLINE）、`DIM`、颜色常量对齐 fqdt `util.rs` → 冒烟打印段标题目测 + grep
2. **render_sub_help(path)**：main.rs 移植 fqdt 版（path 链 find_subcommand、get_long_about 首段、usage_of 简化、pos/commands/options 三段渲染、HELP_TAILS 尾段）→ 测试：`iris help serve`、`iris help config get` 输出断言（英文段标题、无全角括号、Usage 正确）
3. **help 子命令 + 顶层整合**：`help [subcommands...]` 注册进 clap；顶层判定 `top_help_requested` 扩展到任意深度 --help（`iris client run --help` 走 render_sub_help 而非 clap 默认）→ 逐命令冒烟脚本
4. **命令树重构**：`Cmd::Client{...}`、`Cmd::Config{...}` 二级 enum；run/shell 挂 client 下 + 顶层隐藏别名；Clap `subcommand_help_heading` 中文 → 解析层测试（新旧路径都能跑）
5. **HELP_TAILS 示例段**：每命令 2-3 行真实示例 → help 输出断言含 Examples:
6. **全量 help 快照测试**：遍历命令树，断言：无圆括号、段标题英文、无 `Print help` 英文残留、Usage 行正确 → 三绿
7. **config 派发成果接入**（若已完成：作为步骤 4 的一部分；未完成则等）

## 4. 验收

- `iris help config get`、`iris help client run` 等任意深度路径可查
- 全树 help 快照测试绿（硬约束自动校验）
- 三绿 fmt/clippy -D warnings/test；中 commit push（**不发版**，待用户看完交互再说）
