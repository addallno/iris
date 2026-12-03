mod client;
mod config;
mod dns;
mod proto;
mod run;
mod server;
mod util;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use util::{CYAN, DIM, RST, TITLE};

#[derive(Parser)]
#[command(
    name = "iris",
    version,
    disable_help_subcommand = true,
    about = "网络中转代理：把当前网络暴露为 HTTP/SOCKS5 入口，配套 client 接管流量"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// client 子命令
#[derive(Subcommand)]
enum ClientCmd {
    /// 在子进程环境执行命令，流量经代理
    Run {
        /// 服务端地址 host:port，缺省取配置
        #[arg(long)]
        server: Option<String>,
        /// 认证密码，缺省取配置
        #[arg(long)]
        password: Option<String>,
        /// 要执行的命令及其参数，建议用 -- 分隔
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// 打开一个走代理的交互 shell
    Shell {
        /// 服务端地址 host:port，缺省取配置
        #[arg(long)]
        server: Option<String>,
        /// 认证密码，缺省取配置
        #[arg(long)]
        password: Option<String>,
    },
}

/// config 子命令
#[derive(Subcommand)]
enum ConfigCmd {
    /// 查看配置项，缺省显示用法说明
    Get {
        /// 配置键，如 client.server
        key: Option<String>,
        /// 列出全部键值
        #[arg(short = 'a', long = "all")]
        all: bool,
    },
    /// 设置配置项
    Set {
        /// 配置键，如 serve.port
        key: String,
        /// 新值
        value: String,
    },
    /// 恢复配置项默认值
    Unset {
        /// 配置键，如 client.password
        key: String,
    },
    /// 生成默认配置文件
    Init {
        /// 覆盖已存在的配置文件
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// 启动服务端：单端口自适应加密 / SOCKS5 / HTTP 入口
    Serve {
        /// 监听地址，缺省取配置，否则 0.0.0.0
        #[arg(long)]
        bind: Option<String>,
        /// 监听端口，缺省取配置，否则 18888
        #[arg(long)]
        port: Option<u16>,
        /// 认证密码，缺省取配置
        #[arg(long)]
        password: Option<String>,
        /// 后台运行，日志写入文件
        #[arg(short = 'D', long = "daemon")]
        daemon: bool,
        /// 日志输出位置，前台缺省打屏幕
        #[arg(short = 'l', long = "log")]
        log: Option<std::path::PathBuf>,
        /// 停止后台运行的 serve
        #[arg(long = "stop")]
        stop: bool,
        /// 查看后台 serve 运行状态
        #[arg(long = "status")]
        status: bool,
    },
    /// 客户端接管
    Client {
        #[command(subcommand)]
        cmd: ClientCmd,
    },
    /// 旧入口，已归入 client run
    #[command(hide = true)]
    Run {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// 旧入口，已归入 client shell
    #[command(hide = true)]
    Shell {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// 生成认证密码
    Keygen {
        /// 写入配置，serve.password 与 client.password 同值
        #[arg(long)]
        set: bool,
    },
    /// 查看或修改配置
    Config {
        #[command(subcommand)]
        cmd: Option<ConfigCmd>,
    },
    /// 显示版本
    Version,
    /// 查看帮助
    Help {
        /// 子命令路径，如 config get
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        path: Vec<String>,
    },
    /// 内部命令：run/shell 的入口子进程，本地 SOCKS 入口，勿直接调用
    #[command(name = "__entry", hide = true)]
    Entry {
        #[arg(long)]
        server: String,
        #[arg(long)]
        password: String,
    },
}

/// 顶层分组：组名只决定顺序，不打印组名
const TOP_GROUPS: &[(&str, &[&str])] = &[
    ("服务", &["serve"]),
    ("接管", &["client"]),
    ("配置", &["keygen", "config"]),
    ("其他", &["version", "help"]),
];

/// help 底部示例段：(命令路径尾名, 示例文本)。恒开。
const HELP_TAILS: &[(&str, &str)] = &[
    ("serve", "Examples:\n  iris serve --port 18888\n  iris serve -D\n  iris serve --stop"),
    ("client", "Examples:\n  iris client run -- curl https://example.com\n  iris client shell"),
    ("run", "Examples:\n  iris client run -- curl https://example.com\n  iris client run --server 1.2.3.4:18888 -- git clone <repo>"),
    ("shell", "Examples:\n  iris client shell\n  iris client shell --server 1.2.3.4:18888"),
    ("config", "Examples:\n  iris config get -a\n  iris config set client.server 1.2.3.4:18888\n  iris config init"),
    ("get", "Examples:\n  iris config get -a\n  iris config get client.server"),
    ("set", "Examples:\n  iris config set client.server 1.2.3.4:18888\n  iris config set serve.port 18888"),
    ("unset", "Examples:\n  iris config unset client.password\n  iris config unset serve.bind"),
    ("init", "Examples:\n  iris config init\n  iris config init --force"),
    ("keygen", "Examples:\n  iris keygen\n  iris keygen --set"),
    ("version", "Examples:\n  iris version"),
    ("help", "Examples:\n  iris help\n  iris help config get"),
];

/// flag 左列签名
fn arg_left(a: &clap::Arg) -> String {
    use clap::ArgAction;
    let mut left = String::new();
    match (a.get_short(), a.get_long()) {
        (Some(s), Some(l)) => left.push_str(&format!("  -{s}, --{l} ")),
        (None, Some(l)) => left.push_str(&format!("      --{l} ")),
        (Some(s), None) => left.push_str(&format!("  -{s} ")),
        (None, None) => left.push_str("  "),
    }
    let takes_val = !matches!(
        a.get_action(),
        ArgAction::SetTrue
            | ArgAction::SetFalse
            | ArgAction::Count
            | ArgAction::Help
            | ArgAction::Version
    );
    if takes_val {
        if let Some(v) = a.get_value_names().and_then(|v| v.first()) {
            left.push_str(&format!("<{}> ", v));
        }
    }
    left
}

/// flag 右列说明：首行 + [default: ...]
fn flag_help_text(a: &clap::Arg) -> String {
    match a.get_long() {
        Some("help") => return "查看帮助".to_string(),
        Some("version") => return "显示版本".to_string(),
        _ => {}
    }
    let help = a
        .get_help()
        .or_else(|| a.get_long_help())
        .map(|h| h.to_string())
        .unwrap_or_default();
    let first = help.lines().next().unwrap_or("").trim().to_string();
    match a.get_default_values().first() {
        Some(d) if !first.is_empty() => format!("{first} [default: {}]", d.to_string_lossy()),
        Some(d) => format!("[default: {}]", d.to_string_lossy()),
        None => first,
    }
}

/// 两列对齐输出
fn emit_rows(rows: &[(String, String)]) {
    if rows.is_empty() {
        return;
    }
    let width = rows
        .iter()
        .map(|(l, _)| l.chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    for (left, help) in rows {
        util::emit_line(&format!("{left:<width$}{help}"));
    }
}

/// Option(s) 段
fn render_options(cmd: &clap::Command) {
    let mut rows: Vec<(String, String)> = Vec::new();
    for a in cmd.get_arguments() {
        if a.is_positional() || a.is_hide_set() {
            continue;
        }
        rows.push((arg_left(a), flag_help_text(a)));
    }
    if rows.iter().all(|(l, _)| !l.contains("--help")) {
        rows.push(("  -h, --help ".to_string(), "查看帮助".to_string()));
    }
    util::emit_line(&format!("{TITLE}Option(s):{RST}"));
    emit_rows(&rows);
}

/// Arguments 段
fn render_pos_args(cmd: &clap::Command) {
    let rows: Vec<(String, String)> = cmd
        .get_arguments()
        .filter(|a| a.is_positional() && !a.is_hide_set())
        .map(|a| {
            let name = a
                .get_value_names()
                .and_then(|v| v.first())
                .map(|s| s.to_string())
                .unwrap_or_else(|| a.get_id().to_string());
            let ph = if a.is_required_set() {
                format!("<{name}> ")
            } else {
                format!("[{name}] ")
            };
            (format!("  {ph}"), flag_help_text(a))
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    util::emit_line(&format!("{TITLE}Arguments:{RST}"));
    emit_rows(&rows);
}

/// Subcommand(s) 段
fn render_commands(cmd: &clap::Command) {
    let subs: Vec<&clap::Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help" && !s.is_hide_set())
        .collect();
    if subs.is_empty() {
        return;
    }
    util::emit_line(&format!("{TITLE}Subcommand(s):{RST}"));
    let width = subs
        .iter()
        .map(|s| s.get_name().chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    for s in subs {
        let about = s.get_about().map(|a| a.to_string()).unwrap_or_default();
        let first = about.lines().next().unwrap_or("").trim();
        util::emit_line(&format!("  {:<width$}{first}", s.get_name()));
    }
}

/// Usage 行：从 clap usage 提取并规范化
fn usage_of(cmd: &clap::Command, full: &str) -> String {
    let u = cmd.clone().render_usage().to_string();
    let u = u
        .lines()
        .find(|l| l.contains("Usage:"))
        .map(|l| l.trim_start().trim_start_matches("Usage: ").to_string())
        .unwrap_or_else(|| format!("iris {}", cmd.get_name()));
    let u = u
        .replace("[OPTIONS]", "[Option(s)]")
        .replace("[SUBCOMMANDS]", "[Subcommand(s)]")
        .replace("<SUBCOMMAND>", "<Subcommand(s)>")
        .replace("<COMMAND>", "<Subcommand(s)>")
        .replace("[COMMAND]", "<Subcommand(s)>");
    let u = if u.starts_with("iris ") {
        u
    } else {
        format!("iris {u}")
    };
    let name = format!("iris {} ", cmd.get_name());
    let rest = match u.strip_prefix(&name) {
        Some(r) => r.to_string(),
        None => {
            // 顶层或名称不匹配时直接替换前缀
            u.strip_prefix("iris ").unwrap_or(&u).to_string()
        }
    };
    let (mut subs, mut pos, mut opts): (Vec<&str>, Vec<&str>, Vec<&str>) =
        (Vec::new(), Vec::new(), Vec::new());
    for t in rest.split_whitespace() {
        if t.contains("Subcommand") {
            subs.push(t);
        } else if t == "[Option(s)]" {
            opts.push(t);
        } else {
            pos.push(t);
        }
    }
    let mut parts: Vec<&str> = Vec::new();
    parts.extend(subs);
    parts.extend(pos);
    parts.extend(opts);
    format!("iris {full} {}", parts.join(" "))
        .trim_end()
        .to_string()
}

/// help 尾部示例：按路径尾名查找
fn help_tail_text(path: &[String]) -> String {
    let name = path.last().map(|s| s.as_str()).unwrap_or("");
    let Some((_, text)) = HELP_TAILS.iter().find(|(n, _)| *n == name) else {
        return String::new();
    };
    text.replace("Examples:", &format!("{TITLE}Examples:{RST}"))
}

/// 子命令 about 内省（首行）
fn sub_about(cmd: &clap::Command, name: &str) -> String {
    let about = cmd
        .find_subcommand(name)
        .and_then(|c| c.get_about())
        .map(|a| a.to_string())
        .unwrap_or_default();
    let first = about.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() && name == "help" {
        "查看帮助".into()
    } else {
        first
    }
}

/// 手写顶层 help
fn render_top_help() {
    let cmd = Cli::command();
    util::emit_line(&format!("{CYAN}iris{RST} — 网络中转代理"));
    util::emit_line("");
    util::emit_line(&format!(
        "  {DIM}用法: iris <Subcommand(s)> [Option(s)]{RST}"
    ));
    util::emit_line("");
    util::emit_line(&format!("{TITLE}Subcommand(s):{RST}"));
    for (_, subs) in TOP_GROUPS {
        for s in *subs {
            util::emit_line(&format!("  {s:<9} {}", sub_about(&cmd, s)));
        }
    }
    util::emit_line("");
    util::emit_line(&format!("{TITLE}Option(s):{RST}"));
    util::emit_line("  -h, --help     查看帮助");
    util::emit_line("  -V, --version  显示版本");
}

/// 自定义子命令 help：任意深度路径
fn render_sub_help(path: &[String]) {
    // help 子命令自身
    if path.len() == 1 && path[0] == "help" {
        util::emit_line("查看帮助");
        util::emit_line("");
        util::emit_line(&format!("{TITLE}Usage:{RST} iris help [subcommands]"));
        util::emit_line("");
        util::emit_line(&format!("{TITLE}Arguments:{RST}"));
        util::emit_line("  [subcommands]   子命令路径，如 config get");
        util::emit_line("");
        render_commands(&Cli::command());
        util::emit_line("");
        util::emit_line(&format!("{TITLE}Option(s):{RST}"));
        util::emit_line("  -h, --help   查看帮助");
        let tail = help_tail_text(path);
        if !tail.is_empty() {
            util::emit_line("");
            for l in tail.lines() {
                util::emit_line(l);
            }
        }
        return;
    }

    let mut cmd = Cli::command();
    for t in path {
        match cmd.find_subcommand(t) {
            Some(next) => cmd = next.clone(),
            None => {
                util::err(&format!("未知子命令: {}", path.join(" ")));
                std::process::exit(2);
            }
        }
    }

    let text = match cmd.get_long_about() {
        Some(l) => l.to_string(),
        None => cmd
            .get_about()
            .map(|a| a.to_string())
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string(),
    };
    for l in text.lines() {
        util::emit_line(l);
    }
    util::emit_line("");

    let usage = usage_of(&cmd, &path.join(" "));
    util::emit_line(&format!("{TITLE}Usage:{RST} {usage}"));
    util::emit_line("");

    let has_pos = cmd
        .get_arguments()
        .any(|a| a.is_positional() && !a.is_hide_set());
    if has_pos {
        render_pos_args(&cmd);
        util::emit_line("");
    }
    if cmd
        .get_subcommands()
        .any(|s| s.get_name() != "help" && !s.is_hide_set())
    {
        render_commands(&cmd);
        util::emit_line("");
    }
    render_options(&cmd);

    let tail = help_tail_text(path);
    if !tail.is_empty() {
        util::emit_line("");
        for l in tail.lines() {
            util::emit_line(l);
        }
    }
}

/// 顶层 help 请求判定
fn top_help_requested(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    if args.len() == 1 && args[0] == "help" {
        return true;
    }
    let mut saw_sub = false;
    for a in args {
        if a == "--help" || a == "-h" {
            return !saw_sub;
        }
        if !a.starts_with('-') {
            saw_sub = true;
        }
    }
    false
}

/// 子命令 help 请求：`<path...> --help|-h` 或 `help <path...>`
fn sub_help_requested(args: &[String]) -> Option<Vec<String>> {
    let toks: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    if toks.len() == 2 && toks[0] == "help" && (toks[1] == "-h" || toks[1] == "--help") {
        return Some(vec!["help".to_string()]);
    }
    let path: &[&str] = if toks.first() == Some(&"help") {
        &toks[1..]
    } else {
        match toks.last() {
            Some(&"--help") | Some(&"-h") => &toks[..toks.len() - 1],
            _ => return None,
        }
    };
    if path.is_empty() {
        return None;
    }
    let mut cur = Cli::command();
    for t in path {
        let next = cur.find_subcommand(t)?;
        cur = next.clone();
    }
    Some(path.iter().map(|s| s.to_string()).collect())
}

fn main() {
    util::init_color();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if top_help_requested(&args) {
        render_top_help();
        return;
    }
    if let Some(path) = sub_help_requested(&args) {
        render_sub_help(&path);
        return;
    }
    let cmd = localize_sub_help(Cli::command());
    let cli = Cli::from_arg_matches(&cmd.get_matches()).unwrap_or_else(|e| e.exit());
    if let Err(e) = run(cli) {
        util::err(&e);
        std::process::exit(1);
    }
}

/// 子命令 help 本地化：clap fallback 使用英文段标题
fn localize_sub_help(cmd: clap::Command) -> clap::Command {
    fn localize_one(sub: clap::Command) -> clap::Command {
        let sub = sub
            .disable_help_flag(true)
            .disable_help_subcommand(true)
            .help_template("{about-with-newline}\nUsage: {usage}\n\n{all-args}")
            .subcommand_help_heading("Subcommand(s)")
            .arg(
                clap::Arg::new("help")
                    .short('h')
                    .long("help")
                    .action(clap::ArgAction::Help)
                    .help("查看帮助"),
            );
        let sub = sub.mut_args(|arg| arg.help_heading("Option(s)"));
        sub.mut_subcommands(localize_one)
    }
    cmd.mut_subcommands(localize_one)
}

/// 内置监听地址默认
const DEFAULT_BIND: &str = "0.0.0.0";

/// `--bind` 解析：命令行显式 > 配置文件 > 内置默认 0.0.0.0
fn resolve_serve_bind(cli_bind: Option<String>, file_cfg: &config::Config) -> String {
    if let Some(bind) = cli_bind {
        return bind;
    }
    if !file_cfg.serve.bind.is_empty() {
        return file_cfg.serve.bind.clone();
    }
    DEFAULT_BIND.to_string()
}

/// `-D` 默认日志路径：`$XDG_STATE_HOME/iris/serve.log`，否则 `~/.local/state/iris/serve.log`
fn default_log_path() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            let mut p =
                std::path::PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()));
            p.push(".local/state");
            p
        });
    base.join("iris/serve.log")
}

/// PID 文件路径：与默认日志同目录的 `serve.pid`
///
/// 固定在 state 目录、与 `-l` 无关，保证任何一次 `--stop` 都能找到它。
fn pid_path() -> std::path::PathBuf {
    default_log_path().with_file_name("serve.pid")
}

/// 写 PID 文件：首行 PID，次行日志路径
fn write_pid_file(pid: u32, log: &std::path::Path) -> Result<(), String> {
    let p = pid_path();
    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建目录 {}: {e}", dir.display()))?;
    }
    std::fs::write(&p, format!("{pid}\n{}\n", log.display()))
        .map_err(|e| format!("写 PID 文件 {}: {e}", p.display()))
}

/// 读 PID 文件：`(pid, 日志路径)`；缺失或损坏返回 None
fn read_pid_file() -> Option<(i32, std::path::PathBuf)> {
    let s = std::fs::read_to_string(pid_path()).ok()?;
    parse_pid_file(&s)
}

/// 解析 PID 文件内容：首行 pid，次行日志路径，路径缺省回默认日志
fn parse_pid_file(s: &str) -> Option<(i32, std::path::PathBuf)> {
    let mut lines = s.lines();
    let pid: i32 = lines.next()?.trim().parse().ok()?;
    if pid <= 0 {
        return None;
    }
    let log = lines
        .next()
        .filter(|l| !l.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_log_path);
    Some((pid, log))
}

/// 进程是否存活：`kill(pid, 0)` 探测，EPERM 表示活着但无权限
fn pid_alive(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// `/proc/<pid>/cmdline` 的 NUL 分隔参数拼成空格串；读不到返回 None
fn cmdline_of(pid: i32) -> Option<String> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).ok()?;
    Some(s.replace('\0', " "))
}

/// 判定 cmdline 是否是 iris serve：须含 iris 路径，且存在**独立参数** `serve`
///
/// 关键安全属性：
/// * `iris client run ...` 载体进程含 iris 但没有独立的 serve 参数，永远不会被 `--stop` 误杀
/// * `iris config set serve.port ...` 的 serve 埋在 `serve.port` 里，不算独立参数，不会误判
fn is_iris_serve_cmd(cmd: &str) -> bool {
    let mut has_iris = false;
    let mut has_serve = false;
    for tok in cmd.split_whitespace() {
        if tok.contains("iris") {
            has_iris = true;
        }
        if tok == "serve" {
            has_serve = true;
        }
    }
    has_iris && has_serve
}

/// 进程是否是 iris serve；cmdline 读不到时放行，避免卡死在停不掉的进程上
fn is_iris_serve(pid: i32) -> bool {
    match cmdline_of(pid) {
        Some(c) => is_iris_serve_cmd(&c),
        None => true,
    }
}

/// 进程退出时，若 PID 文件记的是自己则删掉
fn cleanup_own_pid() {
    if let Some((pid, _)) = read_pid_file() {
        if pid == std::process::id() as i32 {
            let _ = std::fs::remove_file(pid_path());
        }
    }
}

/// `serve --status`：查活并报日志位置
fn status_daemon() -> Result<(), String> {
    let Some((pid, log)) = read_pid_file() else {
        return Err("serve 未在运行，没有 PID 文件".into());
    };
    if pid_alive(pid) && is_iris_serve(pid) {
        util::ok(&format!("运行中 PID {pid} · 日志 {}", log.display()));
        Ok(())
    } else {
        let _ = std::fs::remove_file(pid_path());
        Err(format!("serve 未在运行，PID {pid} 已退出，已清理 PID 文件"))
    }
}

/// `serve --stop`：SIGTERM 优雅停止，进程自己打退出统计
fn stop_daemon() -> Result<(), String> {
    let Some((pid, log)) = read_pid_file() else {
        return Err("serve 未在运行，没有 PID 文件".into());
    };
    if !pid_alive(pid) {
        let _ = std::fs::remove_file(pid_path());
        return Err(format!("serve 未在运行，PID {pid} 已退出，已清理 PID 文件"));
    }
    if !is_iris_serve(pid) {
        return Err(format!("拒绝停止 PID {pid}：不是 iris serve 进程"));
    }
    if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        util::ok(&format!(
            "已发送停止信号 PID {pid} · 日志 {}",
            log.display()
        ));
        Ok(())
    } else {
        Err(format!(
            "停止 PID {pid} 失败: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// `-D` 后台运行：重新拉起自身去掉该参数，父进程打印 PID 后退出
///
/// 用「重新 spawn」而非 fork，避免在 tokio 运行时里 fork 的一堆坑；
/// `setsid` 让子进程脱离当前会话，终端关闭不会连带 SIGHUP 杀掉它。
fn spawn_daemon(
    bind: &Option<String>,
    port: &Option<u16>,
    password: &Option<String>,
    log: &Option<std::path::PathBuf>,
) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    // 已有活的 serve 则拒绝重复启动；陈旧 PID 文件顺手清理
    if let Some((pid, _)) = read_pid_file() {
        if pid_alive(pid) && is_iris_serve(pid) {
            return Err(format!(
                "已有 serve 在运行 PID {pid}，先 iris serve --stop 停掉它"
            ));
        }
        let _ = std::fs::remove_file(pid_path());
    }

    let exe = std::env::current_exe().map_err(|e| format!("获取可执行路径: {e}"))?;
    let log_path = log.clone().unwrap_or_else(default_log_path);
    let mut cmd = Command::new(exe);
    cmd.arg("serve");
    if let Some(b) = bind {
        cmd.arg("--bind").arg(b);
    }
    if let Some(p) = port {
        cmd.arg("--port").arg(p.to_string());
    }
    if let Some(w) = password {
        cmd.arg("--password").arg(w);
    }
    // 未显式给 -l 也要落文件，否则后台日志无处可去
    cmd.arg("-l").arg(&log_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| format!("启动后台进程: {e}"))?;
    // 父进程写 PID 文件；写失败只降级提示，daemon 照常跑
    if let Err(e) = write_pid_file(child.id(), &log_path) {
        util::err(&format!("{e}，--stop 与 --status 不可用"));
    }
    util::ok(&format!(
        "已后台运行 PID {} · 日志 {}",
        child.id(),
        log_path.display()
    ));
    Ok(())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Serve {
            bind,
            port,
            password,
            daemon,
            log,
            stop,
            status,
        } => {
            if stop {
                return stop_daemon();
            }
            if status {
                return status_daemon();
            }
            if daemon {
                // 后台运行：父进程拉起自身后立即退出，日志只能落文件
                return spawn_daemon(&bind, &port, &password, &log);
            }
            // 前台：日志打屏幕，给了 -l 再同时落文件
            util::init_log(true, log.as_deref())?;
            let file_cfg = config::load()?;
            let cfg = server::ServeConfig {
                bind: resolve_serve_bind(bind, &file_cfg),
                port: port.unwrap_or(file_cfg.serve.port),
                password: password
                    .or({
                        if file_cfg.serve.password.is_empty() {
                            None
                        } else {
                            Some(file_cfg.serve.password)
                        }
                    })
                    .ok_or("缺少密码：用 iris keygen --set 或 --password 指定")?,
            };
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let r = rt.block_on(server::run(cfg));
            // 优雅退出：PID 文件记的是自己则清掉，不留陈旧文件
            cleanup_own_pid();
            r
        }
        Cmd::Client { cmd } => run_client(cmd),
        Cmd::Run {
            server,
            password,
            cmd,
        } => run_client(ClientCmd::Run {
            server,
            password,
            cmd,
        }),
        Cmd::Shell { server, password } => run_client(ClientCmd::Shell { server, password }),
        Cmd::Keygen { set } => {
            let pw = config::gen_password();
            if set {
                let mut cfg = config::load()?;
                cfg.client.password = pw.clone();
                cfg.serve.password = pw.clone();
                config::save(&cfg)?;
                util::ok(&format!("密码已写入 {}", config::config_path().display()));
            }
            println!("{pw}");
            Ok(())
        }
        Cmd::Config { cmd } => run_config(cmd),
        Cmd::Version => {
            println!("iris {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Cmd::Help { path } => {
            if path.is_empty() {
                render_top_help();
            } else {
                render_sub_help(&path);
            }
            Ok(())
        }
        Cmd::Entry { server, password } => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_entry(server, password))
        }
    }
}

fn run_client(cmd: ClientCmd) -> Result<(), String> {
    match cmd {
        ClientCmd::Run {
            server,
            password,
            cmd,
        } => {
            if cmd.is_empty() {
                return Err(run::MISSING_CMD_MSG.into());
            }
            let (server, password) = resolve_client_cfg(server, password)?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_run(server, password, cmd))
        }
        ClientCmd::Shell { server, password } => {
            let (server, password) = resolve_client_cfg(server, password)?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_shell(server, password))
        }
    }
}

fn run_config(cmd: Option<ConfigCmd>) -> Result<(), String> {
    let path = config::config_path();
    match cmd {
        None => {
            let cfg = config::load()?;
            eprintln!("  路径 {}", path.display());
            eprintln!(
                "  [client] server={} password={}",
                cfg.client.server,
                mask_pw(&cfg.client.password)
            );
            eprintln!(
                "  [serve]  bind={} port={} password={}",
                cfg.serve.bind,
                cfg.serve.port,
                mask_pw(&cfg.serve.password)
            );
            Ok(())
        }
        Some(ConfigCmd::Get { key, all }) => {
            let cfg = config::load()?;
            if all {
                for k in config::KNOWN_KEYS {
                    let v = config::display_value(&cfg, k)?;
                    eprintln!("  {k} = {v}");
                }
                return Ok(());
            }
            let Some(k) = key else {
                util::err("用法: iris config get <key> | iris config get -a");
                return Ok(());
            };
            match config::display_value(&cfg, &k) {
                Ok(v) => {
                    eprintln!("  {k} = {v}");
                    Ok(())
                }
                Err(e) => {
                    util::err(&e);
                    Ok(())
                }
            }
        }
        Some(ConfigCmd::Set { key, value }) => {
            let mut cfg = config::load()?;
            if let Err(e) = config::set_value(&mut cfg, &key, &value) {
                util::err(&e);
                return Ok(());
            }
            config::save(&cfg)?;
            let shown = if config::is_secret_key(&key) {
                config::mask_secret(&value)
            } else {
                value
            };
            util::ok(&format!("{key} = {shown}"));
            Ok(())
        }
        Some(ConfigCmd::Unset { key }) => {
            let mut cfg = config::load()?;
            if let Err(e) = config::unset_value(&mut cfg, &key) {
                util::err(&e);
                return Ok(());
            }
            config::save(&cfg)?;
            util::ok(&format!("{key} 已恢复默认值"));
            Ok(())
        }
        Some(ConfigCmd::Init { force }) => match config::init_at(&path, force)? {
            true => {
                util::ok(&format!("已生成 {}", path.display()));
                Ok(())
            }
            false => {
                eprintln!("  已存在，未覆盖，用 --force 强制重建");
                Ok(())
            }
        },
    }
}

/// Run/Shell 的服务端与密码：命令行优先，缺省取配置 client 段
fn resolve_client_cfg(
    server: Option<String>,
    password: Option<String>,
) -> Result<(String, String), String> {
    let cfg = config::load()?;
    let cfg_server = (!cfg.client.server.is_empty()).then_some(cfg.client.server);
    let cfg_password = (!cfg.client.password.is_empty()).then_some(cfg.client.password);
    let server = server
        .or(cfg_server)
        .ok_or("缺少服务端地址：用 --server 或配置 client.server 指定")?;
    let password = password
        .or(cfg_password)
        .ok_or("缺少密码：用 --password 或配置 client.password（iris keygen --set）指定")?;
    Ok((server, password))
}

/// 密码打码：空=未设置，≤4 字符全遮，否则保留末 4 字符
fn mask_pw(s: &str) -> String {
    if s.is_empty() {
        return "(未设置)".into();
    }
    let n = s.chars().count();
    if n > 4 {
        let tail: String = s.chars().skip(n - 4).collect();
        format!("***{tail}")
    } else {
        "***".into()
    }
}

#[cfg(test)]
mod tests {
    use super::{is_iris_serve_cmd, mask_pw, parse_pid_file, resolve_serve_bind, DEFAULT_BIND};
    use crate::config::{ClientSection, Config, ServeSection};

    /// PID 文件内容解析：两行格式往返 + 缺日志行回退默认
    #[test]
    fn pid_file_roundtrip() {
        let (pid, log) = parse_pid_file("12345\n/tmp/x/serve.log\n").unwrap();
        assert_eq!(pid, 12345);
        assert_eq!(log, std::path::PathBuf::from("/tmp/x/serve.log"));
        let (pid2, log2) = parse_pid_file("77\n").unwrap();
        assert_eq!(pid2, 77);
        assert!(
            log2.to_string_lossy().ends_with("iris/serve.log"),
            "缺日志行应回退默认: {log2:?}"
        );
    }

    /// 损坏的 PID 文件一律拒绝
    #[test]
    fn pid_file_rejects_garbage() {
        for bad in ["", "abc\n", "-1\n", "0\n", "99999999999999\n", "   \n"] {
            assert!(parse_pid_file(bad).is_none(), "应拒绝: {bad:?}");
        }
    }

    /// cmdline 判定必须精确：载体进程与含 serve 字样的普通命令都不能被当成 serve
    #[test]
    fn iris_serve_cmd_matching_is_precise() {
        // 应识别：真正的 serve 进程
        assert!(is_iris_serve_cmd(
            "iris serve --bind 127.0.0.1 -l /tmp/serve.log "
        ));
        assert!(is_iris_serve_cmd("/home/laplus/iris-x86_64 serve -D "));
        // 绝不能识别：client run 载体——误杀它会连带杀掉上层应用
        assert!(!is_iris_serve_cmd(
            "/home/laplus/iris-x86_64 client run opencode "
        ));
        // 不能识别：serve 只是别的参数的一部分
        assert!(!is_iris_serve_cmd("iris config set serve.port 18888 "));
        assert!(!is_iris_serve_cmd("fish -c opencode "));
    }

    #[test]
    fn mask_pw_keeps_last_4_ascii() {
        assert_eq!(mask_pw("abcdef123456"), "***3456");
        assert_eq!(mask_pw("ab12"), "***");
        assert_eq!(mask_pw(""), "(未设置)");
    }

    #[test]
    fn mask_pw_multibyte_no_panic() {
        assert_eq!(mask_pw("中文密码测试"), "***密码测试");
        assert_eq!(mask_pw("中"), "***");
    }

    fn config_with_serve_bind(bind: &str) -> Config {
        Config {
            client: ClientSection::default(),
            serve: ServeSection {
                bind: bind.into(),
                port: 18888,
                password: String::new(),
            },
        }
    }

    #[test]
    fn bind_falls_back_to_config_when_cli_absent() {
        let cfg = config_with_serve_bind("127.0.0.1");
        assert_eq!(resolve_serve_bind(None, &cfg), "127.0.0.1");
    }

    #[test]
    fn bind_cli_overrides_config() {
        let cfg = config_with_serve_bind("127.0.0.1");
        assert_eq!(resolve_serve_bind(Some("0.0.0.0".into()), &cfg), "0.0.0.0");
    }

    #[test]
    fn bind_defaults_when_both_absent() {
        assert_eq!(resolve_serve_bind(None, &Config::default()), DEFAULT_BIND);
        let empty = Config {
            client: ClientSection::default(),
            serve: ServeSection {
                bind: String::new(),
                port: 18888,
                password: String::new(),
            },
        };
        assert_eq!(resolve_serve_bind(None, &empty), DEFAULT_BIND);
    }
}
