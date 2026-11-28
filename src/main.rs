mod client;
mod config;
mod dns;
mod proto;
mod run;
mod server;
mod util;

use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "iris",
    version,
    about = "网络中转代理：把当前网络暴露为 HTTP/SOCKS5 入口，配套 client 接管流量"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 启动服务端：单端口自适应加密 / SOCKS5 / HTTP 入口
    Serve {
        /// 监听地址
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// 监听端口，缺省取配置，否则 18888
        #[arg(long)]
        port: Option<u16>,
        /// 认证密码，缺省取配置
        #[arg(long)]
        password: Option<String>,
    },
    /// 在子进程环境执行命令，流量经代理 — LD_PRELOAD 接管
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
    /// 生成认证密码
    Keygen {
        /// 写入配置，serve.password 与 client.password 同值
        #[arg(long)]
        set: bool,
    },
    /// 显示配置路径与内容，密码打码
    Config,
    /// 显示版本
    Version,
    /// 内部命令：run/shell 的入口子进程，本地 SOCKS 入口，勿直接调用
    #[command(name = "__entry", hide = true)]
    Entry {
        #[arg(long)]
        server: String,
        #[arg(long)]
        password: String,
    },
}

/// 顶层分组：组名只决定顺序（fqdt render_top_help 先例，不打印组名）
const TOP_GROUPS: &[(&str, &[&str])] = &[
    ("服务", &["serve"]),
    ("接管", &["run", "shell"]),
    ("配置", &["keygen", "config"]),
    ("其他", &["version"]),
];

/// 手写顶层 help：子命令按分类顺序平铺 + Options
fn render_top_help() {
    let cmd = Cli::command();
    eprintln!("iris — 网络中转代理");
    eprintln!();
    eprintln!("  Usage: iris [OPTIONS] <COMMAND>");
    eprintln!();
    eprintln!("Subcommands:");
    for (_, subs) in TOP_GROUPS {
        for s in *subs {
            let about = cmd
                .find_subcommand(s)
                .and_then(|c| c.get_about())
                .map(|a| a.to_string())
                .unwrap_or_default();
            let first = about.lines().next().unwrap_or("").to_string();
            eprintln!("  {s:<9} {first}");
        }
    }
    eprintln!();
    eprintln!("Options:");
    eprintln!("  -h, --help     查看帮助");
    eprintln!("  -V, --version  显示版本");
}

/// 顶层 help 请求判定：裸调用 / --help / -h / help，且尚未出现子命令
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if top_help_requested(&args) {
        render_top_help();
        return;
    }
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        util::err(&e);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Serve {
            bind,
            port,
            password,
        } => {
            let file_cfg = config::load()?;
            let cfg = server::ServeConfig {
                bind,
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
            rt.block_on(server::run(cfg))
        }
        Cmd::Run {
            server,
            password,
            cmd,
        } => {
            // 缺命令先报错：不受配置是否齐全影响（与 cmd_run 共用文案）
            if cmd.is_empty() {
                return Err(run::MISSING_CMD_MSG.into());
            }
            let (server, password) = resolve_client_cfg(server, password)?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_run(server, password, cmd))
        }
        Cmd::Shell { server, password } => {
            let (server, password) = resolve_client_cfg(server, password)?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_shell(server, password))
        }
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
        Cmd::Config => {
            let path = config::config_path();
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
        Cmd::Version => {
            println!("iris {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Cmd::Entry { server, password } => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(run::cmd_entry(server, password))
        }
    }
}

/// Run/Shell 的服务端与密码：命令行优先，缺省取配置 client 段（与 serve 同款回退）。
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

/// 密码打码：空=未设置，≤4 字符全遮，否则保留末 4 字符（按字符不按字节，多字节不 panic）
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
    use super::mask_pw;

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
}
