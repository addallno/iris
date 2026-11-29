use std::process::Command;

fn iris() -> Command {
    Command::new(env!("CARGO_BIN_EXE_iris"))
}

fn out_text(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn version_prints_semver_on_stdout() {
    let out = iris().arg("version").output().expect("运行 iris version");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "stdout 应含版本号，实得: {stdout}"
    );
}

#[test]
fn preload_so_embedded_is_elf_shared() {
    let so = iris::run::PRELOAD_SO;
    assert!(so.len() > 1000, ".so 不应是空文件");
    assert_eq!(&so[..4], b"\x7fELF", "应为 ELF");
    assert_eq!(so[16], 3, "e_type=ET_DYN(3) 共享库");
    let e_machine = u16::from_le_bytes([so[18], so[19]]);
    let expect = if cfg!(target_arch = "x86_64") {
        0x3E
    } else if cfg!(target_arch = "aarch64") {
        0xB7
    } else {
        panic!("未知目标架构")
    };
    assert_eq!(
        e_machine, expect,
        "preload .so 的 e_machine 应与目标架构一致"
    );
}

#[test]
fn run_without_cmd_errors() {
    let out = iris().args(["run"]).output().expect("运行 iris run");
    assert!(!out.status.success(), "缺命令应失败退出");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("缺少要执行的命令"), "得到: {err}");
}

#[test]
fn top_help_lists_all_m1_subcommands() {
    let out = iris().arg("--help").output().expect("运行 iris --help");
    assert!(out.status.success());
    let text = out_text(&out);
    for sub in ["serve", "client", "keygen", "config", "version", "help"] {
        assert!(text.contains(sub), "顶层 help 缺少子命令 {sub}:\n{text}");
    }
    // run/shell 已归入 client，不应在顶层列出；隐藏别名也不应出现
    assert!(
        !text.contains("__entry"),
        "隐藏子命令 __entry 不应出现在 help"
    );
}

#[test]
fn top_help_uses_english_section_titles() {
    let out = iris().arg("--help").output().expect("运行 iris --help");
    let text = out_text(&out);
    assert!(
        text.contains("Subcommand(s):"),
        "缺少 Subcommand(s):\n{text}"
    );
    assert!(text.contains("Option(s):"), "缺少 Option(s):\n{text}");
    assert!(!text.contains("选项:"), "不应有中文段标题:\n{text}");
}

#[test]
fn client_run_alias_still_works() {
    // 顶层 run 是隐藏别名，应仍能解析并报缺命令
    let out = iris().args(["run"]).output().expect("运行 iris run");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("缺少要执行的命令"), "别名 run 应转发: {err}");
}

#[test]
fn client_subcommand_help() {
    let out = iris()
        .args(["help", "client", "run"])
        .output()
        .expect("help client run");
    assert!(out.status.success());
    let text = out_text(&out);
    assert!(text.contains("Usage:"), "缺少 Usage:\n{text}");
    assert!(text.contains("iris client run"), "Usage 路径错误:\n{text}");
    assert!(text.contains("Option(s):"), "缺少 Option(s):\n{text}");
}

#[test]
fn config_get_nested_help() {
    let out = iris()
        .args(["help", "config", "get"])
        .output()
        .expect("help config get");
    assert!(out.status.success());
    let text = out_text(&out);
    assert!(text.contains("Usage:"), "缺少 Usage:\n{text}");
    assert!(text.contains("iris config get"), "Usage 路径错误:\n{text}");
    assert!(text.contains("Option(s):"), "缺少 Option(s):\n{text}");
}

#[test]
fn path_help_flag_works() {
    let out = iris()
        .args(["client", "run", "--help"])
        .output()
        .expect("client run --help");
    assert!(out.status.success());
    let text = out_text(&out);
    assert!(
        text.contains("iris client run"),
        "路径 help 应显示完整路径:\n{text}"
    );
}

#[test]
fn run_alias_help_works() {
    let out = iris().args(["run", "--help"]).output().expect("run --help");
    assert!(out.status.success());
    let text = out_text(&out);
    // 别名 help 应可用（显示 run 或转发信息均可），至少有 Usage
    assert!(
        text.contains("Usage:") || text.contains("usage") || text.contains("用法"),
        "{text}"
    );
}

/// 全树 help 快照：无圆括号、英文段标题、无 Print help、Usage 路径正确
#[test]
fn help_snapshot_all_paths() {
    let paths: &[&[&str]] = &[
        &["serve"],
        &["client"],
        &["client", "run"],
        &["client", "shell"],
        &["keygen"],
        &["config"],
        &["config", "get"],
        &["config", "set"],
        &["config", "unset"],
        &["config", "init"],
        &["version"],
        &["help"],
    ];
    for path in paths {
        let mut args = vec!["help"];
        args.extend_from_slice(path);
        let out = iris()
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("运行 iris {:?}: {e}", args));
        assert!(
            out.status.success(),
            "help {:?} 应成功: {}",
            path,
            out_text(&out)
        );
        let text = out_text(&out);
        let plain = strip_ansi(&text);
        // 禁圆括号；Option(s)/Subcommand(s) 是 fqdt 约定段标题，允许
        let no_section_parens = plain
            .replace("Option(s)", "Options")
            .replace("Subcommand(s)", "Subcommands");
        assert!(
            !no_section_parens.contains('(') && !no_section_parens.contains(')'),
            "help {:?} 含圆括号:\n{plain}",
            path
        );
        assert!(
            !plain.contains("Print help"),
            "help {:?} 含英文 Print help:\n{plain}",
            path
        );
        // 段标题检查：至少有 Usage: 和 Option(s):
        assert!(
            plain.contains("Usage:"),
            "help {:?} 缺少 Usage:\n{plain}",
            path
        );
        assert!(
            plain.contains("Option(s):"),
            "help {:?} 缺少 Option(s):\n{plain}",
            path
        );
        // Usage 行应含完整路径
        let full = path.join(" ");
        let usage_line = plain.lines().find(|l| l.contains("Usage:")).unwrap_or("");
        assert!(
            usage_line.contains(&format!("iris {full}"))
                || (path.len() == 1 && path[0] == "help" && usage_line.contains("iris help")),
            "help {:?} Usage 路径不正确: {usage_line}\n{plain}",
            path
        );
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next() == Some('[') {
                for x in chars.by_ref() {
                    if x.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
