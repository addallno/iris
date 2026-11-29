//! C 侧劫持逻辑单测：编译 `preload/iris_preload_test.c` 后运行，验证 fake-ip 分配/反查与 getaddrinfo 劫持契约。

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn c_preload_fake_ip_and_getaddrinfo_behavior() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tmp = env::temp_dir().join(format!("iris-preload-c-test-{}", std::process::id()));
    fs::create_dir_all(&tmp).expect("创建 C 单测临时目录");
    let bin = tmp.join("iris_preload_test");
    let src = root.join("preload/iris_preload_test.c");
    let cc = env::var("CC").unwrap_or_else(|_| "cc".into());

    let build = Command::new(&cc)
        .args(["-std=c11", "-O0", "-g", "-o"])
        .arg(&bin)
        .arg(&src)
        .args(["-ldl", "-lpthread"])
        .status()
        .expect("运行 C 编译器");
    assert!(build.success(), "{cc} 编译 C 单测失败");

    let out = Command::new(&bin).output().expect("运行 C 单测");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "C 单测失败:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("PASS"), "C 单测未报 PASS: {stdout}");
}

/// 回归：内嵌 preload .so 必须能被宿主 glibc ld.so 加载（DT_NEEDED 不能是 musl 的 libc.so，
/// 否则 client run/shell 注入的所有程序报 invalid ELF header，v0.1.2 就踩了此坑）。
#[test]
fn preload_so_loadable_by_host_ld() {
    let tmp = env::temp_dir().join(format!("iris-preload-so-{}", std::process::id()));
    fs::create_dir_all(&tmp).expect("创建 so 临时目录");
    let so = tmp.join("iris_preload.so");
    fs::write(&so, iris::run::PRELOAD_SO).expect("写出内嵌 so");

    let out = Command::new("/bin/true")
        .env("LD_PRELOAD", &so)
        .output()
        .expect("运行 /bin/true");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "LD_PRELOAD 加载内嵌 so 失败，宿主 ld.so 报错:\n{stderr}"
    );
    let _ = fs::remove_dir_all(&tmp);
}
