//! Only native release builds supply the matching, pre-built edge archive.
//! Keep plain Cargo builds and the edge build independent of any local artifacts.
use std::{
    env,
    path::Path,
    process::{Command, Stdio},
};

fn tar(path: &Path, flags: &str) -> Command {
    let mut tar = Command::new("tar");
    tar.env_remove("TAR_OPTIONS")
        .env_remove("XZ_OPT")
        .env_remove("XZ_DEFAULTS")
        .arg(flags)
        .arg(path);
    tar
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(bundled_agent)");
    for name in [
        "PINGWAF_AGENT_PACKAGE",
        "PINGWAF_AGENT_SHA256",
        "PINGWAF_RELEASE_TAG",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    println!("cargo:rerun-if-changed=build.rs");
    let Some(path) = env::var_os("PINGWAF_AGENT_PACKAGE") else {
        assert!(
            env::var_os("PINGWAF_AGENT_SHA256").is_none(),
            "missing PINGWAF_AGENT_PACKAGE"
        );
        return;
    };
    let path = Path::new(&path);
    assert!(
        path.is_absolute() && path.is_file(),
        "agent archive must be an absolute file path"
    );
    println!("cargo:rerun-if-changed={}", path.display());
    let tag = env::var("PINGWAF_RELEASE_TAG")
        .expect("agent archive requires a release tag");
    let sha = env::var("PINGWAF_AGENT_SHA256")
        .expect("agent archive requires SHA-256");
    assert_eq!(env::var("TARGET").unwrap(), "x86_64-unknown-linux-gnu");
    let (iteration, suffix) = tag
        .strip_prefix("pwlocal.")
        .and_then(|s| s.split_once('.'))
        .expect("invalid agent release tag");
    assert!(
        iteration.starts_with(|c: char| matches!(c, '1'..='9'))
            && iteration.parse::<u64>().is_ok()
            && (2..=12).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
        "invalid agent release tag"
    );
    let digest = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum");
    assert!(
        digest.status.success()
            && sha.len() == 64
            && digest.stdout.get(..64) == Some(sha.as_bytes()),
        "agent archive SHA-256 mismatch"
    );
    let read = |flags: &str, member: &[&str]| {
        let out = tar(path, flags).args(member).output().expect("tar");
        assert!(out.status.success(), "invalid agent archive");
        String::from_utf8(out.stdout).expect("invalid agent archive metadata")
    };
    let listing = read("-tJf", &[]);
    let mut files: Vec<_> = listing.lines().collect();
    files.sort_unstable();
    assert_eq!(files, ["AGENT-INFO", "install.sh", "pingwaf-agent"]);
    assert!(
        read("-tvJf", &[]).lines().all(|l| l.starts_with('-')),
        "only regular files are allowed"
    );
    println!("cargo:rerun-if-changed=../install.sh");
    assert!(
        read("-xOJf", &["install.sh"]).as_bytes()
            == std::fs::read("../install.sh").expect("install.sh"),
        "the embedded installer must match this checkout"
    );
    let info = read("-xOJf", &["AGENT-INFO"]);
    let digest = info
        .strip_prefix(&format!("version={tag}\nplatform=linux/amd64\nsha256="))
        .and_then(|s| s.strip_suffix('\n'))
        .expect("agent version or platform mismatch");
    assert!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    let mut edge = tar(path, "-xOJf")
        .arg("pingwaf-agent")
        .stdout(Stdio::piped())
        .spawn()
        .expect("tar");
    let measured = Command::new("sha256sum")
        .stdin(edge.stdout.take().unwrap())
        .output()
        .expect("sha256sum");
    assert!(
        edge.wait().unwrap().success()
            && measured.status.success()
            && measured.stdout.get(..64) == Some(digest.as_bytes()),
        "embedded agent SHA-256 mismatch"
    );
    println!("cargo:rustc-cfg=bundled_agent");
}
