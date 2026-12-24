use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OBSIDIAN_VERSION");
    let version = env_version()
        .or_else(git_describe)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    println!("cargo:rustc-env=OBSIDIAN_BUILD_VERSION={version}");
}

fn env_version() -> Option<String> {
    let raw = std::env::var("OBSIDIAN_VERSION").ok()?;
    normalize(&raw).map(str::to_owned)
}

fn git_describe() -> Option<String> {
    let output = Command::new("git")
        .args(["describe", "--tags", "--match", "v[0-9]*"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8(output.stdout).ok()?;
    normalize(&raw).map(str::to_owned)
}

fn normalize(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .unwrap_or(trimmed);
    (!stripped.is_empty()).then_some(stripped)
}
