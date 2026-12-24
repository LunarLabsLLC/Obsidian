use std::process::Command;

#[test]
fn version_flag_matches_build_version() {
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsidian"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(output.status.success(), "{flag} failed");
        assert!(output.stderr.is_empty());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("obsidian {}\n", obsidian_cli::VERSION)
        );
    }
    if option_env!("OBSIDIAN_VERSION").is_some_and(|value| !value.trim().is_empty()) {
        assert_ne!(obsidian_cli::VERSION, "0.0.0");
    }
}
