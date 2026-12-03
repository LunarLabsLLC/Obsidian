use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSWORD: &str = "demo password for tests";
const ITEM_PASSWORD: &str = "canary-item-pass-31c9";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const TITLE: &str = "canary-title-b72e";
const USERNAME: &str = "canary-user-0f5a";
const URL: &str = "https://canary-site-4d1e.example";
const TAG: &str = "canary-tag-93aa";

struct Home {
    root: PathBuf,
    runtime: PathBuf,
}

impl Home {
    fn new() -> Self {
        let name = data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let root = std::env::temp_dir().join(format!("obsidian-cli-test-{name}"));
        let runtime = PathBuf::from(format!("/tmp/obs-{name}"));
        std::fs::create_dir_all(&root).unwrap();
        Self { root, runtime }
    }

    fn data(&self) -> PathBuf {
        self.root.join(".local/share/obsidian")
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_obsidian"))
            .args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let output = self.run(args, stdin);
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str], stdin: &str) -> serde_json::Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        serde_json::from_str(&self.ok(&all, stdin)).unwrap()
    }

    fn init(&self) -> serde_json::Value {
        self.json(&["init", "--password-stdin"], &format!("{PASSWORD}\n"))
    }

    fn with_password(&self, args: &[&str], extra: &str) -> String {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.ok(&all, &format!("{PASSWORD}\n{extra}"))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["lock"], "");
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

fn add_demo(home: &Home) -> String {
    let added = home.json(
        &[
            "--password-stdin",
            "item",
            "add",
            "--title",
            TITLE,
            "--username",
            USERNAME,
            "--url",
            URL,
            "--tag",
            TAG,
            "--password",
            "--totp",
        ],
        &format!("{PASSWORD}\n{ITEM_PASSWORD}\n{TOTP_SECRET}\n"),
    );
    added["id"].as_str().unwrap().to_owned()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_shows_the_kit_once_and_keeps_the_secret_key_private() {
    let home = Home::new();
    let kit = home.init();
    let secret_key = kit["secret_key"].as_str().unwrap();
    assert!(secret_key.starts_with("S1-"));
    assert!(kit["recovery_key"].as_str().is_some());
    assert_eq!(mode(&home.data()), 0o700);
    assert_eq!(mode(&home.data().join("secret-key")), 0o600);
    let mut names: Vec<_> = std::fs::read_dir(home.data())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["secret-key", "vault.sqlite"]);
    let again = home.run(&["init", "--password-stdin"], &format!("{PASSWORD}\n"));
    assert!(!again.status.success());

    for (weak, reason) in [
        ("short pass", "shorter than 12 characters"),
        ("password1234", "scores 1 of 4"),
    ] {
        let fresh = Home::new();
        let refused = fresh.run(&["init", "--password-stdin"], &format!("{weak}\n"));
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains(reason));
        assert!(!fresh.data().join("vault.sqlite").exists());
    }

    let other = Home::new();
    let kit_file = other.root.join("kit.txt");
    let output = other.ok(
        &[
            "init",
            "--password-stdin",
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!output.contains("S1-"));
    assert_eq!(mode(&kit_file), 0o600);
    assert!(std::fs::read_to_string(&kit_file).unwrap().contains("S1-"));
}

#[test]
fn generate_needs_no_vault_and_reports_strength() {
    let home = Home::new();
    let password = home.json(
        &["generate", "password", "--length", "32", "--no-symbols"],
        "",
    );
    let value = password["value"].as_str().unwrap();
    assert_eq!(value.chars().count(), 32);
    assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(password["entropy_bits"].as_f64().unwrap() > 180.0);
    assert_eq!(password["score"], 4);

    let passphrase = home.json(
        &["generate", "passphrase", "--words", "4", "--separator", "_"],
        "",
    );
    assert_eq!(passphrase["value"].as_str().unwrap().split('_').count(), 4);
    assert!(passphrase["entropy_bits"].as_f64().unwrap() > 51.0);

    let username = home.json(&["generate", "username", "--digits", "0"], "");
    assert!(
        username["value"]
            .as_str()
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_lowercase())
    );
    assert!(username.get("entropy_bits").is_none());

    let text = home.run(&["generate", "password", "--length", "16"], "");
    assert!(text.status.success());
    assert_eq!(
        String::from_utf8_lossy(&text.stdout).trim().chars().count(),
        16
    );
    assert!(String::from_utf8_lossy(&text.stderr).contains("bits of entropy, strength"));

    let copied = home.run(&["generate", "passphrase", "--copy"], "");
    assert!(copied.status.success());
    assert!(copied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&copied.stderr).contains("no graphical session"));

    let refused = home.run(&["generate", "password", "--length", "2"], "");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("required character classes"));
    assert!(!home.data().join("vault.sqlite").exists());
}

#[test]
fn the_password_and_the_secret_key_can_be_replaced() {
    const NEW_PASSWORD: &str = "a different demo password";
    let home = Home::new();
    let first = home.init();
    add_demo(&home);
    home.ok(
        &["--password-stdin", "account", "change-password"],
        &format!("{PASSWORD}\n{NEW_PASSWORD}\n"),
    );
    let old = home.run(
        &["--password-stdin", "search", "canary"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!old.status.success());
    let found = home.ok(
        &["--password-stdin", "search", "canary"],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(found.contains(TITLE));

    let secret_key_file = home.data().join("secret-key");
    let before = std::fs::read_to_string(&secret_key_file).unwrap();
    let kit = home.json(
        &["--password-stdin", "account", "rotate-secret-key"],
        &format!("{NEW_PASSWORD}\n"),
    );
    let secret_key = kit["secret_key"].as_str().unwrap();
    assert!(secret_key.starts_with("S1-"));
    assert_ne!(secret_key, first["secret_key"].as_str().unwrap());
    assert!(kit["recovery_key"].is_null());
    assert_eq!(kit["account"], first["account"]);
    let after = std::fs::read_to_string(&secret_key_file).unwrap();
    assert_ne!(after, before);
    assert_eq!(after.trim(), secret_key);
    assert_eq!(mode(&secret_key_file), 0o600);
    assert!(!home.data().join("secret-key.new").exists());
    let found = home.ok(
        &["--password-stdin", "search", "canary"],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(found.contains(TITLE));
}

#[test]
fn items_are_added_found_shown_masked_and_coded_without_an_agent() {
    let home = Home::new();
    home.init();
    let id = add_demo(&home);
    let found = home.with_password(&["search", "CANARY-SITE"], "");
    assert!(found.contains(TITLE) && found.contains(USERNAME));
    let shown = home.with_password(&["item", "get", &id], "");
    assert!(shown.contains(URL) && shown.contains(TAG));
    assert!(!shown.contains(ITEM_PASSWORD) && !shown.contains(TOTP_SECRET));
    let revealed = home.with_password(&["item", "get", &id[..8], "--reveal"], "");
    assert!(revealed.contains(ITEM_PASSWORD) && revealed.contains(TOTP_SECRET));
    let code = home.json(
        &["--password-stdin", "totp", TITLE],
        &format!("{PASSWORD}\n"),
    );
    let code = code["code"].as_str().unwrap();
    assert!(code.len() == 6 && code.bytes().all(|digit| digit.is_ascii_digit()));
    let wrong = home.run(
        &["--password-stdin", "search", "canary"],
        "not the password\n",
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("wrong password or Secret Key"));
    let missing = home.run(
        &["--json", "--password-stdin", "item", "get", "nope"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stdout).contains("\"error\""));
}

#[test]
fn the_agent_serves_commands_until_locked_and_writes_nothing_readable() {
    let home = Home::new();
    home.init();
    let id = add_demo(&home);
    home.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let socket = home.runtime.join("obsidian/agent.sock");
    assert_eq!(mode(&home.runtime.join("obsidian")), 0o700);
    assert_eq!(mode(&socket), 0o600);

    assert!(home.ok(&["search", TAG], "").contains(TITLE));
    let work = home.json(&["vault", "create", "Work"], "");
    assert_eq!(work["name"], "Work");
    assert_eq!(
        home.json(&["vault", "list"], "").as_array().unwrap().len(),
        2
    );
    home.ok(&["item", "edit", &id, "--password"], "second-pass-7a7a\n");
    let history = home.json(&["item", "history", &id], "");
    assert_eq!(history.as_array().unwrap().len(), 1);
    home.ok(&["item", "restore", &id, "--version", "0"], "");
    let fields = home.json(&["item", "get", &id, "--reveal"], "");
    let password = fields["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["name"] == "password")
        .unwrap()["value"]
        .clone();
    assert_eq!(password, ITEM_PASSWORD);
    home.ok(&["item", "rm", &id], "");
    assert_eq!(
        home.json(&["item", "list"], "").as_array().unwrap().len(),
        0
    );
    assert_eq!(
        home.json(&["item", "list", "--trash"], "")
            .as_array()
            .unwrap()
            .len(),
        1
    );
    home.ok(&["item", "restore", &id], "");
    assert_eq!(
        home.json(&["item", "list"], "").as_array().unwrap().len(),
        1
    );
    let copied = home.run(&["item", "get", &id, "--copy", "password"], "");
    assert!(copied.status.success());
    assert!(String::from_utf8_lossy(&copied.stderr).contains("no graphical session"));

    let canaries = [
        ITEM_PASSWORD,
        TOTP_SECRET,
        TITLE,
        USERNAME,
        "canary-site-4d1e",
        TAG,
        "second-pass-7a7a",
    ];
    for directory in [&home.root, &home.runtime] {
        for file in files(directory) {
            let bytes = std::fs::read(&file).unwrap_or_default();
            for canary in canaries {
                assert!(
                    !bytes
                        .windows(canary.len())
                        .any(|window| window == canary.as_bytes()),
                    "{canary} found in {}",
                    file.display()
                );
            }
        }
    }

    assert!(home.ok(&["lock"], "").contains("Locked"));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!socket.exists());
    assert!(home.ok(&["lock"], "").contains("Not unlocked"));
}

#[test]
fn an_idle_agent_locks_itself() {
    let home = Home::new();
    home.init();
    home.ok(
        &["--password-stdin", "unlock", "--timeout", "1"],
        &format!("{PASSWORD}\n"),
    );
    let socket = home.runtime.join("obsidian/agent.sock");
    assert!(socket.exists());
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert!(!socket.exists());
    let wrong = home.run(&["--password-stdin", "unlock"], "not the password\n");
    assert!(!wrong.status.success());
    assert!(!socket.exists());
}

fn files(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if path.is_file() {
            found.push(path);
        }
    }
    found
}
