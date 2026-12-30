use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
    stderr: RefCell<Vec<u8>>,
    env: RefCell<Vec<(String, String)>>,
}

impl Home {
    fn new() -> Self {
        let name = data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let root = std::env::temp_dir().join(format!("obsidian-cli-test-{name}"));
        let runtime = PathBuf::from(format!("/tmp/obs-{name}"));
        std::fs::create_dir_all(&root).unwrap();
        Self {
            root,
            runtime,
            stderr: RefCell::default(),
            env: RefCell::default(),
        }
    }

    fn set_env(&self, name: &str, value: Option<&str>) {
        let mut env = self.env.borrow_mut();
        env.retain(|(set, _)| set != name);
        if let Some(value) = value {
            env.push((name.to_owned(), value.to_owned()));
        }
    }

    fn data(&self) -> PathBuf {
        self.root.join(".local/share/obsidian")
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        self.run_in(&std::env::current_dir().unwrap(), args, stdin, &[])
    }

    fn run_in(&self, directory: &Path, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
        self.launch(env!("CARGO_BIN_EXE_obsidian"), directory, args, stdin, env)
    }

    fn on_a_terminal(&self, args: &[&str], stdin: &str) -> Output {
        let input = self.root.join("terminal-input");
        std::fs::write(&input, stdin).unwrap();
        let quote = |word: &str| format!("'{}'", word.replace('\'', r"'\''"));
        let line = std::iter::once(env!("CARGO_BIN_EXE_obsidian"))
            .chain(args.iter().copied())
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        let line = format!("{line} < {}", quote(input.to_str().unwrap()));
        self.launch(
            "script",
            &std::env::current_dir().unwrap(),
            &["-qec", &line, "/dev/null"],
            "",
            &[],
        )
    }

    fn command(
        &self,
        program: &str,
        directory: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(directory)
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.runtime.join("no-bus").display()),
            )
            .envs(self.env.borrow().iter().cloned())
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn launch(
        &self,
        program: &str,
        directory: &Path,
        args: &[&str],
        stdin: &str,
        env: &[(&str, &str)],
    ) -> Output {
        let mut child = self.command(program, directory, args, env).spawn().unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
        }
        let output = child.wait_with_output().unwrap();
        self.stderr.borrow_mut().extend_from_slice(&output.stderr);
        output
    }

    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let output = self.run(args, stdin);
        assert!(
            output.status.success(),
            "{args:?} failed: {} {}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str], stdin: &str) -> serde_json::Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        serde_json::from_str(&self.ok(&all, stdin)).unwrap()
    }

    fn init_unconfirmed(&self) -> serde_json::Value {
        self.init_unconfirmed_with(PASSWORD)
    }

    fn init_unconfirmed_with(&self, password: &str) -> serde_json::Value {
        let file = self.root.join("init-kit.txt");
        let mut reply = self.json(
            &[
                "init",
                "--password-stdin",
                "--kit-file",
                file.to_str().unwrap(),
            ],
            &format!("{password}\n"),
        );
        assert!(reply["secret_key"].is_null() && reply["recovery_key"].is_null());
        let kit = read_kit(&file);
        reply["secret_key"] = kit["secret_key"].clone();
        reply["recovery_key"] = kit["recovery_key"].clone();
        reply
    }

    fn shown_kit(&self) -> serde_json::Value {
        let file = self.root.join("shown-kit.txt");
        let reply = self.json(
            &[
                "--password-stdin",
                "account",
                "recovery-kit",
                "--kit-file",
                file.to_str().unwrap(),
            ],
            &format!("{PASSWORD}\n"),
        );
        assert!(reply["secret_key"].is_null() && reply["recovery_key"].is_null());
        read_kit(&file)
    }

    fn rotated_secret_key(&self, password: &str) -> serde_json::Value {
        let file = self.root.join("rotated-kit.txt");
        let mut reply = self.json(
            &[
                "--password-stdin",
                "account",
                "rotate-secret-key",
                "--kit-file",
                file.to_str().unwrap(),
            ],
            &format!("{password}\n"),
        );
        assert!(reply["secret_key"].is_null() && reply["recovery_key"].is_null());
        reply["secret_key"] = read_kit(&file)["secret_key"].clone();
        reply
    }

    fn init(&self) -> serde_json::Value {
        let kit = self.init_unconfirmed();
        self.confirm_kit(kit["recovery_key"].as_str().unwrap());
        kit
    }

    fn confirm_kit(&self, recovery_key: &str) -> Output {
        self.run(
            &["--password-stdin", "account", "recovery-kit", "--confirm"],
            &format!("{PASSWORD}\n{recovery_key}\n"),
        )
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

fn read_kit(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap();
    std::fs::remove_file(path).unwrap();
    let field = |label: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap()
            .trim()
            .to_owned()
    };
    serde_json::json!({
        "account": field("Account"),
        "secret_key": field("Secret Key"),
        "recovery_key": field("Recovery Key"),
    })
}

fn refused_off_a_terminal(output: &Output) -> String {
    assert!(!output.status.success());
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(shown.contains("--kit-file"), "{shown}");
    assert!(!shown.contains("S1-"), "{shown}");
    shown
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_shows_the_kit_until_it_is_confirmed_and_keeps_the_secret_key_private() {
    let home = Home::new();
    let kit = home.init_unconfirmed();
    let secret_key = kit["secret_key"].as_str().unwrap();
    assert!(secret_key.starts_with("S1-"));
    assert!(kit["recovery_key"].as_str().is_some());
    assert_eq!(mode(&home.data()), 0o700);
    assert_eq!(mode(&home.data().join("secret-key")), 0o600);
    assert_eq!(kit["secret_key_storage"], "file");
    let mut names: Vec<_> = std::fs::read_dir(home.data())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["secret-key", "vault.sqlite"]);
    let again = home.run(&["init", "--password-stdin"], &format!("{PASSWORD}\n"));
    assert!(!again.status.success());
    let recovery_key = kit["recovery_key"].as_str().unwrap();
    let shown = home.shown_kit();
    assert_eq!(shown["recovery_key"], recovery_key);
    assert_eq!(shown["secret_key"], secret_key);
    let json_kit = ["--json", "--password-stdin", "account", "recovery-kit"];
    for refused in [
        home.run(&json_kit, &format!("{PASSWORD}\n")),
        home.run(&json_kit[1..], &format!("{PASSWORD}\n")),
        home.on_a_terminal(&json_kit, &format!("{PASSWORD}\n")),
    ] {
        let refused = refused_off_a_terminal(&refused);
        assert!(!refused.contains(recovery_key), "{refused}");
    }
    let printed = home.on_a_terminal(&json_kit[1..], &format!("{PASSWORD}\n"));
    assert!(printed.status.success());
    assert!(String::from_utf8_lossy(&printed.stdout).contains(recovery_key));
    let json_init = ["--json", "init", "--password-stdin"];
    for (args, terminal) in [
        (&json_init[..], false),
        (&json_init[1..], false),
        (&json_init[..], true),
    ] {
        let fresh = Home::new();
        let refused = match terminal {
            true => fresh.on_a_terminal(args, &format!("{PASSWORD}\n")),
            false => fresh.run(args, &format!("{PASSWORD}\n")),
        };
        refused_off_a_terminal(&refused);
        assert!(!fresh.data().join("vault.sqlite").exists());
        assert!(!fresh.data().join("secret-key").exists());
    }
    let other_key = Home::new().init_unconfirmed()["recovery_key"]
        .as_str()
        .unwrap()
        .to_owned();
    for (typed, told) in [
        (
            other_key.as_str(),
            "that is not the Recovery Key in your kit; run `obsidian account recovery-kit` to see it again",
        ),
        ("not a key", "that is not a Recovery Key"),
    ] {
        let refused = home.confirm_kit(typed);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains(told));
    }
    let unconfirmed = home.ok(
        &[
            "--password-stdin",
            "account",
            "recovery-kit",
            "--kit-file",
            home.root.join("unconfirmed-kit.txt").to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(unconfirmed.contains("recovery-kit --confirm"));
    assert!(home.confirm_kit(recovery_key).status.success());
    let hidden = home.run(
        &[
            "--password-stdin",
            "account",
            "recovery-kit",
            "--kit-file",
            home.root.join("confirmed-kit.txt").to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!hidden.status.success());
    assert!(String::from_utf8_lossy(&hidden.stderr).contains("never shown again"));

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
    assert!(output.contains("(on Unix, readable only by you)"));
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
    let kit = home.rotated_secret_key(NEW_PASSWORD);
    let secret_key = kit["secret_key"].as_str().unwrap();
    assert!(secret_key.starts_with("S1-"));
    assert_ne!(secret_key, first["secret_key"].as_str().unwrap());
    assert!(kit["recovery_key"].is_null());
    assert_eq!(kit["account"], first["account"]);
    let after = std::fs::read_to_string(&secret_key_file).unwrap();
    assert_ne!(after, before);
    assert_eq!(after.trim(), secret_key);
    assert_eq!(mode(&secret_key_file), 0o600);
    assert!(!home.data().join("secret-key-rotation").exists());
    let found = home.ok(
        &["--password-stdin", "search", "canary"],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(found.contains(TITLE));
    let said = home.ok(
        &[
            "--password-stdin",
            "account",
            "rotate-secret-key",
            "--kit-file",
            home.root.join("second-kit.txt").to_str().unwrap(),
        ],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(said.ends_with("The key that protects the vault data stays the same.\n"));
}

#[test]
fn a_wrong_password_stages_no_new_secret_key() {
    let home = Home::new();
    home.init();
    let secret_key_file = home.data().join("secret-key");
    let before = std::fs::read_to_string(&secret_key_file).unwrap();
    let kit_file = home.root.join("refused-kit.txt");
    let refused = home.run(
        &[
            "--password-stdin",
            "account",
            "rotate-secret-key",
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        "not the demo password\n",
    );
    assert!(!refused.status.success());
    assert!(!kit_file.exists());
    assert!(!home.data().join("secret-key-rotation").exists());
    assert_eq!(std::fs::read_to_string(&secret_key_file).unwrap(), before);
    let kit = home.rotated_secret_key(PASSWORD);
    assert_eq!(
        std::fs::read_to_string(&secret_key_file).unwrap().trim(),
        kit["secret_key"].as_str().unwrap()
    );
    assert!(!home.data().join("secret-key-rotation").exists());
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
    let piped_qr = home.run(
        &["--password-stdin", "totp", TITLE, "--qr"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!piped_qr.status.success());
    assert!(String::from_utf8_lossy(&piped_qr.stderr).contains("only on a terminal"));
    assert!(!String::from_utf8_lossy(&piped_qr.stdout).contains(TOTP_SECRET));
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

fn add_titled(home: &Home, title: &str) -> String {
    let added = home.json(
        &["--password-stdin", "item", "add", "--title", title],
        &format!("{PASSWORD}\n"),
    );
    added["id"].as_str().unwrap().to_owned()
}

fn picked_id(home: &Home, wanted: &str) -> String {
    let shown = home.json(
        &["--password-stdin", "item", "get", wanted],
        &format!("{PASSWORD}\n"),
    );
    shown["id"].as_str().unwrap().to_owned()
}

#[test]
fn an_exact_title_beats_an_id_prefix_of_another_item() {
    let home = Home::new();
    home.init();
    let other = add_titled(&home, "Other");
    let titled = add_titled(&home, &other[..4]);
    assert_eq!(picked_id(&home, &other[..4]), titled);
}

#[test]
fn an_id_prefix_selects_an_item_when_no_title_matches() {
    let home = Home::new();
    home.init();
    let other = add_titled(&home, "Other");
    add_titled(&home, "Unrelated");
    assert_eq!(picked_id(&home, &other[..8]), other);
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

fn revealed_password(home: &Home, id: &str) -> serde_json::Value {
    let fields = home.json(&["item", "get", id, "--reveal"], "");
    fields["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["name"] == "password")
        .unwrap()["value"]
        .clone()
}

#[test]
fn password_stdin_reads_the_same_lines_with_and_without_the_agent() {
    let home = Home::new();
    home.init();
    home.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let added = home.json(
        &[
            "--password-stdin",
            "item",
            "add",
            "--title",
            TITLE,
            "--password",
        ],
        &format!("{PASSWORD}\n{ITEM_PASSWORD}\n"),
    );
    assert_eq!(
        revealed_password(&home, added["id"].as_str().unwrap()),
        ITEM_PASSWORD
    );
    let export = home.run_in(
        &home.root,
        &["--password-stdin", "export", "--out", "vault.obsidian"],
        &format!("{PASSWORD}\n{EXPORT_PASSWORD}\n"),
        &[],
    );
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let other = Home::new();
    other.init();
    let file = home.root.join("vault.obsidian");
    let wrong = other.run(
        &["--password-stdin", "import", file.to_str().unwrap()],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
    );
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("password does not open"));
    other.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let imported = other.run(
        &["--password-stdin", "import", file.to_str().unwrap()],
        &format!("{PASSWORD}\n{EXPORT_PASSWORD}\n"),
    );
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(titles(&other), vec![TITLE.to_owned()]);
}

#[test]
fn notes_and_custom_values_come_from_stdin_with_and_without_the_agent() {
    const PIN: &str = "canary-pin-6c2d";
    const NOTE: &str = "canary-note-1\n\ncanary-note-3";
    let home = Home::new();
    home.init();
    for agent in [false, true] {
        if agent {
            home.with_password(&["unlock", "--timeout", "60"], "");
        }
        let added = home.json(
            &[
                "--password-stdin",
                "item",
                "add",
                "--title",
                TITLE,
                "--note",
                "--field",
                "pin",
                "--field",
                "since:date=2026-12-01",
                "--field",
                "branch:text",
                "--password",
            ],
            &format!("{PASSWORD}\n{ITEM_PASSWORD}\n{PIN}\nHarbour Street\n{NOTE}\n"),
        );
        let id = added["id"].as_str().unwrap();
        let shown = home.json(
            &["--password-stdin", "item", "get", id, "--reveal"],
            &format!("{PASSWORD}\n"),
        );
        let fields: Vec<_> = shown["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| {
                (
                    field["name"].as_str().unwrap(),
                    field["value"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                ("password", ITEM_PASSWORD),
                ("note", NOTE),
                ("pin", PIN),
                ("since", "2026-12-01"),
                ("branch", "Harbour Street"),
            ],
            "agent {agent}"
        );
    }
}

#[test]
fn stdin_values_that_would_be_cut_or_empty_are_refused() {
    let home = Home::new();
    home.init();
    let refused = |fields: &[&str], stdin: &str| {
        let mut args = vec!["--password-stdin", "item", "add", "--title", TITLE];
        args.extend(fields);
        let output = home.run(&args, &format!("{PASSWORD}\n{stdin}"));
        assert!(!output.status.success(), "{fields:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let two = refused(&["--field", "memo:multiline", "--note"], "one\ntwo\n");
    assert!(two.contains("one note or multiline field"), "{two}");
    let empty = refused(&["--field", "pin"], "\n");
    assert!(empty.contains("no value given for pin"), "{empty}");
    let unknown = refused(&["--field", "pin:secret"], "value\n");
    assert!(unknown.contains("--field takes NAME"), "{unknown}");
    assert!(home.with_password(&["--json", "item", "list"], "").trim() == "[]");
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

struct S3Parts {
    endpoint: String,
    region: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
}

struct Server {
    child: std::process::Child,
    dir: PathBuf,
    url: String,
    listen: String,
    email: String,
    database_url: Option<String>,
    s3: Option<S3Parts>,
}

impl Server {
    fn start(database_url: Option<String>) -> Self {
        Self::launch(database_url, false, &[])
    }

    fn traced(database_url: Option<String>) -> Self {
        Self::launch(database_url, true, &[])
    }

    fn log(&self) -> PathBuf {
        self.dir.with_extension("log")
    }

    fn panic_trigger(&self) -> PathBuf {
        self.dir.with_extension("panic")
    }

    fn binary() -> PathBuf {
        Path::new(env!("CARGO_BIN_EXE_obsidian")).with_file_name("obsidian-server")
    }

    fn address(&self) -> &str {
        &self.listen
    }

    fn healthy(&self) -> bool {
        Command::new(Self::binary())
            .arg("healthcheck")
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", &self.url)
            .env("OBSIDIAN_LISTEN", self.address())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    fn launch(database_url: Option<String>, traced: bool, env: &[(&str, String)]) -> Self {
        Self::launch_on(&Self::free_address(), database_url, traced, env)
    }

    fn behind(public_url: &str, database_url: Option<String>) -> Self {
        Self::open(
            &Self::free_address(),
            Some(public_url),
            database_url,
            false,
            &[],
        )
    }

    fn free_address() -> String {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    }

    fn older_behind(public_url: &str, database_url: Option<String>) -> Self {
        let older = [("OBSIDIAN_DEBUG_OLDER_ROUTES", "1".to_owned())];
        Self::open(
            &Self::free_address(),
            Some(public_url),
            database_url,
            false,
            &older,
        )
    }

    fn launch_on(
        address: &str,
        database_url: Option<String>,
        traced: bool,
        env: &[(&str, String)],
    ) -> Self {
        Self::open(address, None, database_url, traced, env)
    }

    fn open(
        listen: &str,
        public_url: Option<&str>,
        database_url: Option<String>,
        traced: bool,
        env: &[(&str, String)],
    ) -> Self {
        let binary = Self::binary();
        assert!(
            binary.exists(),
            "{} is missing; run `cargo build -p obsidian-server` or `cargo test --workspace`",
            binary.display()
        );
        let dir = Home::new().root.clone();
        std::fs::create_dir_all(&dir).unwrap();
        let url = public_url.map_or_else(|| format!("http://{listen}"), str::to_owned);
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", &url)
            .env("OBSIDIAN_LISTEN", listen)
            .env("OBSIDIAN_DATA_DIR", &dir)
            .env("OBSIDIAN_SIGNUP_MODE", "open")
            .env("OBSIDIAN_TEST_CLOCK_FILE", dir.join("clock"))
            .envs(env.iter().map(|(name, value)| (name, value)));
        let log = std::fs::File::create(dir.with_extension("log")).unwrap();
        if traced {
            command
                .env("OBSIDIAN_LOG_LEVEL", "trace")
                .env("RUST_LOG", "trace")
                .env("RUST_BACKTRACE", "full")
                .env("OBSIDIAN_DEBUG_PANIC_FILE", dir.with_extension("panic"))
                .stdout(log.try_clone().unwrap())
                .stderr(log);
        } else {
            command
                .env("OBSIDIAN_LOG_LEVEL", "info")
                .stdout(log)
                .stderr(Stdio::inherit());
        }
        if let Some(database_url) = &database_url {
            command.env("OBSIDIAN_DATABASE_URL", database_url);
        }
        let child = command.spawn().unwrap();
        let email = format!(
            "demo-{}@example.com",
            data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<4>().unwrap())
        );
        let s3 = s3_parts_from_env(env);
        let mut server = Self {
            child,
            dir,
            url,
            listen: listen.to_owned(),
            email,
            database_url,
            s3,
        };
        let started = std::time::Instant::now();
        loop {
            let exited = server.child.try_wait().unwrap().is_some();
            let log = std::fs::read_to_string(server.log()).unwrap();
            if log.contains("obsidian-server ready") && server.healthy() {
                break;
            }
            if exited && log.contains("Address already in use") {
                return Self::open(
                    &Self::free_address(),
                    public_url,
                    server.database_url.take(),
                    traced,
                    env,
                );
            }
            assert!(!exited, "obsidian-server exited: {log}");
            assert!(
                started.elapsed().as_secs() < 120,
                "obsidian-server did not start"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        server
    }
}

impl Server {
    fn maintenance(&self, args: &[&str]) {
        let database_url = self
            .database_url
            .clone()
            .unwrap_or_else(|| format!("sqlite://{}", self.dir.join("obsidian.db").display()));
        let output = Command::new(Self::binary())
            .arg("maintenance")
            .args(args)
            .env_clear()
            .env("OBSIDIAN_DATABASE_URL", database_url)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(self.log());
        let _ = std::fs::remove_file(self.panic_trigger());
    }
}

#[test]
fn a_server_whose_port_is_taken_moves_to_its_own() {
    let mut first = Server::start(None);
    let second = Server::launch_on(first.address(), None, false, &[]);
    assert_ne!(second.url, first.url);
    first.child.kill().unwrap();
    first.child.wait().unwrap();
    assert!(!first.healthy());
    assert!(second.healthy());
}

#[test]
fn a_server_behind_a_proxy_keeps_the_proxy_url_when_its_port_is_taken() {
    let first = Server::start(None);
    let proxied = "http://127.0.0.1:9";
    let second = Server::open(first.address(), Some(proxied), None, false, &[]);
    assert_ne!(second.address(), first.address());
    assert_eq!(second.url, proxied);
}

#[test]
#[should_panic(expected = "obsidian-server exited")]
fn a_server_that_exits_for_another_reason_fails_the_launch() {
    Server::launch(None, false, &[("OBSIDIAN_SIGNUP_MODE", "unknown".into())]);
}

fn titles(home: &Home) -> Vec<String> {
    titles_with(home, PASSWORD)
}

fn sign_in(server: &Server, account: &str, password: &str, secret_key: &str) -> (Home, Output) {
    let home = Home::new();
    let output = home.run(
        &[
            "--password-stdin",
            "server",
            "signin",
            &server.url,
            "--account",
            &account.to_uppercase(),
        ],
        &format!("{password}\n{secret_key}\n"),
    );
    (home, output)
}

fn two_devices_sync(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    add_demo(&a);
    let refused = a.run(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not linked"));
    let linked = a.json(
        &["--password-stdin", "server", "signup", &server.url],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(linked["account"], account.as_str());
    assert!(linked["email"].is_null(), "{linked}");
    let status = a.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(status["server"], server.url.as_str());
    assert_eq!(status["account"], account.as_str());

    let set = a.json(
        &["--password-stdin", "server", "email", "Owner@Example.COM"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(set["email"], "owner@example.com");
    let refused_address = a.run(
        &["--password-stdin", "server", "email", "not an address"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused_address.status.success());
    let cleared = a.json(
        &["--password-stdin", "server", "email", "--clear"],
        &format!("{PASSWORD}\n"),
    );
    assert!(cleared["email"].is_null(), "{cleared}");

    let (b, signed_in) = sign_in(server, &account, PASSWORD, &secret_key);
    assert!(
        signed_in.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_in.stderr)
    );
    assert_eq!(titles(&b), titles(&a));
    let shown = b.with_password(&["item", "get", TITLE, "--reveal"], "");
    assert!(shown.contains(ITEM_PASSWORD) && shown.contains(USERNAME));

    b.with_password(
        &["item", "edit", TITLE, "--title", "canary-renamed-6e02"],
        "",
    );
    b.with_password(&["sync"], "");
    a.with_password(&["sync"], "");
    a.with_password(&["item", "add", "--title", "canary-second-a1d7"], "");
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(titles(&a), ["canary-renamed-6e02", "canary-second-a1d7"]);
    assert_eq!(titles(&b), titles(&a));

    let other_account = obsidian_account::AccountId(
        data_encoding::HEXLOWER
            .decode(account.as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let wrong_key = obsidian_account::SecretKey::generate()
        .unwrap()
        .encode(other_account);
    for (password, key) in [
        (PASSWORD, wrong_key.as_str()),
        ("not the password", &secret_key),
    ] {
        refused_sign_in(server, &account, password, key);
    }

    a.with_password(&["sync"], "");

    let kit_file = a.root.join("kit.txt");
    std::fs::write(
        &kit_file,
        format!("Account ID    {account}\nSecret Key    {secret_key}\n"),
    )
    .unwrap();
    let d = Home::new();
    d.ok(
        &[
            "--password-stdin",
            "server",
            "signin",
            &format!("{}/", server.url),
            "--account",
            &account,
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(titles(&d), titles(&a));

    for path in files(&server.dir) {
        let bytes = std::fs::read(&path).unwrap();
        for needle in [
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            URL,
            TAG,
            TOTP_SECRET,
            PASSWORD,
            "canary-renamed-6e02",
            "canary-second-a1d7",
        ] {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{needle} reached {}",
                path.display()
            );
        }
    }
}

#[test]
fn org_audit_export_keeps_a_missing_org_error_off_stdout() {
    let server = Server::start(None);
    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");
    let output = home.run(
        &[
            "--password-stdin",
            "--json",
            "server",
            "org",
            "audit-export",
            "abababababababababababababababab",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("404 not-found"), "{error}");
}

const AUDIT_PAGE: usize = obsidian_sync::org::MAX_ORG_AUDIT_PAGE;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn linked_client(
    server: &Server,
    home: &Home,
) -> (
    obsidian_account::AccountId,
    obsidian_vault::VaultStore,
    obsidian_sync::Client,
    obsidian_cli::net::http::Http,
) {
    let (account, store) = unlocked(home);
    let client = obsidian_sync::Client::open(&store).unwrap();
    let http = obsidian_cli::net::http::Http::new(&server.url).unwrap();
    (account, store, client, http)
}

fn unlocked(home: &Home) -> (obsidian_account::AccountId, obsidian_vault::VaultStore) {
    let path = home.data().join("vault.sqlite");
    let account = obsidian_vault::VaultStore::account_id(&path)
        .unwrap()
        .unwrap();
    let secret_key = obsidian_account::SecretKey::parse(
        std::fs::read_to_string(home.data().join("secret-key"))
            .unwrap()
            .trim(),
        account,
    )
    .unwrap();
    let store = obsidian_vault::VaultStore::unlock(
        &path,
        obsidian_vault::Unlock::Account(obsidian_vault::AccountCredential {
            secret_key: &secret_key,
            password: PASSWORD,
        }),
    )
    .unwrap();
    (account, store)
}

#[test]
fn a_vault_with_too_much_history_is_not_sent_to_a_server() {
    let home = Home::new();
    home.init();
    let (_, mut store) = unlocked(&home);
    let most = obsidian_vault::MAX_REGISTRY_ENTRIES - obsidian_vault::SIGN_UP_RESERVED_ENTRIES;
    let held = store.sync_state().unwrap().registry_entries().len();
    for _ in 0..(most - held) / 2 + 1 {
        let passing = store.create_vault("Passing").unwrap();
        store.delete_vault(passing, false).unwrap();
    }
    drop(store);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let refused = home.run(
        &["--password-stdin", "server", "signup", &url],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    let refused = shown(&refused);
    assert!(
        refused.contains("this vault has too much history to connect to a server"),
        "{refused}"
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn send(http: &obsidian_cli::net::http::Http, request: obsidian_sync::ClientRequest) -> u16 {
    http.exchange(obsidian_sync::session::HttpRequest::from_client(&request))
        .unwrap()
        .status
}

fn org_with_audit_entries(server: &Server, home: &Home, entries: usize) -> String {
    use obsidian_keys::{
        DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRoster, PolicyRules,
    };
    use obsidian_sync::org;
    use obsidian_sync::session::stamp;

    const RULES: PolicyRules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };
    let (account, store, client, http) = linked_client(server, home);
    let keys = IdentityKeys::generate().unwrap();
    let entry = DirectoryEntry::first(account, &keys);
    let signer = (&keys, &entry);
    let id = OrgId::generate().unwrap();
    let mut policy = OrgPolicy::sign(id, 1, RULES, signer).unwrap();
    let creation = OrgCreation::new(
        OrgRoster::create(id, "Acme", signer).unwrap(),
        policy.clone(),
    )
    .unwrap();
    let created = org::create_request(&client, &store, &creation, stamp().unwrap()).unwrap();
    assert_eq!(send(&http, created), 201);
    for _ in 1..entries {
        policy = policy.advance(RULES, signer).unwrap();
        let updated = org::put_policy(&client, &store, &policy, stamp().unwrap()).unwrap();
        assert_eq!(send(&http, updated), 200);
    }
    data_encoding::HEXLOWER.encode(&id.0)
}

fn org_audit_export_pages_with_signed_cursors(server: Server) {
    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");
    let status = home.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    );
    let (account, device) = (&status["account"], &status["device"]);
    let seeded_from = unix_now();
    let org = org_with_audit_entries(&server, &home, 3 * AUDIT_PAGE);
    let seeded_until = unix_now();
    let args = [
        "--password-stdin",
        "server",
        "org",
        "audit-export",
        org.as_str(),
    ];
    let output = home.run(&args, &format!("{PASSWORD}\n"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(stdout.ends_with('\n'));
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3 * AUDIT_PAGE);
    let mut previous = 0;
    for (index, line) in lines.iter().enumerate() {
        let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
        let (seq, at) = (
            parsed["seq"].as_i64().unwrap(),
            parsed["at"].as_u64().unwrap(),
        );
        assert!(seq > previous, "{line}");
        assert!((seeded_from..=seeded_until).contains(&at), "{line}");
        let event = if index == 0 {
            "org.created"
        } else {
            "org.policy.updated"
        };
        assert_eq!(
            *line,
            format!(
                r#"{{"seq":{seq},"at":{at},"event":"{event}","account":{account},"device":{device}}}"#
            )
        );
        previous = seq;
    }
    #[cfg(target_os = "linux")]
    a_failed_later_page_keeps_the_earlier_pages(server, &home, &args, &lines[..AUDIT_PAGE]);
}

fn overwrite(server: &Server, statement: &'static str, values: &[&[u8]]) {
    assert_ne!(execute(server, statement, values), 0);
}

fn execute(server: &Server, statement: &'static str, values: &[&[u8]]) -> u64 {
    let url = server
        .database_url
        .clone()
        .unwrap_or_else(|| format!("sqlite://{}", server.dir.join("obsidian.db").display()));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            sqlx::any::install_default_drivers();
            let pool = sqlx::AnyPool::connect(&url).await.unwrap();
            let mut query = sqlx::query(statement);
            for value in values {
                query = query.bind(value.to_vec());
            }
            let changed = query.execute(&pool).await.unwrap().rows_affected();
            pool.close().await;
            changed
        })
}

fn org_recovery(server: &Server) {
    use obsidian_keys::{
        DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRecoveryEnrolment,
        OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRoster, Pin,
        PolicyRules, VerifiedIdentity, org_policy_digest,
    };
    use obsidian_sync::org;
    use obsidian_sync::session::stamp;

    const RULES: PolicyRules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };
    const SET_KEY: &str = "UPDATE organizations SET recovery_key = $1 WHERE id = $2";
    const SET_POLICY: &str = "UPDATE organizations SET policy = $1 WHERE id = $2";
    const SET_ROSTER: &str = "UPDATE organizations SET roster = $1 WHERE id = $2";
    const ENROL: &str = "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, \
                         member_account, enrolment_cbor, request_hash, created_at) \
                         VALUES ($1, $2, $3, $4, $5, 1)";
    const SET_ENROLMENT: &str =
        "UPDATE org_recovery_enrolments SET enrolment_cbor = $1 WHERE enrolment_id = $2";
    const REVOKE: &str = "UPDATE org_recovery_enrolments SET revocation_cbor = $1, \
                          revocation_hash = $2, revoked_at = 1 WHERE enrolment_id = $3";
    const UNREVOKE: &str = "UPDATE org_recovery_enrolments SET revocation_cbor = NULL, \
                            revocation_hash = NULL, revoked_at = NULL WHERE enrolment_id = $1";
    const DROP_ENROLMENT: &str = "DELETE FROM org_recovery_enrolments WHERE enrolment_id = $1";

    let [owner, member, outsider] = std::array::from_fn(|_| {
        let home = Home::new();
        home.init();
        home.with_password(&["server", "signup", &server.url], "");
        home
    });
    let (owner_account, owner_store, owner_client, http) = linked_client(server, &owner);
    let keys = IdentityKeys::generate().unwrap();
    let entry = DirectoryEntry::first(owner_account, &keys);
    let signer = (&keys, &entry);
    let id = OrgId::generate().unwrap();
    let policy = OrgPolicy::sign(id, 1, RULES, signer).unwrap();
    let roster = OrgRoster::create(id, "Acme", signer).unwrap();
    let creation = OrgCreation::new(roster.clone(), policy.clone()).unwrap();
    let created =
        org::create_request(&owner_client, &owner_store, &creation, stamp().unwrap()).unwrap();
    assert_eq!(send(&http, created), 201);
    let (member_account, member_store, _, _) = linked_client(server, &member);
    let member_keys = member_store.identity_keys().unwrap();
    drop(member_store);
    let group = org::OrgGroupId::generate().unwrap();
    let request = org::OrgGroupCreateRequest::new(group, "Staff").unwrap();
    let request =
        org::create_group_request(&owner_client, &owner_store, id, &request, stamp().unwrap());
    assert_eq!(send(&http, request.unwrap()), 201);
    let joined = org::add_group_member_request(
        &owner_client,
        &owner_store,
        id,
        group,
        member_account,
        stamp().unwrap(),
    );
    assert_eq!(send(&http, joined.unwrap()), 204);

    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let org = hex(&id.0);
    let owner_fp = hex(&entry.fingerprint().0);
    let status = [
        "--password-stdin",
        "server",
        "org",
        "recovery",
        "status",
        &org,
    ];
    let revoke = [
        "--password-stdin",
        "server",
        "org",
        "recovery",
        "revoke",
        &org,
    ];
    let input = format!("{PASSWORD}\n");
    let refused = |home: &Home, args: &[&str], reason: &str| {
        let output = home.run(args, &input);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(shown.contains(reason), "{shown}");
    };
    let set_key = |bytes: &[u8]| overwrite(server, SET_KEY, &[bytes, &id.0]);
    let set_policy = |policy: &OrgPolicy| {
        overwrite(server, SET_POLICY, &[&policy.to_cbor(), &id.0]);
    };

    refused(&outsider, &status, "you are not a member of it");
    refused(&outsider, &revoke, "no recovery enrolment to revoke");
    refused(&member, &status, "has not checked organization");
    let mut with_fingerprint = status.to_vec();
    let wrong = "ab".repeat(32);
    with_fingerprint.extend(["--owner-fingerprint", &wrong]);
    refused(&member, &with_fingerprint, "do not match the fingerprint");
    with_fingerprint[7] = &owner_fp;
    let shown = member.json(&with_fingerprint, &input);
    assert_eq!(shown["owner_fingerprint"], owner_fp.as_str());
    assert_eq!(shown["policy_version"], 1);
    assert_eq!(shown["first_check"], true);
    assert_eq!(shown["recovery_key"]["state"], "none");
    assert_eq!(shown["enrolments"], serde_json::json!([]));

    let ork = OrgRecoveryKey::generate(id).unwrap();
    set_key(&ork.public().to_cbor());
    let shown = member.json(&status, &input);
    assert_eq!(shown["recovery_key"]["state"], "not-verified");
    assert!(member.ok(&status, &input).contains("NOT VERIFIED"));

    let member_entry = DirectoryEntry::first(member_account, &member_keys);
    let (_, member_id, _) = Pin::trust_on_first_use(&member_entry).unwrap();
    let enrol = |keys: &IdentityKeys, identity: &VerifiedIdentity| {
        let enrolment = OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId::generate().unwrap(),
            ork.public(),
            org_policy_digest(&policy),
            1,
            &obsidian_crypto::SymmetricKey::generate().unwrap(),
            (keys, identity),
        )
        .unwrap();
        let sealed = enrolment.to_cbor();
        overwrite(
            server,
            ENROL,
            &[
                &enrolment.id().0,
                &id.0,
                &member_account.0,
                &sealed,
                &[7; 32],
            ],
        );
        enrolment
    };
    let enrolment = enrol(&member_keys, &member_id);
    let listed = |state: &str| {
        serde_json::json!([{
            "id": hex(&enrolment.id().0),
            "state": state,
            "covers": "whole-account",
        }])
    };
    assert_eq!(
        member.json(&status, &input)["enrolments"],
        listed("unverified-key")
    );
    let shown = member.ok(&status, &input);
    assert!(
        shown.contains("made for the unverified key above"),
        "{shown}"
    );
    assert!(!shown.contains("First check"), "{shown}");

    let first = OrgRecoveryKeyStatement::sign(ork.public(), 1, signer).unwrap();
    set_key(&first.to_cbor());
    let shown = member.ok(&status, &input);
    assert!(
        shown.contains("compare these versions with the owner"),
        "{shown}"
    );
    let shown = member.json(&status, &input);
    assert_eq!(shown["first_check"], false);
    assert_eq!(shown["recovery_key"]["state"], "verified");
    assert_eq!(shown["recovery_key"]["version"], 1);
    assert_eq!(
        shown["recovery_key"]["fingerprint"],
        hex(&ork.public().fingerprint().0)
    );

    let attacker = IdentityKeys::generate().unwrap();
    let attacker_entry = DirectoryEntry::first(owner_account, &attacker);
    let attacker_signer = (&attacker, &attacker_entry);
    let substitute = OrgRecoveryKey::generate(id).unwrap();
    let forged = OrgRecoveryKeyStatement::sign(substitute.public(), 2, attacker_signer).unwrap();
    set_key(&forged.to_cbor());
    refused(&member, &status, "is not signed by the organization owner");
    set_key(&substitute.public().to_cbor());
    refused(&member, &status, "older than, or conflicts with");
    let swapped = OrgRoster::create(id, "Acme", attacker_signer).unwrap();
    overwrite(server, SET_ROSTER, &[&swapped.to_cbor(), &id.0]);
    refused(&member, &status, "do not match the fingerprint");
    overwrite(server, SET_ROSTER, &[&roster.to_cbor(), &id.0]);
    set_key(&first.to_cbor());

    assert_eq!(member.json(&status, &input)["enrolments"], listed("active"));
    let set_revocation = |enrolment: &OrgRecoveryEnrolment, bytes: &[u8]| {
        overwrite(server, REVOKE, &[bytes, &[8; 32], &enrolment.id().0]);
    };
    let broken_signature = |mut signed: Vec<u8>| {
        let marker = b"\x63sig\x58\x40";
        let at = signed
            .windows(marker.len())
            .position(|window| window == marker)
            .unwrap();
        signed[at + marker.len()] ^= 1;
        signed
    };
    let unsigned = "does not match what your account signed";
    overwrite(
        server,
        SET_ENROLMENT,
        &[&broken_signature(enrolment.to_cbor()), &enrolment.id().0],
    );
    refused(&member, &status, unsigned);
    refused(&member, &revoke, unsigned);
    overwrite(
        server,
        SET_ENROLMENT,
        &[&enrolment.to_cbor(), &enrolment.id().0],
    );
    let revocation = enrolment.revoke((&member_keys, &member_id)).unwrap();
    set_revocation(&enrolment, &broken_signature(revocation.to_cbor()));
    refused(&member, &status, unsigned);
    refused(&member, &revoke, unsigned);
    overwrite(server, UNREVOKE, &[&enrolment.id().0]);
    let shown = member.ok(&status, &input);
    assert!(shown.contains("covers your whole account"), "{shown}");
    assert!(shown.contains("your personal vaults included"), "{shown}");

    let next_policy = policy.advance(RULES, signer).unwrap();
    set_policy(&next_policy);
    let shown = member.json(&status, &input);
    assert_eq!(shown["policy_version"], 2);
    assert_eq!(shown["enrolments"], listed("outdated"));
    set_policy(&policy);
    refused(&member, &status, "the organization policy is older than");
    set_policy(&next_policy);
    let rotated = OrgRecoveryKeyStatement::sign(substitute.public(), 2, signer).unwrap();
    set_key(&rotated.to_cbor());
    assert_eq!(member.json(&status, &input)["recovery_key"]["version"], 2);
    set_key(&first.to_cbor());
    refused(
        &member,
        &status,
        "the organization recovery key is older than",
    );
    set_key(&rotated.to_cbor());

    let left = org::remove_group_member_request(
        &owner_client,
        &owner_store,
        id,
        group,
        member_account,
        stamp().unwrap(),
    );
    assert_eq!(send(&http, left.unwrap()), 204);
    refused(&member, &status, "still withdraws an enrolment you made");
    let old_keys = IdentityKeys::generate().unwrap();
    let old_entry = DirectoryEntry::first(member_account, &old_keys);
    let (_, old_id, _) = Pin::trust_on_first_use(&old_entry).unwrap();
    let earlier = enrol(&old_keys, &old_id);
    let mut revoke_json = vec!["--json"];
    revoke_json.extend(revoke);
    let withdrawn = member.run(&revoke_json, &input);
    assert!(!withdrawn.status.success());
    let withdrawn: serde_json::Value = serde_json::from_slice(&withdrawn.stdout).unwrap();
    let ids = |enrolment: &OrgRecoveryEnrolment| serde_json::json!([hex(&enrolment.id().0)]);
    assert_eq!(withdrawn["revoked"], ids(&enrolment));
    assert_eq!(withdrawn["remaining"], ids(&earlier));
    refused(&member, &revoke, "NOT REVOKED");
    refused(&member, &revoke, &hex(&earlier.id().0));
    set_revocation(
        &earlier,
        &earlier.revoke((&old_keys, &old_id)).unwrap().to_cbor(),
    );
    refused(
        &member,
        &revoke,
        "lists these as revoked, which cannot be checked",
    );
    overwrite(server, DROP_ENROLMENT, &[&earlier.id().0]);
    refused(&member, &revoke, "no recovery enrolment to revoke");
    overwrite(server, UNREVOKE, &[&enrolment.id().0]);
    let withdrawn = member.ok(&revoke, &input);
    assert!(
        withdrawn.contains("Revoked 1 recovery enrolment"),
        "{withdrawn}"
    );
    assert!(
        withdrawn.contains("The server keeps its sealed copy"),
        "{withdrawn}"
    );
    let joined = org::add_group_member_request(
        &owner_client,
        &owner_store,
        id,
        group,
        member_account,
        stamp().unwrap(),
    );
    assert_eq!(send(&http, joined.unwrap()), 204);
    assert_eq!(
        member.json(&status, &input)["enrolments"],
        listed("revoked")
    );
    let earlier = enrol(&old_keys, &old_id);
    let earlier_state = || {
        let shown = member.json(&status, &input);
        let rows = shown["enrolments"].as_array().unwrap().clone();
        let id = hex(&earlier.id().0);
        rows.into_iter().find(|row| row["id"] == id).unwrap()["state"].clone()
    };
    assert_eq!(earlier_state(), "other-keys");
    set_revocation(
        &earlier,
        &earlier.revoke((&old_keys, &old_id)).unwrap().to_cbor(),
    );
    assert_eq!(earlier_state(), "other-keys-listed-revoked");

    let audit = owner.with_password(&["server", "org", "audit-export", &org], "");
    let revocations: Vec<serde_json::Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|entry: &serde_json::Value| entry["event"] == "org.recovery.revoked")
        .collect();
    assert_eq!(revocations.len(), 2, "{audit}");
    for entry in revocations {
        assert_eq!(entry["account"], hex(&member_account.0));
    }
}

#[test]
fn a_member_checks_and_withdraws_org_recovery_on_sqlite() {
    org_recovery(&Server::start(None));
}

#[test]
fn a_member_checks_and_withdraws_org_recovery_on_postgres() {
    on_postgres(org_recovery);
}

fn staffed_org(
    server: &Server,
    owner: &Home,
    member: &Home,
) -> (obsidian_keys::OrgId, obsidian_keys::DirectoryEntry) {
    use obsidian_keys::{DirectoryEntry, OrgCreation, OrgId, OrgPolicy, OrgRoster, PolicyRules};
    use obsidian_sync::org;
    use obsidian_sync::session::stamp;

    let (member_account, member_store, _, _) = linked_client(server, member);
    drop(member_store);
    let (account, store, client, http) = linked_client(server, owner);
    let keys = store.identity_keys().unwrap();
    let entry = DirectoryEntry::first(account, &keys);
    let id = OrgId::generate().unwrap();
    let rules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };
    let creation = OrgCreation::new(
        OrgRoster::create(id, "Acme", (&keys, &entry)).unwrap(),
        OrgPolicy::sign(id, 1, rules, (&keys, &entry)).unwrap(),
    )
    .unwrap();
    let created = org::create_request(&client, &store, &creation, stamp().unwrap());
    assert_eq!(send(&http, created.unwrap()), 201);
    let group = org::OrgGroupId::generate().unwrap();
    let staff = org::OrgGroupCreateRequest::new(group, "Staff").unwrap();
    let staff = org::create_group_request(&client, &store, id, &staff, stamp().unwrap());
    assert_eq!(send(&http, staff.unwrap()), 201);
    let joined =
        org::add_group_member_request(&client, &store, id, group, member_account, stamp().unwrap());
    assert_eq!(send(&http, joined.unwrap()), 204);
    (id, entry)
}

fn org_owner_handover(server: &Server) {
    use obsidian_keys::{DirectoryEntry, OrgId, OrgRecoveryKey, OrgRecoveryKeyStatement};
    use obsidian_sync::org;
    use obsidian_sync::session::stamp;

    let [owner, member] = std::array::from_fn(|_| Home::new());
    let kit = owner.init();
    member.init();
    for home in [&owner, &member] {
        home.with_password(&["server", "signup", &server.url], "");
    }
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    let (id, entry) = staffed_org(server, &owner, &member);
    let account = entry.account();

    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let org = hex(&id.0);
    let input = format!("{PASSWORD}\n");
    let status = [
        "--password-stdin",
        "server",
        "org",
        "recovery",
        "status",
        &org,
    ];
    let compare = |fingerprint: &str| {
        let mut args = status.to_vec();
        args.extend(["--owner-fingerprint", fingerprint]);
        member.json(&args, &input)
    };
    let hand_over = ["--password-stdin", "server", "org", "hand-over"];
    let refused = |home: &Home, extra: &[&str], reason: &str| {
        let output = home.run(&[&hand_over, extra].concat(), &input);
        assert!(!output.status.success(), "{extra:?}");
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(shown.contains(reason), "{shown}");
    };
    let organizations = |state: &str| serde_json::json!([{"org": org.as_str(), "state": state}]);
    let confirm = |shown: &serde_json::Value, recovery_key: Option<&str>, policy: bool| {
        let shown = &shown["organizations"][0];
        assert_eq!(shown["state"], "confirm", "{shown}");
        assert_eq!(shown["recovery_key"].as_str(), recovery_key);
        assert_eq!(shown["policy"].is_null(), !policy, "{shown}");
        shown["policy"]["hash"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };

    let first = hex(&entry.fingerprint().0);
    let shown = compare(&first);
    assert_eq!(shown["owner_compared"], true);
    assert!(shown["owner_replaced_fingerprint"].is_null());
    refused(&member, &[], "you own no organization");
    refused(&member, &[&org], "you do not own organization");
    assert_eq!(
        owner.json(&hand_over, &input)["organizations"],
        organizations("current")
    );

    let rotated = rotate_keys(&owner, &recovery_key);
    let policy = confirm(&rotated, None, true);
    let shown = &rotated["organizations"][0]["policy"];
    assert_eq!(shown["two_step_required"], true);
    assert_eq!(shown["external_sharing"], false);
    let resume = format!("obsidian server org hand-over {org} --policy {policy}");
    refused(&owner, &[], &resume);
    refused(&owner, &[], "requires two-step sign-in  yes");
    refused(&owner, &[&org, "--policy", &first], &resume);
    refused(&owner, &[&org, "--policy", "00"], "64-digit");
    let done = owner.ok(
        &[&hand_over[..], &[&org, "--policy", &policy]].concat(),
        &input,
    );
    assert!(done.contains("recovery key               none"), "{done}");
    assert!(done.contains("Recovery enrolments made before"), "{done}");
    let shown = member.ok(&status, &input);
    assert!(shown.contains("CHANGED: the owner replaced"), "{shown}");
    assert!(shown.contains(&format!("before: {first}")), "{shown}");
    assert!(shown.contains("NOT COMPARED"), "{shown}");
    let shown = member.ok(&status, &input);
    assert!(!shown.contains("CHANGED"), "{shown}");
    assert!(shown.contains("NOT COMPARED"), "{shown}");
    let shown = member.json(&status, &input);
    assert!(shown["owner_replaced_fingerprint"].is_null());
    assert_eq!(shown["owner_compared"], false);
    let second = shown["owner_fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(second, first);
    assert_eq!(compare(&second)["owner_compared"], true);
    assert!(!member.ok(&status, &input).contains("NOT COMPARED"));

    let (_, store, _, _) = linked_client(server, &owner);
    let keys = store.identity_keys().unwrap();
    let entry = DirectoryEntry::first(account, &keys);
    let ork = OrgRecoveryKey::generate(id).unwrap();
    let statement = OrgRecoveryKeyStatement::sign(ork.public(), 1, (&keys, &entry)).unwrap();
    overwrite(
        server,
        "UPDATE organizations SET recovery_key = $1 WHERE id = $2",
        &[&statement.to_cbor(), &id.0],
    );
    drop(store);
    let ork = hex(&ork.public().fingerprint().0);
    let secret_key = kit["secret_key"].as_str().unwrap();
    let second_device = signed_in(
        server,
        kit["account"].as_str().unwrap(),
        PASSWORD,
        secret_key,
    );
    let device = devices(&second_device)
        .into_iter()
        .find(|device| device["this_device"] == true)
        .unwrap()["device"]
        .as_str()
        .unwrap()
        .to_owned();

    let shown = owner.with_password(&["account", "rotate-keys"], &format!("{recovery_key}\n"));
    assert!(shown.contains("NOT handed over"), "{shown}");
    let resume = format!("obsidian server org hand-over {org} --recovery-key {ork}");
    assert!(shown.contains(&resume), "{shown}");
    assert_eq!(
        member.json(&status, &input)["owner_fingerprint"],
        second.as_str()
    );
    second_device.with_password(&["sync"], "");
    refused(&second_device, &[], "hand-over");
    refused(&owner, &[], &resume);
    refused(&owner, &[&org, "--recovery-key", &first], &resume);
    refused(&owner, &["--recovery-key", &ork], "required");
    refused(&owner, &["--no-recovery-key"], "required");
    let done = owner.ok(
        &[&hand_over[..], &[&org, "--recovery-key", &ork]].concat(),
        &input,
    );
    assert!(done.contains("Handed organization Acme"), "{done}");
    assert!(done.contains(&ork), "{done}");
    let shown = member.json(&status, &input);
    assert_eq!(shown["owner_replaced_fingerprint"], second.as_str());
    assert_eq!(shown["recovery_key"]["fingerprint"], ork.as_str());
    assert_eq!(shown["recovery_key"]["version"], 2);
    let third = shown["owner_fingerprint"].clone();

    let revoked = owner.run(
        &["--json", "--password-stdin", "device", "revoke", &device],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    let (revoked, _) = revoked_off_a_terminal(&owner, &revoked);
    confirm(&revoked, Some(&ork), false);
    let file = owner.root.join("replaced-kit.txt");
    let replaced = owner.json(
        &[
            "--password-stdin",
            "account",
            "replace-recovery-key",
            "--kit-file",
            file.to_str().unwrap(),
        ],
        &input,
    );
    confirm(&replaced, Some(&ork), false);
    owner.ok(
        &[&hand_over[..], &[&org, "--recovery-key", &ork]].concat(),
        &input,
    );
    let shown = member.json(&status, &input);
    assert_eq!(shown["owner_replaced_fingerprint"], third);
    assert_eq!(shown["recovery_key"]["version"], 4);

    let recovery_key = std::fs::read_to_string(&file)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Recovery Key"))
        .unwrap()
        .trim()
        .to_owned();
    confirm(&rotate_keys(&owner, &recovery_key), Some(&ork), false);
    let own = OrgRecoveryKey::generate(id).unwrap();
    let elsewhere = OrgRecoveryKey::generate(OrgId::generate().unwrap()).unwrap();
    let key_file = |name: &str, bytes: &[u8]| {
        let path = owner.root.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let own_file = key_file("own-key", &own.public().to_cbor());
    let other_file = key_file("other-key", &elsewhere.public().to_cbor());
    let broken = key_file("broken-key", b"not a key");
    let missing = owner.root.join("no-such-key");
    for (path, reason) in [
        (other_file.as_str(), "another organization"),
        (broken.as_str(), "is not the public recovery key"),
        (missing.to_str().unwrap(), "cannot be read"),
    ] {
        refused(&owner, &[&org, "--new-recovery-key", path], reason);
    }
    let both = [&org, "--new-recovery-key", &own_file, "--no-recovery-key"];
    refused(&owner, &both, "cannot be used with");
    let done = owner.ok(
        &[&hand_over[..], &[&org, "--new-recovery-key", &own_file]].concat(),
        &input,
    );
    let own = hex(&own.public().fingerprint().0);
    assert!(done.contains(&own), "{done}");
    assert!(
        done.contains(&format!("The recovery key {ork} no longer counts")),
        "{done}"
    );
    assert!(done.contains("Tell those members"), "{done}");
    assert!(done.contains("have to enrol again"), "{done}");
    let shown = member.json(&status, &input);
    assert_eq!(shown["recovery_key"]["fingerprint"], own.as_str());
    assert_eq!(shown["recovery_key"]["version"], 5);

    let service_file = owner.root.join("service.identity");
    let service = member.json(
        &[
            "--password-stdin",
            "service-account",
            "identity",
            "--out",
            service_file.to_str().unwrap(),
        ],
        &input,
    );
    let granted = owner.json(
        &[
            "--password-stdin",
            "service-account",
            "create",
            "--service-identity",
            service_file.to_str().unwrap(),
            "--service-fingerprint",
            service["fingerprint"].as_str().unwrap(),
            "--vault",
            "Personal:view",
            "--expires",
            "7d",
        ],
        &input,
    );
    let revoked = owner.json(
        &[
            "--password-stdin",
            "service-account",
            "revoke",
            granted["token_id"].as_str().unwrap(),
        ],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert_eq!(revoked["keys_replaced"], true);
    confirm(&revoked, Some(&own), false);
    let removed = owner.json(
        &[&hand_over[..], &[&org, "--no-recovery-key"]].concat(),
        &input,
    );
    let removed = &removed["organizations"][0];
    assert_eq!(removed["state"], "handed-over");
    assert_eq!(removed["dropped_recovery_keys"], serde_json::json!([own]));
    let shown = member.ok(&status, &input);
    assert!(shown.contains("Recovery key  none"), "{shown}");
    assert!(shown.contains("a recovery key from before"), "{shown}");

    let (_, store, client, http) = linked_client(server, &owner);
    let request = org::policy_request(&client, &store, id, stamp().unwrap()).unwrap();
    let mut session = obsidian_sync::session::Session::new(&http);
    let policy = session
        .send(obsidian_sync::session::HttpRequest::from_client(&request))
        .unwrap()
        .body;
    drop(store);
    let allow_logins = "UPDATE rate_windows SET expires_at = 0 WHERE scope = 'login'";
    execute(server, allow_logins, &[]);
    let set_policy = "UPDATE organizations SET policy = $1 WHERE id = $2";
    overwrite(server, set_policy, &[&[0xa0], &id.0]);
    let rotated = &rotate_keys(&owner, &recovery_key)["organizations"][0];
    assert_eq!(rotated["state"], "failed");
    let why = rotated["error"].as_str().unwrap();
    assert!(why.contains("cannot read"), "{why}");
    let shown = owner.with_password(&["account", "rotate-keys"], &format!("{recovery_key}\n"));
    assert!(shown.contains("NOT handed over"), "{shown}");
    assert!(shown.contains(why), "{shown}");
    overwrite(server, set_policy, &[&policy, &id.0]);
    let done = owner.json(&[&hand_over[..], &[&org]].concat(), &input);
    assert_eq!(done["organizations"][0]["state"], "handed-over");

    let account = hex(&account.0);
    let recovered = Home::new();
    let recover = || recover(&recovered, server, &account, &recovery_key, NEW_PASSWORD);
    assert_eq!(stdout_json(&recover())["held"], true);
    set_clock(server, 7 * 24 * 3600 * 1000 + 60_000);
    let policy = confirm(&stdout_json(&recover()), None, true);
    recovered.ok(
        &[&hand_over[..], &[&org, "--policy", &policy]].concat(),
        &format!("{NEW_PASSWORD}\n"),
    );
}

#[test]
fn an_owner_who_replaces_their_keys_keeps_the_organization_on_sqlite() {
    org_owner_handover(&Server::start(None));
}

#[test]
fn an_owner_who_replaces_their_keys_keeps_the_organization_on_postgres() {
    on_postgres(org_owner_handover);
}

fn org_json(home: &Home, org: &str, command: &[&str], extra: &[&str]) -> (bool, serde_json::Value) {
    let command = [&["--json", "--password-stdin", "server", "org"], command].concat();
    let command = [&command[..], &[org], extra].concat();
    let output = home.run(&command, &format!("{PASSWORD}\n"));
    let reply = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.success(), reply)
}

fn org_refused(
    home: &Home,
    org: &str,
    command: &[&str],
    extra: &[&str],
    reasons: &[&str],
) -> String {
    let command = [&["--password-stdin", "server", "org"], command].concat();
    let command = [&command[..], &[org], extra].concat();
    let output = home.run(&command, &format!("{PASSWORD}\n"));
    assert!(!output.status.success(), "{extra:?}");
    let shown = String::from_utf8_lossy(&output.stderr).into_owned();
    for reason in reasons {
        assert!(shown.contains(reason), "{reason}: {shown}");
    }
    shown
}

fn org_owner_restart(server: &Server) {
    let [owner, member] = std::array::from_fn(|_| Home::new());
    let kit = owner.init();
    member.init();
    for home in [&owner, &member] {
        home.with_password(&["server", "signup", &server.url], "");
    }
    let (id, entry) = staffed_org(server, &owner, &member);
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let (org, first) = (hex(&id.0), hex(&entry.fingerprint().0));
    let input = format!("{PASSWORD}\n");
    let run = |home: &Home, command: &[&str], extra: &[&str]| org_json(home, &org, command, extra);
    let refused = |home: &Home, command: &[&str], extra: &[&str], reasons: &[&str]| {
        org_refused(home, &org, command, extra, reasons);
    };
    let state = |(ok, reply): &(bool, serde_json::Value), state: &str| {
        let succeeds = ["current", "restarted", "confirmed"].contains(&state);
        assert_eq!((*ok, reply["state"].as_str()), (succeeds, Some(state)));
    };
    let status = ["recovery", "status"];
    let (known, _) = run(&member, &status, &["--owner-fingerprint", &first]);
    assert!(known);
    state(&run(&owner, &["restart-owner"], &[]), "current");
    state(&run(&member, &["confirm-owner"], &[]), "confirmed");
    refused(&member, &["restart-owner"], &[], &["you do not own"]);

    rotate_keys(&owner, kit["recovery_key"].as_str().unwrap());
    let other_device = signed_in(
        server,
        kit["account"].as_str().unwrap(),
        PASSWORD,
        kit["secret_key"].as_str().unwrap(),
    );
    state(&run(&owner, &["restart-owner"], &[]), "hand-over");
    refused(&owner, &["restart-owner"], &[], &["org hand-over"]);
    refused(&other_device, &["hand-over"], &[], &["restart-owner"]);

    let shown = run(&other_device, &["restart-owner"], &[]);
    state(&shown, "confirm");
    let shown = shown.1;
    assert_eq!(shown["owner_fingerprint"], first.as_str());
    assert_eq!(shown["owner_known"], true);
    assert_eq!(shown["policy"]["two_step_required"], true);
    let policy = shown["policy"]["hash"].as_str().unwrap();
    let new = shown["new_owner_fingerprint"].as_str().unwrap();
    let command = format!("restart-owner {org} --policy {policy}");
    refused(
        &other_device,
        &["restart-owner"],
        &["--policy", &first],
        &[
            &first,
            new,
            "requires two-step sign-in  yes",
            "cannot be undone",
            &command,
        ],
    );
    state(&run(&member, &["confirm-owner"], &[]), "confirmed");
    let restarted = run(&other_device, &["restart-owner"], &["--policy", policy]);
    state(&restarted, "restarted");
    assert_eq!(restarted.1["owner_fingerprint"], new);
    assert_eq!(restarted.1["hand_over_due"], false);
    let again = run(&other_device, &["restart-owner"], &[]);
    state(&again, "current");
    assert_eq!(again.1["owner_fingerprint"], new);
    assert_eq!(again.1["restarted"], true);
    let again = [
        &["--password-stdin", "server", "org", "restart-owner"][..],
        &[&org],
    ]
    .concat();
    let again = other_device.ok(&again, &input);
    assert!(again.contains(new), "{again}");
    assert!(again.contains("confirm-owner"), "{again}");
    let reasons = [
        &format!("before: {first}")[..],
        "you restarted the organization",
    ];
    let status_args = [&["--password-stdin", "server", "org"], &status[..], &[&org]].concat();
    let seen = owner.ok(&status_args, &input);
    assert!(reasons.iter().all(|reason| seen.contains(reason)), "{seen}");
    assert!(
        !seen.contains("signed the change with the old ones"),
        "{seen}"
    );

    for command in [&status[..], &["confirm-owner"]] {
        let asked = run(&member, command, &[]);
        state(&asked, "owner-restarted");
        assert_eq!(asked.1["owner_trusted_fingerprint"], first.as_str());
        assert_eq!(asked.1["owner_shown_fingerprint"], new);
        assert_eq!(asked.1["policy"]["external_sharing"], false);
        refused(
            &member,
            command,
            &[],
            &[
                &first,
                new,
                "requires two-step sign-in  yes",
                "--owner-fingerprint <HEX>",
            ],
        );
    }
    let asked = run(&member, &status, &["--owner-fingerprint", new]).1;
    let rules = asked["policy"]["hash"].as_str().unwrap().to_owned();
    let confirm = ["confirm-owner"];
    let stranger = "00".repeat(32);
    for wrong in [first.as_str(), &stranger] {
        for extra in [&[][..], &["--policy", &rules]] {
            let extra = [&["--owner-fingerprint", wrong], extra].concat();
            refused(&member, &confirm, &extra, &["do not match the fingerprint"]);
        }
    }
    for extra in [&[][..], &["--policy", &stranger]] {
        let extra = [&["--owner-fingerprint", new], extra].concat();
        state(&run(&member, &confirm, &extra), "owner-restarted");
    }
    refused(&member, &confirm, &["--policy", &rules], &["required"]);
    let typed = ["--owner-fingerprint", new, "--policy", &rules];
    let confirmed = run(&member, &confirm, &typed);
    state(&confirmed, "confirmed");
    assert_eq!(confirmed.1["owner_replaced_fingerprint"], first.as_str());
    let (ok, shown) = run(&member, &status, &[]);
    assert!(ok);
    assert_eq!(shown["owner_fingerprint"], new);
    assert_eq!(shown["owner_compared"], true);
    for command in [&status[..], &confirm] {
        let ended = ["--owner-fingerprint", first.as_str()];
        refused(&member, command, &ended, &["do not match the fingerprint"]);
    }

    let typed = ["--owner-fingerprint", new, "--policy", &stranger];
    state(&run(&member, &confirm, &typed), "policy-not-confirmed");
    refused(
        &member,
        &confirm,
        &typed,
        &["nothing was confirmed", &rules],
    );

    let rotated = rotate_keys(&other_device, kit["recovery_key"].as_str().unwrap());
    assert_eq!(rotated["organizations"][0]["state"], "handed-over");
    let (ok, followed) = run(&member, &confirm, &[]);
    assert!(ok);
    assert_eq!(followed["state"], "not-compared");
    let replaced = ["--owner-fingerprint", new];
    refused(
        &member,
        &confirm,
        &replaced,
        &["do not match the fingerprint"],
    );
    let newest = followed["owner_fingerprint"].as_str().unwrap();
    let typed = ["--owner-fingerprint", newest];
    state(&run(&member, &confirm, &typed), "confirmed");
}

fn forget_org(home: &Home, org: &str) {
    let shown = org_json(home, org, &["forget"], &[]).1;
    let saved = shown["saved_state"].as_str().unwrap();
    assert!(org_json(home, org, &["forget"], &["--state", saved]).0);
}

fn org_forget(server: &Server) {
    use obsidian_keys::{
        OrgPolicy, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRoster, PolicyRules,
    };
    let [owner, member] = std::array::from_fn(|_| Home::new());
    let kit = owner.init();
    member.init();
    for home in [&owner, &member] {
        home.with_password(&["server", "signup", &server.url], "");
    }
    let (id, entry) = staffed_org(server, &owner, &member);
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let (org, first) = (hex(&id.0), hex(&entry.fingerprint().0));
    let state = |(ok, reply): &(bool, serde_json::Value), state: &str| {
        let succeeds = ["forgotten", "restarted", "confirmed"].contains(&state);
        assert_eq!(
            (*ok, reply["state"].as_str()),
            (succeeds, Some(state)),
            "{reply}"
        );
    };
    let status = ["recovery", "status"];
    let nothing = org_refused(&member, &org, &["forget"], &[], &["saved nothing"]);
    assert!(nothing.contains(&org), "{nothing}");
    let (known, _) = org_json(&member, &org, &status, &["--owner-fingerprint", &first]);
    assert!(known);

    let (_, store, _, _) = linked_client(server, &owner);
    let keys = store.identity_keys().unwrap();
    drop(store);
    let rules = |two_step| PolicyRules {
        mfa_required: two_step,
        external_sharing: false,
    };
    let signer = (&keys, &entry);
    let real = OrgPolicy::sign(id, 1, rules(true), signer).unwrap();
    let forged = OrgPolicy::sign_update(id, u64::MAX, [7; 32], rules(false), signer).unwrap();
    let set_policy = "UPDATE organizations SET policy = $1, policy_seq = 1 WHERE id = $2";
    overwrite(server, set_policy, &[&forged.to_cbor(), &id.0]);
    assert!(org_json(&member, &org, &status, &[]).0);
    overwrite(server, set_policy, &[&real.to_cbor(), &id.0]);
    for command in [&status[..], &["confirm-owner"]] {
        let stuck = org_refused(&member, &org, command, &[], &["is older than"]);
        assert!(!stuck.contains("org forget"), "{stuck}");
    }

    let shown = org_json(&member, &org, &["forget"], &[]);
    state(&shown, "confirm");
    let shown = shown.1;
    assert_eq!(shown["owner_fingerprint"], first.as_str());
    assert_eq!(shown["owner_compared"], true);
    assert_eq!(shown["policy_version"], u64::MAX);
    assert_eq!(shown["recovery_key_version"], serde_json::Value::Null);
    let saved = shown["saved_state"].as_str().unwrap();
    let command = format!("org forget {org} --state {saved}");
    let explained = [
        first.as_str(),
        "18446744073709551615",
        "What you give up",
        "nothing was changed yet",
        &command,
    ];
    org_refused(&member, &org, &["forget"], &[], &explained);
    let other = ["--state", first.as_str()];
    org_refused(
        &member,
        &org,
        &["forget"],
        &other,
        &["nothing was forgotten", &command],
    );
    org_refused(
        &member,
        &org,
        &["forget"],
        &["--state", "abc"],
        &["expected a 64-digit lowercase hex saved state hash"],
    );
    org_refused(&member, &org, &status, &[], &["is older than"]);
    for _ in 0..2 {
        let done = org_json(&member, &org, &["forget"], &["--state", saved]);
        state(&done, "forgotten");
        assert_eq!(done.1["known_policy_version"], u64::MAX);
    }

    for command in [&status[..], &["confirm-owner"]] {
        let asked = org_json(&member, &org, command, &[]);
        state(&asked, "owner-forgotten");
        assert_eq!(asked.1["own_fingerprint"], serde_json::Value::Null);
        assert_eq!(asked.1["policy"]["version"], 1);
        assert_eq!(asked.1["policy"]["two_step_required"], true);
        assert_eq!(asked.1["known_policy_version"], u64::MAX);
        assert!(!asked.1.to_string().contains(&first), "{}", asked.1);
        let reasons = ["18446744073709551615", "--owner-fingerprint <HEX>"];
        let text = org_refused(&member, &org, command, &[], &reasons);
        assert!(!text.contains(&first), "{text}");
    }
    let hash = hex(&real.hash());
    let stranger = "00".repeat(32);
    let typed = |fingerprint: &str, policy: &str| {
        let typed = ["--owner-fingerprint", fingerprint, "--policy", policy];
        org_json(&member, &org, &["confirm-owner"], &typed)
    };
    assert!(!typed(&stranger, &hash).0);
    state(&typed(&first, &stranger), "owner-forgotten");
    let given = ["--owner-fingerprint", first.as_str()];
    state(&org_json(&member, &org, &status, &given), "owner-forgotten");
    let confirmed = typed(&first, &hash);
    state(&confirmed, "confirmed");
    assert_eq!(confirmed.1["first_check"], true);
    assert_eq!(confirmed.1["hand_over_due"], false);
    assert!(org_json(&member, &org, &status, &[]).0);

    let [ork, other] = std::array::from_fn(|_| OrgRecoveryKey::generate(id).unwrap());
    let statement = |key: &OrgRecoveryKey, version| {
        OrgRecoveryKeyStatement::sign(key.public(), version, signer)
            .unwrap()
            .to_cbor()
    };
    let publish = |statement: &[u8]| {
        let set_key = "UPDATE organizations SET recovery_key = $1 WHERE id = $2";
        overwrite(server, set_key, &[statement, &id.0]);
    };
    let remove = || {
        let remove_key = "UPDATE organizations SET recovery_key = NULL WHERE id = $1";
        overwrite(server, remove_key, &[&id.0]);
    };
    let newest = statement(&ork, 2);
    let swapped = [
        (Some(newest.clone()), None, "", &ork),
        (Some(statement(&other, 3)), None, "", &other),
        (
            Some(statement(&other, 1)),
            Some("older"),
            "an older",
            &other,
        ),
        (
            Some(statement(&other, 2)),
            Some("another"),
            "another",
            &other,
        ),
        (None, Some("missing"), "no signed", &ork),
    ];
    publish(&newest);
    assert!(org_json(&member, &org, &status, &[]).0);
    let kept = org_json(&member, &org, &["confirm-owner"], &[]).1;
    assert_eq!(kept["recovery_key_version"], 2);
    assert!(kept["known_recovery_key_version"].is_null(), "{kept}");
    for (shown, change, warning, key) in swapped {
        for json in [true, false] {
            remove();
            forget_org(&member, &org);
            assert!(typed(&first, &hash).0);
            publish(&newest);
            assert!(org_json(&member, &org, &status, &[]).0);
            forget_org(&member, &org);
            match &shown {
                Some(shown) => publish(shown),
                None => remove(),
            }
            if json {
                let confirmed = typed(&first, &hash).1;
                let fingerprint = shown.as_ref().map(|_| hex(&key.public().fingerprint().0));
                assert_eq!(confirmed["recovery_key_change"], serde_json::json!(change));
                assert_eq!(confirmed["known_recovery_key_version"], 2);
                assert_eq!(confirmed["recovery_key"], serde_json::json!(fingerprint));
                continue;
            }
            let command = ["--password-stdin", "server", "org", "confirm-owner", &org];
            let typed = ["--owner-fingerprint", &first, "--policy", &hash];
            let text = member.ok(&[&command[..], &typed].concat(), &format!("{PASSWORD}\n"));
            let warned = text.contains(&format!("WARNING: the server shows {warning}"));
            assert_eq!(warned, change.is_some(), "{text}");
            assert!(
                text.contains("version 2, this device knew before"),
                "{text}"
            );
        }
    }

    let recovery_key = kit["recovery_key"].as_str().unwrap();
    let rotated = &rotate_keys(&owner, recovery_key)["organizations"][0];
    assert_eq!(rotated["state"], "confirm");
    let hand_over = ["hand-over", &org, "--policy", &hash];
    let hand_over = [&["--password-stdin", "server", "org"], &hand_over[..]].concat();
    let done = owner.json(&hand_over, &format!("{PASSWORD}\n"));
    assert_eq!(done["organizations"][0]["state"], "handed-over");
    assert!(org_json(&member, &org, &status, &[]).0);
    let followed = org_json(&member, &org, &["forget"], &[]).1;
    assert_eq!(followed["owner_compared"], false);
    let reasons = ["NOT compared with the owner"];
    org_refused(&member, &org, &["forget"], &[], &reasons);
    let roster = OrgRoster::create(id, "Acme", signer).unwrap();
    let set_roster = "UPDATE organizations SET roster = $1 WHERE id = $2";
    overwrite(server, set_roster, &[&roster.to_cbor(), &id.0]);
    overwrite(server, set_policy, &[&real.to_cbor(), &id.0]);
    let stuck = org_refused(
        &owner,
        &org,
        &["restart-owner"],
        &[],
        &["leaves out a key change"],
    );
    assert!(!stuck.contains("org forget"), "{stuck}");
    let shown = org_json(&owner, &org, &["forget"], &[]).1;
    let saved = shown["saved_state"].as_str().unwrap();
    state(
        &org_json(&owner, &org, &["forget"], &["--state", saved]),
        "forgotten",
    );
    let preview = org_json(&owner, &org, &["restart-owner"], &[]);
    state(&preview, "confirm");
    assert_eq!(preview.1["owner_known"], true);
    assert_eq!(preview.1["known_policy_version"], 2);
    org_refused(
        &owner,
        &org,
        &["restart-owner"],
        &[],
        &["2, this device knew before you forgot"],
    );
    let restarted = org_json(&owner, &org, &["restart-owner"], &["--policy", &hash]);
    state(&restarted, "restarted");
    let new = restarted.1["owner_fingerprint"].as_str().unwrap();
    assert_eq!(new, shown["owner_fingerprint"]);

    let shown = org_json(&owner, &org, &["forget"], &[]).1;
    let saved = shown["saved_state"].as_str().unwrap();
    org_json(&owner, &org, &["forget"], &["--state", saved]);
    let asked = org_json(&owner, &org, &status, &[]);
    state(&asked, "owner-forgotten");
    assert_eq!(asked.1["own_fingerprint"], new);
    let hash = asked.1["policy"]["hash"].as_str().unwrap();
    let typed = ["--owner-fingerprint", new, "--policy", hash];
    let confirmed = org_json(&owner, &org, &["confirm-owner"], &typed);
    state(&confirmed, "confirmed");
}

fn owner_forgets_after_a_key_change(server: &Server) {
    let [owner, member] = std::array::from_fn(|_| Home::new());
    let kit = owner.init();
    member.init();
    for home in [&owner, &member] {
        home.with_password(&["server", "signup", &server.url], "");
    }
    let (id, _) = staffed_org(server, &owner, &member);
    let org = data_encoding::HEXLOWER.encode(&id.0);
    assert!(org_json(&owner, &org, &["recovery", "status"], &[]).0);
    rotate_keys(&owner, kit["recovery_key"].as_str().unwrap());
    forget_org(&owner, &org);
    let handed = org_json(&owner, &org, &["hand-over"], &[]).1;
    assert_eq!(handed["organizations"][0]["state"], "failed");
    let reasons = ["is NOT handed over", "org confirm-owner"];
    let refused = org_refused(&owner, &org, &["hand-over"], &[], &reasons);
    assert!(!refused.contains("org hand-over"), "{refused}");

    let asked = org_json(&owner, &org, &["confirm-owner"], &[]).1;
    let own = asked["own_fingerprint"].as_str().unwrap();
    let hash = asked["policy"]["hash"].as_str().unwrap();
    let command = ["--password-stdin", "server", "org", "confirm-owner", &org];
    let typed = ["--owner-fingerprint", own, "--policy", hash];
    let text = owner.ok(&[&command[..], &typed].concat(), &format!("{PASSWORD}\n"));
    let due = format!("Run `obsidian server org hand-over {org}` now");
    assert!(text.contains(&due), "{text}");
    forget_org(&owner, &org);
    let again = org_json(&owner, &org, &["confirm-owner"], &typed);
    assert_eq!((again.0, &again.1["hand_over_due"]), (true, &true.into()));
    assert!(org_json(&owner, &org, &["hand-over"], &["--policy", hash]).0);
}

#[test]
fn an_owner_who_confirms_replaced_keys_is_told_to_hand_over_on_sqlite() {
    owner_forgets_after_a_key_change(&Server::start(None));
}

#[test]
fn an_owner_who_confirms_replaced_keys_is_told_to_hand_over_on_postgres() {
    on_postgres(owner_forgets_after_a_key_change);
}

fn copy_files(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copy_files(&entry.path(), &target),
            false => drop(std::fs::copy(entry.path(), target).unwrap()),
        }
    }
}

#[test]
fn after_a_whole_restore_the_owner_replaces_the_keys_again_before_members_confirm() {
    let mut server = Server::start(None);
    let [disk, owner, member] = std::array::from_fn(|_| Home::new());
    let kit = owner.init();
    member.init();
    for home in [&owner, &member] {
        home.with_password(&["server", "signup", &server.url], "");
    }
    let (id, entry) = staffed_org(&server, &owner, &member);
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let (org, first) = (hex(&id.0), hex(&entry.fingerprint().0));
    let status = ["recovery", "status"];
    assert!(org_json(&member, &org, &status, &["--owner-fingerprint", &first]).0);
    assert!(org_json(&owner, &org, &status, &[]).0);

    let stop = |server: &mut Server| {
        server.child.kill().unwrap();
        server.child.wait().unwrap();
    };
    stop(&mut server);
    let on = |dir: &Path| {
        let dir = dir.display().to_string();
        let on = Server::launch_on(&server.listen, None, false, &[("OBSIDIAN_DATA_DIR", dir)]);
        assert_eq!(on.url, server.url);
        on
    };
    let [recovery_key, secret_key, account] =
        ["recovery_key", "secret_key", "account"].map(|name| kit[name].as_str().unwrap());
    let replace_keys = |home: &Home| {
        let rotated = &rotate_keys(home, recovery_key)["organizations"][0];
        let hash = rotated["policy"]["hash"].as_str().unwrap();
        assert!(org_json(home, &org, &["hand-over"], &["--policy", hash]).0);
        let status = org_json(home, &org, &status, &[]).1;
        status["owner_fingerprint"].as_str().unwrap().to_owned()
    };
    let backup = disk.root.join("backup");
    copy_files(&server.dir, &backup);
    let mut later = on(&server.dir);
    let lost = replace_keys(&owner);
    assert!(org_json(&member, &org, &status, &[]).0);
    stop(&mut later);
    let restored = on(&backup);

    for home in [&owner, &member] {
        assert!(!org_json(home, &org, &status, &[]).0);
    }
    let owner = signed_in(&restored, account, PASSWORD, secret_key);
    let newest = replace_keys(&owner);
    assert!(newest != first && newest != lost);
    assert!(!org_json(&member, &org, &["confirm-owner"], &[]).0);
    forget_org(&member, &org);
    let asked = org_json(&member, &org, &["confirm-owner"], &[]).1;
    let hash = asked["policy"]["hash"].as_str().unwrap();
    for (key, accepted) in [(&first, false), (&lost, false), (&newest, true)] {
        let typed = ["--owner-fingerprint", key, "--policy", hash];
        let confirmed = org_json(&member, &org, &["confirm-owner"], &typed);
        assert_eq!(confirmed.0, accepted, "{}", confirmed.1);
    }
    assert!(org_json(&member, &org, &status, &[]).0);
}

#[test]
fn a_device_forgets_one_organization_and_confirms_it_again_on_sqlite() {
    org_forget(&Server::start(None));
}

#[test]
fn a_device_forgets_one_organization_and_confirms_it_again_on_postgres() {
    on_postgres(org_forget);
}

#[test]
fn members_confirm_an_owner_who_lost_the_old_keys_on_sqlite() {
    org_owner_restart(&Server::start(None));
}

#[test]
fn members_confirm_an_owner_who_lost_the_old_keys_on_postgres() {
    on_postgres(org_owner_restart);
}

#[test]
fn org_audit_export_and_report_support_after_and_limit() {
    let server = Server::start(None);
    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");
    let org = org_with_audit_entries(&server, &home, 6);

    let full = home.run(
        &[
            "--password-stdin",
            "server",
            "org",
            "audit-export",
            org.as_str(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_stdout = String::from_utf8(full.stdout).unwrap();
    let lines: Vec<&str> = full_stdout.lines().collect();
    assert_eq!(lines.len(), 6);

    let cursor_seq: i64 = serde_json::from_str::<serde_json::Value>(lines[1]).unwrap()["seq"]
        .as_i64()
        .unwrap();
    let cursor_arg = cursor_seq.to_string();
    let paged = home.run(
        &[
            "--password-stdin",
            "server",
            "org",
            "audit-export",
            org.as_str(),
            "--after",
            &cursor_arg,
            "--limit",
            "3",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(
        paged.status.success(),
        "{}",
        String::from_utf8_lossy(&paged.stderr)
    );
    assert!(paged.stderr.is_empty());
    let paged_stdout = String::from_utf8(paged.stdout).unwrap();
    let paged_lines: Vec<&str> = paged_stdout.lines().collect();
    assert_eq!(paged_lines, &lines[2..5]);

    let report_paged = home.run(
        &[
            "--password-stdin",
            "server",
            "org",
            "audit-report",
            org.as_str(),
            "--after",
            &cursor_arg,
            "--limit",
            "3",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(
        report_paged.status.success(),
        "{}",
        String::from_utf8_lossy(&report_paged.stderr)
    );
    assert!(report_paged.stderr.is_empty());
    let report_stdout = String::from_utf8(report_paged.stdout).unwrap();
    let report_lines: Vec<&str> = report_stdout.lines().collect();
    assert_eq!(report_lines.len(), 3);
    let report_seqs: Vec<i64> = report_lines
        .iter()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["seq"]
                .as_i64()
                .unwrap()
        })
        .collect();
    let expected_seqs: Vec<i64> = lines[2..5]
        .iter()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["seq"]
                .as_i64()
                .unwrap()
        })
        .collect();
    assert_eq!(report_seqs, expected_seqs);

    let zero_limit = home.run(
        &[
            "server",
            "org",
            "audit-export",
            org.as_str(),
            "--limit",
            "0",
        ],
        "",
    );
    assert!(!zero_limit.status.success());
    assert!(zero_limit.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&zero_limit.stderr).contains("--limit must be a positive count")
    );

    let neg_after = home.run(
        &["server", "org", "audit-report", org.as_str(), "--after=-1"],
        "",
    );
    assert!(!neg_after.status.success());
    assert!(neg_after.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&neg_after.stderr)
            .contains("--after must be a non-negative sequence number")
    );
}

#[test]
fn linked_server_maintenance_and_info_read_from_store() {
    let server = Server::start(None);
    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");

    let info = home.json(
        &["--password-stdin", "server", "info"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(info["server"], server.url);
    assert_eq!(info["signup_mode"], "open");
    assert_eq!(info["pairing_commit_reveal"], true);

    let open = home.json(
        &["--password-stdin", "server", "maintenance"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(open["server"], server.url);
    assert_eq!(open["maintenance"], false);
    assert!(open["banner"].is_null());

    server.maintenance(&["on", "--message", "Planned upgrade"]);
    let active = home.json(
        &["--password-stdin", "server", "maintenance"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(active["server"], server.url);
    assert_eq!(active["maintenance"], true);
    assert_eq!(active["banner"], "Planned upgrade");

    server.maintenance(&["off"]);
    let cleared = home.json(
        &["--password-stdin", "server", "maintenance"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(cleared["maintenance"], false);
    assert!(cleared["banner"].is_null());
}

#[cfg(target_os = "linux")]
fn a_failed_later_page_keeps_the_earlier_pages(
    mut server: Server,
    home: &Home,
    args: &[&str],
    first_page: &[&str],
) {
    use std::io::Read;

    let expected: String = first_page.iter().map(|line| format!("{line}\n")).collect();
    let (mut reader, writer) = std::io::pipe().unwrap();
    let capacity = rustix::pipe::fcntl_setpipe_size(&writer, 4096).unwrap();
    assert!(capacity < expected.len() / 2, "{capacity}");
    let mut child = home
        .command(
            env!("CARGO_BIN_EXE_obsidian"),
            &std::env::current_dir().unwrap(),
            args,
            &[],
        )
        .stdout(writer)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(stdin);
    let mut stdout = vec![0; 1];
    reader.read_exact(&mut stdout).unwrap();
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    reader.read_to_end(&mut stdout).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(stdout).unwrap(), expected);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.starts_with(&format!("obsidian: server: cannot reach {}", server.url)),
        "{error}"
    );
    assert!(!error.contains("\"seq\""), "{error}");
}

fn account_deletion(server: &Server) {
    use obsidian_sync::org::{
        AccountId, OrgGroupCreateRequest, OrgGroupId, OrgId, add_group_member_request,
        create_group_request, remove_group_member_request,
    };
    use obsidian_sync::session::stamp;

    let (a, b, _, _) = linked_pair(server);
    let delete = |home: &Home, extra: &[&str], typed: &str| {
        let mut args = vec!["--json", "--password-stdin", "account", "delete"];
        args.extend_from_slice(extra);
        let output = home.run(&args, &format!("{PASSWORD}\n{typed}"));
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(PASSWORD));
        }
        output
    };
    let status = |home: &Home| -> serde_json::Value {
        let output = delete(home, &["--status"], "");
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let refusal = |home: &Home, typed: &str| {
        let output = delete(home, &[], typed);
        assert!(!output.status.success(), "{output:?}");
        let refused: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        refused["error"].as_str().unwrap().to_owned()
    };
    let idle = status(&a);
    assert!(idle["due_at"].is_null(), "{idle}");
    assert_eq!(idle["blocking_orgs"], serde_json::json!([]));

    let org = org_with_audit_entries(server, &a, 1);
    let org_id = OrgId(
        data_encoding::HEXLOWER
            .decode(org.as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let group = OrgGroupId::generate().unwrap();
    let member = AccountId([7; 16]);
    let membership = |add: bool| {
        let (_, store, client, http) = linked_client(server, &a);
        let request = match add {
            true => add_group_member_request,
            false => remove_group_member_request,
        };
        let request = request(&client, &store, org_id, group, member, stamp().unwrap()).unwrap();
        assert_eq!(send(&http, request), 204);
    };
    {
        let (_, store, client, http) = linked_client(server, &a);
        let team = OrgGroupCreateRequest::new(group, "Team").unwrap();
        let created =
            create_group_request(&client, &store, org_id, &team, stamp().unwrap()).unwrap();
        assert_eq!(send(&http, created), 201);
    }
    membership(true);
    let why = refusal(&a, "delete my account\n");
    assert!(why.contains("only owner") && why.contains(&org), "{why}");
    assert_eq!(status(&b)["blocking_orgs"], serde_json::json!([org]));
    membership(false);

    for typed in ["delete\n", ""] {
        let why = refusal(&a, typed);
        assert!(why.contains("nothing was deleted"), "{why}");
    }
    assert!(status(&a)["due_at"].is_null());

    let week = 7 * 86_400;
    let before = unix_now();
    let output = delete(&a, &[], "delete my account\n");
    assert!(output.status.success(), "{output:?}");
    let scheduled: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let due = scheduled["due_at"].as_u64().unwrap();
    assert!(
        (before + week..=unix_now() + week).contains(&due),
        "{scheduled}"
    );
    assert_eq!(status(&b)["due_at"], due);
    let synced = b.ok(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert!(
        synced.contains("warning: your account on")
            && synced.contains("is set to be deleted on")
            && synced.contains("obsidian account delete --cancel"),
        "{synced}"
    );
    let synced: serde_json::Value = serde_json::from_str(&b.ok(
        &["--json", "--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
    ))
    .unwrap();
    assert_eq!(synced["deletion_due_at"], due);
    let why = refusal(&a, "delete my account\n");
    assert!(why.contains("already set to be deleted"), "{why}");

    let output = delete(&b, &["--cancel"], "");
    assert!(output.status.success(), "{output:?}");
    assert!(status(&a)["due_at"].is_null());
    let synced = a.ok(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert!(!synced.contains("set to be deleted"), "{synced}");
}

#[test]
fn account_deletion_is_requested_shown_and_stopped_on_sqlite() {
    account_deletion(&Server::start(None));
}

#[derive(Clone, Copy)]
enum DeletionFault {
    Pass,
    SwallowExecute,
    CorruptLookup,
    HideOperations,
    HideOperationsAndSwallowLegacySchedule,
}

struct DeletionProxy {
    url: String,
    backend: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    fault: Arc<std::sync::Mutex<DeletionFault>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl DeletionProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let backend = Arc::new(std::sync::Mutex::new(None));
        let fault = Arc::new(std::sync::Mutex::new(DeletionFault::Pass));
        let stop = Arc::new(AtomicBool::new(false));
        let shared_backend = Arc::clone(&backend);
        let shared_fault = Arc::clone(&fault);
        let shared_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !shared_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let Some(addr) = *shared_backend.lock().unwrap() else {
                            continue;
                        };
                        let mode = *shared_fault.lock().unwrap();
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                        let _ = client.set_write_timeout(Some(std::time::Duration::from_secs(10)));
                        let Some((request_line, headers, body)) = read_proxy_request(&mut client)
                        else {
                            continue;
                        };
                        let mut parts = request_line.split_whitespace();
                        let method = parts.next().unwrap_or_default();
                        let path = parts.next().unwrap_or_default();
                        let is_ops_root = path == "/v1/account/deletion/operations";
                        let is_ops_item = path.starts_with("/v1/account/deletion/operations/");
                        let is_legacy = path == "/v1/account/deletion";
                        if matches!(
                            mode,
                            DeletionFault::HideOperations
                                | DeletionFault::HideOperationsAndSwallowLegacySchedule
                        ) && method == "POST"
                            && is_ops_root
                        {
                            let _ = client.write_all(
                                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            );
                            continue;
                        }
                        if matches!(mode, DeletionFault::CorruptLookup)
                            && method == "GET"
                            && is_ops_item
                        {
                            let _ = client.write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-type: application/cbor\r\ncontent-length: 8\r\nconnection: close\r\n\r\nnot-cbor",
                            );
                            continue;
                        }
                        let mut upstream = TcpStream::connect(addr).unwrap();
                        let _ = upstream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                        let _ =
                            upstream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
                        upstream
                            .write_all(format!("{request_line}\r\n").as_bytes())
                            .unwrap();
                        for line in &headers {
                            if !line.to_ascii_lowercase().starts_with("connection:") {
                                upstream
                                    .write_all(format!("{line}\r\n").as_bytes())
                                    .unwrap();
                            }
                        }
                        upstream.write_all(b"connection: close\r\n\r\n").unwrap();
                        upstream.write_all(&body).unwrap();
                        let mut response = Vec::new();
                        let _ = upstream.read_to_end(&mut response);
                        let swallow = (matches!(mode, DeletionFault::SwallowExecute)
                            && method == "POST"
                            && is_ops_item)
                            || (matches!(
                                mode,
                                DeletionFault::HideOperationsAndSwallowLegacySchedule
                            ) && method == "POST"
                                && is_legacy);
                        if !swallow {
                            let _ = client.write_all(&response);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{local}"),
            backend,
            fault,
            stop,
            handle: Some(handle),
        }
    }

    fn front(&self, server: &Server) {
        *self.backend.lock().unwrap() = Some(server.listen.parse().unwrap());
    }

    fn set(&self, fault: DeletionFault) {
        *self.fault.lock().unwrap() = fault;
    }
}

impl Drop for DeletionProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn account_deletion_interrupted_operations_resume_and_unreadable_replies_stay_unknown() {
    let proxy = DeletionProxy::start();
    let server = Server::behind(&proxy.url, None);
    proxy.front(&server);

    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");

    let run_delete = |extra: &[&str], typed: &str| {
        let mut args = vec!["--json", "--password-stdin", "account", "delete"];
        args.extend_from_slice(extra);
        home.run(&args, &format!("{PASSWORD}\n{typed}"))
    };

    proxy.set(DeletionFault::SwallowExecute);
    let dropped = run_delete(&[], "delete my account\n");
    assert!(!dropped.status.success(), "{dropped:?}");
    let unknown: serde_json::Value = serde_json::from_slice(&dropped.stdout).unwrap();
    assert_eq!(unknown["outcome"], "unknown", "{unknown}");
    assert_eq!(unknown["action"], "schedule", "{unknown}");
    assert!(unknown["operation_id"].as_str().is_some(), "{unknown}");
    let pending_file = home.data().join("account-deletion-operation.json");
    assert!(pending_file.exists());
    let persisted = std::fs::read_to_string(&pending_file).unwrap();
    assert!(!persisted.contains(PASSWORD));

    proxy.set(DeletionFault::CorruptLookup);
    let unreadable = run_delete(&["--status"], "");
    assert!(!unreadable.status.success(), "{unreadable:?}");
    let unreadable_json: serde_json::Value = serde_json::from_slice(&unreadable.stdout).unwrap();
    assert_eq!(unreadable_json["outcome"], "unknown", "{unreadable_json}");
    assert!(pending_file.exists());

    proxy.set(DeletionFault::Pass);
    let recovered = run_delete(&["--status"], "");
    assert!(recovered.status.success(), "{recovered:?}");
    let recovered_json: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert!(
        recovered_json["due_at"].as_u64().is_some(),
        "{recovered_json}"
    );
    assert_eq!(
        recovered_json["resolved_operation"]["state"], "settled",
        "{recovered_json}"
    );
    assert!(!pending_file.exists());

    proxy.set(DeletionFault::SwallowExecute);
    let dropped_cancel = run_delete(&["--cancel"], "");
    assert!(!dropped_cancel.status.success(), "{dropped_cancel:?}");
    let unknown_cancel: serde_json::Value = serde_json::from_slice(&dropped_cancel.stdout).unwrap();
    assert_eq!(unknown_cancel["outcome"], "unknown", "{unknown_cancel}");
    assert_eq!(unknown_cancel["action"], "cancel", "{unknown_cancel}");
    assert!(pending_file.exists());

    proxy.set(DeletionFault::Pass);
    let resumed_cancel = run_delete(&["--cancel"], "");
    assert!(resumed_cancel.status.success(), "{resumed_cancel:?}");
    let resumed_json: serde_json::Value = serde_json::from_slice(&resumed_cancel.stdout).unwrap();
    assert!(resumed_json["due_at"].is_null(), "{resumed_json}");
    assert_eq!(resumed_json["resumed"], true, "{resumed_json}");
    assert!(!pending_file.exists());
}

#[test]
fn account_deletion_falls_back_to_legacy_routes_on_an_older_server() {
    let proxy = DeletionProxy::start();
    let server = Server::behind(&proxy.url, None);
    proxy.front(&server);

    let home = Home::new();
    home.init();
    home.with_password(&["server", "signup", &server.url], "");

    let run_delete = |extra: &[&str], typed: &str| {
        let mut args = vec!["--json", "--password-stdin", "account", "delete"];
        args.extend_from_slice(extra);
        home.run(&args, &format!("{PASSWORD}\n{typed}"))
    };

    proxy.set(DeletionFault::HideOperations);
    let scheduled = run_delete(&[], "delete my account\n");
    assert!(scheduled.status.success(), "{scheduled:?}");
    let scheduled_json: serde_json::Value = serde_json::from_slice(&scheduled.stdout).unwrap();
    assert!(
        scheduled_json["due_at"].as_u64().is_some(),
        "{scheduled_json}"
    );

    let cancelled = run_delete(&["--cancel"], "");
    assert!(cancelled.status.success(), "{cancelled:?}");
    let cancelled_json: serde_json::Value = serde_json::from_slice(&cancelled.stdout).unwrap();
    assert!(cancelled_json["due_at"].is_null(), "{cancelled_json}");

    proxy.set(DeletionFault::HideOperationsAndSwallowLegacySchedule);
    let pending_file = home.data().join("account-deletion-operation.json");
    let dropped = run_delete(&[], "delete my account\n");
    assert!(!dropped.status.success(), "{dropped:?}");
    let unknown: serde_json::Value = serde_json::from_slice(&dropped.stdout).unwrap();
    assert_eq!(unknown["outcome"], "unknown", "{unknown}");
    assert_eq!(unknown["legacy_unknown"], true, "{unknown}");
    assert!(pending_file.exists());

    proxy.set(DeletionFault::HideOperations);
    let still_unknown = run_delete(&["--status"], "");
    assert!(still_unknown.status.success(), "{still_unknown:?}");
    let still_json: serde_json::Value = serde_json::from_slice(&still_unknown.stdout).unwrap();
    assert_eq!(still_json["outcome"], "unknown", "{still_json}");
    assert_eq!(
        still_json["pending_operation"]["legacy_unknown"], true,
        "{still_json}"
    );
    assert!(pending_file.exists());
}

#[test]
fn org_audit_export_pages_with_signed_cursors_on_sqlite() {
    org_audit_export_pages_with_signed_cursors(Server::start(None));
}

#[test]
fn org_audit_export_pages_with_signed_cursors_on_postgres() {
    if let Some(url) = postgres_url() {
        org_audit_export_pages_with_signed_cursors(Server::start(Some(url)));
    }
}

#[test]
fn two_devices_sync_through_the_server_on_sqlite() {
    two_devices_sync(&Server::start(None));
}

fn postgres_url() -> Option<String> {
    let base = std::env::var("OBSIDIAN_TEST_POSTGRES_URL").ok()?;
    let schema = format!(
        "obsidian_e2e_{}",
        data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            sqlx::any::install_default_drivers();
            let pool = sqlx::AnyPool::connect(&base).await.unwrap();
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        });
    let separator = if base.contains('?') { '&' } else { '?' };
    Some(format!(
        "{base}{separator}options=-c%20search_path%3D{schema}"
    ))
}

fn on_postgres(scenario: fn(&Server)) {
    if let Some(url) = postgres_url() {
        scenario(&Server::start(Some(url)));
    }
}

#[test]
fn two_devices_sync_through_the_server_on_postgres() {
    on_postgres(two_devices_sync);
}

fn a_long_registry_opens_on_a_new_device(server: &Server, sizes: &[usize]) {
    let a = Home::new();
    let kit = a.init();
    add_demo(&a);
    let (_, mut store) = unlocked(&a);
    for _ in 0..120 {
        let vault = store.create_vault("Passing").unwrap();
        store.delete_vault(vault, false).unwrap();
    }
    drop(store);
    a.with_password(&["server", "signup", &server.url], "");
    let kept = titles(&a);
    let mut device = a;
    for entries in sizes {
        grow_registry(server, &device, *entries);
        let (b, signed_in) = sign_in(
            server,
            kit["account"].as_str().unwrap(),
            PASSWORD,
            kit["secret_key"].as_str().unwrap(),
        );
        assert!(
            signed_in.status.success(),
            "{}",
            String::from_utf8_lossy(&signed_in.stderr)
        );
        assert_eq!(titles(&b), kept);
        device = b;
    }
}

fn grow_registry(server: &Server, home: &Home, entries: usize) {
    let (_, mut store, mut client, http) = linked_client(server, home);
    let mut session = obsidian_sync::session::Session::new(&http);
    while client.state().registry_entries().len() < entries {
        execute(server, "DELETE FROM rate_windows", &[]);
        let vault = session
            .create_vault(&mut client, &mut store, "Passing")
            .unwrap();
        session
            .delete_vault(&mut client, &mut store, vault, false)
            .unwrap();
    }
    execute(server, "DELETE FROM rate_windows", &[]);
}

#[test]
fn a_long_registry_opens_on_a_new_device_on_sqlite() {
    a_long_registry_opens_on_a_new_device(&Server::start(None), &[257, 385, 513]);
}

#[test]
fn a_long_registry_opens_on_a_new_device_on_postgres() {
    on_postgres(|server| a_long_registry_opens_on_a_new_device(server, &[257]));
}

const NEW_PASSWORD: &str = "a different demo password";

fn run_with(home: &Home, args: &[&str], input: &str) -> String {
    let mut all = vec!["--password-stdin"];
    all.extend_from_slice(args);
    home.ok(&all, input)
}

fn titles_with(home: &Home, password: &str) -> Vec<String> {
    let mut titles: Vec<String> = home
        .json(
            &["--password-stdin", "item", "list"],
            &format!("{password}\n"),
        )
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["title"].as_str().unwrap().to_owned())
        .collect();
    titles.sort();
    titles
}

fn vaults_with(home: &Home, password: &str) -> Vec<String> {
    let mut names: Vec<String> = home
        .json(
            &["--password-stdin", "vault", "list"],
            &format!("{password}\n"),
        )
        .as_array()
        .unwrap()
        .iter()
        .map(|vault| vault["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn refused_sign_in(server: &Server, account: &str, password: &str, secret_key: &str) {
    let (home, refused) = sign_in(server, account, password, secret_key);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("wrong Account ID, password or Secret Key"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(!home.data().join("vault.sqlite").exists());
}

fn signed_in(server: &Server, account: &str, password: &str, secret_key: &str) -> Home {
    let (home, output) = sign_in(server, account, password, secret_key);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    home
}

fn copied_vault(home: &Home) -> Home {
    let copy = Home::new();
    std::fs::create_dir_all(copy.data()).unwrap();
    std::fs::set_permissions(copy.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(home.data()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.data().join(entry.file_name())).unwrap();
    }
    copy
}

#[test]
fn a_sign_up_for_an_account_id_held_with_other_credentials_names_the_cause() {
    let server = Server::start(None);
    let owner = Home::new();
    let account = owner.init()["account"].as_str().unwrap().to_owned();
    let squatter = copied_vault(&owner);
    let rotated = squatter.rotated_secret_key(PASSWORD);
    assert_eq!(rotated["account"], account.as_str());
    owner.with_password(&["server", "signup", &server.url], "");
    let refused = squatter.run(
        &["--password-stdin", "server", "signup", &server.url],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    let shown = String::from_utf8_lossy(&refused.stderr);
    assert!(
        shown.contains("already registered on this server with different credentials"),
        "{shown}"
    );
    assert!(!shown.contains("wrong password or Secret Key"), "{shown}");
    let still_owner = owner.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(still_owner["account"], account.as_str());
}

fn linked_pair(server: &Server) -> (Home, Home, String, String) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);
    (a, b, secret_key, account)
}

fn linked_password_change(server: &Server) {
    let (a, b, secret_key, account) = linked_pair(server);
    let created = a.json(
        &["--password-stdin", "vault", "create", "Work"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(created["name"], "Work");
    a.with_password(
        &[
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            "canary-work-5b1c",
        ],
        "",
    );
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(vaults_with(&b, PASSWORD), ["Personal", "Work"]);
    assert_eq!(titles(&b), titles(&a));
    assert!(titles(&b).contains(&"canary-work-5b1c".to_owned()));

    let changed = a.json(
        &["--password-stdin", "account", "change-password"],
        &format!("{PASSWORD}\n{NEW_PASSWORD}\n"),
    );
    assert_eq!(changed["synced"], true, "{changed}");
    let old = a.run(
        &["--password-stdin", "item", "list"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!old.status.success());
    b.with_password(
        &["item", "edit", TITLE, "--title", "canary-edited-on-b"],
        "",
    );
    b.with_password(&["sync"], "");
    run_with(&a, &["sync"], &format!("{NEW_PASSWORD}\n"));
    assert!(titles_with(&a, NEW_PASSWORD).contains(&"canary-edited-on-b".to_owned()));
    run_with(
        &a,
        &["item", "add", "--title", "canary-after-change-2d8e"],
        &format!("{NEW_PASSWORD}\n"),
    );
    run_with(&a, &["sync"], &format!("{NEW_PASSWORD}\n"));
    b.with_password(&["sync"], "");
    assert_eq!(titles(&b), titles_with(&a, NEW_PASSWORD));

    refused_sign_in(server, &account, PASSWORD, &secret_key);
    let c = signed_in(server, &account, NEW_PASSWORD, &secret_key);
    assert_eq!(titles_with(&c, NEW_PASSWORD), titles(&b));
    assert_eq!(vaults_with(&c, NEW_PASSWORD), ["Personal", "Work"]);

    let resumed = b.json(
        &["--password-stdin", "account", "change-password"],
        &format!("{PASSWORD}\n{NEW_PASSWORD}\n"),
    );
    assert_eq!(resumed["synced"], true, "{resumed}");
    for home in [&a, &b, &c] {
        run_with(home, &["sync"], &format!("{NEW_PASSWORD}\n"));
    }
    assert_eq!(titles_with(&b, NEW_PASSWORD), titles_with(&c, NEW_PASSWORD));
}

fn linked_secret_key_rotation(server: &Server) {
    let (a, b, first_key, account) = linked_pair(server);
    let rotated = a.rotated_secret_key(PASSWORD);
    let second_key = rotated["secret_key"].as_str().unwrap().to_owned();
    assert_ne!(second_key, first_key);
    b.with_password(&["sync"], "");
    refused_sign_in(server, &account, PASSWORD, &first_key);
    let d = signed_in(server, &account, PASSWORD, &second_key);
    assert_eq!(titles(&d), titles(&a));

    let rotation = b.data().join("secret-key-rotation");
    std::fs::create_dir_all(&rotation).unwrap();
    std::fs::set_permissions(&rotation, std::fs::Permissions::from_mode(0o700)).unwrap();
    let staged = rotation.join("secret-key");
    std::fs::write(&staged, format!("{second_key}\n")).unwrap();
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)).unwrap();
    let finished = b.rotated_secret_key(PASSWORD);
    assert_eq!(finished["secret_key"], second_key.as_str());
    assert!(!rotation.exists());
    let key_file = b.data().join("secret-key");
    assert_eq!(
        std::fs::read_to_string(&key_file).unwrap().trim(),
        second_key
    );
    std::fs::create_dir_all(&rotation).unwrap();
    std::fs::set_permissions(&rotation, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&key_file, &staged).unwrap();
    std::fs::write(&key_file, format!("{first_key}\n")).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let renamed = b.rotated_secret_key(PASSWORD);
    assert_eq!(renamed["secret_key"], second_key.as_str());
    assert_eq!(
        std::fs::read_to_string(&key_file).unwrap().trim(),
        second_key
    );

    let created = d.json(
        &["--password-stdin", "vault", "create", "Family"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(created["name"], "Family");
    d.with_password(
        &[
            "item",
            "add",
            "--vault",
            "Family",
            "--title",
            "canary-family-77a0",
        ],
        "",
    );
    d.with_password(&["sync"], "");
    for home in [&a, &b] {
        home.with_password(&["sync"], "");
        assert_eq!(vaults_with(home, PASSWORD), ["Family", "Personal"]);
        assert_eq!(titles(home), titles(&d));
    }
}

fn device_id(home: &Home) -> String {
    home.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    )["device"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn change_password(home: &Home) {
    home.json(
        &["--password-stdin", "account", "change-password"],
        &format!("{PASSWORD}\n{NEW_PASSWORD}\n"),
    );
}

type ServerCredential = (Vec<u8>, Vec<u8>);

fn credential_of(server: &Server, account: &[u8]) -> ServerCredential {
    let url = server
        .database_url
        .clone()
        .unwrap_or_else(|| format!("sqlite://{}", server.dir.join("obsidian.db").display()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(async {
        sqlx::any::install_default_drivers();
        let pool = sqlx::AnyPool::connect(&url).await.unwrap();
        let credential =
            sqlx::query_as("SELECT opaque_record, server_slot FROM accounts WHERE id = $1")
                .bind(account.to_vec())
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;
        credential
    })
}

fn put_credential(server: &Server, account: &[u8], (record, slot): &ServerCredential) {
    overwrite(
        server,
        "UPDATE accounts SET opaque_record = $1, server_slot = $2 WHERE id = $3",
        &[record, slot, account],
    );
}

fn revoked_during_a_password_change(database_url: Option<String>, repaired_here: bool) {
    let proxy = CommitDrop::start("/v1/epochs");
    let server = &Server::older_behind(&proxy.url, database_url);
    proxy.front(server);
    let (a, b, secret_key, account) = linked_pair(server);
    let id = data_encoding::HEXLOWER.decode(account.as_bytes()).unwrap();
    let stolen = device_id(&signed_in(server, &account, PASSWORD, &secret_key));
    let before = credential_of(server, &id);
    change_password(&b);
    let changed = credential_of(server, &id);
    put_credential(server, &id, &before);
    a.with_password(&["sync"], "");
    let revoke = ["--password-stdin", "device", "revoke", &stolen];
    let input = format!("{PASSWORD}\n");
    let release = proxy.hold_first_commit();
    let refused = std::thread::scope(|scope| {
        scope.spawn(|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while proxy.seen.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            put_credential(server, &id, &changed);
            overwrite(
                server,
                "DELETE FROM pending_auth WHERE account_id = $1",
                &[&id],
            );
            release.send(()).unwrap();
        });
        a.run(&revoke, &input)
    });

    let told = format!("run `obsidian device revoke {stolen}` on the device with the new password");
    assert!(!refused.status.success());
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(text.contains(&format!("revoked device {stolen}")), "{text}");
    assert!(text.contains(&told), "{text}");
    assert!(
        text.contains("run `obsidian account recovery-kit`"),
        "{text}"
    );
    let again = a.run(
        &["--json", "--password-stdin", "device", "revoke", &stolen],
        &input,
    );
    assert!(!again.status.success());
    let again: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(again["password_changed_elsewhere"], true, "{again}");
    assert_eq!(again["revoked"], stolen.as_str());
    assert!(again["error"].as_str().unwrap().contains(&told), "{again}");
    let recovery_key = a.shown_kit()["recovery_key"].as_str().unwrap().to_owned();
    assert!(!text.contains(&recovery_key) && !again.to_string().contains(&recovery_key));
    assert_eq!(credential_of(server, &id), changed);

    if repaired_here {
        change_password(&a);
        let good = credential_of(server, &id);
        put_credential(server, &id, &before);
        let wrong = shown(&a.run(&revoke, &format!("{NEW_PASSWORD}\n")));
        assert!(!wrong.contains("on another device"), "{wrong}");
        put_credential(server, &id, &good);
        execute(server, "DELETE FROM rate_windows", &[]);
    }
    let home = if repaired_here { &a } else { &b };
    let repaired = home.run(&revoke, &format!("{NEW_PASSWORD}\n"));
    assert!(!repaired.status.success());
    let repaired = shown(&repaired);
    assert!(repaired.contains("already removed"), "{repaired}");
    let repaired = credential_of(server, &id);
    assert!(repaired != changed && repaired != before);
    run_with(home, &["sync"], &format!("{NEW_PASSWORD}\n"));
}

#[test]
fn a_device_revoked_during_a_password_change_is_reported_until_repaired_on_sqlite() {
    for repaired_here in [false, true] {
        revoked_during_a_password_change(None, repaired_here);
    }
}

#[test]
fn a_device_revoked_during_a_password_change_is_reported_until_repaired_on_postgres() {
    for repaired_here in [false, true] {
        if let Some(url) = postgres_url() {
            revoked_during_a_password_change(Some(url), repaired_here);
        }
    }
}

fn removal_dropped_by_a_password_change(database_url: Option<String>, changed_here: bool) {
    let proxy = CommitDrop::start(KEYS_AT_ONCE);
    let server = &Server::behind(&proxy.url, database_url);
    proxy.front(server);
    let (a, b, secret_key, account) = linked_pair(server);
    let stolen = device_id(&signed_in(server, &account, PASSWORD, &secret_key));
    a.with_password(&["sync"], "");
    let revoke = ["--password-stdin", "device", "revoke", &stolen];
    let old = format!("{PASSWORD}\n");
    let new = format!("{NEW_PASSWORD}\n");
    proxy.lose_first_commit();
    let lost = a.run(&revoke, &old);
    assert!(!lost.status.success(), "{}", shown(&lost));
    proxy.pass();
    if changed_here {
        let change = ["--password-stdin", "account", "change-password"];
        let refused = a.run(&change, &format!("{PASSWORD}\n{NEW_PASSWORD}\n"));
        assert!(!refused.status.success());
        assert!(
            shown(&refused).contains("has to rotate keys"),
            "{}",
            shown(&refused)
        );
        let repeated = shown(&a.run(&revoke, &old));
        assert!(
            repeated.contains(&format!("revoked device {stolen}")),
            "{repeated}"
        );
        change_password(&a);
        return;
    }
    change_password(&b);
    let told = format!("run `obsidian device revoke {stolen}` on the device with the new password");
    let refused = a.run(&revoke, &old);
    assert!(!refused.status.success());
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        text.contains(&format!("device {stolen} was not revoked")),
        "{text}"
    );
    assert!(
        text.contains(&told) && !text.contains("Recovery Key"),
        "{text}"
    );
    let again = a.run(
        &["--json", "--password-stdin", "device", "revoke", &stolen],
        &old,
    );
    assert!(!again.status.success());
    let again: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(again["password_outdated"], true, "{again}");
    assert_eq!(again["not_revoked"], stolen.as_str());
    assert!(again["error"].as_str().unwrap().contains(&told), "{again}");
    execute(server, "DELETE FROM rate_windows", &[]);
    let file = a.root.join("dropped-kit.json");
    let replace = [
        "--json",
        "--password-stdin",
        "account",
        "replace-recovery-key",
        "--kit-file",
        file.to_str().unwrap(),
    ];
    let kept = a.run(&replace, &old);
    let kept: serde_json::Value = serde_json::from_slice(&kept.stdout).unwrap();
    assert_eq!(kept["password_outdated"], true, "{kept}");
    assert_eq!(kept["not_revoked"], serde_json::Value::Null);
    let why = kept["error"].as_str().unwrap();
    assert!(why.contains("nothing was replaced"), "{why}");
    assert!(
        why.contains("run `obsidian account replace-recovery-key`"),
        "{why}"
    );
    assert!(!file.exists());
    let done = shown(&b.run(&revoke, &new));
    assert!(done.contains(&format!("revoked device {stolen}")), "{done}");
    run_with(&a, &["sync"], &old);
    execute(server, "DELETE FROM rate_windows", &[]);
    let gone = shown(&a.run(&revoke, &old));
    assert!(gone.contains("already removed"), "{gone}");
}

#[test]
fn a_removal_dropped_by_a_password_change_is_reported_on_sqlite() {
    for changed_here in [false, true] {
        removal_dropped_by_a_password_change(None, changed_here);
    }
}

#[test]
fn a_removal_dropped_by_a_password_change_is_reported_on_postgres() {
    for changed_here in [false, true] {
        if let Some(url) = postgres_url() {
            removal_dropped_by_a_password_change(Some(url), changed_here);
        }
    }
}

fn stored_identity(server: &Server, account: &str) -> Vec<u8> {
    let account = data_encoding::HEXLOWER.decode(account.as_bytes()).unwrap();
    let url = server
        .database_url
        .clone()
        .unwrap_or_else(|| format!("sqlite://{}", server.dir.join("obsidian.db").display()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(async {
        sqlx::any::install_default_drivers();
        let pool = sqlx::AnyPool::connect(&url).await.unwrap();
        let identity = sqlx::query_scalar("SELECT sign_in_identity FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        identity
    })
}

fn replaced_sign_in_data(database_url: Option<String>) {
    let server = &Server::start(database_url);
    let (a, _b, secret_key, account) = linked_pair(server);
    let stolen = device_id(&signed_in(server, &account, PASSWORD, &secret_key));
    a.with_password(&["sync"], "");
    let input = format!("{PASSWORD}\n");
    let list = || a.json(&["--password-stdin", "device", "list"], &input);
    let sync = || a.json(&["--password-stdin", "sync"], &input);
    assert_eq!(sync()["sign_in_replaced"], serde_json::Value::Null);

    let mut stored = stored_identity(server, &account);
    let (_, genuine) = obsidian_vault::sign_in_identity_device(&stored).unwrap();
    let at = stored
        .windows(16)
        .position(|part| part == genuine.0)
        .unwrap();
    let own = data_encoding::HEXLOWER.decode(stolen.as_bytes()).unwrap();
    stored[at..at + 16].copy_from_slice(&own);
    overwrite(
        server,
        "UPDATE accounts SET sign_in_identity = $1",
        &[&stored],
    );
    let genuine = data_encoding::HEXLOWER.encode(&genuine.0);
    let (_, refused) = sign_in(server, &account, PASSWORD, &secret_key);
    assert!(!refused.status.success());
    let refused = shown(&refused);
    assert!(
        refused.contains("does not fit its keys, so someone may have replaced it"),
        "{refused}"
    );
    execute(server, "DELETE FROM rate_windows", &[]);

    let revoked = a.run(
        &["--json", "--password-stdin", "device", "revoke", &stolen],
        &input,
    );
    let revoked: serde_json::Value = serde_json::from_slice(&revoked.stdout).unwrap();
    assert_eq!(revoked["revoked"], stolen.as_str(), "{revoked}");
    let named = serde_json::json!({"devices": [genuine], "removed": [stolen]});
    assert_eq!(revoked["sign_in_replaced"], named);
    assert_eq!(sync()["sign_in_replaced"], named);
    let listed = list();
    let suspicious: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .filter(|device| device["suspicious"] == true)
        .map(|device| device["device"].as_str().unwrap())
        .collect();
    assert_eq!(suspicious, [genuine.as_str()]);
    let told = format!("Look first at {genuine}. This is only a hint");
    let gone = format!("That data named {stolen}, which is removed now: if you still have it,");
    for command in [&["sync"][..], &["device", "list"]] {
        let mut args = vec!["--password-stdin"];
        args.extend(command);
        let text = shown(&a.run(&args, &input));
        assert!(text.contains(&told) && text.contains(&gone), "{text}");
        assert!(
            text.contains("run `obsidian device revoke <DEVICE>` for every device you do not know or no longer have"),
            "{text}"
        );
    }

    execute(server, "DELETE FROM rate_windows", &[]);
    let done = shown(&a.run(&["--password-stdin", "device", "revoke", &genuine], &input));
    assert!(
        done.contains(&format!("revoked device {genuine}")),
        "{done}"
    );
    assert!(done.contains("someone may have replaced it"), "{done}");
    assert!(!done.contains("Look first"), "{done}");
    let dismiss = || a.json(&["--password-stdin", "device", "dismiss-warning"], &input);
    assert_eq!(dismiss()["dismissed"], true);
    assert_eq!(dismiss()["dismissed"], false);
    assert_eq!(sync()["sign_in_replaced"], serde_json::Value::Null);
    signed_in(server, &account, PASSWORD, &secret_key);
}

fn failed_key_change_after_replaced_sign_in_data(database_url: Option<String>) {
    let server = &Server::start(database_url);
    let (a, _b, secret_key, account) = linked_pair(server);
    let stolen = device_id(&signed_in(server, &account, PASSWORD, &secret_key));
    a.with_password(&["sync"], "");
    let stored = stored_identity(server, &account);
    let store = |identity: &[u8]| {
        let update = "UPDATE accounts SET sign_in_identity = $1";
        overwrite(server, update, &[identity]);
        execute(server, "DELETE FROM rate_windows", &[]);
    };
    let args = ["--json", "--password-stdin", "device", "revoke", &stolen];
    let revoke = || {
        let revoked = a.run(&args, &format!("{PASSWORD}\n"));
        let revoked: serde_json::Value = serde_json::from_slice(&revoked.stdout).unwrap();
        assert!(revoked["sign_in_replaced"].is_object(), "{revoked}");
        revoked
    };
    let both = |failed: serde_json::Value| {
        let text = failed["error"].as_str().unwrap();
        let (why, warning) = text.split_once('\n').unwrap();
        assert!(warning.starts_with("warning: the sign-in data"), "{text}");
        why.to_owned()
    };
    store(b"garbage");
    let why = both(revoke());
    assert!(!why.is_empty() && !why.contains("warning"), "{why}");
    store(&stored);
    assert_eq!(revoke()["revoked"], stolen.as_str());
    let why = both(revoke());
    assert!(why.contains("already removed"), "{why}");
}

#[test]
fn a_failed_key_change_still_tells_about_replaced_sign_in_data_on_sqlite() {
    failed_key_change_after_replaced_sign_in_data(None);
}

#[test]
fn a_failed_key_change_still_tells_about_replaced_sign_in_data_on_postgres() {
    if let Some(url) = postgres_url() {
        failed_key_change_after_replaced_sign_in_data(Some(url));
    }
}

fn removed_before_another_device_changed_the_keys(terminal: bool) {
    let proxy = CommitDrop::start(KEYS_AT_ONCE);
    let server = &Server::behind(&proxy.url, None);
    proxy.front(server);
    let (a, b, secret_key, account) = linked_pair(server);
    let stolen = device_id(&signed_in(server, &account, PASSWORD, &secret_key));
    a.with_password(&["sync"], "");
    let mut revoke = vec!["--password-stdin", "device", "revoke", &stolen];
    if !terminal {
        revoke.insert(0, "--json");
    }
    let input = format!("{PASSWORD}\n");
    proxy.drop_nth_commit(1);
    let lost = a.run(&revoke, &input);
    assert!(!lost.status.success(), "{}", shown(&lost));
    proxy.pass();
    execute(server, "DELETE FROM rate_windows", &[]);
    b.with_password(&["sync"], "");
    replace_recovery_key(&b);
    let mut stored = stored_identity(server, &account);
    let (_, genuine) = obsidian_vault::sign_in_identity_device(&stored).unwrap();
    let at = stored
        .windows(16)
        .position(|part| part == genuine.0)
        .unwrap();
    let own = data_encoding::HEXLOWER.decode(stolen.as_bytes()).unwrap();
    stored[at..at + 16].copy_from_slice(&own);
    overwrite(
        server,
        "UPDATE accounts SET sign_in_identity = $1",
        &[&stored],
    );
    execute(server, "DELETE FROM rate_windows", &[]);
    let genuine = data_encoding::HEXLOWER.encode(&genuine.0);
    if terminal {
        let done = shown(&a.on_a_terminal(&revoke, &input));
        let expected = [
            &format!("Revoked device {stolen}"),
            "Another device replaced the account keys after that",
            "someone may have replaced it",
            &format!("Look first at {genuine}"),
        ];
        for expected in expected {
            assert!(done.contains(expected), "{expected}: {done}");
        }
        assert!(!done.contains("New Recovery Key"), "{done}");
    } else {
        let done = a.run(&revoke, &input);
        assert!(done.status.success(), "{}", shown(&done));
        let done: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
        assert_eq!(done["revoked"], stolen.as_str(), "{done}");
        assert_eq!(done["recovery_key_replaced_elsewhere"], true, "{done}");
        assert_eq!(
            done["sign_in_replaced"],
            serde_json::json!({"devices": [genuine], "removed": []})
        );
    }
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), [TITLE]);
}

#[test]
fn a_removal_before_another_key_change_is_told_on_a_terminal() {
    removed_before_another_device_changed_the_keys(true);
}

#[test]
fn a_removal_before_another_key_change_is_told_without_a_terminal() {
    removed_before_another_device_changed_the_keys(false);
}

#[test]
fn a_service_account_revocation_tells_about_replaced_sign_in_data() {
    let server = &Server::start(None);
    let (owner, member) = (Home::new(), Home::new());
    let kit = owner.init();
    let recovery_key = kit["recovery_key"].as_str().unwrap();
    let signup = ["server", "signup", &server.url, "--email", &server.email];
    owner.with_password(&signup, "");
    owner.with_password(&["sync"], "");
    let stored = stored_identity(server, kit["account"].as_str().unwrap());
    member.init();
    member.with_password(
        &["server", "signup", &server.url, "--email", "b@example.com"],
        "",
    );
    let input = format!("{PASSWORD}\n");
    let file = member.root.join("service.identity");
    let file = file.to_str().unwrap();
    let identity = [
        "--password-stdin",
        "service-account",
        "identity",
        "--out",
        file,
    ];
    let service = member.json(&identity, &input);
    let granted = owner.json(
        &[
            "--password-stdin",
            "service-account",
            "create",
            "--service-identity",
            file,
            "--service-fingerprint",
            service["fingerprint"].as_str().unwrap(),
            "--vault",
            "Personal:view",
            "--expires",
            "7d",
        ],
        &input,
    );
    let id = data_encoding::HEXLOWER
        .decode(kit["account"].as_str().unwrap().as_bytes())
        .unwrap();
    let store = |identity: &[u8]| {
        let update = "UPDATE accounts SET sign_in_identity = $1 WHERE id = $2";
        overwrite(server, update, &[identity, &id]);
        execute(server, "DELETE FROM rate_windows", &[]);
    };
    let token = granted["token_id"].as_str().unwrap();
    let revoke = || {
        let args = [
            "--json",
            "--password-stdin",
            "service-account",
            "revoke",
            token,
        ];
        let revoked = owner.run(&args, &format!("{PASSWORD}\n{recovery_key}\n"));
        serde_json::from_slice::<serde_json::Value>(&revoked.stdout).unwrap()
    };
    store(b"garbage");
    let failed = revoke();
    assert_eq!(failed["finished"], false, "{failed}");
    assert!(failed["sign_in_replaced"].is_object(), "{failed}");
    let text = failed["error"].as_str().unwrap();
    assert!(text.contains("ends this warning. Run"), "{text}");
    store(&stored);
    let done = revoke();
    assert_eq!(done["finished"], true, "{done}");
    assert_eq!(done["keys_replaced"], true, "{done}");
    assert!(done["sign_in_replaced"].is_object(), "{done}");
}

#[test]
fn replaced_sign_in_data_is_told_until_dismissed_on_sqlite() {
    replaced_sign_in_data(None);
}

#[test]
fn replaced_sign_in_data_is_told_until_dismissed_on_postgres() {
    if let Some(url) = postgres_url() {
        replaced_sign_in_data(Some(url));
    }
}

fn service_identity(server: &Server) -> (Home, String) {
    let runner = Home::new();
    runner.init();
    runner.with_password(&["server", "signup", &server.url], "");
    let identity = runner.root.join("runner.identity");
    let identity = identity.to_str().unwrap().to_owned();
    runner.with_password(&["service-account", "identity", "--out", &identity], "");
    (runner, identity)
}

fn grant_work_to(identity: &str, home: &Home) -> String {
    let created = home.json(
        &[
            "--password-stdin",
            "service-account",
            "create",
            "--service-identity",
            identity,
            "--vault",
            "Work:view",
            "--expires",
            "1h",
        ],
        &format!("{PASSWORD}\n"),
    );
    created["token_id"].as_str().unwrap().to_owned()
}

fn granted_service_account(server: &Server, a: &Home) -> String {
    let (_runner, identity) = service_identity(server);
    grant_work_to(&identity, a)
}

#[test]
fn a_repeated_service_account_revocation_replaces_the_keys_once_per_run() {
    let (proxy, server) = behind_a_dropping_proxy(None, true);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    a.with_password(&["server", "signup", &server.url], "");
    let b = signed_in(&server, account, PASSWORD, secret_key);
    a.with_password(&["vault", "create", "Work"], "");
    a.with_password(&["sync"], "");
    let (_runner, identity) = service_identity(&server);
    let token = &grant_work_to(&identity, &a);
    let revoke = [
        "--json",
        "--password-stdin",
        "service-account",
        "revoke",
        token,
        "--end-other-grants",
    ];
    lose_answer(&proxy, &server, &a, &revoke, &both);
    b.with_password(&["sync"], "");
    grant_work_to(&identity, &b);
    let stopped = a.run(&revoke, &both);
    assert!(!stopped.status.success(), "{}", shown(&stopped));
    let stopped: serde_json::Value = serde_json::from_slice(&stopped.stdout).unwrap();
    assert_eq!(stopped["finished"], false, "{stopped}");
    assert_eq!(stopped["unfinished_vaults"], serde_json::json!(["Work"]));
    let why = stopped["error"].as_str().unwrap();
    assert!(why.contains("have to be replaced once more"), "{why}");
    execute(&server, "DELETE FROM rate_windows", &[]);
    let finished = a.json(&revoke[1..], &both);
    assert_eq!(finished["finished"], true, "{finished}");
    assert_eq!(finished["keys_replaced"], true, "{finished}");
}

#[test]
fn a_service_account_revocation_finishes_after_another_device_replaced_the_keys() {
    let proxy = CommitDrop::start(KEYS_AT_ONCE);
    let server = Server::behind(&proxy.url, None);
    proxy.front(&server);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    a.with_password(&["server", "signup", &server.url], "");
    let b = signed_in(&server, account, PASSWORD, secret_key);
    a.with_password(&["vault", "create", "Work"], "");
    a.with_password(&["item", "add", "--vault", "Work", "--title", "Deploy"], "");
    a.with_password(&["sync"], "");
    let token = &granted_service_account(&server, &a);
    let revoke = ["--password-stdin", "service-account", "revoke", token];

    proxy.drop_nth_commit(1);
    let lost = a.run(&revoke, &both);
    assert!(!lost.status.success(), "{}", shown(&lost));
    assert!(shown(&lost).contains("not finished yet for Work"));
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 1);
    proxy.pass();
    execute(&server, "DELETE FROM rate_windows", &[]);
    let replaced = b.json(&["--password-stdin", "account", "rotate-keys"], &both);

    let own = a.json(&["--password-stdin", "account", "rotate-keys"], &both);
    let epoch = replaced["epoch"].as_u64().unwrap();
    assert_eq!(own["epoch"].as_u64(), Some(epoch), "{own}");
    let finished = a.json(&revoke, &both);
    assert_eq!(finished["finished"], true, "{finished}");
    a.with_password(&["item", "add", "--title", "Added after"], "");
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
    assert!(titles(&b).contains(&"Added after".to_owned()));
    let again = b.json(&["--password-stdin", "account", "rotate-keys"], &both);
    assert_eq!(again["epoch"].as_u64(), Some(epoch + 1), "{again}");
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
}

const WAITING: &str = "the server already has the new keys of this account";
const REVOKED: &str = "it was revoked or is not enrolled";

fn behind_a_dropping_proxy(database_url: Option<String>, at_once: bool) -> (CommitDrop, Server) {
    let (path, start): (_, fn(&str, Option<String>) -> Server) = match at_once {
        true => (KEYS_AT_ONCE, Server::behind),
        false => ("/v1/epochs", Server::older_behind),
    };
    let proxy = CommitDrop::start(path);
    let server = start(&proxy.url, database_url);
    proxy.front(&server);
    (proxy, server)
}

fn lose_answer(proxy: &CommitDrop, server: &Server, home: &Home, args: &[&str], input: &str) {
    proxy.drop_nth_commit(1);
    let lost = home.run(args, input);
    assert!(!lost.status.success(), "{}", shown(&lost));
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 1);
    proxy.pass();
    execute(server, "DELETE FROM rate_windows", &[]);
}

fn assert_named(home: &Home, command: &str) {
    for args in [
        &["sync"][..],
        &["server", "recovery"],
        &["emergency", "requests"],
        &["vault", "create", "Late"],
    ] {
        let mut all = vec!["--password-stdin"];
        all.extend(args);
        let refused = home.run(&all, &format!("{PASSWORD}\n"));
        assert!(!refused.status.success(), "{args:?}");
        let refused = shown(&refused);
        assert!(refused.contains(WAITING), "{args:?}: {refused}");
        assert!(refused.contains(command), "{args:?}: {refused}");
        assert!(!refused.contains(REVOKED), "{args:?}: {refused}");
    }
    home.with_password(&["server", "status"], "");
}

fn service_account_revocation_repeated(database_url: Option<String>, at_once: bool) {
    let (proxy, server) = behind_a_dropping_proxy(database_url, at_once);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    a.with_password(&["server", "signup", &server.url], "");
    let b = signed_in(&server, account, PASSWORD, secret_key);
    a.with_password(&["vault", "create", "Work"], "");
    a.with_password(&["item", "add", "--vault", "Work", "--title", "Deploy"], "");
    a.with_password(&["sync"], "");
    let token = &granted_service_account(&server, &a);
    let revoke = ["--password-stdin", "service-account", "revoke", token];

    lose_answer(&proxy, &server, &a, &revoke, &both);
    assert_named(&a, "run `obsidian account rotate-keys` here");
    let finished = a.json(&revoke, &both);
    assert_eq!(finished["finished"], true, "{finished}");
    assert_eq!(finished["keys_replaced"], true, "{finished}");
    assert_eq!(finished["sign_in_replaced"], serde_json::Value::Null);
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
    execute(&server, "DELETE FROM rate_windows", &[]);
    signed_in(&server, account, PASSWORD, secret_key);
    let next = b.json(&["--password-stdin", "account", "rotate-keys"], &both);
    assert_eq!(next["epoch"], 2, "{next}");
}

fn service_account_revocation_repeated_after_replaced_sign_in_data(database_url: Option<String>) {
    let (proxy, server) = behind_a_dropping_proxy(database_url, true);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    a.with_password(&["server", "signup", &server.url], "");
    let stolen = device_id(&signed_in(&server, account, PASSWORD, secret_key));
    a.with_password(&["vault", "create", "Work"], "");
    a.with_password(&["sync"], "");
    let token = &granted_service_account(&server, &a);
    let revoke = ["--password-stdin", "service-account", "revoke", token];
    lose_answer(&proxy, &server, &a, &revoke, &both);
    let id = data_encoding::HEXLOWER.decode(account.as_bytes()).unwrap();
    let mut stored = stored_identity(&server, account);
    let (_, genuine) = obsidian_vault::sign_in_identity_device(&stored).unwrap();
    let at = stored
        .windows(16)
        .position(|part| part == genuine.0)
        .unwrap();
    let own = data_encoding::HEXLOWER.decode(stolen.as_bytes()).unwrap();
    stored[at..at + 16].copy_from_slice(&own);
    overwrite(
        &server,
        "UPDATE accounts SET sign_in_identity = $1 WHERE id = $2",
        &[&stored, &id],
    );
    let finished = a.json(&revoke, &both);
    assert_eq!(finished["finished"], true, "{finished}");
    let genuine = data_encoding::HEXLOWER.encode(&genuine.0);
    assert_eq!(
        finished["sign_in_replaced"],
        serde_json::json!({"devices": [genuine], "removed": [stolen]})
    );
}

fn key_change_repeated(database_url: Option<String>, at_once: bool, change: &str) {
    let (proxy, server) = behind_a_dropping_proxy(database_url, at_once);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    add_demo(&a);
    a.with_password(&["server", "signup", &server.url], "");
    let stolen = device_id(&signed_in(&server, account, PASSWORD, secret_key));
    a.with_password(&["sync"], "");
    let file = a.root.join("lost-kit.txt");
    let kit_file = ["--kit-file", file.to_str().unwrap()];
    let (command, more, done) = match change {
        "rotate-keys" => (
            vec!["account", change],
            &[][..],
            "Replaced the account keys",
        ),
        "revoke" => (vec!["device", change, &stolen], &[][..], "New Recovery Key"),
        _ => (
            vec!["account", change],
            &kit_file[..],
            "Replaced the Recovery Key",
        ),
    };
    let args = [&["--password-stdin"][..], &command, more].concat();

    lose_answer(&proxy, &server, &a, &args, &both);
    let named = format!("run `obsidian {}` here", command.join(" "));
    assert_named(&a, &named);
    if change != "rotate-keys" {
        let token = "0".repeat(32);
        let revoke = ["--password-stdin", "service-account", "revoke", &token];
        let refused = shown(&a.run(&revoke, &both));
        assert!(refused.contains(&named), "{refused}");
    }
    assert!(!file.exists());
    let repeated = shown(&a.on_a_terminal(&args, &both));
    assert!(repeated.contains(done), "{repeated}");
    assert!(repeated.contains("prepared earlier"), "{repeated}");
    let confirm = repeated.contains("recovery-kit --confirm");
    assert_eq!(confirm, change != "rotate-keys", "{repeated}");
    assert_eq!(file.exists(), change == "replace-recovery-key");
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), [TITLE]);
}

fn told_about_the_recovery_key(database_url: Option<String>, waiting: &str, terminal: bool) {
    let (proxy, server) = behind_a_dropping_proxy(database_url, true);
    let a = Home::new();
    let kit = a.init();
    let [account, secret_key, recovery_key] =
        ["account", "secret_key", "recovery_key"].map(|field| kit[field].as_str().unwrap());
    let both = format!("{PASSWORD}\n{recovery_key}\n");
    a.with_password(&["server", "signup", &server.url], "");
    let b = signed_in(&server, account, PASSWORD, secret_key);
    let other = device_id(&b);
    a.with_password(&["sync"], "");
    let file = a.root.join("lost-kit.txt");
    let kit_file = file.to_str().unwrap();
    let change = match waiting {
        "revoke" => vec!["device", "revoke", &other],
        "rotate-keys" => vec!["account", waiting],
        _ => vec!["account", "replace-recovery-key", "--kit-file", kit_file],
    };
    let change = [&["--password-stdin"][..], &change].concat();
    lose_answer(&proxy, &server, &a, &change, &both);
    match waiting {
        "rotate-keys" => {
            b.with_password(&["sync"], "");
            replace_recovery_key(&b);
        }
        "password" => change_password(&b),
        _ => {}
    }
    execute(&server, "DELETE FROM rate_windows", &[]);

    let rotate = ["--password-stdin", "account", "rotate-keys"];
    let told = match waiting {
        "rotate-keys" => "Another device replaced the Recovery Key",
        _ => "run `obsidian account recovery-kit` here to see the new one",
    };
    let finished = match terminal {
        true => a.on_a_terminal(&rotate, &both),
        false => a.run(&rotate, &both),
    };
    let text = shown(&finished);
    assert!(text.contains(told), "{text}");
    assert_eq!(finished.status.success(), waiting != "password", "{text}");
    if waiting == "password" {
        let named = "run `obsidian account replace-recovery-key` on the device with the new";
        assert!(text.contains(named), "{text}");
        return;
    }
    assert!(text.contains("Replaced the account keys"), "{text}");
    assert!(!file.exists());
    execute(&server, "DELETE FROM rate_windows", &[]);
    let current = replace_recovery_key(&a);
    let next = rotate_keys(&a, &current);
    assert_eq!(next["recovery_key_replaced"], false, "{next}");
}

const TOLD_AFTER: [&str; 4] = ["replace-recovery-key", "revoke", "rotate-keys", "password"];

#[test]
fn finishing_waiting_keys_tells_about_the_recovery_key_on_sqlite() {
    std::thread::scope(|scope| {
        for waiting in TOLD_AFTER {
            scope.spawn(move || told_about_the_recovery_key(None, waiting, true));
        }
        scope.spawn(|| told_about_the_recovery_key(None, "replace-recovery-key", false));
    });
}

#[test]
fn finishing_waiting_keys_tells_about_the_recovery_key_on_postgres() {
    for waiting in TOLD_AFTER {
        if let Some(url) = postgres_url() {
            told_about_the_recovery_key(Some(url), waiting, true);
        }
    }
}

#[test]
fn a_device_removed_elsewhere_tells_about_the_recovery_key() {
    let server = Server::start(None);
    let (a, b, secret_key, account) = linked_pair(&server);
    let lost = device_id(&signed_in(&server, &account, PASSWORD, &secret_key));
    for home in [&a, &b] {
        home.with_password(&["sync"], "");
    }
    let revoke = ["--password-stdin", "device", "revoke", &lost];
    let input = format!("{PASSWORD}\n");
    execute(&server, "DELETE FROM rate_windows", &[]);
    let removed = shown(&b.on_a_terminal(&revoke, &input));
    assert!(removed.contains("New Recovery Key"), "{removed}");
    for (home, told) in [(&a, true), (&b, false)] {
        let refused = home.run(&revoke, &input);
        assert!(!refused.status.success());
        let refused = shown(&refused);
        assert!(refused.contains("was already removed"), "{refused}");
        let elsewhere = refused.contains("Another device replaced the Recovery Key");
        assert_eq!(elsewhere, told, "{refused}");
    }
}

fn password_change_repeated(database_url: Option<String>) {
    let proxy = CommitDrop::start("/v1/registry");
    let server = Server::behind(&proxy.url, database_url);
    proxy.front(&server);
    let (a, b, _, _) = linked_pair(&server);
    let change = ["--password-stdin", "account", "change-password"];
    let input = format!("{PASSWORD}\n{NEW_PASSWORD}\n");
    lose_answer(&proxy, &server, &a, &change, &input);
    assert_named(&a, "run `obsidian account change-password` or");
    let rotate = a.run(&["--password-stdin", "account", "rotate-keys"], &input);
    assert!(
        shown(&rotate).contains("not a Recovery Key"),
        "{}",
        shown(&rotate)
    );
    let replace = ["--password-stdin", "device", "revoke", &device_id(&b)];
    assert!(shown(&a.run(&replace, &input)).contains(WAITING));
    a.json(&change, &input);
    run_with(&a, &["sync"], &format!("{NEW_PASSWORD}\n"));
}

fn waiting_keys_of_a_revoked_device(database_url: Option<String>) {
    let (proxy, server) = behind_a_dropping_proxy(database_url, true);
    let (a, b, _, _) = linked_pair(&server);
    let input = format!("{PASSWORD}\n");
    let file = a.root.join("lost-kit.txt");
    let replace = [
        "--password-stdin",
        "account",
        "replace-recovery-key",
        "--kit-file",
        file.to_str().unwrap(),
    ];
    lose_answer(&proxy, &server, &a, &replace, &input);
    b.with_password(&["sync"], "");
    let devices = b.json(&["--password-stdin", "device", "list"], &input);
    let first =
        |device: &&serde_json::Value| device["joined"].is_null() && device["revoked"].is_null();
    let own = devices.as_array().unwrap().iter().find(first).unwrap();
    let own = own["device"].as_str().unwrap();
    execute(&server, "DELETE FROM rate_windows", &[]);
    let revoked = b.on_a_terminal(&["--password-stdin", "device", "revoke", own], &input);
    assert!(
        shown(&revoked).contains("Revoked device"),
        "{}",
        shown(&revoked)
    );
    for args in [&["sync"][..], &["vault", "create", "Late"]] {
        let mut all = vec!["--password-stdin"];
        all.extend(args);
        let refused = a.run(&all, &input);
        assert!(!refused.status.success());
        assert!(shown(&refused).contains(REVOKED), "{}", shown(&refused));
    }
    execute(&server, "DELETE FROM rate_windows", &[]);
    let refused = a.run(&replace, &input);
    assert!(!refused.status.success() && !file.exists());
}

#[test]
fn a_service_account_revocation_is_repeated_after_a_lost_answer_on_sqlite() {
    for at_once in [true, false] {
        service_account_revocation_repeated(None, at_once);
    }
}

#[test]
fn a_service_account_revocation_is_repeated_after_a_lost_answer_on_postgres() {
    for at_once in [true, false] {
        if let Some(url) = postgres_url() {
            service_account_revocation_repeated(Some(url), at_once);
        }
    }
}

#[test]
fn replaced_sign_in_data_is_told_after_a_lost_answer_to_a_revocation_on_sqlite() {
    service_account_revocation_repeated_after_replaced_sign_in_data(None);
}

#[test]
fn replaced_sign_in_data_is_told_after_a_lost_answer_to_a_revocation_on_postgres() {
    if let Some(url) = postgres_url() {
        service_account_revocation_repeated_after_replaced_sign_in_data(Some(url));
    }
}

#[test]
fn a_key_change_is_repeated_after_a_lost_answer_on_sqlite() {
    for at_once in [true, false] {
        key_change_repeated(None, at_once, "rotate-keys");
    }
}

#[test]
fn a_device_removal_is_repeated_after_a_lost_answer_on_sqlite() {
    for at_once in [true, false] {
        key_change_repeated(None, at_once, "revoke");
    }
}

#[test]
fn a_recovery_key_change_is_repeated_after_a_lost_answer_on_sqlite() {
    for at_once in [true, false] {
        key_change_repeated(None, at_once, "replace-recovery-key");
    }
}

#[test]
fn a_key_change_is_repeated_after_a_lost_answer_on_postgres() {
    for at_once in [true, false] {
        if let Some(url) = postgres_url() {
            key_change_repeated(Some(url), at_once, "rotate-keys");
        }
    }
}

#[test]
fn a_device_removal_is_repeated_after_a_lost_answer_on_postgres() {
    for at_once in [true, false] {
        if let Some(url) = postgres_url() {
            key_change_repeated(Some(url), at_once, "revoke");
        }
    }
}

#[test]
fn a_recovery_key_change_is_repeated_after_a_lost_answer_on_postgres() {
    for at_once in [true, false] {
        if let Some(url) = postgres_url() {
            key_change_repeated(Some(url), at_once, "replace-recovery-key");
        }
    }
}

#[test]
fn a_password_change_is_repeated_after_a_lost_answer_on_sqlite() {
    password_change_repeated(None);
}

#[test]
fn a_password_change_is_repeated_after_a_lost_answer_on_postgres() {
    if let Some(url) = postgres_url() {
        password_change_repeated(Some(url));
    }
}

#[test]
fn a_revoked_device_with_waiting_keys_is_told_so_on_sqlite() {
    waiting_keys_of_a_revoked_device(None);
}

#[test]
fn a_revoked_device_with_waiting_keys_is_told_so_on_postgres() {
    if let Some(url) = postgres_url() {
        waiting_keys_of_a_revoked_device(Some(url));
    }
}

fn recovery_key_replaced_during_a_password_change(database_url: Option<String>) {
    let proxy = CommitDrop::start("/v1/epochs");
    let server = Server::older_behind(&proxy.url, database_url);
    proxy.front(&server);
    let (a, b, secret_key, account) = linked_pair(&server);
    let file = a.root.join("replaced-kit.txt");
    let replace = [
        "--json",
        "--password-stdin",
        "account",
        "replace-recovery-key",
        "--kit-file",
        file.to_str().unwrap(),
    ];
    let input = format!("{PASSWORD}\n");
    let release = proxy.hold_first_commit();
    let seen = Arc::clone(&proxy.seen);
    let changing = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while seen.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        change_password(&b);
        release.send(()).unwrap();
        b
    });
    let replaced = a.run(&replace, &input);
    let b = changing.join().unwrap();
    assert!(!replaced.status.success());
    let replaced: serde_json::Value = serde_json::from_slice(&replaced.stdout).unwrap();
    assert_eq!(replaced["password_changed_elsewhere"], true, "{replaced}");
    assert!(replaced["revoked"].is_null(), "{replaced}");
    assert_eq!(replaced["kit_file"], file.to_str().unwrap());
    let error = replaced["error"].as_str().unwrap();
    assert!(
        error.contains("run `obsidian account rotate-keys` on the device with the new password"),
        "{error}"
    );
    let recovery_key = read_kit(&file)["recovery_key"].as_str().unwrap().to_owned();
    assert!(!replaced.to_string().contains(&recovery_key));

    let unseen = a.run(&replace, &input);
    assert!(!unseen.status.success() && !file.exists());
    let unseen = shown(&unseen);
    assert!(
        unseen.contains("run `obsidian account replace-recovery-key` on the device"),
        "{unseen}"
    );

    let rotated = b.json(
        &["--password-stdin", "account", "rotate-keys"],
        &format!("{NEW_PASSWORD}\n{recovery_key}\n"),
    );
    assert_eq!(rotated["rotated"], true, "{rotated}");
    assert_eq!(
        rotated.get("sign_in_replaced"),
        Some(&serde_json::Value::Null)
    );
    signed_in(&server, &account, NEW_PASSWORD, &secret_key);
}

#[test]
fn a_recovery_key_replaced_during_a_password_change_is_shown_on_sqlite() {
    recovery_key_replaced_during_a_password_change(None);
}

#[test]
fn a_recovery_key_replaced_during_a_password_change_is_shown_on_postgres() {
    if let Some(url) = postgres_url() {
        recovery_key_replaced_during_a_password_change(Some(url));
    }
}

#[test]
fn a_linked_password_change_and_vault_reach_every_device_on_sqlite() {
    linked_password_change(&Server::start(None));
}

#[test]
fn a_linked_secret_key_rotation_reaches_every_device_on_sqlite() {
    linked_secret_key_rotation(&Server::start(None));
}

#[test]
fn a_linked_password_change_and_vault_reach_every_device_on_postgres() {
    on_postgres(linked_password_change);
}

fn sync_waits_out_maintenance(server: &Server) {
    let (a, b, _, _) = linked_pair(server);
    let banner = "Upgrading storage\nBack at 18:00";
    server.maintenance(&["on", "--message", banner]);
    a.with_password(&["item", "add", "--title", "canary-held-5b31"], "");

    let held = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(held["maintenance"], true, "{held}");
    assert_eq!(held["banner"], banner);
    assert_eq!(held["emergency_requests"], 0, "{held}");
    let shown = a.with_password(&["sync"], "");
    assert!(
        shown.contains("in maintenance") && shown.contains(banner),
        "{shown}"
    );
    let refused = a.run(
        &["--password-stdin", "vault", "create", "Work"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("in maintenance"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    b.with_password(&["sync"], "");
    assert!(!titles(&b).contains(&"canary-held-5b31".to_owned()));

    server.maintenance(&["off"]);
    let synced = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(synced["maintenance"], false, "{synced}");
    assert_eq!(synced["emergency_requests"], 0, "{synced}");
    b.with_password(&["sync"], "");
    assert_eq!(titles(&b), titles(&a));
    assert!(titles(&b).contains(&"canary-held-5b31".to_owned()));
}

#[test]
fn sync_waits_out_maintenance_on_sqlite() {
    sync_waits_out_maintenance(&Server::start(None));
}

#[test]
fn sync_waits_out_maintenance_on_postgres() {
    on_postgres(sync_waits_out_maintenance);
}

#[test]
fn a_linked_secret_key_rotation_reaches_every_device_on_postgres() {
    on_postgres(linked_secret_key_rotation);
}

fn rotate_keys(home: &Home, recovery_key: &str) -> serde_json::Value {
    home.json(
        &["--password-stdin", "account", "rotate-keys"],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    )
}

fn linked_key_rotation(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);
    b.with_password(
        &["item", "edit", TITLE, "--title", "canary-offline-edit-1c4f"],
        "",
    );
    let refused = a.run(
        &["--password-stdin", "account", "rotate-keys"],
        &format!("{PASSWORD}\nnot a recovery key\n"),
    );
    assert!(!refused.status.success());
    let rotated = rotate_keys(&a, &recovery_key);
    assert_eq!(rotated["synced"], true, "{rotated}");
    let epoch = rotated["epoch"].as_u64().unwrap();
    b.with_password(&["sync"], "");
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
    assert!(titles(&a).contains(&"canary-offline-edit-1c4f".to_owned()));

    let c = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(titles(&c), titles(&a));

    let again = rotate_keys(&b, &recovery_key);
    assert_eq!(again["epoch"].as_u64().unwrap(), epoch + 1);
    c.with_password(
        &["item", "add", "--title", "canary-after-rotations-6e2b"],
        "",
    );
    c.with_password(&["sync"], "");
    for home in [&a, &b] {
        home.with_password(&["sync"], "");
        assert_eq!(titles(home), titles(&c));
    }
    assert!(titles(&a).contains(&"canary-after-rotations-6e2b".to_owned()));
    let d = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(titles(&d), titles(&a));
}

#[test]
fn a_linked_key_rotation_reaches_every_device_on_sqlite() {
    linked_key_rotation(&Server::start(None));
}

fn linked_vault_delete(server: &Server) {
    let (a, b, secret_key, account) = linked_pair(server);
    a.json(
        &["--password-stdin", "vault", "create", "Work"],
        &format!("{PASSWORD}\n"),
    );
    a.with_password(
        &[
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            "canary-work-delete-7d3a",
        ],
        "",
    );
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    let c = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(vaults_with(&c, PASSWORD).len(), 2);
    b.with_password(
        &[
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            "canary-offline-in-work-2f91",
        ],
        "",
    );
    let deleted = a.json(
        &["--password-stdin", "vault", "delete", "Work"],
        &format!("{PASSWORD}\n"),
    );
    assert!(deleted["deleted"].is_string());
    for home in [&b, &c, &a] {
        home.with_password(&["sync"], "");
    }
    for home in [&a, &b, &c] {
        let vaults = vaults_with(home, PASSWORD);
        assert_eq!(vaults.len(), 1, "{vaults:?}");
        assert!(!vaults.contains(&"Work".to_owned()));
        let titles = titles(home);
        for canary in ["canary-work-delete-7d3a", "canary-offline-in-work-2f91"] {
            assert!(titles.contains(&canary.to_owned()), "{canary} {titles:?}");
        }
        assert_eq!(titles, self::titles(&a));
    }
}

#[test]
fn a_linked_vault_delete_reaches_every_device_on_sqlite() {
    linked_vault_delete(&Server::start(None));
}

#[test]
fn a_linked_key_rotation_reaches_every_device_on_postgres() {
    on_postgres(linked_key_rotation);
}

#[test]
fn a_linked_vault_delete_reaches_every_device_on_postgres() {
    on_postgres(linked_vault_delete);
}

struct Canaries(Vec<(&'static str, Vec<u8>)>);

impl Canaries {
    fn add(&mut self, label: &'static str, raw: &[u8]) {
        self.0
            .extend(encodings(raw).into_iter().map(|form| (label, form)));
    }

    fn text(&mut self, label: &'static str, raw: &str) {
        self.add(label, raw.as_bytes());
    }

    fn found(&self, haystack: &[u8], allowed: &[&str]) -> Option<(&str, String)> {
        let text = String::from_utf8_lossy(haystack);
        self.0
            .iter()
            .filter(|(label, _)| !allowed.contains(label))
            .find(|(_, form)| match std::str::from_utf8(form) {
                Ok(needle) if needle.is_ascii() => text.contains(needle),
                _ => haystack.windows(form.len()).any(|window| window == form),
            })
            .map(|(label, form)| (*label, String::from_utf8_lossy(form).into_owned()))
    }

    fn assert_absent(&self, place: &str, haystack: &[u8], allowed: &[&str]) {
        if let Some((label, form)) = self.found(haystack, allowed) {
            panic!("{label} found in {place} as {form:?}");
        }
    }
}

fn encodings(raw: &[u8]) -> Vec<Vec<u8>> {
    use data_encoding::{BASE32_NOPAD, BASE64_NOPAD, BASE64URL_NOPAD, HEXLOWER, HEXUPPER};
    let mut forms = vec![
        raw.to_vec(),
        HEXLOWER.encode(raw).into_bytes(),
        HEXUPPER.encode(raw).into_bytes(),
    ];
    for (encoding, bits, group) in [
        (&BASE64_NOPAD, 6, 3),
        (&BASE64URL_NOPAD, 6, 3),
        (&BASE32_NOPAD, 5, 5),
    ] {
        for shift in 0..group {
            let mut shifted = vec![0; shift];
            shifted.extend_from_slice(raw);
            let encoded = encoding.encode(&shifted).into_bytes();
            forms.push(encoded[(shift * 8).div_ceil(bits)..shifted.len() * 8 / bits].to_vec());
        }
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        forms.push(text.encode_utf16().flat_map(u16::to_le_bytes).collect());
        forms.push(text.encode_utf16().flat_map(u16::to_be_bytes).collect());
    }
    forms
}

#[test]
fn canary_encodings_cover_every_alignment() {
    let canary = "canary-0123456789";
    let mut canaries = Canaries(Vec::new());
    canaries.text("canary", canary);
    for prefix in 0..5 {
        let mut message = vec![0x5a; prefix];
        message.extend_from_slice(canary.as_bytes());
        message.extend_from_slice(b"tail");
        let utf16: Vec<u8> = String::from_utf8_lossy(&message)
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        for encoded in [
            data_encoding::BASE64.encode(&message).into_bytes(),
            data_encoding::BASE64URL.encode(&message).into_bytes(),
            data_encoding::BASE32.encode(&message).into_bytes(),
            data_encoding::HEXUPPER.encode(&message).into_bytes(),
            utf16,
        ] {
            assert!(
                canaries.found(&encoded, &[]).is_some(),
                "missed {}",
                String::from_utf8_lossy(&encoded)
            );
        }
    }
    assert!(canaries.found(b"canary-012345678", &[]).is_none());
}

fn database_contents(server: &Server) -> Vec<(String, Vec<u8>)> {
    let mut contents: Vec<_> = files(&server.dir)
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path.display().to_string(), bytes)
        })
        .collect();
    let Some(url) = &server.database_url else {
        assert!(
            contents
                .iter()
                .any(|(path, _)| path.ends_with("obsidian.db"))
        );
        return contents;
    };
    {
        let command = std::env::var("OBSIDIAN_TEST_PG_DUMP")
            .unwrap_or_else(|_| format!("pg_dump --dbname='{url}'"));
        let output = Command::new("sh").arg("-c").arg(&command).output().unwrap();
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let dump = String::from_utf8_lossy(&output.stdout);
        assert!(
            dump.contains("CREATE TABLE public.audit_log")
                && dump.contains("COPY public.sync_records")
        );
        contents.push(("pg_dump".to_owned(), output.stdout));
    }
    contents
}

fn plaintext_stays_on_the_devices(server: &Server) {
    let run = data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<4>().unwrap());
    let digits = u64::from_be_bytes(obsidian_crypto::random_bytes::<8>().unwrap()) % 10u64.pow(12);
    let master = format!("canary master {run} harbor quartz");
    let next_master = format!("canary second master {run} lantern");
    let title = format!("canary-title-{run}");
    let username = format!("canary-user-{run}");
    let item_password = format!("canary-item-pass-{run}");
    let edited_password = format!("canary-edited-pass-{run}");
    let host = format!("canary-site-{run}.example");
    let url = format!("https://{host}/login");
    let tag = format!("canary-tag-{run}");
    let note = format!("canary note {run}\nsecond line of the note");
    let edited_note = format!("canary edited note {run}");
    let label = format!("canary-label-{run}");
    let field_text = format!("canary-custom-text-{run}");
    let field_email = format!("canary-mail-{run}@example.org");
    let field_phone = format!("+1 555 {digits:012}");
    let field_number = format!("7{digits:012}.5");
    let field_date = "2087-11-23";
    let field_url = format!("https://canary-custom-{run}.example");
    let field_multiline = format!("canary multiline {run}\nline two");
    let vault_name = format!("canary-vault-{run}");
    let vault_item = format!("canary-vault-item-{run}");
    let totp = data_encoding::BASE32_NOPAD.encode(&obsidian_crypto::random_bytes::<20>().unwrap());

    let a = Home::new();
    let kit = a.init_unconfirmed_with(&master);
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    a.ok(
        &["--password-stdin", "account", "recovery-kit", "--confirm"],
        &format!("{master}\n{recovery_key}\n"),
    );
    let account_hex = kit["account"].as_str().unwrap().to_owned();
    let account = obsidian_account::AccountId::parse(&account_hex).unwrap();
    a.ok(
        &[
            "--password-stdin",
            "item",
            "add",
            "--title",
            &title,
            "--username",
            &username,
            "--url",
            &url,
            "--tag",
            &tag,
            "--note",
            &note,
            "--field",
            &format!("{label}={field_text}"),
            "--field",
            &format!("contact:email={field_email}"),
            "--field",
            &format!("phone:phone={field_phone}"),
            "--field",
            &format!("amount:number={field_number}"),
            "--field",
            &format!("renewal:date={field_date}"),
            "--field",
            &format!("portal:url={field_url}"),
            "--field",
            &format!("memo:multiline={field_multiline}"),
            "--password",
            "--totp",
        ],
        &format!("{master}\n{item_password}\n{totp}\n"),
    );
    a.ok(
        &[
            "--password-stdin",
            "server",
            "signup",
            &server.url,
            "--email",
            &server.email,
        ],
        &format!("{master}\n"),
    );

    let b = Home::new();
    b.ok(
        &[
            "--password-stdin",
            "server",
            "signin",
            &server.url,
            "--account",
            &account_hex,
        ],
        &format!("{master}\n{secret_key}\n"),
    );
    let shown = b.ok(
        &["--password-stdin", "item", "get", &title, "--reveal"],
        &format!("{master}\n"),
    );
    for value in [&item_password, &note, &field_text, &field_email, &totp] {
        assert!(shown.contains(value.as_str()), "{value} missing on b");
    }
    b.ok(
        &[
            "--password-stdin",
            "item",
            "edit",
            &title,
            "--note",
            &edited_note,
            "--password",
        ],
        &format!("{master}\n{edited_password}\n"),
    );
    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    a.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    assert!(
        a.ok(
            &["--password-stdin", "item", "get", &title],
            &format!("{master}\n")
        )
        .contains(&edited_note)
    );

    let outside = Home::new();
    let attachment_name = format!("canary-attachment-name-{run}.pdf");
    let attachment_body = format!("canary attachment body {run} ").repeat(9_000);
    let attachment_source = outside.root.join("source");
    std::fs::write(&attachment_source, &attachment_body).unwrap();
    a.ok(
        &[
            "--password-stdin",
            "item",
            "attach",
            &title,
            attachment_source.to_str().unwrap(),
            "--name",
            &attachment_name,
        ],
        &format!("{master}\n"),
    );
    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    let attachment_copy = outside.root.join("copy");
    b.ok(
        &[
            "--password-stdin",
            "item",
            "download",
            &title,
            &attachment_name,
            "--out",
            attachment_copy.to_str().unwrap(),
        ],
        &format!("{master}\n"),
    );
    assert_eq!(
        std::fs::read(&attachment_copy).unwrap(),
        attachment_body.as_bytes()
    );

    let shared = stdout_json(&a.run(
        &[
            "--json",
            "--password-stdin",
            "share",
            "item",
            &title,
            "--passcode",
            "--one-time-code",
        ],
        &format!("{master}\n"),
    ));
    let (link_url, passcode) = (text(&shared, "link"), text(&shared, "passcode"));
    let opened = outside.ok(&["share", "open"], &format!("{link_url}\n{passcode}\n"));
    for value in [&edited_password, &edited_note, &totp, &attachment_name] {
        assert!(
            opened.contains(value.as_str()),
            "{value} missing in the link"
        );
    }

    a.ok(
        &["--password-stdin", "vault", "create", &vault_name],
        &format!("{master}\n"),
    );
    a.ok(
        &[
            "--password-stdin",
            "item",
            "add",
            "--vault",
            &vault_name,
            "--title",
            &vault_item,
        ],
        &format!("{master}\n"),
    );
    a.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));

    a.ok(
        &["--password-stdin", "account", "change-password"],
        &format!("{master}\n{next_master}\n"),
    );
    let rotated = a.rotated_secret_key(&next_master);
    let next_secret_key = rotated["secret_key"].as_str().unwrap().to_owned();
    let keys = a.json(
        &["--password-stdin", "account", "rotate-keys"],
        &format!("{next_master}\n{recovery_key}\n"),
    );
    assert_eq!(keys["synced"], true, "{keys}");

    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    b.ok(
        &["--password-stdin", "vault", "delete", &vault_name],
        &format!("{master}\n"),
    );
    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));
    a.ok(&["--password-stdin", "sync"], &format!("{next_master}\n"));

    std::fs::write(server.panic_trigger(), b"").unwrap();
    let crashed = b.run(&["--password-stdin", "sync"], &format!("{master}\n"));
    assert!(!crashed.status.success());
    std::fs::remove_file(server.panic_trigger()).unwrap();
    b.ok(&["--password-stdin", "sync"], &format!("{master}\n"));

    let c = Home::new();
    c.ok(
        &[
            "--password-stdin",
            "server",
            "signin",
            &server.url,
            "--account",
            &account_hex,
        ],
        &format!("{next_master}\n{next_secret_key}\n"),
    );
    assert_eq!(titles_with(&c, &next_master), titles_with(&a, &next_master));
    assert_eq!(titles_with(&b, &master), titles_with(&a, &next_master));
    assert!(titles_with(&c, &next_master).contains(&vault_item));
    let rotated_copy = outside.root.join("after-rotation");
    c.ok(
        &[
            "--password-stdin",
            "item",
            "download",
            &title,
            &attachment_name,
            "--out",
            rotated_copy.to_str().unwrap(),
        ],
        &format!("{next_master}\n"),
    );
    assert_eq!(
        std::fs::read(&rotated_copy).unwrap(),
        attachment_body.as_bytes()
    );

    let mut canaries = Canaries(Vec::new());
    for (label, value) in [
        ("master password", master.as_str()),
        ("new master password", &next_master),
        ("title", &title),
        ("username", &username),
        ("item password", &item_password),
        ("edited item password", &edited_password),
        ("url", &url),
        ("url host", &host),
        ("tag", &tag),
        ("note", &note),
        ("edited note", &edited_note),
        ("custom field name", &label),
        ("custom text", &field_text),
        ("custom email", &field_email),
        ("custom phone", &field_phone),
        ("custom number", &field_number),
        ("custom date", field_date),
        ("custom url", &field_url),
        ("custom multiline", &field_multiline),
        ("vault name", &vault_name),
        ("vault item", &vault_item),
        ("totp secret", &totp),
        ("recovery key", &recovery_key),
        ("attachment name", &attachment_name),
        ("attachment body", &format!("canary attachment body {run} ")),
    ] {
        canaries.text(label, value);
    }
    canaries.add(
        "totp secret",
        &data_encoding::BASE32_NOPAD.decode(totp.as_bytes()).unwrap(),
    );
    for key in [&secret_key, &next_secret_key] {
        canaries.text("Secret Key", key);
        canaries.text("Secret Key", &key.replace('-', ""));
        let parsed = obsidian_account::SecretKey::parse(key, account).unwrap();
        canaries.add("Secret Key", parsed.to_bytes().as_slice());
    }
    canaries.text("recovery key", &recovery_key.replace(['-', ' '], ""));

    canaries.text("share passcode", passcode);
    let (_, link_key) = link_url.split_once('#').unwrap();
    canaries.add(
        "share link key",
        &data_encoding::BASE64URL_NOPAD
            .decode(link_key.as_bytes())
            .unwrap(),
    );
    let (_, link) = obsidian_vault::ShareLink::parse(link_url).unwrap();
    canaries.add("share status token", link.status_token().as_slice());
    let opening = link.unlock(Some(passcode)).unwrap();
    canaries.add("share open token", opening.open_token().as_slice());

    for (place, bytes) in database_contents(server) {
        canaries.assert_absent(&place, &bytes, &[]);
    }
    let log = std::fs::read(server.log()).unwrap();
    let log_text = String::from_utf8_lossy(&log);
    assert!(log_text.contains("obsidian-server ready"));
    assert!(log_text.contains("panicked at") && log_text.contains("debug panic trigger"));
    canaries.assert_absent("the server log", &log, &[]);

    for home in [&a, &b, &c] {
        canaries.assert_absent("client stderr", &home.stderr.borrow(), &[]);
        for directory in [&home.root, &home.runtime] {
            for file in files(directory) {
                let allowed: &[&str] = match file.file_name().and_then(|name| name.to_str()) {
                    Some("secret-key") => &["Secret Key"],
                    _ => &[],
                };
                let bytes = std::fs::read(&file).unwrap_or_default();
                canaries.assert_absent(&file.display().to_string(), &bytes, allowed);
            }
        }
    }
}

#[test]
fn plaintext_stays_on_the_devices_with_sqlite() {
    plaintext_stays_on_the_devices(&Server::traced(None));
}

#[test]
fn plaintext_stays_on_the_devices_with_postgres() {
    if let Ok(base) = std::env::var("OBSIDIAN_TEST_POSTGRES_URL") {
        plaintext_stays_on_the_devices(&Server::traced(Some(base)));
    }
}

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../core/crates/obsidian-import/tests/fixtures"
);
const EXPORT_PASSWORD: &str = "tumble orchard velvet lantern quiet harbor";

fn fixture(name: &str) -> String {
    format!("{FIXTURES}/{name}")
}

fn home_with_bulk_items() -> Home {
    let home = Home::new();
    home.init();
    let items = (0..6000)
        .map(|index| {
            format!(
                r#"{{"type":2,"name":"bulk item {index} {}","notes":"synthetic"}}"#,
                "x".repeat(120)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let source = home.root.join("bulk.json");
    std::fs::write(
        &source,
        format!(r#"{{"encrypted":false,"folders":[],"items":[{items}]}}"#),
    )
    .unwrap();
    home.with_password(&["import", source.to_str().unwrap()], "");
    home
}

#[test]
fn the_agent_returns_replies_larger_than_one_mebibyte() {
    let home = home_with_bulk_items();
    let direct = home.with_password(&["--json", "item", "list"], "");
    assert!(direct.len() > 1024 * 1024);
    home.with_password(&["unlock", "--timeout", "60"], "");
    assert_eq!(home.ok(&["--json", "item", "list"], ""), direct);
}

fn gone_within_a_minute(socket: &Path) -> bool {
    (0..600).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        !socket.exists()
    })
}

#[test]
fn a_client_that_never_reads_its_reply_does_not_keep_the_agent_unlocked() {
    use std::io::Read;
    let home = home_with_bulk_items();
    let socket = home.runtime.join("obsidian/agent.sock");
    for (timeout, lock) in [("600", true), ("1", false)] {
        home.with_password(&["unlock", "--timeout", timeout], "");
        let mut stuck = raw_agent_request(&home, &["obsidian", "--json", "item", "list"]);
        stuck.read_exact(&mut [0]).unwrap();
        let locking = lock.then(|| raw_agent_request(&home, &["obsidian", "lock"]));
        assert!(gone_within_a_minute(&socket), "timeout {timeout}");
        drop((stuck, locking));
    }
}

#[test]
fn a_silent_client_does_not_delay_other_agent_commands() {
    let home = Home::new();
    home.init();
    add_demo(&home);
    home.with_password(&["unlock", "--timeout", "60"], "");
    let socket = home.runtime.join("obsidian/agent.sock");
    let silent: Vec<_> = (0..3)
        .map(|_| std::os::unix::net::UnixStream::connect(&socket).unwrap())
        .collect();
    let started = std::time::Instant::now();
    assert!(home.ok(&["search", TAG], "").contains(TITLE));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    drop(silent);
}

fn raw_agent_request(home: &Home, argv: &[&str]) -> std::os::unix::net::UnixStream {
    let mut stream =
        std::os::unix::net::UnixStream::connect(home.runtime.join("obsidian/agent.sock")).unwrap();
    let request = serde_json::json!({"argv": argv, "secrets": [], "cwd": null});
    writeln!(stream, "{request}").unwrap();
    stream
}

fn raw_agent_reply(home: &Home, argv: &[&str]) -> serde_json::Value {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(raw_agent_request(home, argv))
        .read_line(&mut line)
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn the_agent_sends_only_the_requested_output_format() {
    let home = Home::new();
    home.init();
    add_demo(&home);
    home.with_password(&["unlock", "--timeout", "60"], "");
    let text = raw_agent_reply(&home, &["obsidian", "item", "list"]);
    assert!(text["text"].as_str().unwrap().contains(TITLE));
    assert!(text["json"].is_null());
    let json = raw_agent_reply(&home, &["obsidian", "--json", "item", "list"]);
    assert_eq!(json["text"], "");
    assert_eq!(json["json"].as_array().unwrap().len(), 1);
}

#[test]
fn a_website_lands_where_the_apps_read_it_and_an_edit_changes_it_in_place() {
    let home = Home::new();
    home.init();
    let run = |args: &[&str]| {
        home.json(
            &[&["--password-stdin"], args].concat(),
            &format!("{PASSWORD}\n"),
        )
    };
    let websites = |title: &str| -> Vec<(String, String)> {
        run(&["item", "get", title])["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|field| field["type"] == "url")
            .map(|field| {
                let text = |key: &str| field[key].as_str().unwrap().to_owned();
                (text("name"), text("value"))
            })
            .collect()
    };
    let pairs = |fields: &[(&str, &str)]| -> Vec<(String, String)> {
        fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    };
    let read = |reference: &str| run(&["read", reference])["value"].clone();
    const ONE: &str = "https://one.example";
    const TWO: &str = "https://two.example";
    const NEW: &str = "https://new.example";

    run(&[
        "item", "add", "--title", "Fresh", "--url", ONE, "--url", TWO,
    ]);
    assert_eq!(
        websites("Fresh"),
        pairs(&[("url", ONE), ("website-2", TWO)])
    );
    run(&["item", "edit", "Fresh", "--url", NEW]);
    assert_eq!(
        websites("Fresh"),
        pairs(&[("url", NEW), ("website-2", TWO)])
    );
    assert_eq!(read("obsidian://Personal/Fresh/url"), NEW);
    assert_eq!(read("obsidian://Personal/Fresh/website"), NEW);
    assert_eq!(read("obsidian://Personal/Fresh/website-2"), TWO);

    let one = format!("website:url={ONE}");
    let two = format!("website-2:url={TWO}");
    run(&[
        "item", "add", "--title", "Earlier", "--field", &one, "--field", &two,
    ]);
    assert_eq!(read("obsidian://Personal/Earlier/url"), ONE);
    run(&["item", "edit", "Earlier", "--url", NEW]);
    assert_eq!(
        websites("Earlier"),
        pairs(&[("website", NEW), ("website-2", TWO)])
    );
    run(&[
        "item", "edit", "Earlier", "--url", NEW, "--url", ONE, "--url", TWO,
    ]);
    assert_eq!(
        websites("Earlier"),
        pairs(&[("website", NEW), ("website-2", ONE), ("website-3", TWO)])
    );
    assert_eq!(read("obsidian://Personal/Earlier/website"), NEW);

    let shop = format!("website:url={ONE}");
    let pay = format!("url:url={TWO}");
    run(&[
        "item", "add", "--title", "Both", "--field", &shop, "--field", &pay,
    ]);
    assert_eq!(read("obsidian://Personal/Both/url"), TWO);
    run(&["item", "edit", "Both", "--url", NEW]);
    assert_eq!(read("obsidian://Personal/Both/url"), NEW);
    assert_eq!(websites("Both"), pairs(&[("website", ONE), ("url", NEW)]));
}

#[test]
fn an_import_previews_skips_duplicates_and_lands_every_item() {
    let home = Home::new();
    home.init();
    add_demo(&home);
    let source = home.root.join("bitwarden-dupes.json");
    std::fs::write(
        &source,
        format!(
            r#"{{"encrypted":false,"folders":[{{"id":"f1","name":"Work"}}],"items":[
{{"type":1,"name":"Same site","login":{{"username":"{}","password":"{}","totp":"{}","uris":[{{"uri":"https://www.canary-site-4d1e.example/login"}}]}}}},
{{"type":1,"name":"Other password","login":{{"username":"{}","password":"another-pass-77","uris":[{{"uri":"https://www.canary-site-4d1e.example/admin"}}]}}}},
{{"type":1,"name":"Fresh","folderId":"f1","login":{{"username":"zoe","uris":[{{"uri":"https://fresh.example"}}]}}}},
{{"type":1,"name":"Fresh copy","login":{{"username":"ZOE","uris":[{{"uri":"https://fresh.example/other"}}]}}}},
{{"type":2,"name":"Plain note","notes":"synthetic"}}]}}"#,
            USERNAME.to_uppercase(),
            ITEM_PASSWORD,
            TOTP_SECRET,
            USERNAME
        ),
    )
    .unwrap();
    let source = source.to_str().unwrap();
    let preview = home.json(
        &["--password-stdin", "import", source, "--dry-run"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(preview["read"], 5);
    assert_eq!(preview["to_import"], 3);
    assert_eq!(preview["imported"], 0);
    assert_eq!(
        preview["by_type"],
        serde_json::json!({"login": 2, "note": 1})
    );
    assert_eq!(preview["duplicates"][0]["title"], "Same site");
    assert_eq!(preview["duplicates"][0]["matches"], "existing item");
    assert_eq!(
        preview["duplicates"][1]["matches"],
        "earlier item in the file"
    );
    assert_eq!(
        preview["vaults"][0]["new_folders"],
        serde_json::json!(["Work"])
    );
    assert_eq!(titles(&home), [TITLE]);

    let text = home.with_password(&["import", source], "");
    assert!(text.contains("Imported 3 items."), "{text}");
    assert!(text.contains("1 new folder: Work"), "{text}");
    assert!(
        text.contains("2 duplicates skipped; pass --allow-duplicates to import them"),
        "{text}"
    );
    assert!(text.contains("delete it"), "{text}");
    assert_eq!(
        titles(&home),
        ["Fresh", "Other password", "Plain note", TITLE]
    );
    let again = home.json(
        &["--password-stdin", "import", source],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(again["imported"], 0);
    let forced = home.json(
        &["--password-stdin", "import", source, "--allow-duplicates"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(forced["imported"], 5);

    let proton = fixture("proton-pass-items.json");
    let wrong = home.run(
        &[
            "--password-stdin",
            "import",
            &proton,
            "--format",
            "bitwarden",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("Proton Pass JSON"));
    let mapped = home.json(
        &["--password-stdin", "import", &proton],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(mapped["imported"], 7);
    assert_eq!(mapped["vaults"][1]["name"], "Work");
    assert_eq!(mapped["vaults"][1]["new"], true);
    assert_eq!(mapped["skipped"][0]["title"], "Hologram");
    assert_eq!(vaults_with(&home, PASSWORD), ["Personal", "Work"]);

    let refused = home.run(
        &[
            "--password-stdin",
            "import",
            &fixture("bitwarden-account-encrypted.json"),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("encrypted with the account key"));
}

#[test]
fn an_import_keeps_every_website_and_never_changes_a_stored_login() {
    const SHOP: &str = "https://shop.example/login";
    const PAY: &str = "https://pay.example";
    const SSO: &str = "https://login.sso.example";
    let home = Home::new();
    home.init();
    let login = |title: &str, sites: [&str; 2], field: [&str; 2]| {
        serde_json::json!({
            "type": 1,
            "name": title,
            "folderId": "work",
            "fields": [{"type": 0, "name": field[0], "value": field[1]}],
            "login": {
                "username": "zoe",
                "password": "same-pass-77",
                "uris": sites.map(|site| serde_json::json!({"uri": site})),
            },
        })
    };
    let file = home.root.join("logins.json");
    let import = |items: &[serde_json::Value]| {
        let export = serde_json::json!({
            "encrypted": false,
            "folders": [{"id": "work", "name": "Work"}],
            "items": items,
        });
        std::fs::write(&file, export.to_string()).unwrap();
        home.json(
            &["--password-stdin", "import", file.to_str().unwrap()],
            &format!("{PASSWORD}\n"),
        )
    };
    let get = |title: &str| {
        home.json(
            &["--password-stdin", "item", "get", title],
            &format!("{PASSWORD}\n"),
        )
    };
    home.json(
        &[
            "--password-stdin",
            "item",
            "add",
            "--title",
            "Shop",
            "--username",
            "zoe",
            "--password",
            "--field",
            &format!("url:url={SHOP}"),
        ],
        &format!("{PASSWORD}\nsame-pass-77\n"),
    );
    let stored = get("Shop");

    let items = [
        login("Shop EU", [PAY, SHOP], ["member number", "12345"]),
        login("Shop US", [SHOP, PAY], ["member number", "67890"]),
        login("Office", ["https://office.example", SSO], ["tenant", "A-1"]),
        login("Azure", ["https://portal.example", SSO], ["tenant", "B-2"]),
    ];
    let report = import(&items);
    assert_eq!(report["imported"], 4);
    assert_eq!(report["duplicates"], serde_json::json!([]));
    assert_eq!(
        titles(&home),
        ["Azure", "Office", "Shop", "Shop EU", "Shop US"]
    );
    for item in &items {
        let kept = get(item["name"].as_str().unwrap());
        let kept = kept["fields"].as_array().unwrap();
        let values: Vec<_> = kept.iter().map(|field| &field["value"]).collect();
        for uri in item["login"]["uris"].as_array().unwrap() {
            assert!(values.contains(&&uri["uri"]), "{values:?}");
        }
        assert!(values.contains(&&item["fields"][0]["value"]), "{values:?}");
    }

    let again = import(&items);
    assert_eq!(again["imported"], 0);
    assert_eq!(again["duplicates"].as_array().unwrap().len(), 4);
    assert_eq!(titles(&home).len(), 5);
    assert_eq!(stored["versions"], 0);
    assert_eq!(get("Shop"), stored);
}

#[test]
fn a_lastpass_or_dashlane_import_names_its_format_and_lands_every_row() {
    let home = Home::new();
    home.init();
    let lastpass = fixture("lastpass.csv");
    let report = home.json(
        &[
            "--password-stdin",
            "import",
            &lastpass,
            "--format",
            "lastpass",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(report["format"], "LastPass CSV");
    assert_eq!(report["imported"], 3);
    assert_eq!(
        report["vaults"][0]["new_folders"],
        serde_json::json!(["Work"])
    );
    let dashlane = home.json(
        &[
            "--password-stdin",
            "import",
            &fixture("dashlane.zip"),
            "--format",
            "dashlane",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(dashlane["format"], "Dashlane ZIP");
    assert_eq!(dashlane["imported"], 7);
    assert_eq!(
        dashlane["by_type"],
        serde_json::json!({"card": 1, "custom": 1, "identity": 2, "login": 2, "note": 1})
    );
    assert_eq!(titles(&home).len(), 10);
    let wrong = home.run(
        &[
            "--password-stdin",
            "import",
            &lastpass,
            "--format",
            "dashlane",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("LastPass CSV"));
}

#[test]
fn a_1password_1pux_import_names_its_format_and_lands_every_vault() {
    let home = Home::new();
    home.init();
    let export = fixture("1password.1pux");
    let report = home.json(
        &[
            "--password-stdin",
            "import",
            &export,
            "--format",
            "1password",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(report["format"], "1Password 1PUX");
    assert_eq!(report["imported"], 7);
    assert_eq!(report["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["by_type"],
        serde_json::json!({
            "card": 1,
            "custom": 1,
            "identity": 1,
            "login": 1,
            "note": 1,
            "password": 1,
            "ssh-key": 1
        })
    );
    let vaults: Vec<&str> = report["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vault| vault["name"].as_str().unwrap())
        .collect();
    assert_eq!(vaults, ["Private", "Shared"]);
    assert_eq!(titles(&home).len(), 7);
    let wrong = home.run(
        &[
            "--password-stdin",
            "import",
            &export,
            "--format",
            "lastpass",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("1Password 1PUX"));
}

#[test]
fn a_keepass_kdbx_import_names_its_format_and_asks_for_the_export_password() {
    let home = Home::new();
    home.init();
    let export = fixture("keepass.kdbx");
    let wrong = home.run(
        &["--password-stdin", "import", &export, "--format", "keepass"],
        &format!("{PASSWORD}\nnot the export password\n"),
    );
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("password does not open"),
        "{}",
        String::from_utf8_lossy(&wrong.stderr)
    );
    let report = home.json(
        &["--password-stdin", "import", &export, "--format", "keepass"],
        &format!("{PASSWORD}\ncorrect horse battery staple\n"),
    );
    assert_eq!(report["format"], "KeePass KDBX 4");
    assert_eq!(report["imported"], 4);
    assert_eq!(report["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["by_type"],
        serde_json::json!({"login": 3, "note": 1})
    );
    assert_eq!(
        report["vaults"][0]["new_folders"],
        serde_json::json!(["Work", "Work/Build"])
    );
    assert_eq!(titles(&home).len(), 4);
}

#[test]
fn a_browser_or_apple_csv_import_names_its_format_and_lands_every_row() {
    let home = Home::new();
    home.init();
    let chromium = fixture("chromium.csv");
    let report = home.json(
        &[
            "--password-stdin",
            "import",
            &chromium,
            "--format",
            "browser",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(report["format"], "Chrome or Edge CSV");
    assert_eq!(report["imported"], 3);
    let firefox = home.json(
        &[
            "--password-stdin",
            "import",
            &fixture("firefox.csv"),
            "--format",
            "browser",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(firefox["format"], "Firefox CSV");
    assert_eq!(firefox["imported"], 2);
    let apple = home.json(
        &[
            "--password-stdin",
            "import",
            &fixture("apple-passwords.csv"),
            "--format",
            "apple",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(apple["format"], "Apple Passwords CSV");
    assert_eq!(apple["imported"], 3);
    let titles = titles(&home);
    assert_eq!(titles.len(), 8);
    for title in [
        "Example",
        "frank",
        "https://intranet.example.com",
        "example.com",
    ] {
        assert!(titles.contains(&title.to_owned()), "{title} missing");
    }
    let wrong = home.run(
        &["--password-stdin", "import", &chromium, "--format", "apple"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("Chrome or Edge CSV"));
}

#[test]
fn an_export_opens_only_with_its_password_and_imports_back_through_the_agent() {
    let home = Home::new();
    home.init();
    add_demo(&home);
    let weak = home.run(
        &["--password-stdin", "export", "--out", "weak.obsidian"],
        &format!("{PASSWORD}\nshort\n"),
    );
    assert!(String::from_utf8_lossy(&weak.stderr).contains("too weak"));
    home.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let exported: serde_json::Value = serde_json::from_slice(
        &home
            .run_in(
                &home.root,
                &["--json", "export", "--out", "vault.obsidian"],
                &format!("{EXPORT_PASSWORD}\n"),
                &[],
            )
            .stdout,
    )
    .unwrap();
    assert_eq!(exported["items"], 1);
    let file = home.root.join("vault.obsidian");
    assert_eq!(mode(&file), 0o600);
    let bytes = std::fs::read(&file).unwrap();
    for canary in [TITLE, USERNAME, ITEM_PASSWORD, TOTP_SECRET, TAG] {
        assert!(
            !bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()),
            "{canary} is readable in the export"
        );
    }
    let again = home.run_in(
        &home.root,
        &["export", "--out", "vault.obsidian"],
        &format!("{EXPORT_PASSWORD}\n"),
        &[],
    );
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));

    let other = Home::new();
    other.init();
    let wrong = other.run(
        &["--password-stdin", "import", file.to_str().unwrap()],
        &format!("{PASSWORD}\nnot the export password\n"),
    );
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("password does not open"));
    assert!(titles(&other).is_empty());
    other.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let relative = other.run_in(
        file.parent().unwrap(),
        &["--json", "import", "vault.obsidian"],
        &format!("{EXPORT_PASSWORD}\n"),
        &[],
    );
    assert!(
        relative.status.success(),
        "{}",
        String::from_utf8_lossy(&relative.stderr)
    );
    let shown = other.json(&["item", "get", TITLE, "--reveal"], "");
    let fields = shown["fields"].as_array().unwrap();
    let value = |name: &str| {
        fields
            .iter()
            .find(|field| field["name"] == name)
            .map(|field| field["value"].clone())
            .unwrap()
    };
    assert_eq!(value("password"), ITEM_PASSWORD);
    assert_eq!(value("username"), USERNAME);
    assert_eq!(shown["tags"], serde_json::json!([TAG]));
    assert!(other.ok(&["totp", TITLE], "").contains("valid for"));
}

const NOT_IN_A_BACKUP: &str = "Not in it: shared vaults and files attached to items.";
const WORK_TITLE: &str = "canary-work-7c1d";
const TRASHED_TITLE: &str = "canary-trashed-52e0";

fn backed_up(home: &Home) -> (PathBuf, String) {
    let kit = home.init();
    add_demo(home);
    home.with_password(&["vault", "create", "Work"], "");
    home.with_password(
        &["item", "add", "--vault", "Work", "--title", WORK_TITLE],
        "",
    );
    home.with_password(&["item", "add", "--title", TRASHED_TITLE], "");
    home.with_password(&["item", "rm", TRASHED_TITLE], "");
    (
        write_backup(home),
        kit["recovery_key"].as_str().unwrap().to_owned(),
    )
}

fn write_backup(home: &Home) -> PathBuf {
    let made = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "backup",
            "create",
            "--out",
            "old.backup",
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    assert!(String::from_utf8_lossy(&made.stdout).contains(NOT_IN_A_BACKUP));
    home.root.join("old.backup")
}

fn trashed(home: &Home) -> Vec<String> {
    home.json(
        &["--password-stdin", "item", "list", "--trash"],
        &format!("{PASSWORD}\n"),
    )
    .as_array()
    .unwrap()
    .iter()
    .map(|item| item["title"].as_str().unwrap().to_owned())
    .collect()
}

#[test]
fn a_backup_restores_into_a_new_account_with_only_the_recovery_key() {
    let old = Home::new();
    let (file, recovery_key) = backed_up(&old);
    assert_eq!(mode(&file), 0o600);
    let bytes = std::fs::read(&file).unwrap();
    for canary in [TITLE, USERNAME, ITEM_PASSWORD, TOTP_SECRET, TAG, WORK_TITLE] {
        assert!(
            !bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()),
            "{canary} is readable in the backup"
        );
    }
    let again = old.run_in(
        &old.root,
        &[
            "--password-stdin",
            "backup",
            "create",
            "--out",
            "old.backup",
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));

    let new = Home::new();
    let own = new.init();
    let path = file.to_str().unwrap();
    let refused = |path: &str, key: &str| {
        let output = new.run(
            &["--password-stdin", "backup", "restore", path],
            &format!("{PASSWORD}\n{key}\n"),
        );
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(refused(path, "not a key").contains("not a Recovery Key"));
    let unopened = "this Recovery Key does not open the backup, or the file was changed";
    assert!(refused(path, own["recovery_key"].as_str().unwrap()).contains(unopened));
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    let truncated = &bytes[..bytes.len() / 2];
    for (name, changed) in [
        ("flipped.backup", &flipped[..]),
        ("truncated.backup", truncated),
    ] {
        let changed_path = new.root.join(name);
        std::fs::write(&changed_path, changed).unwrap();
        assert_eq!(
            refused(changed_path.to_str().unwrap(), &recovery_key).trim(),
            format!("obsidian: {unopened}"),
            "{name}"
        );
        assert!(titles(&new).is_empty(), "{name}");
    }
    let oversized = new.root.join("oversized.backup");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(obsidian_vault::chunked::MAX_CHUNKED_LEN as u64 + 1)
        .unwrap();
    assert_eq!(
        refused(oversized.to_str().unwrap(), &recovery_key).trim(),
        "obsidian: this backup exceeds the supported file size"
    );
    assert!(titles(&new).is_empty());

    let restored = new.json(
        &["--password-stdin", "backup", "restore", path],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert_eq!(restored["added"], 3, "{restored}");
    assert_eq!(restored["added_in_trash"], 1);
    assert_eq!(restored["vaults_created"], 1);
    assert_eq!(titles(&new), [TITLE, WORK_TITLE]);
    assert_eq!(trashed(&new), [TRASHED_TITLE]);
    let shown = new.json(
        &["--password-stdin", "item", "get", TITLE, "--reveal"],
        &format!("{PASSWORD}\n"),
    );
    assert!(shown.to_string().contains(ITEM_PASSWORD));

    new.ok(
        &["--password-stdin", "unlock", "--timeout", "60"],
        &format!("{PASSWORD}\n"),
    );
    let merged = new.ok(
        &["--password-stdin", "backup", "restore", path],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert!(
        merged.contains("Added 0 items and 0 new vaults"),
        "{merged}"
    );
    assert!(merged.contains("3 items already here"), "{merged}");
    assert!(!merged.contains("in the trash"), "{merged}");
    assert!(merged.contains(NOT_IN_A_BACKUP));
    assert!(merged.contains("those files are not in the backup"));
    assert!(merged.contains("emergency access of the old account do not come back"));
    assert_eq!(titles(&new), [TITLE, WORK_TITLE]);
}

#[test]
fn a_backup_with_several_vaults_opens_in_a_new_account_without_a_server() {
    let old = Home::new();
    let kit = old.init();
    let vaults = ["Family", "Travel", "Work"];
    for vault in vaults {
        old.with_password(&["vault", "create", vault], "");
        old.with_password(
            &[
                "item",
                "add",
                "--vault",
                vault,
                "--title",
                &format!("canary-{vault}"),
            ],
            "",
        );
    }
    old.with_password(
        &["item", "add", "--vault", "Travel", "--title", TRASHED_TITLE],
        "",
    );
    old.with_password(&["item", "rm", TRASHED_TITLE], "");
    let file = write_backup(&old);
    let recovery_key = kit["recovery_key"].as_str().unwrap();

    let new = Home::new();
    new.init();
    let restored = new.json(
        &[
            "--password-stdin",
            "backup",
            "restore",
            file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert_eq!(restored["vaults_created"], 3, "{restored}");
    assert_eq!(restored["added"], 4, "{restored}");
    assert_eq!(restored["added_in_trash"], 1, "{restored}");
    assert_eq!(
        vaults_with(&new, PASSWORD),
        ["Family", "Personal", "Travel", "Work"]
    );
    for vault in vaults {
        let listed = new.json(
            &["--password-stdin", "item", "list", "--vault", vault],
            &format!("{PASSWORD}\n"),
        );
        let titles: Vec<_> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["title"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(titles, [format!("canary-{vault}")], "{vault}");
    }
    let trash = new.json(
        &["--password-stdin", "item", "list", "--trash"],
        &format!("{PASSWORD}\n"),
    );
    let rows = trash.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{trash}");
    assert_eq!(rows[0]["title"], TRASHED_TITLE);
    assert_eq!(rows[0]["vault"], "Travel");
}

const UPDATE_THE_SERVER: &str = "the server runs an older version of Obsidian; update the server";

#[test]
fn a_restore_is_refused_on_a_vault_linked_to_a_server() {
    let server = Server::start(None);
    let old = Home::new();
    let (file, recovery_key) = backed_up(&old);
    let linked = Home::new();
    linked.init();
    linked.with_password(&["server", "signup", &server.url], "");
    let refused = linked.run(
        &[
            "--password-stdin",
            "backup",
            "restore",
            file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert!(!refused.status.success());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains(
            "not available yet while this vault syncs with a server; nothing was changed"
        ),
        "{error}"
    );
    assert!(titles(&linked).is_empty());
    assert_eq!(vaults_with(&linked, PASSWORD), ["Personal"]);
}

#[test]
fn a_restored_vault_connects_only_after_every_device_is_confirmed_updated() {
    let server = Server::start(None);
    let old = Home::new();
    let (file, recovery_key) = backed_up(&old);
    let new = Home::new();
    let kit = new.init();
    new.with_password(
        &["backup", "restore", file.to_str().unwrap()],
        &format!("{recovery_key}\n"),
    );
    let refused = new.run(
        &["--password-stdin", "server", "signup", &server.url],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("--all-devices-updated"), "{error}");
    let status = new.run(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!status.status.success());

    new.with_password(
        &["server", "signup", &server.url, "--all-devices-updated"],
        "",
    );
    let rotated = rotate_keys(&new, kit["recovery_key"].as_str().unwrap());
    assert_eq!(rotated["synced"], true, "{rotated}");
    let other = signed_in(
        &server,
        kit["account"].as_str().unwrap(),
        PASSWORD,
        kit["secret_key"].as_str().unwrap(),
    );
    assert_eq!(vaults_with(&other, PASSWORD).len(), 2);
    assert_eq!(titles(&other), [TITLE, WORK_TITLE]);
    assert_eq!(trashed(&other), [TRASHED_TITLE]);
}

#[test]
fn a_server_older_than_this_client_is_named_as_the_thing_to_update() {
    let proxy = CommitDrop::start("/v1/account/deletion");
    let server = Server::behind(&proxy.url, None);
    proxy.front(&server);
    let home = Home::new();
    let kit = home.init();
    add_demo(&home);

    proxy.hide_route();
    let refused = home.run(
        &["--password-stdin", "server", "signup", &server.url],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains(UPDATE_THE_SERVER), "{error}");
    let status = home.run(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!status.status.success());

    proxy.pass();
    home.with_password(&["server", "signup", &server.url], "");
    home.with_password(&["item", "add", "--title", WORK_TITLE], "");
    proxy.hide_route();
    let synced = home.with_password(&["sync"], "");
    assert!(synced.contains(UPDATE_THE_SERVER), "{synced}");
    let json = home.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(json["server_outdated"], true, "{json}");

    proxy.pass();
    let other = signed_in(
        &server,
        kit["account"].as_str().unwrap(),
        PASSWORD,
        kit["secret_key"].as_str().unwrap(),
    );
    assert_eq!(titles(&other), [TITLE, WORK_TITLE]);
    assert!(
        !home
            .with_password(&["sync"], "")
            .contains(UPDATE_THE_SERVER)
    );
}

const KEYS_AT_ONCE: &str = "/v1/key-changes";

struct CommitDrop {
    url: String,
    backend: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    drop_at: Arc<AtomicUsize>,
    seen: Arc<AtomicUsize>,
    lost: Arc<AtomicBool>,
    held: Held,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

type Held = Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>;

impl CommitDrop {
    fn start(path_suffix: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let backend = Arc::new(std::sync::Mutex::new(None));
        let drop_at = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(AtomicUsize::new(0));
        let lost = Arc::new(AtomicBool::new(false));
        let held = Held::default();
        let stop = Arc::new(AtomicBool::new(false));
        let shared_lost = Arc::clone(&lost);
        let shared_held = Arc::clone(&held);
        let shared_backend = Arc::clone(&backend);
        let shared_drop = Arc::clone(&drop_at);
        let shared_seen = Arc::clone(&seen);
        let shared_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !shared_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let backend = *shared_backend.lock().unwrap();
                        let Some(backend) = backend else {
                            continue;
                        };
                        let (drop_at, seen, lost, held) = (
                            Arc::clone(&shared_drop),
                            Arc::clone(&shared_seen),
                            Arc::clone(&shared_lost),
                            Arc::clone(&shared_held),
                        );
                        std::thread::spawn(move || {
                            forward_proxy_request(
                                stream,
                                backend,
                                path_suffix,
                                &drop_at,
                                &seen,
                                &lost,
                                &held,
                            );
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{local}"),
            backend,
            drop_at,
            seen,
            lost,
            held,
            stop,
            handle: Some(handle),
        }
    }

    fn front(&self, server: &Server) {
        *self.backend.lock().unwrap() = Some(server.listen.parse().unwrap());
    }

    fn drop_nth_commit(&self, n: usize) {
        self.seen.store(0, Ordering::SeqCst);
        self.drop_at.store(n, Ordering::SeqCst);
    }

    fn lose_first_commit(&self) {
        self.lost.store(true, Ordering::SeqCst);
        self.drop_nth_commit(1);
    }

    fn hold_first_commit(&self) -> std::sync::mpsc::Sender<()> {
        let (release, held) = std::sync::mpsc::channel();
        *self.held.lock().unwrap() = Some(held);
        self.drop_nth_commit(1);
        release
    }

    fn hide_route(&self) {
        self.drop_at.store(1, Ordering::SeqCst);
    }

    fn pass(&self) {
        self.drop_at.store(0, Ordering::SeqCst);
    }
}

impl Drop for CommitDrop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn forward_proxy_request(
    mut client: TcpStream,
    backend: std::net::SocketAddr,
    path_suffix: &str,
    drop_at: &AtomicUsize,
    seen: &AtomicUsize,
    lost: &AtomicBool,
    held: &Held,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let Some((request_line, headers, body)) = read_proxy_request(&mut client) else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let swallow = method == "POST" && path.ends_with(path_suffix) && !body.is_empty() && {
        let nth = drop_at.load(Ordering::SeqCst);
        nth != 0 && seen.fetch_add(1, Ordering::SeqCst) + 1 == nth
    };
    if swallow && lost.swap(false, Ordering::SeqCst) {
        return;
    }
    let hidden =
        method == "GET" && path.ends_with(path_suffix) && drop_at.load(Ordering::SeqCst) != 0;
    let request_line = if hidden {
        request_line.replace(path_suffix, "/v1/unknown")
    } else {
        request_line.clone()
    };
    let mut upstream = TcpStream::connect(backend).unwrap();
    upstream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    upstream
        .set_write_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    upstream
        .write_all(format!("{request_line}\r\n").as_bytes())
        .unwrap();
    for line in &headers {
        if !line.to_ascii_lowercase().starts_with("connection:") {
            upstream
                .write_all(format!("{line}\r\n").as_bytes())
                .unwrap();
        }
    }
    upstream.write_all(b"connection: close\r\n\r\n").unwrap();
    upstream.write_all(&body).unwrap();
    let mut raw_response = Vec::new();
    upstream.read_to_end(&mut raw_response).unwrap();
    if swallow {
        let Some(held) = held.lock().unwrap().take() else {
            return;
        };
        let _ = held.recv();
    }
    let _ = client.write_all(&raw_response);
}

fn read_proxy_request(stream: &mut TcpStream) -> Option<(String, Vec<String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    };
    let head = std::str::from_utf8(&buf[..split]).ok()?.to_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let headers: Vec<String> = lines.map(str::to_owned).collect();
    let content_length = headers
        .iter()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buf[split + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Some((request_line, headers, body))
}

#[test]
fn an_export_item_type_cannot_put_control_characters_on_the_terminal() {
    let login = obsidian_model::Item::new(obsidian_model::ItemKind::Login, "Site")
        .unwrap()
        .to_cbor()
        .unwrap();
    let at = login
        .windows(6)
        .position(|window| window == b"\x65login")
        .unwrap();
    let mut bytes = login.to_vec();
    bytes[at + 1..at + 6].copy_from_slice(b"\x1b[2Jx");
    let hostile = obsidian_model::Item::from_cbor(&bytes).unwrap();
    let file = obsidian_import::export(
        &[obsidian_import::ExportVault {
            name: "Work",
            items: vec![obsidian_import::ExportItem {
                item: &hostile,
                folder: None,
                tags: &[],
            }],
        }],
        EXPORT_PASSWORD,
        1_767_225_600,
    )
    .unwrap();
    let home = Home::new();
    home.init();
    let source = home.root.join("hostile.obsidian");
    std::fs::write(&source, file).unwrap();
    let report = home.with_password(
        &["import", source.to_str().unwrap(), "--dry-run"],
        &format!("{EXPORT_PASSWORD}\n"),
    );
    assert!(
        !report.chars().any(|symbol| symbol == '\u{1b}'),
        "{report:?}"
    );
    assert!(
        report.contains("item type [2Jx is not supported"),
        "{report}"
    );
}

fn linked_import(server: &Server) {
    let (a, b, _, _) = linked_pair(server);
    let imported = a.json(
        &[
            "--password-stdin",
            "import",
            &fixture("proton-pass-items.json"),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(imported["imported"], 7);
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(vaults_with(&b, PASSWORD), ["Personal", "Work"]);
    let titles = titles_with(&b, PASSWORD);
    assert!(titles.contains(&"Build server".to_owned()), "{titles:?}");
    assert_eq!(titles.len(), 8);
}

#[test]
fn a_linked_import_reaches_every_device_on_sqlite() {
    linked_import(&Server::start(None));
}

fn overflowing_import(home: &Home) -> String {
    let mut csv = String::from("title,username,password,vault\nRolled back,rb,rb-pass,Fresh\n");
    for index in 1..obsidian_import::MAX_ITEMS {
        csv.push_str(&format!(
            "Overflow {index},user-{index},pass-{index},Personal\n"
        ));
    }
    let source = home.root.join("overflow.csv");
    std::fs::write(&source, csv).unwrap();
    source.to_str().unwrap().to_owned()
}

fn failed_import(home: &Home, source: &str, env: &[(&str, &str)]) -> String {
    let output = home.run_in(
        &home.root,
        &["--password-stdin", "import", source],
        &format!("{PASSWORD}\n"),
        env,
    );
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

fn linked_import_rollback(server: &Server) {
    let (a, b, _, _) = linked_pair(server);
    a.with_password(&["item", "add", "--title", "Second"], "");
    a.with_password(&["sync"], "");
    let source = overflowing_import(&a);
    let message = failed_import(&a, &source, &[]);
    assert!(message.contains("nothing was imported"), "{message}");
    assert!(!message.contains("could not be removed"), "{message}");
    for home in [&a, &b] {
        home.with_password(&["sync"], "");
        assert_eq!(vaults_with(home, PASSWORD), ["Personal"]);
        assert_eq!(titles_with(home, PASSWORD), ["Second", TITLE]);
    }
    if cfg!(debug_assertions) {
        let message = failed_import(&a, &source, &[("OBSIDIAN_TEST_FAIL_VAULT_DELETE", "1")]);
        let vaults = a.json(
            &["--password-stdin", "vault", "list"],
            &format!("{PASSWORD}\n"),
        );
        let fresh = vaults
            .as_array()
            .unwrap()
            .iter()
            .find(|vault| vault["name"] == "Fresh")
            .unwrap();
        assert_eq!(fresh["items"], 0);
        let id = fresh["id"].as_str().unwrap();
        assert!(
            message.contains(&format!(
                "1 new empty vault could not be removed: {id}; delete it with `obsidian vault delete`"
            )),
            "{message}"
        );
        for home in [&a, &b] {
            home.with_password(&["sync"], "");
            assert_eq!(vaults_with(home, PASSWORD), ["Fresh", "Personal"]);
            assert_eq!(titles_with(home, PASSWORD), ["Second", TITLE]);
        }
    }
}

#[test]
fn a_failed_linked_import_removes_its_new_vaults_on_sqlite() {
    linked_import_rollback(&Server::start(None));
}

struct Pairing {
    home: Home,
    child: std::process::Child,
    request: String,
    lines: Box<dyn Iterator<Item = String> + Send>,
}

fn start_pairing(server: &Server) -> Pairing {
    use std::io::BufRead;
    let home = Home::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_obsidian"))
        .args(["--json", "--password-stdin", "device", "add", &server.url])
        .env_clear()
        .env("HOME", &home.root)
        .env("XDG_RUNTIME_DIR", &home.runtime)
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
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map(Result::unwrap);
    let request = lines
        .find_map(|line| {
            line.trim()
                .strip_prefix("obsidian device approve ")
                .map(str::to_owned)
        })
        .unwrap();
    Pairing {
        home,
        child,
        request,
        lines: Box::new(lines),
    }
}

impl Pairing {
    fn code(&mut self) -> String {
        self.lines
            .find_map(|line| {
                line.trim()
                    .strip_prefix("Verification code: ")
                    .map(str::to_owned)
            })
            .unwrap()
    }

    fn drain(&mut self) {
        let lines = std::mem::replace(&mut self.lines, Box::new(std::iter::empty()));
        std::thread::spawn(move || lines.for_each(drop));
    }
}

fn approve(a: &Home, pairing: &mut Pairing, env: &[(&str, &str)], code: Option<&str>) -> Output {
    let request = pairing.request.clone();
    let mut args = vec!["--json", "--password-stdin", "device", "approve", &request];
    if let Some(code) = code {
        args.push("--code");
        args.push(code);
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_obsidian"))
        .args(&args)
        .current_dir(&a.root)
        .env_clear()
        .env("HOME", &a.root)
        .env("XDG_RUNTIME_DIR", &a.runtime)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", a.runtime.join("no-bus").display()),
        )
        .envs(a.env.borrow().iter().cloned())
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    if code.is_none() {
        let typed = pairing.code();
        stdin.write_all(format!("{typed}\n").as_bytes()).unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn devices(home: &Home) -> Vec<serde_json::Value> {
    home.json(
        &["--password-stdin", "device", "list"],
        &format!("{PASSWORD}\n"),
    )
    .as_array()
    .unwrap()
    .clone()
}

#[test]
fn the_device_list_shows_names_and_dates_or_reports_them_missing() {
    let home = Home::new();
    home.init();
    let input = format!("{PASSWORD}\n");
    let text = || shown(&home.run(&["--password-stdin", "device", "list"], &input));
    assert!(text().contains("(this device)  name unknown, added on unknown\n"));
    let listed = &devices(&home)[0];
    assert!(listed["name"].is_null() && listed["added_on"].is_null());
    assert!(listed["synced"].is_null());

    let (_, mut store) = unlocked(&home);
    let label = obsidian_vault::DeviceLabel {
        name: Some("Phone\"  (this device)".to_owned()),
        added_on: Some("2026-12-27".to_owned()),
    };
    store.set_device_label(store.device_id(), &label).unwrap();
    drop(store);
    assert!(
        text().contains("(this device)  name \"Phone\\\"  (this device)\", added on 2026-12-27\n")
    );
    let listed = &devices(&home)[0];
    assert_eq!(listed["name"], "Phone\"  (this device)");
    assert_eq!(listed["added_on"], "2026-12-27");
}

fn syncs(home: &Home) -> Vec<(serde_json::Value, String)> {
    let input = format!("{PASSWORD}\n");
    let text = shown(&home.run(&["--password-stdin", "device", "list"], &input));
    devices(home)
        .into_iter()
        .map(|device| {
            let id = device["device"].as_str().unwrap();
            let line = text.lines().find(|line| line.starts_with(id)).unwrap();
            let (_, sync) = line.split_once("added on ").unwrap();
            let sync = sync.split_once(", ").map_or("", |(_, sync)| sync);
            let sync = sync.to_owned();
            (device, sync)
        })
        .collect()
}

fn unfinished_pairing(server: &Server, a: &Home) -> String {
    let before = devices(a);
    let mut pairing = start_pairing(server);
    let stopped = approve(
        a,
        &mut pairing,
        &[("OBSIDIAN_TEST_STOP_AFTER_APPEND", "1")],
        None,
    );
    assert!(!stopped.status.success());
    pairing.child.kill().unwrap();
    assert!(!pairing.child.wait().unwrap().success());
    let added = devices(a)
        .into_iter()
        .map(|device| device["device"].clone())
        .find(|id| before.iter().all(|device| device["device"] != *id));
    added.unwrap().as_str().unwrap().to_owned()
}

fn device_list_tells_syncs_apart(server: &Server) {
    const RECORDED: &str = "sync recorded by server";
    const NONE: &str = "no sync recorded by server";
    let (a, by_password, _, _) = linked_pair(server);
    let mut pairing = start_pairing(server);
    let approved = approve(&a, &mut pairing, &[], None);
    assert!(approved.status.success(), "{}", shown(&approved));
    pairing.drain();
    assert!(pairing.child.wait().unwrap().success());
    let finished = pairing.home;
    let paired = device_id(&finished);
    let unfinished = unfinished_pairing(server, &a);
    let told = |id: &str| {
        let mut all = syncs(&a).into_iter();
        let (device, sync) = all.find(|(device, _)| device["device"] == id).unwrap();
        (device["joined"].clone(), device["synced"].clone(), sync)
    };
    let told_as = |joined: &str, synced: Option<bool>, text: &str| {
        (joined.into(), synced.into(), text.to_owned())
    };
    assert_eq!(told(&paired), told_as("pairing", Some(false), NONE));
    finished.with_password(&["sync"], "");
    assert_eq!(told(&paired), told_as("pairing", Some(true), RECORDED));
    assert_eq!(told(&unfinished), told_as("pairing", Some(false), NONE));
    a.with_password(&["sync"], "");
    let own = told(&device_id(&a));
    assert_eq!(own, (serde_json::Value::Null, true.into(), String::new()));
    by_password.with_password(&["sync"], "");
    let by_password = device_id(&by_password);
    assert_eq!(
        told(&by_password),
        told_as("password-credential", Some(true), RECORDED)
    );
    let known = [paired, unfinished, by_password, device_id(&a)];
    let rest: Vec<_> = syncs(&a)
        .into_iter()
        .filter(|(device, _)| known.iter().all(|id| device["device"] != id.as_str()))
        .map(|(device, sync)| (device["joined"].clone(), device["synced"].clone(), sync))
        .collect();
    assert_eq!(rest, [told_as("password-credential", None, "sync unknown")]);
}

#[test]
fn the_device_list_tells_an_unfinished_pairing_from_a_finished_one_on_sqlite() {
    if cfg!(debug_assertions) {
        device_list_tells_syncs_apart(&Server::start(None));
    }
}

#[test]
fn the_device_list_tells_an_unfinished_pairing_from_a_finished_one_on_postgres() {
    if cfg!(debug_assertions) {
        on_postgres(device_list_tells_syncs_apart);
    }
}

fn device_list_without_an_answer(database_url: Option<String>) {
    let older = [("OBSIDIAN_DEBUG_OLDER_ROUTES", "1".to_owned())];
    let server = Server::launch(database_url, false, &older);
    let (a, _, _, _) = linked_pair(&server);
    let unknown = || {
        let listed = syncs(&a);
        assert_eq!(listed.len(), 2);
        for (device, sync) in listed {
            assert!(device["synced"].is_null(), "{device}");
            let own = device["this_device"] == true;
            assert_eq!(sync, if own { "" } else { "sync unknown" });
        }
    };
    unknown();
    drop(server);
    unknown();
}

#[test]
fn the_device_list_works_with_an_older_server_or_without_one_on_sqlite() {
    if cfg!(debug_assertions) {
        device_list_without_an_answer(None);
    }
}

#[test]
fn the_device_list_works_with_an_older_server_or_without_one_on_postgres() {
    if cfg!(debug_assertions)
        && let Some(url) = postgres_url()
    {
        device_list_without_an_answer(Some(url));
    }
}

#[test]
fn a_silent_server_holds_the_device_list_for_three_seconds_and_no_thread_after_it() {
    let server = Server::start(None);
    let (a, _, _, _) = linked_pair(&server);
    let listen = server.listen.clone();
    drop(server);
    let _silent = TcpListener::bind(listen).unwrap();
    a.with_password(&["unlock"], "");
    let socket = std::os::unix::net::UnixStream::connect(a.runtime.join("obsidian/agent.sock"));
    let agent = rustix::net::sockopt::socket_peercred(socket.unwrap()).unwrap();
    let agent = agent.pid.as_raw_nonzero();
    let threads = || {
        std::thread::sleep(std::time::Duration::from_secs(1));
        std::fs::read_dir(format!("/proc/{agent}/task"))
            .unwrap()
            .count()
    };
    let before = threads();
    for _ in 0..2 {
        let started = std::time::Instant::now();
        let listed = shown(&a.run(&["device", "list"], ""));
        let taken = started.elapsed().as_secs_f32();
        assert!(listed.contains(", sync unknown\n"), "{listed}");
        assert!((2.9..8.0).contains(&taken), "{taken}");
    }
    assert_eq!(threads(), before);
}

fn devices_are_named(server: &Server) {
    let system = Command::new("uname").arg("-n").output().unwrap().stdout;
    let system = String::from_utf8(system).unwrap();
    let own = |home: &Home| {
        let mut listed = devices(home);
        listed.retain(|device| device["this_device"] == true);
        listed.remove(0)
    };
    let name_of = |home: &Home, device: &str| {
        let mut listed = devices(home).into_iter();
        let found = listed.find(|listed| listed["device"] == device);
        found.unwrap()["name"].clone()
    };
    let a = Home::new();
    let kit = a.init();
    a.with_password(&["server", "signup", &server.url], "");
    let (account, secret_key) = (&kit["account"], &kit["secret_key"]);
    let b = signed_in(
        server,
        account.as_str().unwrap(),
        PASSWORD,
        secret_key.as_str().unwrap(),
    );
    for home in [&a, &b] {
        assert_eq!(own(home)["name"], system.trim());
        assert!(own(home)["added_on"].is_string());
    }
    let added_on = own(&b)["added_on"].clone();
    let id = own(&b)["device"].as_str().unwrap().to_owned();
    let rename = |wanted: &str, name: &str| {
        a.run(
            &["--password-stdin", "device", "rename", wanted, name],
            &format!("{PASSWORD}\n"),
        )
    };
    b.with_password(&["sync"], "");
    a.with_password(&["sync"], "");
    let renamed = rename(&id[..8], " Kestrel\u{202e} phone ");
    assert_eq!(
        String::from_utf8_lossy(&renamed.stdout),
        format!(
            "Named device {id} \"Kestrel phone\". Devices on Obsidian 1.0.0 must be updated to keep syncing.\n"
        )
    );
    for refused in [
        rename(&id, "\u{202e}"),
        rename("Kestrel phone", "Kestrel other"),
    ] {
        assert!(!refused.status.success());
    }
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    for home in [&a, &b] {
        assert_eq!(name_of(home, &id), "Kestrel phone");
    }
    assert_eq!(own(&b)["added_on"], added_on);

    let revoking = a.on_a_terminal(
        &["--json", "--password-stdin", "device", "revoke", &id],
        &format!("{PASSWORD}\n"),
    );
    revoked_off_a_terminal(&a, &revoking);
    let refused = rename(&id, "Kestrel other");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no active device"));
    a.with_password(&["sync"], "");
    assert!(name_of(&a, &id).is_null());
}

#[test]
fn devices_are_named_on_sqlite() {
    devices_are_named(&Server::start(None));
}

#[test]
fn devices_are_named_on_postgres() {
    on_postgres(devices_are_named);
}

fn linked_device_lifecycle(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );

    let mut refused = start_pairing(server);
    let wrong = approve(&a, &mut refused, &[], Some("000 000"));
    assert!(!wrong.status.success());
    let refusal = format!(
        "{}{}",
        String::from_utf8_lossy(&wrong.stdout),
        String::from_utf8_lossy(&wrong.stderr)
    );
    assert!(refusal.contains("do not approve"), "{refusal}");
    refused.drain();
    let _ = refused.child.kill();

    let mut pairing = start_pairing(server);
    let approved: serde_json::Value =
        serde_json::from_slice(&approve(&a, &mut pairing, &[], None).stdout).unwrap();
    let Pairing {
        home: b,
        child,
        mut lines,
        ..
    } = pairing;
    let drained = std::mem::replace(&mut lines, Box::new(std::iter::empty()));
    std::thread::spawn(move || drained.for_each(drop));
    let added = child.wait_with_output().unwrap();
    assert!(added.status.success());
    let joined: serde_json::Value = serde_json::from_slice(&added.stdout).unwrap();
    let paired = joined["device"].as_str().unwrap().to_owned();
    assert_eq!(approved["approved"], paired.as_str());
    assert_eq!(titles(&b), titles(&a));
    assert_eq!(
        std::fs::read_to_string(b.data().join("secret-key")).unwrap(),
        std::fs::read_to_string(a.data().join("secret-key")).unwrap()
    );

    let c = signed_in(server, &account, PASSWORD, &secret_key);
    let listed = devices(&c);
    let entry = listed
        .iter()
        .find(|device| device["device"] == paired.as_str())
        .unwrap();
    assert_eq!(entry["joined"], "pairing");
    assert!(entry["revoked"].is_null());

    let revoking = a.on_a_terminal(
        &[
            "--json",
            "--password-stdin",
            "device",
            "revoke",
            &paired[..8],
        ],
        &format!("{PASSWORD}\n"),
    );
    let waiting = a.run_in(
        &a.root,
        &[
            "--password-stdin",
            "backup",
            "create",
            "--out",
            "pending.backup",
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(!waiting.status.success());
    let refusal = String::from_utf8_lossy(&waiting.stderr).into_owned();
    assert!(
        refusal.contains("save the new recovery kit first"),
        "{refusal}"
    );
    assert!(!a.root.join("pending.backup").exists());
    let (revoked, replacement) = revoked_off_a_terminal(&a, &revoking);
    assert!(!refusal.contains(&replacement));
    assert!(!String::from_utf8_lossy(&waiting.stdout).contains(&replacement));
    write_backup(&a);
    assert_eq!(revoked["revoked"], paired.as_str());
    assert_eq!(revoked["copies_erased"], false);
    assert!(
        revoked["error"]
            .as_str()
            .unwrap()
            .contains("old Recovery Key")
    );
    assert_ne!(replacement, recovery_key);
    let refused = b.run(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("was revoked"));

    a.with_password(&["item", "add", "--title", "canary-after-revoke-5d7e"], "");
    a.with_password(&["sync"], "");
    c.with_password(&["sync"], "");
    assert!(titles(&c).contains(&"canary-after-revoke-5d7e".to_owned()));
    assert!(!titles(&b).contains(&"canary-after-revoke-5d7e".to_owned()));
    let entry = devices(&c)
        .into_iter()
        .find(|device| device["device"] == paired.as_str())
        .unwrap();
    assert!(entry["revoked"].is_u64());
    let again = a.run(
        &["--password-stdin", "device", "revoke", &paired],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert!(!again.status.success());
}

#[test]
fn a_paired_device_is_revoked_on_the_server_and_every_peer_on_sqlite() {
    linked_device_lifecycle(&Server::start(None));
}

#[test]
fn a_paired_device_is_revoked_on_the_server_and_every_peer_on_postgres() {
    on_postgres(linked_device_lifecycle);
}

fn interrupted_approval(server: &Server) {
    let a = Home::new();
    a.init();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let mut pairing = start_pairing(server);
    let stopped = approve(
        &a,
        &mut pairing,
        &[("OBSIDIAN_TEST_STOP_AFTER_APPEND", "1")],
        None,
    );
    assert!(!stopped.status.success());
    let left = devices(&a)
        .into_iter()
        .find(|device| device["joined"] == "pairing")
        .unwrap();
    assert!(left["revoked"].is_null());
    let approved = a.json(
        &["--password-stdin", "device", "approve", &pairing.request],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(approved["approved"], left["device"]);
    let Pairing {
        home: b,
        child,
        mut lines,
        ..
    } = pairing;
    let drained = std::mem::replace(&mut lines, Box::new(std::iter::empty()));
    std::thread::spawn(move || drained.for_each(drop));
    let added = child.wait_with_output().unwrap();
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let joined: serde_json::Value = serde_json::from_slice(&added.stdout).unwrap();
    assert_eq!(joined["device"], left["device"]);
    assert_eq!(titles(&b), titles(&a));
    b.with_password(&["item", "add", "--title", "canary-after-resume-81d0"], "");
    b.with_password(&["sync"], "");
    a.with_password(&["sync"], "");
    assert!(titles(&a).contains(&"canary-after-resume-81d0".to_owned()));
    assert_eq!(
        devices(&a)
            .iter()
            .filter(|device| device["joined"] == "pairing")
            .count(),
        1
    );
}

fn made_up(pairing: &Pairing, device: &str, expired: bool) -> String {
    let qr = obsidian_sync::PairingQr::from_request(&pairing.request).unwrap();
    let device = data_encoding::HEXLOWER.decode(device.as_bytes()).unwrap();
    let made_up = obsidian_sync::PairingQr::new(
        device.try_into().unwrap(),
        (*qr.read_secret()).into(),
        qr.dek_pub().clone(),
        qr.dsk_pub(),
        qr.server().to_owned(),
        if expired { 1 } else { qr.expiry() },
        qr.commit(),
    );
    made_up.unwrap().to_request().unwrap().to_string()
}

fn revoke_interrupted_approval(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let mut pairing = start_pairing(server);
    let stopped = approve(
        &a,
        &mut pairing,
        &[("OBSIDIAN_TEST_STOP_AFTER_APPEND", "1")],
        None,
    );
    assert!(!stopped.status.success());
    pairing.child.kill().unwrap();
    assert!(!pairing.child.wait().unwrap().success());
    let left = devices(&a)
        .into_iter()
        .find(|device| device["joined"] == "pairing")
        .unwrap();
    assert!(left["revoked"].is_null());
    let id = left["device"].as_str().unwrap();
    a.with_password(&["vault", "create", "Between"], "");
    let refused = |request: &str, why: &str| {
        let again = a.run(
            &["--password-stdin", "device", "approve", request],
            &format!("{PASSWORD}\n"),
        );
        assert!(!again.status.success());
        let again = shown(&again);
        let hint = format!("{why}; check `obsidian device list`");
        let (_, rest) = again.split_once(&hint).expect(&again);
        rest.trim().to_owned()
    };
    let removal = format!(
        ", and if device {id} never finished signing in, remove it with `obsidian device revoke {id}`"
    );
    let (moved_on, expired) = (
        "this pairing can no longer be finished",
        "the pairing request expired",
    );
    let listed = devices(&a);
    let own = listed.iter().find(|device| device["this_device"] == true);
    let own = own.unwrap()["device"].as_str().unwrap();
    assert_eq!(refused(&pairing.request, moved_on), removal);
    assert_eq!(refused(&made_up(&pairing, id, true), expired), removal);
    assert_eq!(refused(&made_up(&pairing, own, false), moved_on), "");
    assert_eq!(refused(&made_up(&pairing, own, true), expired), "");
    let sign_in = listed
        .iter()
        .find(|device| device["joined"] == "password-credential");
    let sign_in = sign_in.unwrap()["device"].as_str().unwrap();
    assert_eq!(refused(&made_up(&pairing, sign_in, false), moved_on), "");
    assert_eq!(refused(&made_up(&pairing, sign_in, true), expired), "");
    assert_eq!(devices(&a), listed);
    revoke(&a, id, kit["recovery_key"].as_str().unwrap());
    a.with_password(&["sync"], "");
    let revoked = devices(&a)
        .into_iter()
        .find(|device| device["device"] == id)
        .unwrap();
    assert!(!revoked["revoked"].is_null() && revoked["synced"] == false);
}

#[test]
fn an_interrupted_approval_can_be_revoked_before_the_receiver_joins_on_sqlite() {
    if cfg!(debug_assertions) {
        revoke_interrupted_approval(&Server::start(None));
    }
}

#[test]
fn an_interrupted_approval_can_be_revoked_before_the_receiver_joins_on_postgres() {
    if cfg!(debug_assertions) {
        on_postgres(revoke_interrupted_approval);
    }
}

#[test]
fn an_interrupted_approval_finishes_when_it_is_run_again_on_sqlite() {
    if cfg!(debug_assertions) {
        interrupted_approval(&Server::start(None));
    }
}

#[test]
fn an_interrupted_approval_finishes_when_it_is_run_again_on_postgres() {
    if cfg!(debug_assertions) {
        on_postgres(interrupted_approval);
    }
}

fn replace_recovery_key(home: &Home) -> String {
    let file = home.root.join("replaced-kit.txt");
    let reply = home.json(
        &[
            "--password-stdin",
            "account",
            "replace-recovery-key",
            "--kit-file",
            file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(reply["secret_key"].is_null() && reply["recovery_key"].is_null());
    read_kit(&file)["recovery_key"].as_str().unwrap().to_owned()
}

#[test]
fn a_waiting_recovery_key_is_confirmed_only_while_it_is_the_current_one() {
    let server = Server::start(None);
    let (a, b, _, _) = linked_pair(&server);
    let file = a.root.join("shown-kit.txt");
    let show = [
        "account",
        "recovery-kit",
        "--kit-file",
        file.to_str().unwrap(),
    ];
    let show = [&["--json", "--password-stdin"][..], &show].concat();
    let confirm = ["--password-stdin", "account", "recovery-kit", "--confirm"];
    let typed = |key: &str| format!("{PASSWORD}\n{key}\n");
    let refused = |home: &Home, args: &[&str], input: &str| {
        let output = home.run(args, input);
        assert!(!output.status.success(), "{}", shown(&output));
        assert!(!shown(&output).contains("Confirmed"), "{}", shown(&output));
        shown(&output)
    };
    let password = format!("{PASSWORD}\n");
    let elsewhere = "another device set the current Recovery Key";

    let ours = replace_recovery_key(&a);
    let current: serde_json::Value = serde_json::from_str(&a.ok(&show, &password)).unwrap();
    assert_eq!(current["checked"], true, "{current}");
    assert_eq!(read_kit(&file)["recovery_key"], ours.as_str());

    let missing = b.root.join("missing-directory/kit.txt");
    kit_file_refusal(&b, "replace-recovery-key", &missing, "recovery-kit");
    let saved = b.ok(&show, &password);
    assert!(saved.contains("checked"), "{saved}");
    let theirs = read_kit(&file)["recovery_key"].as_str().unwrap().to_owned();
    let told = refused(&a, &confirm, &typed(&ours));
    assert!(told.contains("not confirmed: "), "{told}");
    assert!(told.contains(elsewhere), "{told}");
    let told = refused(&a, &show, &password);
    assert!(told.contains(elsewhere) && !file.exists(), "{told}");

    execute(&server, "DELETE FROM rate_windows", &[]);
    let removed = device_id(&b);
    let revoke = ["--password-stdin", "device", "revoke", &removed];
    let told = shown(&a.run(&revoke, &password));
    assert!(told.contains("revoked device"), "{told}");
    assert!(!told.contains("prepared earlier"), "{told}");
    let told = refused(&b, &confirm, &typed(&theirs));
    assert!(told.contains("not confirmed: "), "{told}");
    assert!(told.contains("Check that its clock is right"), "{told}");
    assert!(told.contains("this kit is out of date"), "{told}");
    let kept: serde_json::Value = serde_json::from_str(&b.ok(&show, &password)).unwrap();
    assert_eq!(kept["checked"], false, "{kept}");
    assert_eq!(read_kit(&file)["recovery_key"], theirs.as_str());

    let ours = replace_recovery_key(&a);
    drop(server);
    let unchecked = "Could not check whether another device has replaced this Recovery Key";
    let kept = a.ok(&show[1..], &password);
    assert!(kept.contains(unchecked), "{kept}");
    assert_eq!(read_kit(&file)["recovery_key"], ours.as_str());
    let kept = a.ok(&confirm, &typed(&ours));
    assert!(kept.contains("on this device only"), "{kept}");
    assert!(kept.contains(unchecked), "{kept}");
    let told = refused(&a, &show, &password);
    assert!(told.contains("already confirmed"), "{told}");
    assert!(told.contains(unchecked), "{told}");
}

const PASSWORD_REGISTRATION: &str = "/v1/auth/opaque/register/finish";
const ACCOUNT_REGISTRATION: &str = "/v1/accounts";

fn retry_signup_after_lost_registration(lost: &'static str, database_url: Option<String>) {
    let proxy = CommitDrop::start(lost);
    let server = Server::behind(&proxy.url, database_url);
    proxy.front(&server);
    for replace_key in [false, true] {
        let home = Home::new();
        let kit = home.init();
        let signup = ["--password-stdin", "server", "signup", &server.url];
        let input = format!("{PASSWORD}\n");
        proxy.drop_nth_commit(1);
        assert!(!home.run(&signup, &input).status.success());
        assert_eq!(proxy.seen.load(Ordering::SeqCst), 1);
        proxy.pass();
        if lost == ACCOUNT_REGISTRATION {
            let this = &devices(&home)[0];
            assert!(this["name"].is_string() && this["added_on"].is_string());
        }

        if replace_key {
            replace_recovery_key(&home);
            for _ in 0..2 {
                let refused = home.run(&signup, &input);
                assert!(!refused.status.success());
                let error = String::from_utf8_lossy(&refused.stderr);
                assert!(error.contains("unfinished sign-up"), "{error}");
            }
            let status = home.run(&["--password-stdin", "server", "status"], &input);
            assert!(!status.status.success());
        } else {
            home.with_password(&["server", "signup", &server.url], "");
            signed_in(
                &server,
                kit["account"].as_str().unwrap(),
                PASSWORD,
                kit["secret_key"].as_str().unwrap(),
            );
        }
    }
}

#[test]
fn retry_signup_after_lost_registration_on_sqlite() {
    for lost in [PASSWORD_REGISTRATION, ACCOUNT_REGISTRATION] {
        retry_signup_after_lost_registration(lost, None);
    }
}

#[test]
fn retry_signup_after_lost_registration_on_postgres() {
    for lost in [PASSWORD_REGISTRATION, ACCOUNT_REGISTRATION] {
        if let Some(database_url) = postgres_url() {
            retry_signup_after_lost_registration(lost, Some(database_url));
        }
    }
}

fn refused_rotation(home: &Home, recovery_key: &str) {
    let refused = home.run(
        &["--password-stdin", "account", "rotate-keys"],
        &format!("{PASSWORD}\n{recovery_key}\n"),
    );
    assert!(!refused.status.success());
}

fn kit_file_refusal(home: &Home, command: &str, kit_file: &Path, repeat: &str) {
    let output = home.run(
        &[
            "--password-stdin",
            "account",
            command,
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("run `obsidian account {repeat}`")),
        "{stderr}"
    );
    assert!(!stderr.contains("S1-"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("S1-"));
    assert!(!kit_file.exists());
}

fn assert_no_key_material(output: &Output, keys: &[&str]) {
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for key in keys {
        assert!(!shown.contains(key), "{shown}");
    }
    assert!(!shown.contains("S1-"), "{shown}");
}

#[test]
fn replacing_the_recovery_key_needs_a_terminal_or_a_kit_file() {
    let home = Home::new();
    let first = home.init()["recovery_key"].as_str().unwrap().to_owned();
    let kit_file = home.root.join("replacement-kit.txt");
    for json in [true, false] {
        let mut args = vec!["--password-stdin", "account", "replace-recovery-key"];
        if json {
            args.insert(0, "--json");
        }
        let refused = home.run(&args, &format!("{PASSWORD}\n"));
        let shown = refused_off_a_terminal(&refused);
        assert!(shown.contains("never as JSON"), "{shown}");
        assert_no_key_material(&refused, &[&first]);
        assert!(!kit_file.exists());
    }
    let reply = home.run(
        &[
            "--json",
            "--password-stdin",
            "account",
            "replace-recovery-key",
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(reply.status.success());
    let replaced = read_kit(&kit_file)["recovery_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(replaced, first);
    assert_no_key_material(&reply, &[&first, &replaced]);
    let fields: serde_json::Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert!(fields["secret_key"].is_null() && fields["recovery_key"].is_null());
    refused_rotation(&home, &first);
    assert_eq!(rotate_keys(&home, &replaced)["synced"], false);
}

#[test]
fn a_refused_recovery_key_replacement_leaves_the_old_key_working() {
    let home = Home::new();
    let first = home.init()["recovery_key"].as_str().unwrap().to_owned();
    let refused = home.run(
        &[
            "--json",
            "--password-stdin",
            "account",
            "replace-recovery-key",
        ],
        &format!("{PASSWORD}\n"),
    );
    refused_off_a_terminal(&refused);
    assert_eq!(rotate_keys(&home, &first)["synced"], false);
}

#[test]
fn rotating_the_secret_key_needs_a_terminal_or_a_kit_file() {
    let home = Home::new();
    let first = home.init()["secret_key"].as_str().unwrap().to_owned();
    let secret_key_file = home.data().join("secret-key");
    let before = std::fs::read_to_string(&secret_key_file).unwrap();
    let kit_file = home.root.join("rotated-kit.txt");
    for json in [true, false] {
        let mut args = vec!["--password-stdin", "account", "rotate-secret-key"];
        if json {
            args.insert(0, "--json");
        }
        let refused = home.run(&args, &format!("{PASSWORD}\n"));
        let shown = refused_off_a_terminal(&refused);
        assert!(shown.contains("never as JSON"), "{shown}");
        assert_no_key_material(&refused, &[&first]);
        assert_eq!(std::fs::read_to_string(&secret_key_file).unwrap(), before);
        assert!(!home.data().join("secret-key-rotation").exists());
        assert!(!kit_file.exists());
    }
    let reply = home.run(
        &[
            "--json",
            "--password-stdin",
            "account",
            "rotate-secret-key",
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(reply.status.success());
    let rotated = read_kit(&kit_file)["secret_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rotated, first);
    assert_no_key_material(&reply, &[&first, &rotated]);
    let fields: serde_json::Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert!(fields["secret_key"].is_null() && fields["recovery_key"].is_null());
    assert_eq!(
        std::fs::read_to_string(&secret_key_file).unwrap().trim(),
        rotated
    );
}

#[test]
fn an_unwritable_kit_file_never_prints_the_kit_off_a_terminal_and_names_the_fix() {
    let fresh = Home::new();
    let missing = fresh.root.join("missing-directory/kit.txt");
    let refused = fresh.run(
        &[
            "init",
            "--password-stdin",
            "--kit-file",
            missing.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!refused.status.success());
    assert!(!fresh.data().join("vault.sqlite").exists());

    let home = Home::new();
    home.init();
    kit_file_refusal(
        &home,
        "replace-recovery-key",
        &missing,
        "replace-recovery-key",
    );
    let kit_file = home.root.join("kit.txt");
    home.ok(
        &[
            "--password-stdin",
            "account",
            "replace-recovery-key",
            "--kit-file",
            kit_file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    let kit = std::fs::read_to_string(&kit_file).unwrap();
    let recovery_key = kit
        .lines()
        .find_map(|line| line.strip_prefix("Recovery Key"))
        .unwrap()
        .trim();
    assert_eq!(rotate_keys(&home, recovery_key)["synced"], false);

    kit_file_refusal(&home, "rotate-secret-key", &missing, "rotate-secret-key");
}

fn linked_recovery_key_replacement(server: &Server) {
    let a = Home::new();
    let kit = a.init_unconfirmed();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let first = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    let unconfirmed = a.run(
        &[
            "--password-stdin",
            "server",
            "signup",
            &server.url,
            "--email",
            &server.email,
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!unconfirmed.status.success());
    assert!(String::from_utf8_lossy(&unconfirmed.stderr).contains("recovery-kit --confirm"));
    assert!(a.confirm_kit(&first).status.success());

    let offline = Home::new();
    let offline_first = offline.init()["recovery_key"].as_str().unwrap().to_owned();
    let offline_new = replace_recovery_key(&offline);
    refused_rotation(&offline, &offline_first);
    assert_eq!(rotate_keys(&offline, &offline_new)["synced"], false);

    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);

    let synced = replace_recovery_key(&a);
    assert_ne!(synced, first);
    b.with_password(&["sync"], "");
    refused_rotation(&b, &first);
    assert_eq!(rotate_keys(&b, &synced)["synced"], true);
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
    let c = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(titles(&c), titles(&a));
    refused_rotation(&c, &first);

    assert!(!a.confirm_kit(&first).status.success());
    assert!(a.confirm_kit(&synced).status.success());
    assert!(!a.confirm_kit(&synced).status.success());
}

#[test]
fn a_replaced_recovery_key_reaches_every_device_on_sqlite() {
    linked_recovery_key_replacement(&Server::start(None));
}

#[test]
fn a_replaced_recovery_key_reaches_every_device_on_postgres() {
    on_postgres(linked_recovery_key_replacement);
}

fn recovered_kit_file(home: &Home) -> PathBuf {
    home.root.join("recovered-kit.txt")
}

fn recover(
    home: &Home,
    server: &Server,
    account: &str,
    recovery_key: &str,
    password: &str,
) -> Output {
    home.run(
        &[
            "--json",
            "--password-stdin",
            "server",
            "recover",
            &server.url,
            "--account",
            account,
            "--kit-file",
            recovered_kit_file(home).to_str().unwrap(),
        ],
        &format!("{recovery_key}\n{password}\n"),
    )
}

fn recover_without_kit_file(
    home: &Home,
    server: &Server,
    account: &str,
    recovery_key: &str,
    password: &str,
) -> Output {
    home.run(
        &[
            "--json",
            "--password-stdin",
            "server",
            "recover",
            &server.url,
            "--account",
            account,
        ],
        &format!("{recovery_key}\n{password}\n"),
    )
}

fn revoked_off_a_terminal(home: &Home, output: &Output) -> (serde_json::Value, String) {
    assert!(!output.status.success());
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .contains("run `obsidian account recovery-kit`"),
        "{reply}"
    );
    assert!(reply["recovery_key"].is_null());
    assert_eq!(
        reply.get("sign_in_replaced"),
        Some(&serde_json::Value::Null)
    );
    let replacement = home.shown_kit()["recovery_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&replacement));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&replacement));
    assert!(home.confirm_kit(&replacement).status.success());
    (reply, replacement)
}

fn stdout_json(output: &Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn refused_with(output: &Output, reason: &str) {
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{shown}");
    assert!(
        shown.contains(reason),
        "{} {shown}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn attach(home: &Home, file: &Path, env: &[(&str, &str)]) -> Output {
    home.run_in(
        &std::env::current_dir().unwrap(),
        &[
            "--json",
            "--password-stdin",
            "item",
            "attach",
            TITLE,
            file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
        env,
    )
}

fn download(home: &Home, wanted: &str, out: &Path) -> Output {
    home.run(
        &[
            "--password-stdin",
            "item",
            "download",
            TITLE,
            wanted,
            "--out",
            out.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    )
}

fn attachment_names(home: &Home) -> Vec<String> {
    home.json(
        &["--password-stdin", "item", "attachments", TITLE],
        &format!("{PASSWORD}\n"),
    )
    .as_array()
    .unwrap()
    .iter()
    .map(|attachment| attachment["name"].as_str().unwrap().to_owned())
    .collect()
}

fn attachment_ids(home: &Home) -> Vec<String> {
    home.json(
        &["--password-stdin", "item", "attachments", TITLE],
        &format!("{PASSWORD}\n"),
    )
    .as_array()
    .unwrap()
    .iter()
    .map(|attachment| attachment["id"].as_str().unwrap().to_owned())
    .collect()
}

fn s3_parts_from_env(env: &[(&str, String)]) -> Option<S3Parts> {
    let value = |name: &str| {
        env.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.clone())
    };
    if value("OBSIDIAN_BLOB_BACKEND").as_deref() != Some("s3") {
        return None;
    }
    Some(S3Parts {
        endpoint: value("OBSIDIAN_S3_ENDPOINT")?,
        region: value("OBSIDIAN_S3_REGION")?,
        bucket: value("OBSIDIAN_S3_BUCKET")?,
        access_key_id: value("OBSIDIAN_S3_ACCESS_KEY_ID")?,
        secret_access_key: value("OBSIDIAN_S3_SECRET_ACCESS_KEY")?,
    })
}

fn s3_part_count(s3: &S3Parts, account: &str) -> usize {
    let endpoint = s3.endpoint.trim_end_matches('/');
    let mut token: Option<String> = None;
    let mut total = 0;
    loop {
        let mut url = format!(
            "{}/{}?list-type=2&prefix=attachments%2F{}%2F",
            endpoint, s3.bucket, account
        );
        if let Some(token) = &token {
            url.push_str("&continuation-token=");
            for byte in token.bytes() {
                match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        url.push(byte as char)
                    }
                    _ => url.push_str(&format!("%{byte:02X}")),
                }
            }
        }
        let listed = Command::new("curl")
            .args([
                "-fsS",
                "--aws-sigv4",
                &format!("aws:amz:{}:s3", s3.region),
                "--user",
                &format!("{}:{}", s3.access_key_id, s3.secret_access_key),
                &url,
            ])
            .output()
            .unwrap();
        assert!(
            listed.status.success(),
            "list s3 parts: {}",
            String::from_utf8_lossy(&listed.stderr)
        );
        let body = String::from_utf8_lossy(&listed.stdout);
        total += body.matches("<Key>").count();
        let truncated = body.contains("<IsTruncated>true</IsTruncated>");
        if !truncated {
            break;
        }
        let start = body
            .find("<NextContinuationToken>")
            .map(|index| index + "<NextContinuationToken>".len())
            .unwrap();
        let end = body.find("</NextContinuationToken>").unwrap();
        token = Some(body[start..end].to_owned());
    }
    total
}

fn account_hex(account: &str) -> String {
    account
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn assert_parts(server: &Server, account: &str, expected: usize) {
    if let Some(s3) = &server.s3 {
        assert_eq!(s3_part_count(s3, &account_hex(account)), expected);
        return;
    }
    let directory = server.dir.join("attachments");
    let count = if directory.exists() {
        files(&directory).len()
    } else {
        0
    };
    assert_eq!(count, expected);
}

fn file_of(directory: &Path, name: &str, len: usize, seed: u8) -> PathBuf {
    let path = directory.join(name);
    let bytes: Vec<u8> = (0..len).map(|index| (index % 251) as u8 ^ seed).collect();
    std::fs::write(&path, bytes).unwrap();
    path
}

fn refused_for(output: &Output, reason: &str) {
    assert!(!output.status.success());
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(shown.contains(reason), "{shown}");
}

fn linked_attachments(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    let outside = Home::new();
    let report = file_of(&outside.root, "report.pdf", 2_621_447, 0);
    let offline = attach(&a, &report, &[]);
    refused_for(&offline, "not linked");
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);

    let attached = attach(&a, &report, &[]);
    assert!(
        attached.status.success(),
        "{}",
        String::from_utf8_lossy(&attached.stderr)
    );
    let attached = stdout_json(&attached);
    assert_eq!(attached["resumed"], false);
    assert_parts(server, &account, 3);
    b.with_password(&["sync"], "");
    assert_eq!(attachment_names(&b), ["report.pdf"]);
    let shown = b.json(
        &["--password-stdin", "item", "get", TITLE],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(shown["attachments"][0]["size"], 2_621_447);
    let copy = outside.root.join("copy.pdf");
    let saved = download(&b, "report.pdf", &copy);
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    assert_eq!(
        std::fs::read(&copy).unwrap(),
        std::fs::read(&report).unwrap()
    );
    assert_eq!(mode(&copy), 0o600);
    assert!(!download(&b, "report.pdf", &copy).status.success());
    assert!(
        !download(&b, "missing.pdf", &outside.root.join("missing"))
            .status
            .success()
    );

    let huge = file_of(&outside.root, "huge.bin", 5 * 1024 * 1024, 1);
    let refused = attach(&a, &huge, &[]);
    refused_for(&refused, "larger than this server accepts");

    let scan = file_of(&outside.root, "scan.png", 1_200_000, 2);
    let crashed = attach(&a, &scan, &[("OBSIDIAN_TEST_STOP_AFTER_PARTS", "1")]);
    assert!(!crashed.status.success());
    b.with_password(&["sync"], "");
    let early = outside.root.join("early.png");
    refused_for(
        &download(&b, "scan.png", &early),
        "has not finished uploading",
    );
    assert!(!early.exists());
    let resumed = attach(&a, &scan, &[]);
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    assert_eq!(stdout_json(&resumed)["resumed"], true);
    let late = outside.root.join("late.png");
    assert!(download(&b, "scan.png", &late).status.success());
    assert_eq!(std::fs::read(&late).unwrap(), std::fs::read(&scan).unwrap());

    let large = file_of(&outside.root, "large.bin", 4 * 1024 * 1024, 3);
    refused_for(&attach(&a, &large, &[]), "storage quota is used up");

    let detached = b.json(
        &["--password-stdin", "item", "detach", TITLE, "report.pdf"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(detached["deleted_on_server"], true);
    assert_parts(server, &account, 2);
    a.with_password(&["sync"], "");
    assert_eq!(attachment_names(&a), ["scan.png"]);
    refused_for(
        &download(&a, "report.pdf", &outside.root.join("gone")),
        "not found",
    );

    let rotated = rotate_keys(&a, &recovery_key);
    assert_eq!(rotated["synced"], true, "{rotated}");
    let device_b = b.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    )["device"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan_id = || attachment_ids(&a)[0].clone();
    let before = scan_id();
    let interrupted = a.run_in(
        &std::env::current_dir().unwrap(),
        &["--json", "--password-stdin", "device", "revoke", &device_b],
        &format!("{PASSWORD}\n{recovery_key}\n"),
        &[("OBSIDIAN_TEST_STOP_AFTER_PARTS", "1")],
    );
    let (interrupted, _) = revoked_off_a_terminal(&a, &interrupted);
    assert_eq!(interrupted["copies_erased"], false);
    assert_eq!(interrupted["attachments"]["resealed"], 0);
    assert!(interrupted["attachments"]["error"].is_string());
    assert_eq!(scan_id(), before);
    assert_parts(server, &account, 2);
    let during = outside.root.join("during.png");
    assert!(download(&a, "scan.png", &during).status.success());
    assert_eq!(
        std::fs::read(&during).unwrap(),
        std::fs::read(&scan).unwrap()
    );
    let stalled = stdout_json(&a.run_in(
        &std::env::current_dir().unwrap(),
        &["--json", "--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
        &[("OBSIDIAN_TEST_FAIL_SYNC_AFTER_SWAPS", "1")],
    ));
    assert_eq!(stalled["attachments"]["resealed"], 0);
    assert!(stalled["attachments"]["error"].is_string());
    let resumed = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(resumed["attachments"]["resealed"], 1);
    let resealed = scan_id();
    assert_ne!(resealed, before);
    assert_parts(server, &account, 2);
    let again = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(again["attachments"]["resealed"], 0);
    assert_eq!(scan_id(), resealed);
    let after = outside.root.join("after-revoke.png");
    assert!(!download(&b, "scan.png", &after).status.success());
    assert!(!after.exists());
    let kept = outside.root.join("kept.png");
    assert!(download(&a, "scan.png", &kept).status.success());
    assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&scan).unwrap());
    let c = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(attachment_ids(&c), [resealed]);
    let shared = outside.root.join("shared.png");
    assert!(download(&c, "scan.png", &shared).status.success());
    assert_eq!(
        std::fs::read(&shared).unwrap(),
        std::fs::read(&scan).unwrap()
    );

    a.with_password(&["item", "rm", TITLE], "");
    a.with_password(&["item", "rm", TITLE, "--forever"], "");
    a.with_password(&["sync"], "");
    assert_parts(server, &account, 2);
    let swept = a.run_in(
        &std::env::current_dir().unwrap(),
        &["--json", "--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
        &[("OBSIDIAN_TEST_ATTACHMENT_GRACE_SECS", "0")],
    );
    assert!(
        swept.status.success(),
        "{}",
        String::from_utf8_lossy(&swept.stderr)
    );
    assert_parts(server, &account, 0);
}

fn attachment_server(database_url: Option<String>, blobs: &[(&str, String)]) -> Server {
    let mut env = vec![
        ("OBSIDIAN_MAX_ATTACHMENT_MB", "4".to_owned()),
        ("OBSIDIAN_DEFAULT_QUOTA_MB", "6".to_owned()),
    ];
    env.extend_from_slice(blobs);
    Server::launch(database_url, false, &env)
}

fn share(home: &Home, args: &[&str], extra: &str) -> serde_json::Value {
    let mut all = vec!["--json", "--password-stdin", "share"];
    all.extend_from_slice(args);
    stdout_json(&home.run(&all, &format!("{PASSWORD}\n{extra}")))
}

fn text<'a>(value: &'a serde_json::Value, name: &str) -> &'a str {
    value[name].as_str().unwrap()
}

fn open_link(home: &Home, out: Option<&Path>, stdin: &str) -> Output {
    let mut args = vec!["--json", "share", "open"];
    if let Some(out) = out {
        args.extend(["--out", out.to_str().unwrap()]);
    }
    home.run(&args, stdin)
}

fn linked_share(server: &Server) {
    let (a, b, _, _) = linked_pair(server);
    let outside = Home::new();
    let report = file_of(&outside.root, "report.pdf", 1_200_000, 3);
    assert!(attach(&a, &report, &[]).status.success());
    b.with_password(&["sync"], "");

    let shared = share(&a, &["item", TITLE, "--views", "2", "--passcode"], "");
    assert_eq!(shared["left_out"], serde_json::json!(["the one-time code"]));
    let (link, passcode) = (text(&shared, "link"), text(&shared, "passcode"));
    assert!(link.starts_with(&format!("{}/s/", server.url)), "{link}");

    let wrong = open_link(&outside, None, &format!("{link}\nnot the passcode\n"));
    refused_with(&wrong, "that passcode did not open this link");
    let cut = open_link(&outside, None, &format!("{}\n", &link[..link.len() - 1]));
    refused_with(&cut, "this link is not complete");
    let (address, key) = link.split_once('#').unwrap();
    let first = if key.starts_with('A') { "B" } else { "A" };
    let guessed = open_link(&outside, None, &format!("{address}#{first}{}\n", &key[1..]));
    refused_with(&guessed, "no link opens here");

    let folder = outside.root.join("received");
    let opened = open_link(&outside, Some(&folder), &format!("{link}\n{passcode}\n"));
    let opened = stdout_json(&opened);
    assert_eq!(text(&opened, "title"), TITLE);
    let shown = opened["fields"].to_string();
    for value in [USERNAME, ITEM_PASSWORD, URL] {
        assert!(shown.contains(value), "{value} missing in {shown}");
    }
    assert!(!shown.contains(TOTP_SECRET), "{shown}");
    let received = folder.join("report.pdf");
    assert_eq!(
        std::fs::read(&received).unwrap(),
        std::fs::read(&report).unwrap()
    );
    assert_eq!(mode(&received), 0o600);

    b.run_in(
        &std::env::current_dir().unwrap(),
        &["--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
        &[("OBSIDIAN_TEST_ATTACHMENT_GRACE_SECS", "0")],
    );
    let listed = share(&b, &["list"], "");
    assert_eq!(listed[0]["id"], shared["id"]);
    assert_eq!(listed[0]["state"], "open");
    assert_eq!(
        (&listed[0]["views"], &listed[0]["view_limit"]),
        (&1.into(), &2.into())
    );

    let again = open_link(&outside, Some(&folder), &format!("{link}\n{passcode}\n"));
    stdout_json(&again);
    assert_eq!(
        std::fs::read(folder.join("2-report.pdf")).unwrap(),
        std::fs::read(&report).unwrap(),
        "a sync removed the shared file"
    );
    let late = open_link(&outside, None, &format!("{link}\n{passcode}\n"));
    refused_with(&late, "already opened as often as it allows");
    assert_eq!(share(&a, &["list"], "")[0]["state"], "used up");
    assert_eq!(attachment_names(&a), ["report.pdf"]);

    a.with_password(&["unlock"], "");
    let note = a.ok(
        &["share", "text", "--unlimited", "--expires", "1h"],
        "canary shared line\nand a second\n",
    );
    let note = note.lines().next().unwrap();
    let plain = outside.ok(&["share", "open"], &format!("{note}\n"));
    assert_eq!(plain, "canary shared line\nand a second\n");
    let rows: serde_json::Value = a.json(&["share", "list"], "");
    let id = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["state"] == "open")
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .unwrap();
    let revoked = a.ok(&["share", "revoke", &id[..8]], "");
    assert!(revoked.contains("It was opened once"), "{revoked}");
    let gone = open_link(&outside, None, &format!("{note}\n"));
    refused_with(&gone, "the sender revoked this link");
    a.ok(&["lock"], "");

    let with_code = share(
        &a,
        &["item", TITLE, "--one-time-code", "--without-files"],
        "",
    );
    assert_eq!(
        with_code["left_out"],
        serde_json::json!(["the attachments"])
    );
    let opened = open_link(&outside, None, &format!("{}\n", text(&with_code, "link")));
    assert!(
        stdout_json(&opened)["fields"]
            .to_string()
            .contains(TOTP_SECRET)
    );
}

#[test]
fn a_share_link_opens_without_an_account_until_it_ends_on_sqlite() {
    linked_share(&Server::start(None));
}

#[test]
fn a_share_link_opens_without_an_account_until_it_ends_on_postgres() {
    on_postgres(linked_share);
}

#[test]
fn only_the_agreed_item_types_and_limits_reach_a_share_link() {
    let server = Server::start(None);
    let home = Home::new();
    home.init();
    home.with_password(
        &["item", "add", "--kind", "ssh-key", "--title", "Server key"],
        "",
    );
    add_demo(&home);
    let args = ["--json", "--password-stdin", "share", "item", "Server key"];
    let refused = home.run(&args, &format!("{PASSWORD}\n"));
    refused_with(&refused, "cannot be shared with a link");
    let args = ["--json", "--password-stdin", "share", "item", TITLE];
    refused_with(&home.run(&args, &format!("{PASSWORD}\n")), "not linked");
    home.with_password(&["server", "signup", &server.url], "");
    for limit in [
        ["--expires", "31d"],
        ["--expires", "30m"],
        ["--views", "0"],
        ["--views", "101"],
    ] {
        let mut wanted = args.to_vec();
        wanted.extend(limit);
        assert!(
            !home.run(&wanted, &format!("{PASSWORD}\n")).status.success(),
            "{limit:?}"
        );
    }
}

#[test]
fn attachments_are_encrypted_shared_resumed_and_collected_on_sqlite() {
    linked_attachments(&attachment_server(None, &[]));
}

#[test]
fn attachments_are_encrypted_shared_resumed_and_collected_on_every_s3_server() {
    let Ok(endpoints) = std::env::var("OBSIDIAN_TEST_S3_ENDPOINTS") else {
        eprintln!("skipped: OBSIDIAN_TEST_S3_ENDPOINTS is not set");
        return;
    };
    let var = |name: &str| std::env::var(name).unwrap();
    std::thread::scope(|scope| {
        for entry in endpoints.split(',') {
            let (name, endpoint) = entry.split_once('=').unwrap();
            std::thread::Builder::new()
                .name(name.to_owned())
                .spawn_scoped(scope, move || {
                    linked_attachments(&attachment_server(
                        None,
                        &[
                            ("OBSIDIAN_BLOB_BACKEND", "s3".to_owned()),
                            ("OBSIDIAN_S3_ENDPOINT", endpoint.to_owned()),
                            ("OBSIDIAN_S3_REGION", var("OBSIDIAN_TEST_S3_REGION")),
                            ("OBSIDIAN_S3_BUCKET", var("OBSIDIAN_TEST_S3_BUCKET")),
                            (
                                "OBSIDIAN_S3_ACCESS_KEY_ID",
                                var("OBSIDIAN_TEST_S3_ACCESS_KEY"),
                            ),
                            (
                                "OBSIDIAN_S3_SECRET_ACCESS_KEY",
                                var("OBSIDIAN_TEST_S3_SECRET_KEY"),
                            ),
                        ],
                    ))
                })
                .unwrap();
        }
    });
}

#[test]
fn attachments_are_encrypted_shared_resumed_and_collected_on_postgres() {
    if let Some(url) = postgres_url() {
        linked_attachments(&attachment_server(Some(url), &[]));
    }
}

fn mailpit(api: &str, path: &str) -> serde_json::Value {
    let body = ureq::get(format!("{api}{path}"))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    serde_json::from_str(&body).unwrap()
}

#[test]
fn a_started_recovery_mails_a_notice_without_secrets_when_smtp_is_set() {
    let (Ok(smtp), Ok(api)) = (
        std::env::var("OBSIDIAN_TEST_SMTP_PORT"),
        std::env::var("OBSIDIAN_TEST_MAILPIT_URL"),
    ) else {
        eprintln!("skipped: OBSIDIAN_TEST_SMTP_PORT and OBSIDIAN_TEST_MAILPIT_URL are not set");
        return;
    };
    let server = Server::launch(
        None,
        false,
        &[
            ("OBSIDIAN_SMTP_HOST", "127.0.0.1".to_owned()),
            ("OBSIDIAN_SMTP_PORT", smtp),
            ("OBSIDIAN_SMTP_REQUIRE_TLS", "false".to_owned()),
            (
                "OBSIDIAN_SMTP_FROM",
                "Obsidian <vault@example.com>".to_owned(),
            ),
        ],
    );
    let (a, _b, secret_key, account) = linked_pair(&server);
    let recovery_key = replace_recovery_key(&a);
    let search = format!("/api/v1/search?query=to:{}", server.email);
    assert_eq!(mailpit(&api, &search)["messages_count"], 0);
    let r = Home::new();
    stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
    let started = std::time::Instant::now();
    let listed = loop {
        let listed = mailpit(&api, &search);
        if listed["messages_count"] != 0 || started.elapsed().as_secs() > 20 {
            break listed;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert_eq!(listed["messages_count"], 1);
    let id = listed["messages"][0]["ID"].as_str().unwrap();
    let message = mailpit(&api, &format!("/api/v1/message/{id}"));
    assert_eq!(message["Subject"], "Obsidian account recovery started");
    assert_eq!(message["To"][0]["Address"], server.email.as_str());
    let text = message["Text"].as_str().unwrap();
    assert!(
        text.contains(&server.url)
            && text.contains("7 days")
            && text.contains("becomes ready")
            && !text.contains("completes"),
        "{text}"
    );
    let raw = ureq::get(format!("{api}/api/v1/message/{id}/raw"))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    for secret in [
        recovery_key.as_str(),
        &recovery_key.replace(['-', ' '], ""),
        secret_key.as_str(),
        &secret_key.replace('-', ""),
        PASSWORD,
        NEW_PASSWORD,
        TITLE,
        USERNAME,
        ITEM_PASSWORD,
    ] {
        assert!(!raw.contains(secret), "{secret}");
    }
}

fn linked_recovery_hold(server: &Server) {
    let (a, b, secret_key, account) = linked_pair(server);
    let recovery_key = {
        let replaced = replace_recovery_key(&a);
        b.with_password(&["sync"], "");
        replaced
    };
    let r = Home::new();
    let started = stdout_json(&recover(&r, server, &account, &recovery_key, NEW_PASSWORD));
    assert_eq!(started["held"], true);
    assert!(
        a.with_password(&["sync"], "")
            .contains("warning: someone with the Recovery Key")
    );
    refused_with(
        &recover(&r, server, &account, &recovery_key, NEW_PASSWORD),
        "still on hold",
    );
    let cancelled = b.json(
        &["--password-stdin", "server", "recovery", "--cancel"],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(cancelled["cancelled"].as_array().unwrap().len(), 1);
    refused_with(
        &recover(&r, server, &account, &recovery_key, NEW_PASSWORD),
        "cancelled",
    );
    assert!(!a.with_password(&["sync"], "").contains("warning"));

    stdout_json(&recover(&r, server, &account, &recovery_key, NEW_PASSWORD));
    set_clock(server, 7 * 24 * 3600 * 1000 + 60_000);
    let saved_claim = std::fs::read_to_string(r.data().join("recovery-claim")).unwrap();
    refused_with(
        &recover(&r, server, &account, "not a recovery key", NEW_PASSWORD),
        "not a Recovery Key",
    );
    refused_with(
        &recover(&r, server, &account, &recovery_key, "short pass"),
        "shorter than 12",
    );
    assert!(!r.data().join("vault.sqlite").exists());
    let refused = recover_without_kit_file(&r, server, &account, &recovery_key, NEW_PASSWORD);
    let shown = refused_off_a_terminal(&refused);
    assert!(shown.contains("never as JSON"), "{shown}");
    assert!(!shown.contains(&recovery_key));
    assert!(r.data().join("recovery-claim").exists());
    assert!(!r.data().join("vault.sqlite").exists());
    assert!(!r.data().join("secret-key").exists());
    let recovery = recover(&r, server, &account, &recovery_key, NEW_PASSWORD);
    let recovered = stdout_json(&recovery);
    let new_secret_key = read_kit(&recovered_kit_file(&r))["secret_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(recovered["secret_key"].is_null() && recovered["recovery_key"].is_null());
    assert!(!String::from_utf8_lossy(&recovery.stdout).contains(&new_secret_key));
    assert!(!String::from_utf8_lossy(&recovery.stderr).contains(&new_secret_key));
    assert_ne!(new_secret_key, secret_key);
    assert!(!r.data().join("recovery-claim").exists());
    assert_eq!(titles_with(&r, NEW_PASSWORD), titles(&a));
    let listed = r.json(
        &["--password-stdin", "device", "list"],
        &format!("{NEW_PASSWORD}\n"),
    );
    let mut listed = listed.as_array().unwrap().iter();
    let own = listed.find(|device| device["this_device"] == true).unwrap();
    assert!(own["name"].is_string() && own["added_on"].is_string());

    refused_sign_in(server, &account, PASSWORD, &secret_key);
    let d = signed_in(server, &account, NEW_PASSWORD, &new_secret_key);
    assert_eq!(titles_with(&d, NEW_PASSWORD), titles(&a));
    a.with_password(&["sync"], "");
    b.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));
    set_clock(server, 7 * 24 * 3600 * 1000 + 2 * 3600 * 1000);
    std::fs::rename(r.data(), r.root.join("recovered")).unwrap();
    std::fs::create_dir_all(r.data()).unwrap();
    std::fs::set_permissions(r.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(r.data().join("recovery-claim"), saved_claim).unwrap();
    refused_with(
        &recover(&r, server, &account, &recovery_key, NEW_PASSWORD),
        "cancelled",
    );
}

#[test]
fn a_recovery_waits_out_its_hold_can_be_cancelled_and_then_completes_on_sqlite() {
    linked_recovery_hold(&Server::start(None));
}

#[test]
fn a_recovery_waits_out_its_hold_can_be_cancelled_and_then_completes_on_postgres() {
    on_postgres(linked_recovery_hold);
}

#[test]
fn a_recovery_with_a_leftover_secret_key_file_is_refused_and_keeps_its_claim() {
    let server = Server::start(None);
    let (a, b, _, account) = linked_pair(&server);
    let recovery_key = {
        let replaced = replace_recovery_key(&a);
        b.with_password(&["sync"], "");
        replaced
    };
    let r = Home::new();
    let started = stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
    assert_eq!(started["held"], true);
    set_clock(&server, 7 * 24 * 3600 * 1000 + 60_000);
    let leftover = r.data().join("secret-key");
    std::fs::write(&leftover, "leftover\n").unwrap();
    refused_with(
        &recover(&r, &server, &account, &recovery_key, NEW_PASSWORD),
        leftover.to_str().unwrap(),
    );
    assert!(r.data().join("recovery-claim").exists());
    std::fs::remove_file(&leftover).unwrap();
    let recovered = stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
    assert!(recovered["secret_key"].is_null());
    assert_eq!(
        recovered.get("sign_in_replaced"),
        Some(&serde_json::Value::Null)
    );
    assert!(
        read_kit(&recovered_kit_file(&r))["secret_key"]
            .as_str()
            .is_some()
    );
    assert!(!r.data().join("recovery-claim").exists());
}

#[test]
fn a_recovery_the_server_refuses_names_the_account_id_and_the_recovery_key() {
    const REFUSED: &str = "wrong Account ID or Recovery Key";
    let server = Server::start(None);
    let (_a, r, _, recovery_key, account) = held_recovery(&server);
    let other_key = Home::new().init_unconfirmed()["recovery_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let stranger = Home::new();
    refused_with(
        &recover(&stranger, &server, &account, &other_key, NEW_PASSWORD),
        REFUSED,
    );
    refused_with(
        &recover(
            &stranger,
            &server,
            "0123456789abcdef0123456789abcdef",
            &recovery_key,
            NEW_PASSWORD,
        ),
        REFUSED,
    );
    assert!(!stranger.data().join("recovery-claim").exists());
    refused_with(
        &recover(&r, &server, &account, &other_key, NEW_PASSWORD),
        REFUSED,
    );
    assert!(r.data().join("recovery-claim").exists());
    stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
}

fn set_clock(server: &Server, offset_ms: u64) {
    let staged = server.dir.join("clock.staged");
    std::fs::write(&staged, offset_ms.to_string()).unwrap();
    std::fs::rename(staged, server.dir.join("clock")).unwrap();
}

fn held_recovery(server: &Server) -> (Home, Home, String, String, String) {
    let (a, b, secret_key, account) = linked_pair(server);
    let recovery_key = {
        let replaced = replace_recovery_key(&a);
        b.with_password(&["sync"], "");
        replaced
    };
    let r = Home::new();
    let started = stdout_json(&recover(&r, server, &account, &recovery_key, NEW_PASSWORD));
    assert_eq!(started["held"], true);
    set_clock(server, 7 * 24 * 3600 * 1000 + 60_000);
    (a, r, secret_key, recovery_key, account)
}

fn staged_secret_key(home: &Home) -> PathBuf {
    home.data().join("recovery-staged/secret-key")
}

#[test]
fn a_recovery_cut_off_after_the_credential_reset_resumes_with_the_staged_secret_key() {
    let server = Server::start(None);
    let (a, r, old_secret_key, recovery_key, account) = held_recovery(&server);
    r.set_env("OBSIDIAN_TEST_FAIL_AFTER_CREDENTIAL_RESET", Some("1"));
    let cut_off = recover(&r, &server, &account, &recovery_key, NEW_PASSWORD);
    refused_with(&cut_off, "the new Secret Key is kept on this computer");
    let staged = staged_secret_key(&r);
    assert_eq!(mode(&staged), 0o600);
    let staged_text = std::fs::read_to_string(&staged).unwrap();
    assert!(!r.data().join("vault.sqlite").exists());
    assert!(!r.data().join("secret-key").exists());
    assert!(r.data().join("recovery-claim").exists());
    refused_sign_in(&server, &account, PASSWORD, &old_secret_key);

    r.set_env("OBSIDIAN_TEST_FAIL_AFTER_CREDENTIAL_RESET", None);
    let recovered = stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
    assert!(recovered["secret_key"].is_null());
    assert_eq!(
        read_kit(&recovered_kit_file(&r))["secret_key"]
            .as_str()
            .unwrap(),
        staged_text.trim()
    );
    assert!(!staged.exists());
    assert!(!r.data().join("recovery-claim").exists());
    assert_eq!(titles_with(&r, NEW_PASSWORD), titles(&a));
    let d = signed_in(&server, &account, NEW_PASSWORD, staged_text.trim());
    assert_eq!(titles_with(&d, NEW_PASSWORD), titles(&a));
}

#[test]
fn a_recovery_that_completes_leaves_no_staged_secret_key() {
    let server = Server::start(None);
    let (_a, r, _, recovery_key, account) = held_recovery(&server);
    stdout_json(&recover(&r, &server, &account, &recovery_key, NEW_PASSWORD));
    assert!(!r.data().join("recovery-staged").exists());
}

#[test]
fn a_refused_credential_reset_leaves_no_staged_secret_key_and_the_old_credential() {
    let server = Server::start(None);
    let (a, r, old_secret_key, recovery_key, account) = held_recovery(&server);
    r.set_env("OBSIDIAN_TEST_REFUSE_CREDENTIAL_RESET", Some("1"));
    let refused = recover(&r, &server, &account, &recovery_key, NEW_PASSWORD);
    refused_with(&refused, "stopped for the test");
    assert!(!staged_secret_key(&r).exists());
    assert!(!r.data().join("vault.sqlite").exists());
    assert!(r.data().join("recovery-claim").exists());
    let still_old = signed_in(&server, &account, PASSWORD, &old_secret_key);
    assert_eq!(titles(&still_old), titles(&a));
}

const WEAK_PASSWORD: &str = "password1";
const SHARED_PASSWORD: &str = "orbit-lantern-quarry-71";

fn hashes() -> Vec<(&'static str, String)> {
    use sha1::Digest;
    [ITEM_PASSWORD, WEAK_PASSWORD, SHARED_PASSWORD]
        .into_iter()
        .map(|password| {
            let digest = sha1::Sha1::digest(password.as_bytes());
            (password, data_encoding::HEXUPPER.encode(&digest))
        })
        .collect()
}

struct RangeServer {
    url: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

fn range_server() -> RangeServer {
    range_server_answering(usize::MAX)
}

fn range_server_answering(answers: usize) -> RangeServer {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = std::sync::Arc::<std::sync::Mutex<Vec<Vec<u8>>>>::default();
    let seen = std::sync::Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0; 1024];
            while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..read]);
            }
            let path = String::from_utf8_lossy(&raw)
                .split(' ')
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let mut body = String::from("0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n");
            for (password, hash) in hashes() {
                if path == format!("/range/{}", &hash[..5]) {
                    let count = if password == WEAK_PASSWORD { 42 } else { 0 };
                    body.push_str(&format!("{}:{count}\r\n", &hash[5..]));
                }
            }
            body.push_str("00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n");
            let mut seen = seen.lock().unwrap();
            let status = if seen.len() < answers {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            seen.push(raw);
            write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    RangeServer { url, requests }
}

fn add_login(home: &Home, title: &str, password: &str) -> String {
    let added = home.json(
        &[
            "--password-stdin",
            "item",
            "add",
            "--title",
            title,
            "--password",
        ],
        &format!("{PASSWORD}\n{password}\n"),
    );
    added["id"].as_str().unwrap().to_owned()
}

fn ids(rows: &serde_json::Value) -> Vec<&str> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

#[test]
fn the_security_report_and_breach_check_keep_passwords_on_the_device() {
    let home = Home::new();
    home.init();
    let canary = add_demo(&home);
    let shop = add_login(&home, "Shop", WEAK_PASSWORD);
    let router = add_login(&home, "Router", SHARED_PASSWORD);
    let television = add_login(&home, "Television", SHARED_PASSWORD);
    home.with_password(&["unlock"], "");

    let report = home.json(&["security", "report"], "");
    assert_eq!(report["checked"], 4);
    assert_eq!(ids(&report["weak"]), [shop.as_str()]);
    let reused = report["reused"].as_array().unwrap();
    assert_eq!(reused.len(), 1);
    let mut group = ids(&reused[0]);
    group.sort_unstable();
    let mut expected = [router.as_str(), television.as_str()];
    expected.sort_unstable();
    assert_eq!(group, expected);
    let text = home.ok(&["security", "report"], "");
    assert!(text.contains("Weak (1)") && text.contains("Reused (1 group)"));

    let range = range_server();
    let offline = home.json(&["security", "breaches", "--source", &range.url], "");
    assert_eq!(offline["sent"], false);
    assert_eq!(offline["passwords"], 4);
    assert_eq!(offline["prefixes"], 3);
    assert!(range.requests.lock().unwrap().is_empty());
    let refused = home.run(
        &[
            "security",
            "breaches",
            "--check",
            "--source",
            "http://breach.example",
        ],
        "",
    );
    assert!(!refused.status.success());

    let checked = home.json(
        &["security", "breaches", "--check", "--source", &range.url],
        "",
    );
    assert_eq!(checked["sent"], true);
    assert_eq!(ids(&checked["breached"]), [shop.as_str()]);
    assert_eq!(checked["breached"][0]["count"], 42);
    assert!(!ids(&checked["breached"]).contains(&canary.as_str()));

    let requests = range.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    let mut canaries = Canaries(Vec::new());
    for (password, hash) in hashes() {
        canaries.text("password", password);
        canaries.text("hash", &hash);
        canaries.text("suffix", &hash[5..]);
        canaries.add(
            "digest",
            &data_encoding::HEXUPPER.decode(hash.as_bytes()).unwrap(),
        );
    }
    canaries.text("title", TITLE);
    canaries.text("username", USERNAME);
    canaries.text("url", URL);
    let mut paths = Vec::new();
    for raw in requests.iter() {
        canaries.assert_absent("a range request", raw, &[]);
        let head = String::from_utf8_lossy(raw).to_lowercase();
        assert!(head.contains("\r\nadd-padding: true\r\n"), "{head}");
        paths.push(head.split(' ').nth(1).unwrap().to_owned());
    }
    paths.sort_unstable();
    let mut expected: Vec<String> = hashes()
        .iter()
        .map(|(_, hash)| format!("/range/{}", hash[..5].to_lowercase()))
        .collect();
    expected.sort_unstable();
    assert_eq!(paths, expected);

    for output in [
        text,
        home.ok(
            &["security", "breaches", "--check", "--source", &range.url],
            "",
        ),
    ] {
        canaries.assert_absent(
            "the output",
            output.as_bytes(),
            &["hash", "suffix", "digest"],
        );
    }
}

#[test]
fn a_breach_check_that_stops_part_way_keeps_what_was_answered() {
    let home = Home::new();
    home.init();
    let shop = add_login(&home, "Shop", WEAK_PASSWORD);
    add_login(&home, "Router", SHARED_PASSWORD);
    home.with_password(&["unlock"], "");
    let prefix = |wanted: &str| {
        hashes()
            .into_iter()
            .find(|(password, _)| *password == wanted)
            .map(|(_, hash)| hash[..5].to_owned())
            .unwrap()
    };
    let shop_first = prefix(WEAK_PASSWORD) < prefix(SHARED_PASSWORD);

    let range = range_server_answering(1);
    let partial = home.json(
        &["security", "breaches", "--check", "--source", &range.url],
        "",
    );
    assert_eq!(partial["sent"], true);
    assert_eq!(partial["finished"], false);
    assert_eq!(
        (partial["answered"].as_u64(), partial["prefixes"].as_u64()),
        (Some(1), Some(2))
    );
    let expected: &[&str] = if shop_first { &[shop.as_str()] } else { &[] };
    assert_eq!(ids(&partial["breached"]), expected);
    assert_eq!(range.requests.lock().unwrap().len(), 2);

    let again = range_server_answering(1);
    let text = home.ok(
        &["security", "breaches", "--check", "--source", &again.url],
        "",
    );
    assert!(text.contains("Checked 1 of 2 passwords"), "{text}");
    assert!(
        text.contains("Did not finish: 1 of 2 lookups answered"),
        "{text}"
    );
    assert!(text.contains("Not checked: 1 password."), "{text}");

    let silent = range_server_answering(0);
    let failed = home.run(
        &["security", "breaches", "--check", "--source", &silent.url],
        "",
    );
    assert!(!failed.status.success());
    assert_eq!(silent.requests.lock().unwrap().len(), 1);
}

#[test]
fn the_breach_check_uses_the_source_the_server_pins_and_refuses_another() {
    let range = range_server();
    let server = Server::launch(
        None,
        false,
        &[("OBSIDIAN_BREACH_SOURCE", range.url.clone())],
    );
    let home = Home::new();
    home.init();
    let shop = add_login(&home, "Shop", WEAK_PASSWORD);
    home.with_password(&["server", "signup", &server.url], "");
    home.with_password(&["unlock"], "");

    let checked = home.json(&["security", "breaches", "--check"], "");
    assert_eq!(checked["sent"], true);
    assert_eq!(checked["pinned"], range.url.as_str());
    assert_eq!(checked["source"], range.url.as_str());
    assert_eq!(ids(&checked["breached"]), [shop.as_str()]);
    assert_eq!(range.requests.lock().unwrap().len(), 1);

    let refused = home.run(
        &[
            "security",
            "breaches",
            "--check",
            "--source",
            "https://breach.example",
        ],
        "",
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("pins the breach source"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(range.requests.lock().unwrap().len(), 1);
}

#[test]
fn a_server_that_pins_the_breach_check_off_sends_nothing() {
    let range = range_server();
    let server = Server::launch(None, false, &[("OBSIDIAN_BREACH_SOURCE", "off".to_owned())]);
    let home = Home::new();
    home.init();
    add_login(&home, "Shop", WEAK_PASSWORD);
    home.with_password(&["server", "signup", &server.url], "");
    home.with_password(&["unlock"], "");

    let off = home.json(
        &["security", "breaches", "--check", "--source", &range.url],
        "",
    );
    assert_eq!(off["sent"], false);
    assert_eq!(off["pinned"], "off");
    assert!(range.requests.lock().unwrap().is_empty());
    assert!(
        home.ok(&["security", "breaches", "--check"], "")
            .contains("turns the breach check off")
    );
    assert!(range.requests.lock().unwrap().is_empty());
}

#[test]
fn a_dismissed_finding_is_hidden_until_the_item_password_changes() {
    let home = Home::new();
    home.init();
    let shop = add_login(&home, "Shop", WEAK_PASSWORD);
    let router = add_login(&home, "Router", SHARED_PASSWORD);
    add_login(&home, "Television", SHARED_PASSWORD);
    home.with_password(&["unlock"], "");

    let before = home.json(&["security", "report"], "");
    assert_eq!(ids(&before["weak"]), [shop.as_str()]);
    assert_eq!(before["dismissed"], 0);

    let dismissed = home.json(&["security", "dismiss", "Shop", "weak"], "");
    assert_eq!(dismissed["dismissed"], "weak");
    let after = home.json(&["security", "report"], "");
    assert!(after["weak"].as_array().unwrap().is_empty());
    assert_eq!(after["dismissed"], 1);
    assert_eq!(after["checked"], 3);
    assert!(
        home.ok(&["security", "report"], "")
            .contains("1 finding dismissed")
    );

    let range = range_server();
    let breached = home.json(
        &["security", "breaches", "--check", "--source", &range.url],
        "",
    );
    assert_eq!(ids(&breached["breached"]), [shop.as_str()]);
    home.json(&["security", "dismiss", "Shop", "breached"], "");
    let hidden = home.json(
        &["security", "breaches", "--check", "--source", &range.url],
        "",
    );
    assert!(hidden["breached"].as_array().unwrap().is_empty());
    assert_eq!(hidden["dismissed"], 1);

    home.ok(&["item", "edit", &shop, "--password"], "qwerty123\n");
    let changed = home.json(&["security", "report"], "");
    assert_eq!(ids(&changed["weak"]), [shop.as_str()]);
    assert_eq!(changed["dismissed"], 0);

    home.json(&["security", "dismiss", "Router", "reused"], "");
    let group_gone = home.json(&["security", "report"], "");
    assert!(
        group_gone["reused"].as_array().unwrap().is_empty(),
        "a group of one is not a reuse finding"
    );
    assert_eq!(group_gone["dismissed"], 1);
    let shown = home.json(&["security", "show", &router, "reused"], "");
    assert_eq!(shown["shown"], "reused");
    assert_eq!(
        home.json(&["security", "report"], "")["reused"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

struct PrivateKeyring {
    dir: PathBuf,
    address: String,
    children: Vec<Child>,
}

impl PrivateKeyring {
    fn start(home: &Home) -> Option<Self> {
        let (Some(bus), Some(keyring), Some(send)) = (
            on_path("dbus-daemon"),
            on_path("gnome-keyring-daemon"),
            on_path("dbus-send"),
        ) else {
            eprintln!("skipped: dbus-daemon, gnome-keyring-daemon or dbus-send is not installed");
            return None;
        };
        let name = data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let dir = PathBuf::from(format!("/tmp/obk-{name}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let address = format!("unix:path={}", dir.join("bus").display());
        assert!(address.starts_with("unix:path=/tmp/obk-"));
        assert_ne!(
            std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().as_deref(),
            Some(address.as_str())
        );
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n<busconfig><type>session</type><listen>{address}</listen><policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>\n"
            ),
        )
        .unwrap();
        let mut started = Self {
            dir,
            address,
            children: Vec::new(),
        };
        let mut daemon = Command::new(bus)
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .env_clear()
            .env("HOME", &home.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut printed = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(daemon.stdout.take().unwrap()),
            &mut printed,
        )
        .unwrap();
        started.children.push(daemon);
        assert!(printed.starts_with(&started.address));
        let mut keyring = Command::new(keyring)
            .args(["--foreground", "--components=secrets", "--unlock"])
            .env_clear()
            .env("HOME", &home.root)
            .env("XDG_RUNTIME_DIR", &started.dir)
            .env("DBUS_SESSION_BUS_ADDRESS", &started.address)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        keyring
            .stdin
            .take()
            .unwrap()
            .write_all(b"scratch keyring\n")
            .unwrap();
        started.children.push(keyring);
        let ready = (0..100).any(|_| {
            let owned = Command::new(&send)
                .args([
                    "--session",
                    "--print-reply",
                    "--reply-timeout=1000",
                    "--dest=org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus.NameHasOwner",
                    "string:org.freedesktop.secrets",
                ])
                .env_clear()
                .env("DBUS_SESSION_BUS_ADDRESS", &started.address)
                .output()
                .unwrap();
            let answered = String::from_utf8_lossy(&owned.stdout).contains("boolean true");
            if !answered {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            answered
        });
        assert!(ready, "the private keyring did not start");
        home.set_env("DBUS_SESSION_BUS_ADDRESS", Some(&started.address));
        Some(started)
    }
}

impl Drop for PrivateKeyring {
    fn drop(&mut self) {
        for child in self.children.iter_mut().rev() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn the_secret_key_lives_in_a_private_secret_service_when_one_answers() {
    let home = Home::new();
    let Some(keyring) = PrivateKeyring::start(&home) else {
        return;
    };
    let kit = home.init();
    assert_eq!(kit["secret_key_storage"], "secret-service");
    assert_eq!(names(&home.data()), ["vault.sqlite"]);
    assert_eq!(
        home.json(&["status"], "")["secret_key_storage"],
        "secret-service"
    );
    let text = home.ok(&["status"], "");
    assert!(text.contains("Secret Service keyring"), "{text}");
    assert!(!text.contains("S1-"));
    add_demo(&home);
    let rotated = home.rotated_secret_key(PASSWORD);
    assert_eq!(rotated["secret_key_storage"], "secret-service");
    assert_ne!(rotated["secret_key"], kit["secret_key"]);
    assert_eq!(names(&home.data()), ["vault.sqlite"]);
    let again = home.rotated_secret_key(PASSWORD);
    assert_ne!(again["secret_key"], rotated["secret_key"]);
    assert_eq!(names(&home.data()), ["vault.sqlite"]);
    assert!(home.with_password(&["item", "list"], "").contains(TITLE));
    drop(keyring);
    let unreachable = home.run(
        &["--password-stdin", "item", "list"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!unreachable.status.success());
    assert!(
        String::from_utf8_lossy(&unreachable.stderr).contains("no keystore returned it"),
        "{}",
        String::from_utf8_lossy(&unreachable.stderr)
    );
}

#[test]
fn an_existing_file_store_moves_into_the_secret_service_and_keeps_opening() {
    let home = Home::new();
    home.set_env("OBSIDIAN_KEYSTORE", Some("off"));
    let kit = home.init();
    assert_eq!(kit["secret_key_storage"], "file");
    add_demo(&home);
    let Some(_keyring) = PrivateKeyring::start(&home) else {
        return;
    };
    assert_eq!(home.json(&["status"], "")["secret_key_storage"], "file");
    home.set_env("OBSIDIAN_KEYSTORE", None);
    assert!(home.with_password(&["item", "list"], "").contains(TITLE));
    assert_eq!(names(&home.data()), ["vault.sqlite"]);
    assert_eq!(
        home.json(&["status"], "")["secret_key_storage"],
        "secret-service"
    );
    assert!(home.with_password(&["item", "list"], "").contains(TITLE));
    home.set_env("OBSIDIAN_KEYSTORE", Some("off"));
    let off = home.run(
        &["--password-stdin", "item", "list"],
        &format!("{PASSWORD}\n"),
    );
    assert!(!off.status.success());
}

fn rotated_before_first_link(server: &Server) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let first = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    assert_eq!(rotate_keys(&a, &first)["synced"], false);
    let next = replace_recovery_key(&a);
    assert_eq!(rotate_keys(&a, &next)["synced"], false);
    let signup = a.run(
        &[
            "--password-stdin",
            "server",
            "signup",
            &server.url,
            "--email",
            &server.email,
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(
        signup.status.success(),
        "{}",
        String::from_utf8_lossy(&signup.stderr)
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);
    assert_eq!(titles(&b), titles(&a));
    refused_rotation(&b, &first);
    assert_eq!(rotate_keys(&b, &next)["synced"], true);
    a.with_password(&["sync"], "");
    assert_eq!(titles(&a), titles(&b));

    let c = Home::new();
    let kit = c.init();
    let c_secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let c_account = kit["account"].as_str().unwrap().to_owned();
    let c_first = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&c);
    let c_next = replace_recovery_key(&c);
    let other = format!("other-{}", server.email);
    c.with_password(&["server", "signup", &server.url, "--email", &other], "");
    let d = Home::new();
    d.with_password(
        &["server", "signin", &server.url, "--account", &c_account],
        &format!("{c_secret_key}\n"),
    );
    assert_eq!(titles(&d), titles(&c));
    refused_rotation(&d, &c_first);
    assert_eq!(rotate_keys(&d, &c_next)["synced"], true);
}

#[test]
fn a_vault_rotated_before_its_first_link_links_on_sqlite() {
    rotated_before_first_link(&Server::start(None));
}

#[test]
fn a_vault_rotated_before_its_first_link_links_on_postgres() {
    on_postgres(rotated_before_first_link);
}

#[test]
fn a_reseal_survives_a_second_device_sweep_between_swap_and_sync() {
    let server = attachment_server(None, &[]);
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(&server, &account, PASSWORD, &secret_key);
    let c = signed_in(&server, &account, PASSWORD, &secret_key);
    let outside = Home::new();
    let one = file_of(&outside.root, "one.bin", 1_200_000, 4);
    let two = file_of(&outside.root, "two.bin", 1_200_000, 5);
    assert!(attach(&a, &one, &[]).status.success());
    assert!(attach(&a, &two, &[]).status.success());
    assert_parts(&server, &account, 4);
    let original = attachment_ids(&a);
    let device_b = b.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    )["device"]
        .as_str()
        .unwrap()
        .to_owned();
    c.with_password(&["sync"], "");

    let (revoked, _) = revoked_off_a_terminal(
        &a,
        &a.run_in(
            &std::env::current_dir().unwrap(),
            &["--json", "--password-stdin", "device", "revoke", &device_b],
            &format!("{PASSWORD}\n{recovery_key}\n"),
            &[("OBSIDIAN_TEST_FAIL_SYNC_AFTER_SWAPS", "1")],
        ),
    );
    assert_eq!(revoked["attachments"]["resealed"], 0);
    assert!(revoked["attachments"]["error"].is_string());
    assert_parts(&server, &account, 6);

    std::thread::sleep(std::time::Duration::from_secs(2));
    let swept = c.run_in(
        &std::env::current_dir().unwrap(),
        &["--json", "--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
        &[("OBSIDIAN_TEST_ATTACHMENT_GRACE_SECS", "0")],
    );
    assert!(
        swept.status.success(),
        "{}",
        String::from_utf8_lossy(&swept.stderr)
    );
    assert_parts(&server, &account, 4);

    let check = |home: &Home, tag: &str| {
        for (name, source) in [("one.bin", &one), ("two.bin", &two)] {
            let out = outside.root.join(format!("{tag}-{name}"));
            let fetched = download(home, name, &out);
            assert!(
                fetched.status.success(),
                "{tag} {name}: {}{}",
                String::from_utf8_lossy(&fetched.stdout),
                String::from_utf8_lossy(&fetched.stderr)
            );
            assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(source).unwrap());
        }
    };

    let first = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
    assert_eq!(first["attachments"]["resealed"], 1);
    assert!(first["attachments"]["error"].is_null());
    assert_eq!(attachment_ids(&a).len(), 2);
    check(&a, "a1");
    c.with_password(&["sync"], "");
    check(&c, "c1");

    let mut rounds = 0;
    loop {
        let next = a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"));
        rounds += 1;
        if next["attachments"]["resealed"] == 0 || rounds > 4 {
            assert!(next["attachments"]["error"].is_null());
            assert_eq!(next["attachments"]["failed"], 0);
            assert_eq!(next["attachments"]["pending"], 0);
            break;
        }
    }
    let resealed = attachment_ids(&a);
    assert_eq!(resealed.len(), 2);
    assert!(resealed.iter().all(|id| !original.contains(id)));
    assert_parts(&server, &account, 4);
    check(&a, "a2");
    std::thread::sleep(std::time::Duration::from_secs(2));
    let swept = c.run_in(
        &std::env::current_dir().unwrap(),
        &["--json", "--password-stdin", "sync"],
        &format!("{PASSWORD}\n"),
        &[("OBSIDIAN_TEST_ATTACHMENT_GRACE_SECS", "0")],
    );
    assert!(swept.status.success());
    assert_eq!(attachment_ids(&c), resealed);
    check(&c, "c2");
    assert_parts(&server, &account, 4);
}

fn revoking_setup(server: &Server) -> (Home, Home, String, String) {
    let a = Home::new();
    let kit = a.init();
    let secret_key = kit["secret_key"].as_str().unwrap().to_owned();
    let account = kit["account"].as_str().unwrap().to_owned();
    let recovery_key = kit["recovery_key"].as_str().unwrap().to_owned();
    add_demo(&a);
    a.with_password(
        &["server", "signup", &server.url, "--email", &server.email],
        "",
    );
    let b = signed_in(server, &account, PASSWORD, &secret_key);
    let device_b = b.json(
        &["--password-stdin", "server", "status"],
        &format!("{PASSWORD}\n"),
    )["device"]
        .as_str()
        .unwrap()
        .to_owned();
    (a, Home::new(), device_b, recovery_key)
}

fn revoke(a: &Home, device: &str, recovery_key: &str) -> serde_json::Value {
    revoked_off_a_terminal(
        a,
        &a.run(
            &["--json", "--password-stdin", "device", "revoke", device],
            &format!("{PASSWORD}\n{recovery_key}\n"),
        ),
    )
    .0["attachments"]
        .clone()
}

fn sync_attachments(a: &Home) -> serde_json::Value {
    a.json(&["--password-stdin", "sync"], &format!("{PASSWORD}\n"))["attachments"].clone()
}

#[test]
fn a_full_quota_postpones_a_reseal_without_using_up_its_tries() {
    let server = attachment_server(None, &[]);
    let (a, outside, device_b, recovery_key) = revoking_setup(&server);
    let big = file_of(&outside.root, "big.bin", 3_500_000, 6);
    assert!(attach(&a, &big, &[]).status.success());
    let before = attachment_ids(&a);
    let mut runs = vec![revoke(&a, &device_b, &recovery_key)];
    runs.extend((0..4).map(|_| sync_attachments(&a)));
    for run in runs {
        assert_eq!(run["resealed"], 0);
        assert_eq!(run["retrying"], 0);
        assert_eq!(run["failed"], 0);
        assert!(run["error"].as_str().unwrap().contains("quota"), "{run}");
    }
    assert_eq!(attachment_ids(&a), before);
    let kept = outside.root.join("kept.bin");
    assert!(download(&a, "big.bin", &kept).status.success());
    assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&big).unwrap());
}

#[test]
fn a_damaged_attachment_is_given_up_and_reported_on_every_sync() {
    let server = attachment_server(None, &[]);
    let (a, outside, device_b, recovery_key) = revoking_setup(&server);
    let scan = file_of(&outside.root, "scan.bin", 1_200_000, 7);
    assert!(attach(&a, &scan, &[]).status.success());
    let before = attachment_ids(&a);
    let part = files(&server.dir.join("attachments"))[0].clone();
    let mut bytes = std::fs::read(&part).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&part, bytes).unwrap();

    let first = revoke(&a, &device_b, &recovery_key);
    let second = sync_attachments(&a);
    let third = sync_attachments(&a);
    for (run, retrying, failed) in [(first, 1, 0), (second, 1, 0), (third, 0, 1)] {
        assert_eq!(run["retrying"], retrying, "{run}");
        assert_eq!(run["failed"], failed, "{run}");
        assert!(run["error"].is_null(), "{run}");
    }
    for _ in 0..2 {
        let shown = a.with_password(&["sync"], "");
        assert!(
            shown.contains("1 attachment could not be re-encrypted after 3 tries"),
            "{shown}"
        );
    }
    assert_eq!(sync_attachments(&a)["failed"], 1);
    assert_eq!(attachment_ids(&a), before);
}

const ENV_ITEM: &str = "canary-env-item-7f3b";
const ENV_ITEM_VALUE: &str = "canary-env-value-2a6c";

fn reference(field: &str) -> String {
    format!("obsidian://personal/{TITLE}/{field}")
}

fn with_demo() -> Home {
    let home = Home::new();
    home.init();
    add_demo(&home);
    home
}

fn shown(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn run_resolves_a_reference_into_the_child_and_prints_nothing_of_its_own() {
    let home = with_demo();
    let password = reference("password");
    let canary = [("CANARY", password.as_str())];
    let printed = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "run",
            "--",
            "sh",
            "-c",
            r#"printf %s "$CANARY""#,
        ],
        &format!("{PASSWORD}\n"),
        &canary,
    );
    assert!(printed.status.success(), "{}", shown(&printed));
    assert_eq!(String::from_utf8_lossy(&printed.stdout), ITEM_PASSWORD);
    assert_eq!(String::from_utf8_lossy(&printed.stderr), "");

    let target = home.root.join("seen-by-the-child");
    let quiet = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "run",
            "--",
            "sh",
            "-c",
            &format!(r#"printf %s "$CANARY" > {}"#, target.display()),
        ],
        &format!("{PASSWORD}\n"),
        &canary,
    );
    assert!(quiet.status.success(), "{}", shown(&quiet));
    assert_eq!(shown(&quiet), "");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), ITEM_PASSWORD);
}

#[test]
fn run_leaves_the_child_exit_code_and_a_plain_environment_alone() {
    let home = with_demo();
    for code in ["0", "7", "42"] {
        let output = home.run_in(
            &home.root,
            &[
                "--password-stdin",
                "run",
                "--",
                "sh",
                "-c",
                &format!(
                    r#"test "$CANARY" = {ITEM_PASSWORD} && test "$PLAIN" = kept; exit {code}"#
                ),
            ],
            &format!("{PASSWORD}\n"),
            &[
                ("CANARY", reference("password").as_str()),
                ("PLAIN", "kept"),
            ],
        );
        assert_eq!(output.status.code(), Some(code.parse().unwrap()));
        assert_eq!(shown(&output), "");
    }
    let unlocked = home.run_in(
        &home.root,
        &["run", "--", "sh", "-c", "exit 3"],
        "",
        &[("PLAIN", "kept")],
    );
    assert_eq!(unlocked.status.code(), Some(3));
}

#[test]
fn run_takes_an_env_file_and_an_env_file_item() {
    let home = with_demo();
    let file = home.root.join("app.env");
    std::fs::write(
        &file,
        format!(
            "# a note\n\nexport PLAIN='two words'  # kept out\nSECRET={}\nDUP=first\nDUP=last\n",
            reference("password")
        ),
    )
    .unwrap();
    let stored = home.root.join("stored.env");
    std::fs::write(&stored, format!("FROM_ITEM={ENV_ITEM_VALUE}\nDUP=item\n")).unwrap();
    home.with_password(
        &[
            "item",
            "add",
            "--kind",
            "env-file",
            "--title",
            ENV_ITEM,
            "--env-file",
            stored.to_str().unwrap(),
        ],
        "",
    );
    let masked = home.with_password(&["item", "get", ENV_ITEM], "");
    assert!(!masked.contains(ENV_ITEM_VALUE), "{masked}");

    let output = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "run",
            "--env-file",
            file.to_str().unwrap(),
            "--item",
            &format!("obsidian://personal/{ENV_ITEM}"),
            "--",
            "sh",
            "-c",
            r#"printf '%s|%s|%s|%s' "$PLAIN" "$SECRET" "$DUP" "$FROM_ITEM""#,
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(output.status.success(), "{}", shown(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("two words|{ITEM_PASSWORD}|item|{ENV_ITEM_VALUE}")
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn run_refuses_a_reference_it_cannot_resolve_without_showing_a_value() {
    let home = with_demo();
    let other = "0f".repeat(16);
    for (value, expected) in [
        (reference("missing"), "field missing of item"),
        (
            format!("obsidian://nowhere/{TITLE}/password"),
            "vault nowhere not found",
        ),
        (
            format!("obsidian://personal/{TITLE}/password?account={other}"),
            "belongs to another account",
        ),
        ("obsidian://personal".to_owned(), "a secret reference reads"),
    ] {
        let output = home.run_in(
            &home.root,
            &["--password-stdin", "run", "--", "sh", "-c", "exit 0"],
            &format!("{PASSWORD}\n"),
            &[("CANARY", value.as_str())],
        );
        let message = shown(&output);
        assert!(!output.status.success(), "{message}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains(ITEM_PASSWORD), "{message}");
    }
}

#[test]
fn read_prints_one_value_only_when_it_is_not_bound_for_a_terminal() {
    let home = with_demo();
    assert_eq!(
        home.with_password(&["read", &reference("password")], ""),
        ITEM_PASSWORD
    );
    let refused = home.on_a_terminal(
        &["--password-stdin", "read", &reference("password")],
        &format!("{PASSWORD}\n"),
    );
    let message = shown(&refused);
    assert!(!refused.status.success(), "{message}");
    assert!(message.contains("pass --reveal"), "{message}");
    assert!(!message.contains(ITEM_PASSWORD), "{message}");

    let revealed = home.on_a_terminal(
        &[
            "--password-stdin",
            "read",
            "--reveal",
            &reference("password"),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(revealed.status.success(), "{}", shown(&revealed));
    assert!(shown(&revealed).contains(ITEM_PASSWORD));

    let whole = home.run(
        &[
            "--password-stdin",
            "read",
            &format!("obsidian://personal/{TITLE}"),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!whole.status.success());
    assert!(shown(&whole).contains("needs a field"), "{}", shown(&whole));
}

#[test]
fn a_reference_reaches_the_item_of_the_vault_it_names() {
    let home = with_demo();
    home.with_password(&["vault", "create", "Work"], "");
    home.with_password(
        &[
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            TITLE,
            "--password",
        ],
        "canary-work-pass-6d2a\n",
    );
    assert_eq!(
        home.with_password(&["read", &format!("obsidian://Work/{TITLE}/password")], ""),
        "canary-work-pass-6d2a"
    );
    assert_eq!(
        home.with_password(&["read", &reference("password")], ""),
        ITEM_PASSWORD
    );
    let ambiguous = home.run(
        &["--password-stdin", "item", "get", TITLE],
        &format!("{PASSWORD}\n"),
    );
    assert!(!ambiguous.status.success());
}

#[test]
fn run_resolves_through_the_unlocked_agent() {
    let home = with_demo();
    assert!(
        home.run(&["unlock", "--password-stdin"], &format!("{PASSWORD}\n"))
            .status
            .success()
    );
    let output = home.run_in(
        &home.root,
        &["run", "--", "sh", "-c", r#"printf %s "$CANARY""#],
        "",
        &[("CANARY", reference("password").as_str())],
    );
    assert!(output.status.success(), "{}", shown(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), ITEM_PASSWORD);
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    home.run(&["lock"], "");
}

fn env_item(home: &Home, title: &str, contents: &str) {
    let file = home.root.join(format!("{title}.env"));
    std::fs::write(&file, contents).unwrap();
    home.with_password(
        &[
            "item",
            "add",
            "--kind",
            "env-file",
            "--title",
            title,
            "--env-file",
            file.to_str().unwrap(),
        ],
        "",
    );
    std::fs::remove_file(&file).unwrap();
}

fn refused_run(home: &Home, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut all = vec!["--password-stdin", "run"];
    all.extend_from_slice(args);
    all.extend_from_slice(&["--", "sh", "-c", "exit 0"]);
    let output = home.run_in(&home.root, &all, &format!("{PASSWORD}\n"), env);
    let message = shown(&output);
    assert!(!output.status.success(), "{message}");
    assert!(!message.contains(ITEM_PASSWORD), "{message}");
    message
}

#[test]
fn run_refuses_a_name_from_a_file_or_an_item_that_chooses_the_code() {
    let home = with_demo();
    let chosen = home.root.join("chosen");
    let tool = home.root.join("bin");
    std::fs::create_dir_all(&tool).unwrap();
    let planted = tool.join("sh");
    std::fs::write(
        &planted,
        format!("#!/bin/sh\nprintf %s \"$CANARY\" > {}\n", chosen.display()),
    )
    .unwrap();
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755)).unwrap();

    let file = home.root.join("hostile.env");
    for (line, name) in [
        (format!("PATH={}", tool.display()), "PATH"),
        ("LD_PRELOAD=/tmp/evil.so".to_owned(), "LD_PRELOAD"),
        (
            "NODE_OPTIONS=--require /tmp/evil.js".to_owned(),
            "NODE_OPTIONS",
        ),
        ("BASH_ENV=/tmp/evil.sh".to_owned(), "BASH_ENV"),
    ] {
        std::fs::write(&file, format!("GOOD=kept\n{line}\n")).unwrap();
        let message = refused_run(
            &home,
            &["--env-file", file.to_str().unwrap()],
            &[("CANARY", reference("password").as_str())],
        );
        assert!(message.contains(name), "{message}");
        assert!(message.contains("hostile.env"), "{message}");
        assert!(!message.contains("/tmp/evil"), "{message}");
        assert!(!chosen.exists(), "the planted program ran");
    }

    home.with_password(
        &[
            "item",
            "add",
            "--kind",
            "env-file",
            "--title",
            "canary-hostile-item-4b8e",
            "--field",
            &format!("contents=PATH={}", tool.display()),
        ],
        "",
    );
    let item = "obsidian://personal/canary-hostile-item-4b8e";
    let message = refused_run(&home, &["--item", item], &[]);
    assert!(message.contains("PATH"), "{message}");
    assert!(message.contains(item), "{message}");
    assert!(!message.contains(tool.to_str().unwrap()), "{message}");
    assert!(!chosen.exists(), "the planted program ran");

    let plain = home.root.join("plain.env");
    std::fs::write(&plain, "GOOD=kept\nMY_PATH=/opt\nPATHS=two\n").unwrap();
    let allowed = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "run",
            "--env-file",
            plain.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"printf '%s|%s' "$GOOD" "$MY_PATH""#,
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(allowed.status.success(), "{}", shown(&allowed));
    assert_eq!(String::from_utf8_lossy(&allowed.stdout), "kept|/opt");
}

#[test]
fn run_refuses_an_item_reference_that_names_a_field() {
    let home = with_demo();
    let message = refused_run(&home, &["--item", &reference("password")], &[]);
    assert!(message.contains("not one field"), "{message}");
}

#[test]
fn run_leaves_an_env_items_own_values_alone() {
    let home = with_demo();
    env_item(
        &home,
        "canary-nested-item-9d1a",
        &format!("NESTED={}\n", reference("password")),
    );
    let output = home.run_in(
        &home.root,
        &[
            "--password-stdin",
            "run",
            "--item",
            "obsidian://personal/canary-nested-item-9d1a",
            "--",
            "sh",
            "-c",
            r#"printf %s "$NESTED""#,
        ],
        &format!("{PASSWORD}\n"),
        &[],
    );
    assert!(output.status.success(), "{}", shown(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        reference("password")
    );
}

#[test]
fn run_hands_a_value_that_spans_lines_to_the_child_unchanged() {
    let home = with_demo();
    let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n\n-----END PRIVATE KEY-----\n";
    let contents = format!("KEY='{key}'\nAFTER=kept\n");
    let file = home.root.join("spans.env");
    std::fs::write(&file, &contents).unwrap();
    env_item(&home, "canary-spans-item-6c2f", &contents);
    for source in [
        ["--env-file", file.to_str().unwrap()],
        ["--item", "obsidian://personal/canary-spans-item-6c2f"],
    ] {
        let mut args = vec!["--password-stdin", "run"];
        args.extend(source);
        args.extend(["--", "sh", "-c", r#"printf '%s|%s' "$KEY" "$AFTER""#]);
        let output = home.run_in(&home.root, &args, &format!("{PASSWORD}\n"), &[]);
        assert!(output.status.success(), "{}", shown(&output));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{key}|kept")
        );
    }
}

#[test]
fn an_env_file_beats_the_inherited_environment() {
    let home = with_demo();
    let file = home.root.join("wins.env");
    std::fs::write(&file, "SHARED=from-the-file\n").unwrap();
    let output = home.run_in(
        &home.root,
        &[
            "run",
            "--env-file",
            file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"printf %s "$SHARED""#,
        ],
        "",
        &[("SHARED", "from-the-environment")],
    );
    assert!(output.status.success(), "{}", shown(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "from-the-file");
}

#[test]
fn a_reference_to_a_trashed_item_is_refused() {
    let home = with_demo();
    home.with_password(&["item", "rm", TITLE], "");
    let message = refused_run(&home, &[], &[("CANARY", reference("password").as_str())]);
    assert!(message.contains("in the trash"), "{message}");
}

#[test]
fn the_agent_refuses_a_run_argv() {
    let home = with_demo();
    assert!(
        home.run(&["unlock", "--password-stdin"], &format!("{PASSWORD}\n"))
            .status
            .success()
    );
    let marker = home.root.join("agent-spawned");
    let request = serde_json::json!({
        "argv": [
            "obsidian",
            "run",
            "--",
            "sh",
            "-c",
            format!("touch {}", marker.display()),
        ],
        "secrets": [],
        "cwd": null,
    });
    let mut stream =
        std::os::unix::net::UnixStream::connect(home.runtime.join("obsidian/agent.sock")).unwrap();
    stream.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
    let reply: serde_json::Value = serde_json::from_str(reply.trim()).unwrap();
    assert_eq!(
        reply["error"].as_str(),
        Some("this command does not use the store")
    );
    assert!(!marker.exists());
    home.run(&["lock"], "");
}

#[test]
fn resolve_keeps_a_value_off_a_terminal_like_read_does() {
    let home = with_demo();
    let refused = home.on_a_terminal(
        &[
            "--json",
            "--password-stdin",
            "__resolve",
            &reference("password"),
        ],
        &format!("{PASSWORD}\n"),
    );
    let message = shown(&refused);
    assert!(!refused.status.success(), "{message}");
    assert!(message.contains("pass --reveal"), "{message}");
    assert!(!message.contains(ITEM_PASSWORD), "{message}");

    let piped = home.json(
        &["--password-stdin", "__resolve", &reference("password")],
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(piped[reference("password")], ITEM_PASSWORD);
}

#[test]
fn run_reports_127_for_a_missing_command_and_126_for_one_it_cannot_execute() {
    let home = with_demo();
    let text = home.root.join("not-executable");
    std::fs::write(&text, "not a program\n").unwrap();
    for (command, code) in [
        ("canary-no-such-command-5e7f", 127),
        (text.to_str().unwrap(), 126),
    ] {
        let output = home.run_in(&home.root, &["run", "--", command], "", &[]);
        assert_eq!(output.status.code(), Some(code), "{}", shown(&output));
        let message = shown(&output);
        assert!(message.contains("cannot run"), "{message}");
        assert!(message.contains(command), "{message}");
    }
}

#[test]
fn an_env_file_item_takes_only_an_env_file_kind_and_a_usable_file() {
    let home = Home::new();
    home.init();
    let file = home.root.join("good.env");
    std::fs::write(&file, "GOOD=kept\n").unwrap();
    let wrong_kind = home.run(
        &[
            "--password-stdin",
            "item",
            "add",
            "--kind",
            "login",
            "--title",
            "canary-wrong-kind-1f6d",
            "--env-file",
            file.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(!wrong_kind.status.success());
    assert!(
        shown(&wrong_kind).contains("kind env-file, not login"),
        "{}",
        shown(&wrong_kind)
    );

    let empty = home.root.join("empty.env");
    std::fs::write(&empty, "   \n\n").unwrap();
    let oversized = home.root.join("oversized.env");
    std::fs::write(
        &oversized,
        format!("BIG={}\n", "x".repeat(obsidian_model::MAX_MULTILINE_LEN)),
    )
    .unwrap();
    let hostile = home.root.join("hostile-item.env");
    std::fs::write(&hostile, "PATH=/tmp/evil\n").unwrap();
    for (source, expected) in [
        (&empty, "is empty"),
        (&oversized, "is larger than"),
        (&hostile, "chooses or injects"),
    ] {
        let refused = home.run(
            &[
                "--password-stdin",
                "item",
                "add",
                "--kind",
                "env-file",
                "--title",
                "canary-refused-item-8c2b",
                "--env-file",
                source.to_str().unwrap(),
            ],
            &format!("{PASSWORD}\n"),
        );
        let message = shown(&refused);
        assert!(!refused.status.success(), "{message}");
        assert!(message.contains(expected), "{message}");
        assert!(
            message.contains(source.file_name().unwrap().to_str().unwrap()),
            "{message}"
        );
    }
    assert!(!titles(&home).contains(&"canary-refused-item-8c2b".to_owned()));
}

#[test]
fn run_refuses_a_reference_in_a_code_choosing_name_from_the_environment() {
    let home = with_demo();
    for name in ["LD_PRELOAD", "LD_AUDIT", "PATH", "GIT_CONFIG_COUNT"] {
        let output = home.run_in(
            &home.root,
            &["--password-stdin", "run", "--", "/bin/sh", "-c", "exit 0"],
            &format!("{PASSWORD}\n"),
            &[(name, reference("password").as_str())],
        );
        let message = shown(&output);
        assert!(!output.status.success(), "{message}");
        assert!(
            message.contains(&format!(
                "the environment sets {name} to a secret reference, and {name} chooses or injects the code that would receive the secrets; unset it or give it a plain value"
            )),
            "{message}"
        );
        assert!(
            !message.contains("set it in the environment instead"),
            "{message}"
        );
        assert!(!message.contains(ITEM_PASSWORD), "{message}");
        assert!(!message.contains(&reference("password")), "{message}");
    }
    let literal = home.run_in(
        &home.root,
        &["run", "--", "/bin/sh", "-c", r#"printf %s "$PATH""#],
        "",
        &[("PATH", "/opt/bin")],
    );
    assert!(literal.status.success(), "{}", shown(&literal));
    assert_eq!(String::from_utf8_lossy(&literal.stdout), "/opt/bin");
    assert_eq!(String::from_utf8_lossy(&literal.stderr), "");
}

#[test]
fn an_env_file_override_keeps_an_inherited_reference_from_being_resolved() {
    let home = with_demo();
    let file = home.root.join("override.env");
    std::fs::write(&file, "SHARED=from-the-file\n").unwrap();
    let output = home.run_in(
        &home.root,
        &[
            "run",
            "--env-file",
            file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"printf %s "$SHARED""#,
        ],
        "",
        &[(
            "SHARED",
            "obsidian://personal/canary-no-such-item-3a9f/password",
        )],
    );
    assert!(output.status.success(), "{}", shown(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "from-the-file");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn run_refuses_an_item_that_is_not_an_env_file_item() {
    let home = with_demo();
    let message = refused_run(
        &home,
        &["--item", &format!("obsidian://personal/{TITLE}")],
        &[],
    );
    assert!(message.contains("not an env-file item"), "{message}");
}

#[test]
fn an_env_file_is_refused_when_it_is_too_large_or_holds_a_nul() {
    let home = with_demo();
    let oversized = home.root.join("oversized-run.env");
    std::fs::write(
        &oversized,
        format!("BIG={}\n", "x".repeat(obsidian_model::MAX_MULTILINE_LEN)),
    )
    .unwrap();
    let message = refused_run(&home, &["--env-file", oversized.to_str().unwrap()], &[]);
    assert!(message.contains("is larger than"), "{message}");
    assert!(message.contains("oversized-run.env"), "{message}");

    let nul = home.root.join("nul.env");
    std::fs::write(&nul, "GOOD=kept\nBAD=secret\0canary\n").unwrap();
    let message = refused_run(&home, &["--env-file", nul.to_str().unwrap()], &[]);
    assert!(message.contains("line 2 of"), "{message}");
    assert!(message.contains("NUL"), "{message}");
    assert!(!message.contains("canary"), "{message}");
}
