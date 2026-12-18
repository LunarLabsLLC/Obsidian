use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use obsidian_ssh::agent::{
    AgentRequest, AgentResponse, SignRequest, frame_payload, read_frame_payload,
};
use obsidian_ssh::{KeyType, MAX_OPENSSH_LEN, NewKey, SignFlags, SshKey, public_identity};
use serde_json::Value;

const PASSWORD: &str = "demo password for ssh cli tests";

struct Home {
    root: PathBuf,
    runtime: PathBuf,
}

impl Home {
    fn new() -> Self {
        let name = data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let root = std::env::temp_dir().join(format!("obsidian-cli-ssh-test-{name}"));
        let runtime = PathBuf::from(format!("/tmp/obs-ssh-{name}"));
        std::fs::create_dir_all(&root).unwrap();
        Self { root, runtime }
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian"));
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.runtime.join("no-bus").display()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
        }
        child.wait_with_output().unwrap()
    }

    fn spawn_with_password(&self, args: &[&str]) -> Child {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian"));
        command
            .args(&all)
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.runtime.join("no-bus").display()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
        drop(stdin);
        child
    }

    fn run_with_password(&self, args: &[&str]) -> Output {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.run(&all, &format!("{PASSWORD}\n"))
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

    fn ok_with_password(&self, args: &[&str]) -> (Output, String) {
        let output = self.run_with_password(args);
        assert!(
            output.status.success(),
            "{args:?} failed: {} {}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        let stdout = String::from_utf8(output.stdout.clone()).unwrap();
        (output, stdout)
    }

    fn json_with_password(&self, args: &[&str]) -> (Output, Value) {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let (output, stdout) = self.ok_with_password(&all);
        let parsed = serde_json::from_str(&stdout).unwrap();
        (output, parsed)
    }

    fn init(&self) {
        let kit_file = self.root.join("init-kit.txt");
        self.ok(
            &[
                "--json",
                "init",
                "--password-stdin",
                "--kit-file",
                kit_file.to_str().unwrap(),
            ],
            &format!("{PASSWORD}\n"),
        );
        let recovery_key = read_recovery_key(&kit_file);
        let confirm = self.run(
            &["--password-stdin", "account", "recovery-kit", "--confirm"],
            &format!("{PASSWORD}\n{recovery_key}\n"),
        );
        assert!(confirm.status.success());
    }

    fn revealed_private_key(&self, item: &str) -> String {
        let (_, item_json) = self.json_with_password(&["item", "get", item, "--reveal"]);
        item_json["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["name"] == "private-key")
            .unwrap()["value"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["lock"], "");
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

fn read_recovery_key(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .find_map(|line| line.strip_prefix("Recovery Key"))
        .unwrap()
        .trim()
        .to_owned()
}

fn private_key_canaries(private_key: &str) -> Vec<String> {
    private_key
        .lines()
        .map(str::trim)
        .filter(|line| line.len() >= 12)
        .map(str::to_owned)
        .collect()
}

fn assert_no_private_key_leak(output: &Output, canaries: &[String]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (stream_name, stream) in [("stdout", stdout.as_ref()), ("stderr", stderr.as_ref())] {
        assert!(
            !stream.contains("PRIVATE KEY"),
            "PRIVATE KEY header leaked in {stream_name}: {stream}"
        );
        assert!(
            !stream.contains("BEGIN OPENSSH"),
            "BEGIN OPENSSH leaked in {stream_name}: {stream}"
        );
        for canary in canaries {
            assert!(
                !stream.contains(canary.as_str()),
                "private key line leaked in {stream_name}"
            );
        }
    }
}

#[test]
fn generate_list_show_and_git_config_ed25519_in_human_and_json_modes() {
    let home = Home::new();
    home.init();

    let (empty_text_out, empty_text) = home.ok_with_password(&["ssh", "list"]);
    assert_eq!(empty_text, "No SSH keys\n");
    assert_no_private_key_leak(&empty_text_out, &[]);
    let (empty_json_out, empty_json) = home.json_with_password(&["ssh", "list"]);
    assert_eq!(empty_json, serde_json::json!([]));
    assert_no_private_key_leak(&empty_json_out, &[]);

    let (human_gen_out, human_gen_text) =
        home.ok_with_password(&["ssh", "generate", "--title", "Work key"]);
    assert!(human_gen_text.contains("Work key"));
    assert!(human_gen_text.contains("ssh-ed25519"));
    assert!(human_gen_text.contains("SHA256:"));
    assert!(!human_gen_text.contains("Warning"));
    let work_private = home.revealed_private_key("Work key");
    let work_canaries = private_key_canaries(&work_private);
    assert!(!work_canaries.is_empty());
    assert_no_private_key_leak(&human_gen_out, &work_canaries);

    let (json_gen_out, generated) = home.json_with_password(&[
        "ssh",
        "generate",
        "--title",
        "Deploy key",
        "--type",
        "ed25519",
    ]);
    let deploy_id = generated["id"].as_str().unwrap().to_owned();
    let deploy_fp = generated["fingerprint"].as_str().unwrap().to_owned();
    let deploy_pub = generated["public_key"].as_str().unwrap().to_owned();
    assert_eq!(generated["title"], "Deploy key");
    assert_eq!(generated["vault"], "Personal");
    assert_eq!(generated["type"], "ssh-ed25519");
    assert_eq!(generated["bits"], 256);
    assert!(generated["warning"].is_null());
    assert!(generated.get("private_key").is_none());
    assert!(deploy_fp.starts_with("SHA256:"));
    assert!(deploy_pub.starts_with("ssh-ed25519 AAAA"));
    assert!(deploy_pub.ends_with(" Deploy key"));

    let (_, masked_item) = home.json_with_password(&["item", "get", &deploy_id]);
    assert_eq!(masked_item["type"], "ssh-key");
    let fields = masked_item["fields"].as_array().unwrap();
    let private_field = fields
        .iter()
        .find(|field| field["name"] == "private-key")
        .unwrap();
    assert_eq!(private_field["type"], "hidden");
    assert_eq!(private_field["concealed"], true);
    assert!(private_field["value"].is_null());
    let public_field = fields
        .iter()
        .find(|field| field["name"] == "public-key")
        .unwrap();
    assert_eq!(public_field["value"], deploy_pub);
    let fp_field = fields
        .iter()
        .find(|field| field["name"] == "fingerprint")
        .unwrap();
    assert_eq!(fp_field["value"], deploy_fp);

    let deploy_private = home.revealed_private_key(&deploy_id);
    let imported = SshKey::import(&deploy_private, None).unwrap();
    assert_eq!(imported.key_type(), KeyType::Ed25519);
    assert_eq!(imported.bits(), 256);
    assert_eq!(imported.fingerprint(), deploy_fp);
    assert_eq!(imported.public_openssh().unwrap(), deploy_pub);
    let canonical_pub = imported.canonical_public_openssh().unwrap();

    let mut all_canaries = work_canaries;
    all_canaries.extend(private_key_canaries(&deploy_private));
    assert_no_private_key_leak(&json_gen_out, &all_canaries);

    home.ok_with_password(&[
        "item",
        "add",
        "--title",
        "Deploy key",
        "--username",
        "alice",
    ]);

    let (list_text_out, list_text) = home.ok_with_password(&["ssh", "list"]);
    assert!(list_text.contains("Work key"));
    assert!(list_text.contains("Deploy key"));
    assert!(list_text.contains(&deploy_id[..8]));
    assert!(list_text.contains(&deploy_fp));
    assert_eq!(list_text.lines().count(), 2);
    assert_no_private_key_leak(&list_text_out, &all_canaries);

    let (list_json_out, list_json) = home.json_with_password(&["ssh", "list"]);
    let rows = list_json.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let deploy_row = rows.iter().find(|row| row["id"] == deploy_id).unwrap();
    assert_eq!(deploy_row["title"], "Deploy key");
    assert_eq!(deploy_row["type"], "ssh-ed25519");
    assert_eq!(deploy_row["bits"], 256);
    assert_eq!(deploy_row["fingerprint"], deploy_fp);
    assert!(deploy_row.get("private_key").is_none());
    assert_no_private_key_leak(&list_json_out, &all_canaries);

    let (show_text_out, show_text) = home.ok_with_password(&["ssh", "show", "Deploy key"]);
    assert!(show_text.contains(&deploy_id));
    assert!(show_text.contains(&deploy_fp));
    assert!(show_text.contains(&deploy_pub));
    assert_no_private_key_leak(&show_text_out, &all_canaries);

    let (show_json_out, show_json) = home.json_with_password(&["ssh", "show", &deploy_id[..8]]);
    assert_eq!(show_json["id"], deploy_id);
    assert_eq!(show_json["title"], "Deploy key");
    assert_eq!(show_json["type"], "ssh-ed25519");
    assert_eq!(show_json["bits"], 256);
    assert_eq!(show_json["fingerprint"], deploy_fp);
    assert_eq!(show_json["public_key"], deploy_pub);
    assert!(show_json.get("private_key").is_none());
    assert_no_private_key_leak(&show_json_out, &all_canaries);

    let (pub_text_out, pub_text) =
        home.ok_with_password(&["ssh", "show", "Deploy key", "--public"]);
    assert_eq!(pub_text, format!("{deploy_pub}\n"));
    let (_, checked_fp) = public_identity(pub_text.trim()).unwrap();
    assert_eq!(checked_fp, deploy_fp);
    assert_no_private_key_leak(&pub_text_out, &all_canaries);

    let (pub_json_out, pub_json) =
        home.json_with_password(&["ssh", "show", "Deploy key", "--public"]);
    assert_eq!(pub_json["public_key"], deploy_pub);
    assert!(pub_json.get("private_key").is_none());
    assert_no_private_key_leak(&pub_json_out, &all_canaries);

    let (fp_text_out, fp_text) =
        home.ok_with_password(&["ssh", "show", "Deploy key", "--fingerprint"]);
    assert_eq!(fp_text, format!("{deploy_fp}\n"));
    assert_no_private_key_leak(&fp_text_out, &all_canaries);

    let (fp_json_out, fp_json) =
        home.json_with_password(&["ssh", "show", "Deploy key", "--fingerprint"]);
    assert_eq!(fp_json["fingerprint"], deploy_fp);
    assert!(fp_json.get("private_key").is_none());
    assert_no_private_key_leak(&fp_json_out, &all_canaries);

    let (both_out, both_text) =
        home.ok_with_password(&["ssh", "show", "Deploy key", "--public", "--fingerprint"]);
    assert_eq!(both_text, format!("{deploy_fp}\n{deploy_pub}\n"));
    assert_no_private_key_leak(&both_out, &all_canaries);

    let (git_default_out, git_default_text) =
        home.ok_with_password(&["ssh", "git-config", "Deploy key"]);
    assert!(git_default_text.contains("git config --global gpg.format ssh"));
    assert!(git_default_text.contains(&format!(
        "git config --global user.signingkey \"key::{canonical_pub}\""
    )));
    assert!(git_default_text.contains("git config --global commit.gpgsign true"));
    assert!(
        git_default_text
            .contains("git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers")
    );
    assert!(git_default_text.contains(&format!("you@example.com {canonical_pub}")));
    assert_no_private_key_leak(&git_default_out, &all_canaries);

    let (git_email_out, git_email_text) = home.ok_with_password(&[
        "ssh",
        "git-config",
        "Deploy key",
        "--email",
        "alice@example.com",
    ]);
    assert!(git_email_text.contains(&format!("alice@example.com {canonical_pub}")));
    assert!(!git_email_text.contains("you@example.com"));
    assert_no_private_key_leak(&git_email_out, &all_canaries);

    let (git_json_out, git_json) = home.json_with_password(&[
        "ssh",
        "git-config",
        "Deploy key",
        "--email",
        "alice@example.com",
    ]);
    assert_eq!(git_json["id"], deploy_id);
    assert_eq!(git_json["email"], "alice@example.com");
    assert_eq!(git_json["public_key"], canonical_pub);
    assert_eq!(git_json["signing_key"], format!("key::{canonical_pub}"));
    assert_eq!(
        git_json["allowed_signers_entry"],
        format!("alice@example.com {canonical_pub}")
    );
    assert_eq!(git_json["git_config"].as_array().unwrap().len(), 4);
    assert!(git_json.get("private_key").is_none());
    assert_no_private_key_leak(&git_json_out, &all_canaries);

    assert!(!home.root.join(".gitconfig").exists());
    assert!(!home.root.join(".ssh/allowed_signers").exists());
}

#[test]
fn generate_rsa_in_custom_vault_and_filter_list() {
    let home = Home::new();
    home.init();
    home.ok_with_password(&["vault", "create", "Infra"]);

    home.ok_with_password(&["ssh", "generate", "--title", "Personal Ed25519"]);

    let (rsa_out, rsa_json) = home.json_with_password(&[
        "ssh",
        "generate",
        "--title",
        "Legacy NAS",
        "--type",
        "rsa",
        "--vault",
        "Infra",
    ]);
    let rsa_id = rsa_json["id"].as_str().unwrap().to_owned();
    let rsa_fp = rsa_json["fingerprint"].as_str().unwrap().to_owned();
    let rsa_pub = rsa_json["public_key"].as_str().unwrap().to_owned();
    assert_eq!(rsa_json["vault"], "Infra");
    assert_eq!(rsa_json["type"], "ssh-rsa");
    assert_eq!(rsa_json["bits"], 4096);
    assert!(
        rsa_json["warning"]
            .as_str()
            .unwrap()
            .contains("not quantum-resistant")
    );
    assert!(rsa_pub.starts_with("ssh-rsa AAAA"));

    let rsa_private = home.revealed_private_key(&rsa_id);
    let rsa_canaries = private_key_canaries(&rsa_private);
    let imported = SshKey::import(&rsa_private, None).unwrap();
    assert_eq!(imported.key_type(), KeyType::Rsa);
    assert_eq!(imported.bits(), 4096);
    assert_eq!(imported.fingerprint(), rsa_fp);
    assert_no_private_key_leak(&rsa_out, &rsa_canaries);

    let (rsa3072_out, rsa3072_json) = home.json_with_password(&[
        "ssh",
        "generate",
        "--title",
        "Router RSA",
        "--type",
        "rsa3072",
        "--vault",
        "Infra",
    ]);
    assert_eq!(rsa3072_json["type"], "ssh-rsa");
    assert_eq!(rsa3072_json["bits"], 3072);
    let rsa3072_private = home.revealed_private_key("Router RSA");
    assert_no_private_key_leak(&rsa3072_out, &private_key_canaries(&rsa3072_private));

    let (infra_list_out, infra_list) =
        home.json_with_password(&["ssh", "list", "--vault", "Infra"]);
    let infra_rows = infra_list.as_array().unwrap();
    assert_eq!(infra_rows.len(), 2);
    assert!(infra_rows.iter().all(|row| row["vault"] == "Infra"));
    assert_no_private_key_leak(&infra_list_out, &rsa_canaries);

    let (_, all_list) = home.json_with_password(&["ssh", "list"]);
    assert_eq!(all_list.as_array().unwrap().len(), 3);

    let (show_out, show_text) = home.ok_with_password(&["ssh", "show", "Legacy NAS"]);
    assert!(show_text.contains("ssh-rsa"));
    assert!(show_text.contains("4096"));
    assert!(show_text.contains("not quantum-resistant"));
    assert_no_private_key_leak(&show_out, &rsa_canaries);

    let (git_out, git_text) = home.ok_with_password(&[
        "ssh",
        "git-config",
        "Legacy NAS",
        "--email",
        "ops@example.com",
    ]);
    assert!(git_text.contains("not quantum-resistant"));
    assert!(git_text.contains("ops@example.com ssh-rsa "));
    assert_no_private_key_leak(&git_out, &rsa_canaries);
}

#[test]
fn invalid_types_missing_items_and_bad_inputs_fail_cleanly() {
    let home = Home::new();
    home.init();

    for bad_type in ["ecdsa", "dsa", "mldsa44-ed25519", "invalid"] {
        let output =
            home.run_with_password(&["ssh", "generate", "--title", "Rejected", "--type", bad_type]);
        assert!(!output.status.success(), "{bad_type} should fail");
        assert_no_private_key_leak(&output, &[]);
    }

    let empty_title = home.run_with_password(&["ssh", "generate", "--title", ""]);
    assert!(!empty_title.status.success());

    let missing_vault =
        home.run_with_password(&["ssh", "generate", "--title", "Key", "--vault", "Missing"]);
    assert!(!missing_vault.status.success());

    let missing_list_vault = home.run_with_password(&["ssh", "list", "--vault", "Missing"]);
    assert!(!missing_list_vault.status.success());

    let missing_show = home.run_with_password(&["ssh", "show", "NoSuchKey"]);
    assert!(!missing_show.status.success());
    assert!(String::from_utf8_lossy(&missing_show.stderr).contains("not found"));

    let missing_git = home.run_with_password(&["ssh", "git-config", "NoSuchKey"]);
    assert!(!missing_git.status.success());

    home.ok_with_password(&["item", "add", "--title", "Plain Login", "--username", "bob"]);
    let non_ssh_show = home.run_with_password(&["ssh", "show", "Plain Login"]);
    assert!(!non_ssh_show.status.success());
    assert!(String::from_utf8_lossy(&non_ssh_show.stderr).contains("not an ssh-key item"));
    let non_ssh_git = home.run_with_password(&["ssh", "git-config", "Plain Login"]);
    assert!(!non_ssh_git.status.success());

    home.ok_with_password(&["item", "add", "--kind", "ssh-key", "--title", "Empty SSH"]);
    let (_, list_with_empty) = home.json_with_password(&["ssh", "list"]);
    let empty_row = list_with_empty
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["title"] == "Empty SSH")
        .unwrap();
    assert!(empty_row["type"].is_null());
    assert!(empty_row["fingerprint"].is_null());
    let empty_show = home.run_with_password(&["ssh", "show", "Empty SSH"]);
    assert!(!empty_show.status.success());
    assert!(String::from_utf8_lossy(&empty_show.stderr).contains("has no public key"));

    let (_, generated) = home.json_with_password(&["ssh", "generate", "--title", "Temp key"]);
    let temp_id = generated["id"].as_str().unwrap().to_owned();
    for bad_email in [
        "",
        "not-an-email",
        "alice@example.com\nevil@example.com",
        "alice@example.com extra",
        "*@example.com",
        "alice?@example.com",
    ] {
        let bad_git =
            home.run_with_password(&["ssh", "git-config", "Temp key", "--email", bad_email]);
        assert!(!bad_git.status.success(), "{bad_email:?} should fail");
    }

    home.ok_with_password(&["item", "rm", &temp_id]);
    let trashed_show = home.run_with_password(&["ssh", "show", "Temp key"]);
    assert!(!trashed_show.status.success());
    assert!(String::from_utf8_lossy(&trashed_show.stderr).contains("in the trash"));
    let (_, remaining) = home.json_with_password(&["ssh", "list"]);
    assert!(
        remaining
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != temp_id)
    );
}

#[test]
fn ssh_commands_work_through_unlocked_session_agent() {
    let home = Home::new();
    home.init();
    home.ok(&["unlock", "--password-stdin"], &format!("{PASSWORD}\n"));

    let gen_out = home.run(&["--json", "ssh", "generate", "--title", "Agent key"], "");
    assert!(gen_out.status.success());
    let generated: Value = serde_json::from_slice(&gen_out.stdout).unwrap();
    let id = generated["id"].as_str().unwrap().to_owned();
    let fp = generated["fingerprint"].as_str().unwrap().to_owned();
    let pub_key = generated["public_key"].as_str().unwrap().to_owned();

    let list_out = home.run(&["--json", "ssh", "list"], "");
    assert!(list_out.status.success());
    let listed: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], id);

    let show_pub = home.run(&["ssh", "show", "Agent key", "--public"], "");
    assert!(show_pub.status.success());
    assert_eq!(
        String::from_utf8(show_pub.stdout.clone()).unwrap(),
        format!("{pub_key}\n")
    );

    let show_fp = home.run(&["ssh", "show", "Agent key", "--fingerprint"], "");
    assert!(show_fp.status.success());
    assert_eq!(
        String::from_utf8(show_fp.stdout.clone()).unwrap(),
        format!("{fp}\n")
    );

    let git_out = home.run(
        &[
            "--json",
            "ssh",
            "git-config",
            "Agent key",
            "--email",
            "dev@example.com",
        ],
        "",
    );
    assert!(git_out.status.success());
    let git_json: Value = serde_json::from_slice(&git_out.stdout).unwrap();
    assert_eq!(git_json["email"], "dev@example.com");

    let lock_out = home.run(&["lock"], "");
    assert!(lock_out.status.success());

    let private = home.revealed_private_key(&id);
    let canaries = private_key_canaries(&private);
    for out in [&gen_out, &list_out, &show_pub, &show_fp, &git_out] {
        assert_no_private_key_leak(out, &canaries);
    }
}

fn agent_roundtrip(stream: &mut UnixStream, request: &AgentRequest) -> AgentResponse {
    let payload = request.encode_payload().unwrap();
    let frame = frame_payload(&payload).unwrap();
    stream.write_all(&frame).unwrap();
    stream.flush().unwrap();
    let response_payload = read_frame_payload(stream).unwrap().unwrap();
    AgentResponse::decode_payload(&response_payload).unwrap()
}

#[test]
fn ssh_agent_serves_identities_signs_and_cleans_up_socket() {
    let home = Home::new();
    home.init();
    home.ok_with_password(&["vault", "create", "Infra"]);

    let (_, ed_json) = home.json_with_password(&["ssh", "generate", "--title", "Primary Ed25519"]);
    let ed_pub = ed_json["public_key"].as_str().unwrap().to_owned();
    let (ed_blob, _) = public_identity(&ed_pub).unwrap();
    let ed_private = home.revealed_private_key("Primary Ed25519");
    let ed_key = SshKey::import(&ed_private, None).unwrap();

    let (_, rsa_json) = home.json_with_password(&[
        "ssh",
        "generate",
        "--title",
        "Infra RSA",
        "--type",
        "rsa3072",
        "--vault",
        "Infra",
    ]);
    let rsa_pub = rsa_json["public_key"].as_str().unwrap().to_owned();
    let (rsa_blob, _) = public_identity(&rsa_pub).unwrap();
    let rsa_private = home.revealed_private_key("Infra RSA");

    let (_, trashed_json) = home.json_with_password(&["ssh", "generate", "--title", "Trashed Key"]);
    let trashed_id = trashed_json["id"].as_str().unwrap().to_owned();
    home.ok_with_password(&["item", "rm", &trashed_id]);

    let mut canaries = private_key_canaries(&ed_private);
    canaries.extend(private_key_canaries(&rsa_private));

    let bad_timeout = home.run_with_password(&["ssh", "agent", "--timeout", "0"]);
    assert!(!bad_timeout.status.success());

    let socket_path = home.runtime.join("custom-agent.sock");
    let mut child = home.spawn_with_password(&[
        "ssh",
        "agent",
        "--socket",
        socket_path.to_str().unwrap(),
        "--timeout",
        "3",
    ]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    assert_eq!(
        ready_line.trim(),
        format!(
            "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;",
            socket_path.display()
        )
    );

    let mut stream = UnixStream::connect(&socket_path).unwrap();
    let identities = match agent_roundtrip(&mut stream, &AgentRequest::RequestIdentities) {
        AgentResponse::Identities(list) => list,
        other => panic!("expected identities response, got {other:?}"),
    };
    assert_eq!(identities.len(), 2);
    assert!(
        identities
            .iter()
            .any(|id| id.key_blob == ed_blob && id.comment == "Primary Ed25519")
    );
    assert!(
        identities
            .iter()
            .any(|id| id.key_blob == rsa_blob && id.comment == "Infra RSA")
    );

    let challenge = b"obsidian-ssh-agent-challenge";
    let ed_sig = match agent_roundtrip(
        &mut stream,
        &AgentRequest::Sign(SignRequest {
            key_blob: ed_blob.clone(),
            data: challenge.to_vec(),
            flags: SignFlags::Default,
        }),
    ) {
        AgentResponse::SignResponse(sig) => sig,
        other => panic!("expected Ed25519 signature, got {other:?}"),
    };
    assert_eq!(ed_sig, ed_key.sign(&ed_blob, challenge, 0).unwrap());

    let rsa_sig = match agent_roundtrip(
        &mut stream,
        &AgentRequest::Sign(SignRequest {
            key_blob: rsa_blob.clone(),
            data: challenge.to_vec(),
            flags: SignFlags::RsaSha256,
        }),
    ) {
        AgentResponse::SignResponse(sig) => sig,
        other => panic!("expected RSA signature, got {other:?}"),
    };
    assert!(
        rsa_sig
            .windows(b"rsa-sha2-256".len())
            .any(|w| w == b"rsa-sha2-256")
    );

    let unknown = agent_roundtrip(
        &mut stream,
        &AgentRequest::Sign(SignRequest {
            key_blob: vec![0xAA; 32],
            data: challenge.to_vec(),
            flags: SignFlags::Default,
        }),
    );
    assert_eq!(unknown, AgentResponse::Failure);
    drop(stream);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!socket_path.exists());
    assert_no_private_key_leak(&output, &canaries);

    let filtered_socket = home.runtime.join("infra-agent.sock");
    let mut filtered = home.spawn_with_password(&[
        "--json",
        "ssh",
        "agent",
        "--socket",
        filtered_socket.to_str().unwrap(),
        "--vault",
        "Infra",
        "--timeout",
        "2",
    ]);
    let mut filtered_reader = BufReader::new(filtered.stdout.take().unwrap());
    let mut json_line = String::new();
    filtered_reader.read_line(&mut json_line).unwrap();
    let ready_json: Value = serde_json::from_str(json_line.trim()).unwrap();
    assert_eq!(ready_json["socket"], filtered_socket.display().to_string());
    assert_eq!(ready_json["keys"], 1);
    assert_eq!(ready_json["timeout"], 2);

    let mut filtered_stream = UnixStream::connect(&filtered_socket).unwrap();
    let filtered_ids = match agent_roundtrip(&mut filtered_stream, &AgentRequest::RequestIdentities)
    {
        AgentResponse::Identities(list) => list,
        other => panic!("expected identities response, got {other:?}"),
    };
    assert_eq!(filtered_ids.len(), 1);
    assert_eq!(filtered_ids[0].key_blob, rsa_blob);
    drop(filtered_stream);

    let filtered_out = filtered.wait_with_output().unwrap();
    assert!(filtered_out.status.success());
    assert!(!filtered_socket.exists());
    assert_no_private_key_leak(&filtered_out, &canaries);
}

#[test]
fn ssh_import_unencrypted_and_encrypted_keys() {
    let home = Home::new();
    home.init();
    home.ok_with_password(&["vault", "create", "Ops"]);

    let plain = SshKey::generate(NewKey::Ed25519, "ops@example.com").unwrap();
    let plain_pem = plain.private_openssh_unencrypted().unwrap();
    let plain_path = home.root.join("ops_ed25519");
    std::fs::write(&plain_path, plain_pem.as_str()).unwrap();

    let (plain_output, plain_json) = home.json_with_password(&[
        "ssh",
        "import",
        plain_path.to_str().unwrap(),
        "--vault",
        "Ops",
    ]);
    assert_eq!(plain_json["title"], "ops@example.com");
    assert_eq!(plain_json["vault"], "Ops");
    assert_eq!(plain_json["type"], "ssh-ed25519");
    assert_eq!(plain_json["bits"], 256);
    assert_eq!(plain_json["fingerprint"], plain.fingerprint());
    assert_eq!(plain_json["public_key"], plain.public_openssh().unwrap());
    assert_no_private_key_leak(&plain_output, &[plain_pem.as_str().to_owned()]);

    let no_comment = SshKey::generate(NewKey::Ed25519, "").unwrap();
    let no_comment_pem = no_comment.private_openssh_unencrypted().unwrap();
    let no_comment_path = home.root.join("deploy_key.pem");
    std::fs::write(&no_comment_path, no_comment_pem.as_str()).unwrap();

    let (stem_output, stem_json) =
        home.json_with_password(&["ssh", "import", no_comment_path.to_str().unwrap()]);
    assert_eq!(stem_json["title"], "deploy_key");
    assert_eq!(stem_json["fingerprint"], no_comment.fingerprint());
    assert_no_private_key_leak(&stem_output, &[no_comment_pem.as_str().to_owned()]);

    let encrypted = SshKey::generate(NewKey::Ed25519, "enc@example.com").unwrap();
    let key_passphrase = "correct horse battery staple";
    let encrypted_pem = encrypted.private_openssh(key_passphrase).unwrap();
    let encrypted_path = home.root.join("enc_ed25519");
    std::fs::write(&encrypted_path, encrypted_pem.as_str()).unwrap();

    let wrong = home.run(
        &[
            "--password-stdin",
            "ssh",
            "import",
            encrypted_path.to_str().unwrap(),
            "--title",
            "Encrypted Key",
        ],
        &format!("{PASSWORD}\nwrong passphrase\n"),
    );
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("passphrase is wrong"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&wrong.stderr)
    );

    let enc_out = home.run(
        &[
            "--json",
            "--password-stdin",
            "ssh",
            "import",
            encrypted_path.to_str().unwrap(),
            "--title",
            "Encrypted Key",
        ],
        &format!("{PASSWORD}\n{key_passphrase}\n"),
    );
    assert!(
        enc_out.status.success(),
        "encrypted import failed: {}",
        String::from_utf8_lossy(&enc_out.stderr)
    );
    let enc_json: Value = serde_json::from_slice(&enc_out.stdout).unwrap();
    assert_eq!(enc_json["title"], "Encrypted Key");
    assert_eq!(enc_json["fingerprint"], encrypted.fingerprint());
    assert_eq!(enc_json["public_key"], encrypted.public_openssh().unwrap());
    assert_no_private_key_leak(
        &enc_out,
        &[
            encrypted_pem.as_str().to_owned(),
            encrypted
                .private_openssh_unencrypted()
                .unwrap()
                .as_str()
                .to_owned(),
        ],
    );

    let (_, list_json) = home.json_with_password(&["ssh", "list"]);
    let items = list_json.as_array().unwrap();
    assert_eq!(items.len(), 3);

    let oversized_path = home.root.join("oversized_key");
    std::fs::write(&oversized_path, vec![b'A'; MAX_OPENSSH_LEN + 1]).unwrap();
    let oversized = home.run_with_password(&["ssh", "import", oversized_path.to_str().unwrap()]);
    assert!(!oversized.status.success());
    assert!(
        String::from_utf8_lossy(&oversized.stderr).contains("maximum supported OpenSSH key size"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&oversized.stderr)
    );
}

#[test]
fn ssh_agent_and_git_config_work_with_imported_encrypted_key() {
    let home = Home::new();
    home.init();

    let encrypted = SshKey::generate(NewKey::Ed25519, "imported-agent@example.com").unwrap();
    let key_passphrase = "imported agent key passphrase";
    let encrypted_pem = encrypted.private_openssh(key_passphrase).unwrap();
    let plain_pem = encrypted.private_openssh_unencrypted().unwrap();
    let key_path = home.root.join("imported_ed25519");
    std::fs::write(&key_path, encrypted_pem.as_str()).unwrap();

    let import_out = home.run(
        &[
            "--password-stdin",
            "ssh",
            "import",
            key_path.to_str().unwrap(),
            "--title",
            "Imported Signing Key",
        ],
        &format!("{PASSWORD}\n{key_passphrase}\n"),
    );
    assert!(
        import_out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let (git_out, git_text) = home.ok_with_password(&[
        "ssh",
        "git-config",
        "Imported Signing Key",
        "--email",
        "ops@example.com",
    ]);
    let canonical_pub = encrypted.canonical_public_openssh().unwrap();
    assert!(git_text.contains(&canonical_pub));
    assert!(git_text.contains("ops@example.com"));
    let canaries = vec![
        encrypted_pem.as_str().to_owned(),
        plain_pem.as_str().to_owned(),
    ];
    assert_no_private_key_leak(&git_out, &canaries);

    let socket_path = home.runtime.join("imported-agent.sock");
    let mut child = home.spawn_with_password(&[
        "ssh",
        "agent",
        "--socket",
        socket_path.to_str().unwrap(),
        "--timeout",
        "2",
    ]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    assert!(ready_line.contains("SSH_AUTH_SOCK="));

    let mut stream = UnixStream::connect(&socket_path).unwrap();
    let ids = match agent_roundtrip(&mut stream, &AgentRequest::RequestIdentities) {
        AgentResponse::Identities(list) => list,
        other => panic!("expected identities response, got {other:?}"),
    };
    let expected_blob = encrypted.public_key_blob().unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].key_blob, expected_blob);

    let payload = b"commit-signing-challenge";
    let signature = match agent_roundtrip(
        &mut stream,
        &AgentRequest::Sign(SignRequest {
            key_blob: expected_blob.clone(),
            data: payload.to_vec(),
            flags: SignFlags::Default,
        }),
    ) {
        AgentResponse::SignResponse(sig) => sig,
        other => panic!("expected signature response, got {other:?}"),
    };
    assert_eq!(
        signature,
        encrypted.sign(&expected_blob, payload, 0).unwrap()
    );
    drop(stream);

    let agent_out = child.wait_with_output().unwrap();
    assert!(
        agent_out.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&agent_out.stderr)
    );
    assert!(!socket_path.exists());
    assert_no_private_key_leak(&agent_out, &canaries);
}
