#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use obsidian_ssh::{KeyType, NewKey, SshError, SshKey};
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";

fn ssh_keygen(args: &[&str]) -> String {
    let output = Command::new("ssh-keygen")
        .args(args)
        .output()
        .expect("ssh-keygen from OpenSSH must be installed to run the interop tests");
    assert!(
        output.status.success(),
        "ssh-keygen {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn openssh_listing(public_key: &Path) -> (u32, String) {
    let listing = ssh_keygen(&["-l", "-E", "sha256", "-f", path(public_key)]);
    let mut fields = listing.split_whitespace();
    let bits = fields.next().unwrap().parse().unwrap();
    (bits, fields.next().unwrap().to_owned())
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn write_private(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn openssh_key(dir: &TempDir, name: &str, args: &[&str], passphrase: &str) -> (String, String) {
    let file = dir.path().join(name);
    let mut all = vec!["-q", "-C", name, "-N", passphrase, "-f", path(&file)];
    all.extend_from_slice(args);
    ssh_keygen(&all);
    let private = fs::read_to_string(&file).unwrap();
    let public = fs::read_to_string(file.with_extension("pub")).unwrap();
    (private, public)
}

#[test]
fn openssh_keys_import_with_matching_metadata() {
    let dir = TempDir::new().unwrap();
    let cases: [(&str, &[&str], KeyType); 3] = [
        ("ed25519", &["-t", "ed25519"], KeyType::Ed25519),
        ("rsa3072", &["-t", "rsa", "-b", "3072"], KeyType::Rsa),
        ("rsa4096", &["-t", "rsa", "-b", "4096"], KeyType::Rsa),
    ];
    for (name, args, key_type) in cases {
        for (variant, cipher) in [
            ("plain", None),
            ("ctr", Some("aes256-ctr")),
            ("chacha", Some("chacha20-poly1305@openssh.com")),
            ("gcm", Some("aes256-gcm@openssh.com")),
        ] {
            let label = format!("{name}-{variant}");
            let mut args = args.to_vec();
            if let Some(cipher) = cipher {
                args.extend_from_slice(&["-Z", cipher]);
            }
            let passphrase = if cipher.is_some() { PASSPHRASE } else { "" };
            let (private, public) = openssh_key(&dir, &label, &args, passphrase);
            let (bits, fingerprint) = openssh_listing(&dir.path().join(format!("{label}.pub")));

            if cipher.is_some() {
                assert_eq!(
                    SshKey::import(&private, None).unwrap_err(),
                    SshError::PassphraseRequired,
                    "{label}"
                );
                assert_eq!(
                    SshKey::import(&private, Some("wrong")).unwrap_err(),
                    SshError::WrongPassphrase,
                    "{label}"
                );
            }
            let key = SshKey::import(&private, Some(passphrase)).unwrap();
            assert_eq!(key.key_type(), key_type, "{label}");
            assert_eq!(key.bits(), bits, "{label}");
            assert_eq!(key.fingerprint(), fingerprint, "{label}");
            assert_eq!(key.comment(), label);
            assert_eq!(key.public_openssh().unwrap(), public.trim_end(), "{label}");
        }
    }
}

#[test]
fn generated_keys_load_in_openssh() {
    let dir = TempDir::new().unwrap();
    for new in NewKey::OFFERED {
        let label = format!("{new:?}").to_lowercase();
        let key = SshKey::generate(new, &label).unwrap();
        let public_file = dir.path().join(format!("{label}.pub"));
        fs::write(&public_file, key.public_openssh().unwrap() + "\n").unwrap();
        assert_eq!(
            openssh_listing(&public_file),
            (key.bits(), key.fingerprint()),
            "{label}"
        );

        let encrypted = dir.path().join(format!("{label}-encrypted"));
        write_private(&encrypted, &key.private_openssh(PASSPHRASE).unwrap());
        let derived = ssh_keygen(&["-y", "-P", PASSPHRASE, "-f", path(&encrypted)]);
        assert_eq!(
            derived.split_whitespace().take(2).collect::<Vec<_>>(),
            key.public_openssh()
                .unwrap()
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>(),
            "{label}"
        );
        let wrong = Command::new("ssh-keygen")
            .args(["-y", "-P", "wrong", "-f", path(&encrypted)])
            .output()
            .unwrap();
        assert!(!wrong.status.success(), "{label}");

        let plain = dir.path().join(format!("{label}-plain"));
        write_private(&plain, &key.private_openssh_unencrypted().unwrap());
        let message = dir.path().join(format!("{label}-message"));
        fs::write(&message, b"obsidian interop").unwrap();
        ssh_keygen(&[
            "-Y",
            "sign",
            "-n",
            "file",
            "-f",
            path(&plain),
            path(&message),
        ]);
        let signature = format!("{}.sig", path(&message));
        let checked = Command::new("ssh-keygen")
            .args([
                "-Y",
                "check-novalidate",
                "-n",
                "file",
                "-f",
                path(&public_file),
            ])
            .args(["-s", &signature])
            .stdin(fs::File::open(&message).unwrap())
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
}

#[test]
fn openssh_keys_outside_scope_are_refused() {
    let dir = TempDir::new().unwrap();
    let (ecdsa, _) = openssh_key(&dir, "ecdsa", &["-t", "ecdsa", "-b", "256"], "");
    assert_eq!(
        SshKey::import(&ecdsa, None).unwrap_err(),
        SshError::Unsupported
    );
    let (ecdsa, _) = openssh_key(&dir, "ecdsa-encrypted", &["-t", "ecdsa"], PASSPHRASE);
    assert_eq!(
        SshKey::import(&ecdsa, None).unwrap_err(),
        SshError::Unsupported
    );
    let (small, _) = openssh_key(&dir, "rsa1024", &["-t", "rsa", "-b", "1024"], "");
    assert_eq!(
        SshKey::import(&small, None).unwrap_err(),
        SshError::Unsupported
    );
    let (small, _) = openssh_key(
        &dir,
        "rsa1024-encrypted",
        &["-t", "rsa", "-b", "1024"],
        PASSPHRASE,
    );
    assert_eq!(
        SshKey::import(&small, Some("wrong")).unwrap_err(),
        SshError::Unsupported
    );
}

#[test]
fn kdf_rounds_are_capped() {
    let dir = TempDir::new().unwrap();
    let (key, _) = openssh_key(&dir, "at-cap", &["-t", "ed25519", "-a", "256"], PASSPHRASE);
    assert!(SshKey::import(&key, Some(PASSPHRASE)).is_ok());
    let (key, _) = openssh_key(
        &dir,
        "above-cap",
        &["-t", "ed25519", "-a", "257"],
        PASSPHRASE,
    );
    assert_eq!(
        SshKey::import(&key, Some(PASSPHRASE)).unwrap_err(),
        SshError::KdfTooExpensive
    );
}

#[test]
fn largest_supported_openssh_rsa_key_imports() {
    let dir = TempDir::new().unwrap();
    let (private, public) = openssh_key(&dir, "rsa-max", &["-t", "rsa", "-b", "8192"], "");
    let key = SshKey::import(&private, None).unwrap();
    assert_eq!(key.bits(), 8192);
    assert_eq!(key.public_openssh().unwrap(), public.trim_end());
}
