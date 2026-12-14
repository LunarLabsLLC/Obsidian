#![cfg(unix)]

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use obsidian_ssh::agent::{
    AgentHandler, AgentIdentity, AgentRequest, AgentResponse, SignRequest, dispatch_frame,
    read_frame_payload, serve_one,
};
use obsidian_ssh::{
    KeyType, NewKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SignFlags, SshError, SshKey,
};
use ssh_key::{HashAlg, LineEnding, PublicKey, Signature, SshSig};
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

fn verify_sshsig_with_openssh(
    dir: &TempDir,
    label: &str,
    key: &SshKey,
    hash_alg: HashAlg,
    message: &[u8],
    wire_signature: &[u8],
) {
    let public = PublicKey::from_bytes(&key.public_key_blob().unwrap()).unwrap();
    let signature = Signature::try_from(wire_signature).unwrap();
    let sshsig = SshSig::new(public.key_data().clone(), "file", hash_alg, signature).unwrap();
    let pem = sshsig.to_pem(LineEnding::LF).unwrap();

    let sig_file = dir.path().join(format!("{label}.sig"));
    fs::write(&sig_file, pem).unwrap();

    let allowed = dir.path().join(format!("{label}.allowed_signers"));
    fs::write(
        &allowed,
        format!(
            "test@obsidian {}\n",
            key.canonical_public_openssh().unwrap()
        ),
    )
    .unwrap();

    let msg_file = dir.path().join(format!("{label}.msg"));
    fs::write(&msg_file, message).unwrap();

    let verified = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            path(&allowed),
            "-I",
            "test@obsidian",
            "-n",
            "file",
            "-s",
            path(&sig_file),
        ])
        .stdin(fs::File::open(&msg_file).unwrap())
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{label}: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn ed25519_signing_matches_openssh_byte_for_byte_and_verifies() {
    let dir = TempDir::new().unwrap();
    let key = SshKey::generate(NewKey::Ed25519, "interop-ed25519").unwrap();
    let plain = dir.path().join("ed25519-plain");
    write_private(&plain, &key.private_openssh_unencrypted().unwrap());

    let derived = ssh_keygen(&["-y", "-f", path(&plain)]);
    let canonical_derived = derived
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(canonical_derived, key.canonical_public_openssh().unwrap());

    let message = b"obsidian ed25519 sshsig interop";
    let msg_file = dir.path().join("ed25519.msg");
    fs::write(&msg_file, message).unwrap();
    ssh_keygen(&[
        "-Y",
        "sign",
        "-n",
        "file",
        "-f",
        path(&plain),
        path(&msg_file),
    ]);
    let openssh_pem = fs::read_to_string(format!("{}.sig", path(&msg_file))).unwrap();
    let openssh_sig = SshSig::from_pem(&openssh_pem).unwrap();

    let signed_data = SshSig::signed_data("file", openssh_sig.hash_alg(), message).unwrap();
    let wire_sig = key
        .sign(&key.public_key_blob().unwrap(), &signed_data, 0)
        .unwrap();
    let expected_wire = Vec::<u8>::try_from(openssh_sig.signature().clone()).unwrap();
    assert_eq!(wire_sig, expected_wire);

    verify_sshsig_with_openssh(
        &dir,
        "ed25519-verify",
        &key,
        openssh_sig.hash_alg(),
        message,
        &wire_sig,
    );
}

#[test]
fn rsa_sha256_and_sha512_signing_verify_with_openssh() {
    let dir = TempDir::new().unwrap();
    let key = SshKey::generate(NewKey::Rsa3072, "interop-rsa").unwrap();
    let plain = dir.path().join("rsa-plain");
    write_private(&plain, &key.private_openssh_unencrypted().unwrap());

    let derived = ssh_keygen(&["-y", "-f", path(&plain)]);
    let canonical_derived = derived
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(canonical_derived, key.canonical_public_openssh().unwrap());

    let message = b"obsidian rsa sshsig interop";
    let blob = key.public_key_blob().unwrap();

    let signed_sha256 = SshSig::signed_data("file", HashAlg::Sha256, message).unwrap();
    let wire_sha256 = key
        .sign(&blob, &signed_sha256, SSH_AGENT_RSA_SHA2_256)
        .unwrap();
    verify_sshsig_with_openssh(
        &dir,
        "rsa-sha256",
        &key,
        HashAlg::Sha256,
        message,
        &wire_sha256,
    );

    let signed_sha512 = SshSig::signed_data("file", HashAlg::Sha512, message).unwrap();
    let wire_sha512 = key
        .sign(&blob, &signed_sha512, SSH_AGENT_RSA_SHA2_512)
        .unwrap();
    verify_sshsig_with_openssh(
        &dir,
        "rsa-sha512",
        &key,
        HashAlg::Sha512,
        message,
        &wire_sha512,
    );

    let msg_file = dir.path().join("rsa-openssh.msg");
    fs::write(&msg_file, message).unwrap();
    ssh_keygen(&[
        "-Y",
        "sign",
        "-n",
        "file",
        "-f",
        path(&plain),
        path(&msg_file),
    ]);
    let openssh_pem = fs::read_to_string(format!("{}.sig", path(&msg_file))).unwrap();
    let openssh_sig = SshSig::from_pem(&openssh_pem).unwrap();
    let expected_wire = Vec::<u8>::try_from(openssh_sig.signature().clone()).unwrap();
    assert_eq!(wire_sha512, expected_wire);

    assert_eq!(
        key.sign(&blob, &signed_sha512, 0),
        Err(SshError::UnsupportedFlags)
    );
}

struct InteropAgent<'a> {
    keys: Vec<&'a SshKey>,
}

impl AgentHandler for InteropAgent<'_> {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        self.keys
            .iter()
            .map(|key| AgentIdentity::from_key(key))
            .collect()
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError> {
        let key = self
            .keys
            .iter()
            .copied()
            .find(|candidate| {
                candidate
                    .public_key_blob()
                    .map(|blob| blob == request.key_blob)
                    .unwrap_or(false)
            })
            .ok_or(SshError::PublicKeyMismatch)?;
        key.sign(&request.key_blob, &request.data, request.flags.bits())
    }
}

fn decode_openssh_pub_blob(public: &str) -> Vec<u8> {
    let encoded = public.split_whitespace().nth(1).unwrap().as_bytes();
    let decode_char = |byte: u8| match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("invalid base64 byte {byte}"),
    };
    let mut out = Vec::with_capacity((encoded.len() / 4) * 3);
    for chunk in encoded.as_chunks::<4>().0 {
        let a = u32::from(decode_char(chunk[0]));
        let b = u32::from(decode_char(chunk[1]));
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] != b'=' {
            let c = u32::from(decode_char(chunk[2]));
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk[3] != b'=' {
                let d = u32::from(decode_char(chunk[3]));
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    out
}

#[test]
fn agent_framing_and_ecdsa_refusal_interoperate_with_openssh() {
    let dir = TempDir::new().unwrap();
    let ed = SshKey::generate(NewKey::Ed25519, "agent-ed").unwrap();
    let rsa = SshKey::generate(NewKey::Rsa3072, "agent-rsa").unwrap();
    let (_, ecdsa_pub) = openssh_key(&dir, "agent-ecdsa", &["-t", "ecdsa", "-b", "256"], "");
    let ecdsa_blob = decode_openssh_pub_blob(&ecdsa_pub);

    assert_eq!(
        ed.sign(&ecdsa_blob, b"data", 0),
        Err(SshError::PublicKeyMismatch)
    );

    let mut handler = InteropAgent {
        keys: vec![&ed, &rsa],
    };

    let ecdsa_req = AgentRequest::Sign(SignRequest {
        key_blob: ecdsa_blob,
        data: b"data".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        AgentResponse::decode_frame(&dispatch_frame(&mut handler, &ecdsa_req).unwrap()),
        Ok(AgentResponse::Failure)
    );

    let message = b"obsidian agent framing interop";
    let signed_data = SshSig::signed_data("file", HashAlg::Sha512, message).unwrap();

    let mut wire_in = Vec::new();
    wire_in.extend_from_slice(&AgentRequest::RequestIdentities.encode_frame().unwrap());
    wire_in.extend_from_slice(
        &AgentRequest::Sign(SignRequest {
            key_blob: ed.public_key_blob().unwrap(),
            data: signed_data.clone(),
            flags: SignFlags::Default,
        })
        .encode_frame()
        .unwrap(),
    );
    wire_in.extend_from_slice(
        &AgentRequest::Sign(SignRequest {
            key_blob: rsa.public_key_blob().unwrap(),
            data: signed_data,
            flags: SignFlags::RsaSha512,
        })
        .encode_frame()
        .unwrap(),
    );

    let mut reader = Cursor::new(wire_in);
    let mut wire_out = Vec::new();
    while serve_one(&mut reader, &mut wire_out, &mut handler).unwrap() {}

    let mut responses = Cursor::new(wire_out);
    let ids = AgentResponse::decode_payload(&read_frame_payload(&mut responses).unwrap().unwrap())
        .unwrap();
    assert_eq!(
        ids,
        AgentResponse::Identities(vec![
            AgentIdentity::from_key(&ed).unwrap(),
            AgentIdentity::from_key(&rsa).unwrap(),
        ])
    );

    let AgentResponse::SignResponse(ed_sig) =
        AgentResponse::decode_payload(&read_frame_payload(&mut responses).unwrap().unwrap())
            .unwrap()
    else {
        panic!("expected ed25519 signature response");
    };
    verify_sshsig_with_openssh(&dir, "agent-ed", &ed, HashAlg::Sha512, message, &ed_sig);

    let AgentResponse::SignResponse(rsa_sig) =
        AgentResponse::decode_payload(&read_frame_payload(&mut responses).unwrap().unwrap())
            .unwrap()
    else {
        panic!("expected rsa signature response");
    };
    verify_sshsig_with_openssh(&dir, "agent-rsa", &rsa, HashAlg::Sha512, message, &rsa_sig);
}
