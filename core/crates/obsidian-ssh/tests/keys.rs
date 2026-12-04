use std::sync::OnceLock;

use obsidian_ssh::{Advisory, KeyType, MAX_OPENSSH_LEN, NewKey, SshError, SshKey};
use ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{LineEnding, PrivateKey};

const KIND: &str = "PRIVATE KEY";

fn rsa_3072() -> &'static SshKey {
    static KEY: OnceLock<SshKey> = OnceLock::new();
    KEY.get_or_init(|| SshKey::generate(NewKey::Rsa3072, "rsa").unwrap())
}

#[test]
fn ed25519_is_the_default_and_rsa_is_compatibility() {
    assert_eq!(NewKey::default(), NewKey::Ed25519);
    assert!(!NewKey::Ed25519.is_compatibility());
    assert!(NewKey::Rsa3072.is_compatibility());
    assert!(NewKey::Rsa4096.is_compatibility());
    assert!(!NewKey::OFFERED.contains(&NewKey::MlDsa44Ed25519));
}

#[test]
fn hybrid_generation_is_unavailable() {
    assert_eq!(
        SshKey::generate(NewKey::MlDsa44Ed25519, "").unwrap_err(),
        SshError::Unavailable
    );
    assert_eq!(NewKey::MlDsa44Ed25519.key_type(), KeyType::MlDsa44Ed25519);
}

#[test]
fn advisories_follow_the_key_type() {
    assert_eq!(KeyType::Rsa.advisory(), Advisory::NotQuantumResistant);
    assert!(KeyType::Rsa.advisory().is_warning());
    assert_eq!(
        KeyType::Ed25519.advisory(),
        Advisory::Ed25519NotQuantumResistant
    );
    assert!(!KeyType::Ed25519.advisory().is_warning());
    assert_eq!(
        Advisory::NotQuantumResistant.message(),
        "RSA and ECDSA keys are not quantum-resistant. CISA, NSA and NIST advise preparing to move to post-quantum cryptography. Prefer Ed25519."
    );
    assert_eq!(
        Advisory::Ed25519NotQuantumResistant.message(),
        "Ed25519 is not quantum-resistant either; it is the most widely supported modern key."
    );
}

#[test]
fn generated_ed25519_key_has_metadata() {
    let key = SshKey::generate(NewKey::Ed25519, "laptop").unwrap();
    assert_eq!(key.key_type(), KeyType::Ed25519);
    assert_eq!(key.bits(), 256);
    assert_eq!(key.comment(), "laptop");
    assert!(key.fingerprint().starts_with("SHA256:"));
    assert_eq!(key.fingerprint().len(), "SHA256:".len() + 43);
    assert!(
        key.public_openssh()
            .unwrap()
            .starts_with("ssh-ed25519 AAAA")
    );
    assert!(key.public_openssh().unwrap().ends_with(" laptop"));
}

#[test]
fn generated_keys_differ() {
    let first = SshKey::generate(NewKey::Ed25519, "").unwrap();
    let second = SshKey::generate(NewKey::Ed25519, "").unwrap();
    assert_ne!(first.fingerprint(), second.fingerprint());
}

#[test]
fn generated_rsa_keys_have_their_size() {
    assert_eq!(rsa_3072().key_type(), KeyType::Rsa);
    assert_eq!(rsa_3072().bits(), 3072);
    let key = SshKey::generate(NewKey::Rsa4096, "").unwrap();
    assert_eq!(key.bits(), 4096);
    assert!(key.public_openssh().unwrap().starts_with("ssh-rsa AAAA"));
}

#[test]
fn encrypted_export_round_trips() {
    for key in [&SshKey::generate(NewKey::Ed25519, "a").unwrap(), rsa_3072()] {
        let exported = key.private_openssh("correct horse").unwrap();
        assert_eq!(
            SshKey::import(&exported, None).unwrap_err(),
            SshError::PassphraseRequired
        );
        assert_eq!(
            SshKey::import(&exported, Some("wrong horse")).unwrap_err(),
            SshError::WrongPassphrase
        );
        let imported = SshKey::import(&exported, Some("correct horse")).unwrap();
        assert_eq!(imported.fingerprint(), key.fingerprint());
        assert_eq!(imported.bits(), key.bits());
        assert_eq!(imported.comment(), key.comment());
    }
}

#[test]
fn unencrypted_export_round_trips() {
    let key = SshKey::generate(NewKey::Ed25519, "b").unwrap();
    let exported = key.private_openssh_unencrypted().unwrap();
    assert!(exported.starts_with("-----BEGIN OPENSSH "));
    let imported = SshKey::import(&exported, Some("ignored")).unwrap();
    assert_eq!(imported.fingerprint(), key.fingerprint());
}

#[test]
fn encrypted_export_needs_a_passphrase() {
    let key = SshKey::generate(NewKey::Ed25519, "").unwrap();
    assert_eq!(
        key.private_openssh("").unwrap_err(),
        SshError::EmptyPassphrase
    );
}

#[test]
fn comments_with_control_characters_are_rejected() {
    assert_eq!(
        SshKey::generate(NewKey::Ed25519, "a\nssh-ed25519 AAAA").unwrap_err(),
        SshError::InvalidComment
    );
}

#[test]
fn malformed_input_is_rejected() {
    let valid = SshKey::generate(NewKey::Ed25519, "")
        .unwrap()
        .private_openssh_unencrypted()
        .unwrap();
    let body: Vec<&str> = valid.lines().collect();
    let truncated = format!(
        "{}\n{}\n{}\n",
        body[0],
        &body[1][..20],
        body[body.len() - 1]
    );
    let oversized = "A".repeat(MAX_OPENSSH_LEN + 1);
    let armored = |label: &str, body: &str| {
        format!("-----BEGIN {label} {KIND}-----\n{body}-----END {label} {KIND}-----\n")
    };
    for input in [
        "",
        "not a key",
        &armored("OPENSSH", ""),
        &armored("OPENSSH", "!!!!\n"),
        &armored("RSA", "AAAA\n"),
        &truncated,
        &oversized,
        &valid.replace("BEGIN OPENSSH", "BEGIN OPENSSL"),
    ] {
        assert_eq!(
            SshKey::import(input, None).unwrap_err(),
            SshError::Malformed,
            "{input:?}"
        );
    }
}

#[test]
fn flipped_bytes_never_import_as_a_different_key() {
    let key = SshKey::generate(NewKey::Ed25519, "").unwrap();
    let valid = key.private_openssh_unencrypted().unwrap();
    let lines: Vec<&str> = valid.lines().collect();
    for line in 1..lines.len() - 1 {
        for column in 0..lines[line].len() {
            let mut corrupted: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
            let replacement = if &lines[line][column..=column] == "A" {
                "B"
            } else {
                "A"
            };
            corrupted[line].replace_range(column..=column, replacement);
            let input = corrupted.join("\n") + "\n";
            if let Ok(imported) = SshKey::import(&input, None) {
                assert_eq!(imported.fingerprint(), key.fingerprint());
            }
        }
    }
}

fn reencode(data: KeypairData) -> String {
    PrivateKey::new(data, "")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap()
        .to_string()
}

fn parsed(key: &SshKey) -> PrivateKey {
    PrivateKey::from_openssh(key.private_openssh_unencrypted().unwrap()).unwrap()
}

#[test]
fn inconsistent_rsa_keys_are_rejected() {
    let original = parsed(rsa_3072()).key_data().rsa().unwrap().clone();
    let other = SshKey::generate(NewKey::Rsa3072, "").unwrap();
    let other = parsed(&other).key_data().rsa().unwrap().clone();
    let corruptions: [fn(&mut RsaKeypair, &RsaKeypair); 4] = [
        |pair, _| pair.private.iqmp = pair.private.q.clone(),
        |pair, _| pair.private.d = pair.private.p.clone(),
        |pair, other| pair.private.p = other.private.p.clone(),
        |pair, other| pair.private.d = other.private.d.clone(),
    ];
    for corrupt in corruptions {
        let mut pair = original.clone();
        corrupt(&mut pair, &other);
        assert_eq!(
            SshKey::import(&reencode(KeypairData::Rsa(pair)), None).unwrap_err(),
            SshError::Malformed
        );
    }
    assert!(SshKey::import(&reencode(KeypairData::Rsa(original)), None).is_ok());
}

#[test]
fn ed25519_key_with_a_foreign_public_half_is_rejected() {
    let first = SshKey::generate(NewKey::Ed25519, "").unwrap();
    let second = SshKey::generate(NewKey::Ed25519, "").unwrap();
    let mixed = Ed25519Keypair {
        public: parsed(&second).key_data().ed25519().unwrap().public,
        private: parsed(&first).key_data().ed25519().unwrap().private.clone(),
    };
    assert_eq!(
        SshKey::import(&reencode(KeypairData::Ed25519(mixed)), None).unwrap_err(),
        SshError::Malformed
    );
}
