use std::sync::OnceLock;

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use obsidian_ssh::{
    KeyType, NewKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SignAlgorithm, SignFlags,
    SshError, SshKey,
};
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
use ssh_key::{Algorithm, HashAlg, PublicKey, Signature};

fn rsa_3072() -> &'static SshKey {
    static KEY: OnceLock<SshKey> = OnceLock::new();
    KEY.get_or_init(|| SshKey::generate(NewKey::Rsa3072, "rsa-3072-comment").unwrap())
}

fn rsa_4096() -> &'static SshKey {
    static KEY: OnceLock<SshKey> = OnceLock::new();
    KEY.get_or_init(|| SshKey::generate(NewKey::Rsa4096, "rsa-4096-comment").unwrap())
}

fn rsa_public_from_blob(blob: &[u8]) -> RsaPublicKey {
    let public = PublicKey::from_bytes(blob).unwrap();
    let rsa = public.key_data().rsa().unwrap();
    let n = BoxedUint::from_be_slice_vartime(rsa.n.as_positive_bytes().unwrap());
    let e = BoxedUint::from_be_slice_vartime(rsa.e.as_positive_bytes().unwrap());
    RsaPublicKey::new(n, e).unwrap()
}

fn synthetic_ecdsa_public_blob() -> Vec<u8> {
    let mut blob = Vec::new();
    let algorithm = b"ecdsa-sha2-nistp256";
    let curve = b"nistp256";
    let mut point = vec![0x04; 65];
    point[1] = 0x11;
    for part in [algorithm.as_slice(), curve.as_slice(), point.as_slice()] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    blob
}

#[test]
fn canonical_public_identity_omits_comment() {
    for key in [
        &SshKey::generate(NewKey::Ed25519, "laptop@obsidian").unwrap(),
        rsa_3072(),
    ] {
        let with_comment = key.public_openssh().unwrap();
        let canonical = key.canonical_public_openssh().unwrap();
        let blob = key.public_key_blob().unwrap();

        assert!(with_comment.ends_with(key.comment()));
        assert!(!canonical.contains(key.comment()));
        assert_eq!(canonical.split_whitespace().count(), 2);
        assert_eq!(
            PublicKey::from_openssh(&canonical)
                .unwrap()
                .to_bytes()
                .unwrap(),
            blob
        );
        assert_eq!(PublicKey::from_bytes(&blob).unwrap().comment(), "");
    }
}

#[test]
fn sign_flags_and_algorithms_validate_combinations() {
    assert_eq!(SignFlags::from_bits(0), Ok(SignFlags::Default));
    assert_eq!(
        SignFlags::from_bits(SSH_AGENT_RSA_SHA2_256),
        Ok(SignFlags::RsaSha256)
    );
    assert_eq!(
        SignFlags::from_bits(SSH_AGENT_RSA_SHA2_512),
        Ok(SignFlags::RsaSha512)
    );
    for invalid in [
        0x01,
        SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
        0x08,
        0x10,
        u32::MAX,
    ] {
        assert_eq!(
            SignFlags::from_bits(invalid),
            Err(SshError::UnsupportedFlags)
        );
    }

    assert_eq!(
        SignAlgorithm::for_key(KeyType::Ed25519, SignFlags::Default),
        Ok(SignAlgorithm::Ed25519)
    );
    assert_eq!(SignAlgorithm::Ed25519.as_str(), "ssh-ed25519");
    assert_eq!(
        SignAlgorithm::for_key(KeyType::Ed25519, SignFlags::RsaSha256),
        Err(SshError::UnsupportedFlags)
    );
    assert_eq!(
        SignAlgorithm::for_key(KeyType::Ed25519, SignFlags::RsaSha512),
        Err(SshError::UnsupportedFlags)
    );

    assert_eq!(
        SignAlgorithm::for_key(KeyType::Rsa, SignFlags::Default),
        Err(SshError::UnsupportedFlags)
    );
    assert_eq!(
        SignAlgorithm::for_key(KeyType::Rsa, SignFlags::RsaSha256),
        Ok(SignAlgorithm::RsaSha256)
    );
    assert_eq!(SignAlgorithm::RsaSha256.as_str(), "rsa-sha2-256");
    assert_eq!(
        SignAlgorithm::for_key(KeyType::Rsa, SignFlags::RsaSha512),
        Ok(SignAlgorithm::RsaSha512)
    );
    assert_eq!(SignAlgorithm::RsaSha512.as_str(), "rsa-sha2-512");

    for flag in [
        SignFlags::Default,
        SignFlags::RsaSha256,
        SignFlags::RsaSha512,
    ] {
        assert_eq!(
            SignAlgorithm::for_key(KeyType::MlDsa44Ed25519, flag),
            Err(SshError::Unsupported)
        );
    }
}

#[test]
fn ed25519_signing_produces_verifiable_wire_signature() {
    let key = SshKey::generate(NewKey::Ed25519, "ed25519-test").unwrap();
    let blob = key.public_key_blob().unwrap();
    let public = PublicKey::from_bytes(&blob).unwrap();
    let verifying = VerifyingKey::from_bytes(&public.key_data().ed25519().unwrap().0).unwrap();

    for payload in [b"".as_slice(), b"hello ssh-agent", &[0u8, 0xff, 0x42, 0x13]] {
        let wire = key.sign(&blob, payload, 0).unwrap();
        let repeated = key.sign(&blob, payload, 0).unwrap();
        assert_eq!(wire, repeated);

        let parsed = Signature::try_from(wire.as_slice()).unwrap();
        assert_eq!(parsed.algorithm(), Algorithm::Ed25519);
        assert_eq!(parsed.as_bytes().len(), 64);

        let raw: [u8; 64] = parsed.as_bytes().try_into().unwrap();
        let signature = Ed25519Signature::from_bytes(&raw);
        verifying.verify_strict(payload, &signature).unwrap();
        assert!(verifying.verify_strict(b"tampered", &signature).is_err());
    }
}

#[test]
fn ed25519_signing_refuses_nonzero_flags() {
    let key = SshKey::generate(NewKey::Ed25519, "ed25519-flags").unwrap();
    let blob = key.public_key_blob().unwrap();
    for flags in [
        0x01,
        SSH_AGENT_RSA_SHA2_256,
        SSH_AGENT_RSA_SHA2_512,
        SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
        0x08,
        u32::MAX,
    ] {
        assert_eq!(
            key.sign(&blob, b"data", flags),
            Err(SshError::UnsupportedFlags)
        );
    }
}

#[test]
fn rsa_signing_supports_sha256_and_sha512_and_verifies() {
    for key in [rsa_3072(), rsa_4096()] {
        let blob = key.public_key_blob().unwrap();
        let rsa_public = rsa_public_from_blob(&blob);
        let payload = b"obsidian ssh rsa payload";

        let sig256_wire = key.sign(&blob, payload, SSH_AGENT_RSA_SHA2_256).unwrap();
        let sig256 = Signature::try_from(sig256_wire.as_slice()).unwrap();
        assert_eq!(
            sig256.algorithm(),
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            }
        );
        rsa_public
            .pkcs1v15_verify::<rsa::sha2::Sha256>(payload, sig256.as_bytes())
            .unwrap();
        assert!(
            rsa_public
                .pkcs1v15_verify::<rsa::sha2::Sha512>(payload, sig256.as_bytes())
                .is_err()
        );
        assert!(
            rsa_public
                .pkcs1v15_verify::<rsa::sha2::Sha256>(b"wrong", sig256.as_bytes())
                .is_err()
        );

        let sig512_wire = key.sign(&blob, payload, SSH_AGENT_RSA_SHA2_512).unwrap();
        let sig512 = Signature::try_from(sig512_wire.as_slice()).unwrap();
        assert_eq!(
            sig512.algorithm(),
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            }
        );
        rsa_public
            .pkcs1v15_verify::<rsa::sha2::Sha512>(payload, sig512.as_bytes())
            .unwrap();
        assert!(
            rsa_public
                .pkcs1v15_verify::<rsa::sha2::Sha256>(payload, sig512.as_bytes())
                .is_err()
        );
    }
}

#[test]
fn rsa_signing_refuses_sha1_and_unsupported_flags() {
    let key = rsa_3072();
    let blob = key.public_key_blob().unwrap();
    for flags in [
        0,
        0x01,
        SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
        SSH_AGENT_RSA_SHA2_256 | 0x01,
        SSH_AGENT_RSA_SHA2_512 | 0x08,
        u32::MAX,
    ] {
        assert_eq!(
            key.sign(&blob, b"data", flags),
            Err(SshError::UnsupportedFlags)
        );
    }
}

#[test]
fn signing_refuses_mismatched_and_ecdsa_public_key_identities() {
    let ed_a = SshKey::generate(NewKey::Ed25519, "a").unwrap();
    let ed_b = SshKey::generate(NewKey::Ed25519, "b").unwrap();
    let rsa = rsa_3072();

    let ed_a_blob = ed_a.public_key_blob().unwrap();
    let ed_b_blob = ed_b.public_key_blob().unwrap();
    let rsa_blob = rsa.public_key_blob().unwrap();
    let ecdsa_blob = synthetic_ecdsa_public_blob();

    let mut flipped = ed_a_blob.clone();
    *flipped.last_mut().unwrap() ^= 0x01;
    let mut with_trailing = ed_a_blob.clone();
    with_trailing.extend_from_slice(b" a");
    let truncated = &ed_a_blob[..ed_a_blob.len() - 1];

    for wrong in [
        [].as_slice(),
        &ed_b_blob,
        &rsa_blob,
        &ecdsa_blob,
        &flipped,
        &with_trailing,
        truncated,
    ] {
        assert_eq!(
            ed_a.sign(wrong, b"msg", 0),
            Err(SshError::PublicKeyMismatch)
        );
    }

    let mut rsa_flipped = rsa_blob.clone();
    *rsa_flipped.last_mut().unwrap() ^= 0x01;
    for wrong in [[].as_slice(), &ed_a_blob, &ecdsa_blob, &rsa_flipped] {
        assert_eq!(
            rsa.sign(wrong, b"msg", SSH_AGENT_RSA_SHA2_512),
            Err(SshError::PublicKeyMismatch)
        );
    }
}
