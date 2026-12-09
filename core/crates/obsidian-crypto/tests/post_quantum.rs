use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use obsidian_crypto::{
    CryptoError, ENCAPPED_KEY_LEN, KEY_LEN, SEALING_PUBLIC_KEY_LEN, SealedBytes, SealingKey,
    SealingPublicKey, SymmetricKey, seal_bytes, seal_key,
};
use serde_json::Value;
use x_wing::Decapsulator;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

const ML_KEM_EK_LEN: usize = 1184;
const ML_KEM_DK_LEN: usize = 2400;
const ML_KEM_CT_LEN: usize = 1088;

#[allow(deprecated)]
mod expanded {
    use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, InvalidKey, MlKem768};

    pub fn decode(
        dk: [u8; super::ML_KEM_DK_LEN],
    ) -> Result<DecapsulationKey<MlKem768>, InvalidKey> {
        DecapsulationKey::<MlKem768>::from_expanded_bytes(&dk.into())
    }

    pub fn encode(key: &DecapsulationKey<MlKem768>) -> Vec<u8> {
        key.to_expanded_bytes().to_vec()
    }
}

fn vectors(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}

fn cases<'a>(vectors: &'a Value, group: &str) -> &'a Vec<Value> {
    vectors[group].as_array().unwrap()
}

#[test]
fn hpke_xwing_base_mode_matches_the_draft_vectors() {
    let vectors = vectors(include_str!(
        "../../../../spec/vectors/crypto/hpke-xwing.json"
    ));
    let case = &vectors["case"];
    assert_eq!(
        (case["kem_id"].as_u64(), case["kdf_id"].as_u64()),
        (Some(0x647a), Some(1))
    );
    assert_eq!(
        (case["aead_id"].as_u64(), case["mode"].as_u64()),
        (Some(3), Some(0))
    );
    let (private, public) = <XWingRejectNonContrib as Kem>::derive_keypair(&bytes(&case["ikmR"]));
    assert_eq!(private.to_bytes().as_slice(), bytes(&case["skRm"]));
    assert_eq!(public.to_bytes().as_slice(), bytes(&case["pkRm"]));
    let seed = SymmetricKey::from_bytes(array(&case["skRm"]));
    let recipient = SealingKey::from_seed(&seed).unwrap();
    assert_eq!(
        recipient.public_key().to_bytes().as_slice(),
        bytes(&case["pkRm"])
    );
    let shared = x_wing::DecapsulationKey::from(array::<32>(&case["skRm"]));
    let encapped: [u8; ENCAPPED_KEY_LEN] = array(&case["enc"]);
    assert_eq!(
        ml_kem::Decapsulate::decapsulate(&shared, &encapped.into()).as_slice(),
        bytes(&case["shared_secret"])
    );
    let info = bytes(&case["info"]);
    let encapped_key = <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&encapped).unwrap();
    let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        &private,
        &encapped_key,
        &info,
    )
    .unwrap();
    let encryptions = case["encryptions"].as_array().unwrap();
    assert_eq!(encryptions.len(), 10);
    for encryption in encryptions {
        let opened = context
            .open(&bytes(&encryption["ct"]), &bytes(&encryption["aad"]))
            .unwrap();
        assert_eq!(opened, bytes(&encryption["pt"]));
    }
    let first = &encryptions[0];
    let sealed = SealedBytes {
        encapped,
        ciphertext: bytes(&first["ct"]),
    };
    assert_eq!(
        recipient
            .open_bytes(&info, &bytes(&first["aad"]), &sealed)
            .unwrap()
            .as_bytes(),
        bytes(&first["pt"])
    );
    let second = &encryptions[1];
    let out_of_order = SealedBytes {
        encapped,
        ciphertext: bytes(&second["ct"]),
    };
    assert!(
        recipient
            .open_bytes(&info, &bytes(&second["aad"]), &out_of_order)
            .is_err()
    );
}

#[test]
fn xwing_matches_the_draft_known_answers() {
    let vectors = vectors(include_str!("../../../../spec/vectors/crypto/xwing.json"));
    let cases = cases(&vectors, "cases");
    assert_eq!(cases.len(), 3);
    for case in cases {
        let decapsulation = x_wing::DecapsulationKey::from(array::<32>(&case["sk"]));
        let public = decapsulation.encapsulation_key();
        assert_eq!(public.to_bytes().as_slice(), bytes(&case["pk"]));
        let (ciphertext, shared) =
            public.encapsulate_deterministic(&array::<64>(&case["eseed"]).into());
        assert_eq!(ciphertext.as_slice(), bytes(&case["ct"]));
        assert_eq!(shared.as_slice(), bytes(&case["ss"]));
        assert_eq!(
            ml_kem::Decapsulate::decapsulate(&decapsulation, &ciphertext).as_slice(),
            bytes(&case["ss"])
        );
        let seed = SymmetricKey::from_bytes(array(&case["seed"]));
        assert_eq!(
            SealingKey::from_seed(&seed)
                .unwrap()
                .public_key()
                .to_bytes()
                .as_slice(),
            bytes(&case["pk"])
        );
    }
}

#[test]
fn ml_kem_768_key_generation_matches_acvp() {
    let vectors = vectors(include_str!(
        "../../../../spec/vectors/crypto/ml-kem-768.json"
    ));
    let cases = cases(&vectors, "keygen");
    assert_eq!(cases.len(), 25);
    for case in cases {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&bytes(&case["d"]));
        seed[32..].copy_from_slice(&bytes(&case["z"]));
        let key = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        assert_eq!(
            key.encapsulation_key().to_bytes().as_slice(),
            bytes(&case["ek"])
        );
        assert_eq!(expanded::encode(&key), bytes(&case["dk"]));
    }
}

#[test]
fn ml_kem_768_encapsulation_matches_acvp() {
    let vectors = vectors(include_str!(
        "../../../../spec/vectors/crypto/ml-kem-768.json"
    ));
    let cases = cases(&vectors, "encapsulation");
    assert_eq!(cases.len(), 25);
    for case in cases {
        let ek: [u8; ML_KEM_EK_LEN] = array(&case["ek"]);
        let m: [u8; 32] = array(&case["m"]);
        let key = EncapsulationKey::<MlKem768>::new(&ek.into()).unwrap();
        let (ciphertext, shared) = key.encapsulate_deterministic(&m.into());
        assert_eq!(ciphertext.as_slice(), bytes(&case["c"]));
        assert_eq!(shared.as_slice(), bytes(&case["k"]));
    }
}

#[test]
fn ml_kem_768_decapsulation_matches_acvp_including_implicit_rejection() {
    let vectors = vectors(include_str!(
        "../../../../spec/vectors/crypto/ml-kem-768.json"
    ));
    let cases = cases(&vectors, "decapsulation");
    assert_eq!(cases.len(), 10);
    assert!(
        cases
            .iter()
            .any(|case| case["reason"] == "modified ciphertext")
    );
    for case in cases {
        let dk: [u8; ML_KEM_DK_LEN] = array(&case["dk"]);
        let c: [u8; ML_KEM_CT_LEN] = array(&case["c"]);
        let key = expanded::decode(dk).unwrap();
        assert_eq!(key.decapsulate(&c.into()).as_slice(), bytes(&case["k"]));
    }
}

#[test]
fn ml_kem_768_key_checks_refuse_malformed_keys_like_acvp() {
    let vectors = vectors(include_str!(
        "../../../../spec/vectors/crypto/ml-kem-768.json"
    ));
    let encapsulation = cases(&vectors, "encapsulationKeyCheck");
    assert_eq!(encapsulation.len(), 10);
    assert!(encapsulation.iter().any(|case| case["testPassed"] == false));
    for case in encapsulation {
        let ek: [u8; ML_KEM_EK_LEN] = array(&case["ek"]);
        let valid = case["testPassed"].as_bool().unwrap();
        assert_eq!(EncapsulationKey::<MlKem768>::new(&ek.into()).is_ok(), valid);
        let mut hybrid = [0x09u8; SEALING_PUBLIC_KEY_LEN];
        hybrid[..ML_KEM_EK_LEN].copy_from_slice(&ek);
        assert_eq!(SealingPublicKey::from_bytes(hybrid).is_ok(), valid);
    }
    let decapsulation = cases(&vectors, "decapsulationKeyCheck");
    assert_eq!(decapsulation.len(), 10);
    assert!(decapsulation.iter().any(|case| case["testPassed"] == false));
    for case in decapsulation {
        let dk: [u8; ML_KEM_DK_LEN] = array(&case["dk"]);
        let valid = case["testPassed"].as_bool().unwrap();
        assert_eq!(expanded::decode(dk).is_ok(), valid);
    }
}

#[test]
fn obsidian_sealing_keys_and_seals_match_the_recorded_vectors() {
    let vectors = vectors(include_str!("../../../../spec/vectors/crypto/sealing.json"));
    for case in cases(&vectors, "keys") {
        let seed = SymmetricKey::from_bytes(array(&case["seed_hex"]));
        assert_eq!(
            SealingKey::from_seed(&seed)
                .unwrap()
                .public_key()
                .to_bytes()
                .as_slice(),
            bytes(&case["public_hex"])
        );
    }
    let seal = &vectors["seal"];
    let recipient =
        SealingKey::from_seed(&SymmetricKey::from_bytes(array(&seal["seed_hex"]))).unwrap();
    let sealed = SealedBytes {
        encapped: array(&seal["enc_hex"]),
        ciphertext: bytes(&seal["ct_hex"]),
    };
    let info = seal["info"].as_str().unwrap().as_bytes();
    let aad = bytes(&seal["aad_hex"]);
    assert_eq!(
        recipient
            .open_bytes(info, &aad, &sealed)
            .unwrap()
            .as_bytes(),
        bytes(&seal["plaintext_hex"])
    );
    for (index, half) in [(0, "ml-kem"), (ENCAPPED_KEY_LEN - 1, "x25519")] {
        let mut tampered = sealed.clone();
        tampered.encapped[index] ^= 1;
        assert!(
            recipient.open_bytes(info, &aad, &tampered).is_err(),
            "{half} half"
        );
    }
}

fn low_order_x25519_points() -> Vec<[u8; 32]> {
    curve25519_dalek::constants::X25519_LOW_ORDER_POINTS
        .iter()
        .flat_map(|point| {
            let mut high = point.to_bytes();
            high[31] |= 0x80;
            [point.to_bytes(), high]
        })
        .collect()
}

#[test]
fn a_non_contributory_x25519_half_is_refused_by_the_kem() {
    let seed = [6u8; KEY_LEN];
    let recipient = SealingKey::from_seed(&SymmetricKey::from_bytes(seed)).unwrap();
    let key = SymmetricKey::from_bytes([7; KEY_LEN]);
    let sealed = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
    let private = <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&seed).unwrap();
    for point in low_order_x25519_points() {
        let mut tampered = sealed.clone();
        tampered.encapped[ENCAPPED_KEY_LEN - 32..].copy_from_slice(&point);
        let encapped =
            <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&tampered.encapped).unwrap();
        assert!(XWingRejectNonContrib::decap(&private, None, &encapped).is_err());
        assert_eq!(
            recipient.open_key(b"info", b"aad", &tampered).err(),
            Some(CryptoError::Decrypt)
        );
    }
}

#[test]
fn a_low_order_x25519_recipient_half_is_refused() {
    let public = SealingKey::from_seed(&SymmetricKey::from_bytes([5; KEY_LEN]))
        .unwrap()
        .public_key()
        .to_bytes();
    assert!(SealingPublicKey::from_bytes(public).is_ok());
    for point in low_order_x25519_points() {
        let mut bytes = public;
        bytes[SEALING_PUBLIC_KEY_LEN - 32..].copy_from_slice(&point);
        assert_eq!(
            SealingPublicKey::from_bytes(bytes).err(),
            Some(CryptoError::InvalidPublicKey)
        );
    }
}

#[test]
fn encapped_keys_of_the_wrong_length_are_refused() {
    let recipient = SealingKey::from_seed(&SymmetricKey::from_bytes([8; KEY_LEN])).unwrap();
    let sealed = seal_bytes(&recipient.public_key(), b"info", b"aad", b"payload").unwrap();
    for len in [32, ENCAPPED_KEY_LEN - 1, ENCAPPED_KEY_LEN + 1] {
        assert!(<XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&vec![1; len]).is_err());
    }
    assert!(<XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&sealed.encapped).is_ok());
}

#[test]
fn a_seal_opens_only_under_its_own_info_and_aad() {
    let recipient = SealingKey::from_seed(&SymmetricKey::from_bytes([9; KEY_LEN])).unwrap();
    let key = SymmetricKey::from_bytes([7; KEY_LEN]);
    let sealed = seal_key(
        &recipient.public_key(),
        b"obsidian/v1/rotation-blob",
        b"aad",
        &key,
    )
    .unwrap();
    assert!(
        recipient
            .open_key(b"obsidian/v1/rotation-blob", b"aad", &sealed)
            .is_ok()
    );
    for (info, aad) in [
        (&b"obsidian/v1/recovery-blob"[..], &b"aad"[..]),
        (b"obsidian/v1/account-slot", b"aad"),
        (b"obsidian/v1/rotation-blob", b"other aad"),
    ] {
        assert_eq!(
            recipient.open_key(info, aad, &sealed).err(),
            Some(CryptoError::Decrypt)
        );
    }
}
