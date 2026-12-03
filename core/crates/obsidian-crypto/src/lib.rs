#[cfg(feature = "hpke-libsodium")]
compile_error!(
    "the libsodium sealing backend is not implemented; ADR 0002 keeps it as a gated fallback"
);

#[cfg(not(any(feature = "hpke-rustcrypto", feature = "hpke-libsodium")))]
compile_error!("select a sealing backend: enable the hpke-rustcrypto feature");

mod aead;
mod agreement;
mod asymmetric;
mod error;
mod key;
mod keywrap;
mod password;
mod recovery;
mod stream;
mod suite;

pub use aead::{NONCE_LEN, Nonce, Plaintext, TAG_LEN, decrypt, encrypt};
pub use agreement::{
    AGREEMENT_PUBLIC_KEY_LEN, AGREEMENT_SHARED_SECRET_LEN, DEVICE_AGREEMENT_LABEL,
    DeviceKeyAgreement, unwrap_with_agreement, wrap_with_agreement,
};
pub use asymmetric::{
    ENCAPPED_KEY_LEN, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SIGNATURE_LEN, SealedBytes,
    SealedKey, SealingKey, SealingPublicKey, Signature, SigningKey, VerifyingKey, seal_bytes,
    seal_key,
};
pub use error::CryptoError;
pub use key::{
    KEY_LEN, Purpose, RECOVERY_ID_LABEL, RecoveryId, SubKey, SymmetricKey, USER_KEY_ID_LABEL,
    random_bytes, sha256,
};
pub use keywrap::{
    DeviceKeyKind, DeviceWrappingKey, WRAPPED_KEY_LEN, decrypt_keys, encrypt_keys, unwrap_key,
    unwrap_keys_with_device, unwrap_with_device, wrap_key, wrap_keys_with_device, wrap_with_device,
};
pub use password::{Argon2Profile, SALT_LEN, derive_password_key, normalize_password};
pub use recovery::{
    RK_CHECK_LABEL, RK_CHECK_LEN, RK_GROUP_LEN, RK_SYMBOLS, RecoveryKey, RecoveryKeyError,
};
pub use stream::{STREAM_NONCE_LEN, open_chunk, seal_chunk};
pub use suite::Suite;
