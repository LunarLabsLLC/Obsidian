use obsidian_crypto::CryptoError;
use obsidian_vault::{CounterDrift, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    #[error("the data exceeds the size limit")]
    TooLarge,
    #[error("the vault upload exceeds the inline sync limit")]
    UploadTooLarge,
    #[error("the data is not valid CBOR or misses a field")]
    Malformed,
    #[error("the data is not in deterministic CBOR encoding")]
    NonCanonical,
    #[error("unsupported wire format version")]
    UnsupportedVersion,
    #[error("unsupported cryptographic suite")]
    UnsupportedSuite,
    #[error("a field holds a value outside the accepted range")]
    InvalidField,
    #[error("the proof or payload failed cryptographic verification")]
    Tampered,
    #[error("the proof timestamp is outside the allowed clock window")]
    Expired,
    #[error("the server presented a different hash at a pinned sequence")]
    Fork,
    #[error("the server vault list differs from the signed registry")]
    MissingVault,
    #[error("the response does not extend the current request or sync state")]
    StaleResponse,
    #[error("an authenticated sync head advanced during the pull")]
    HeadAdvanced,
    #[error("the receipt device counter differs from the local counter")]
    Counter(CounterDrift),
    #[error("the unlock credential did not verify")]
    WrongCredential,
    #[error("the typed verification code is not the one the new device shows")]
    WrongCode,
    #[error("this pairing request was already used or is over")]
    PairingOver,
    #[error("the new device may already have finished pairing; check the device list")]
    PairingUnconfirmed,
    #[error("this device got new keys after the code was shown; start again on the new device")]
    PairingKeysChanged,
    #[error("the pairing request belongs to another server")]
    OtherServer,
    #[error("the approving device sent no Secret Key; update it")]
    NoSecretKey,
    #[error("the device in use cannot be removed")]
    NotRemovable,
    #[error("the device was already removed from the account")]
    AlreadyRemoved,
    #[error(
        "the account has new keys, but its password was changed on another device; repeat this on the device with the new password"
    )]
    PasswordChangedElsewhere,
    #[error(
        "the password of this account was changed on another device, so this was not done; repeat it on the device with the new password"
    )]
    PasswordOutdated,
    #[error(
        "the sign-in data the server keeps for this account does not fit its keys, so someone may have replaced it; on a device you already use, replace the account keys and remove every device you do not know"
    )]
    SignInReplaced,
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
