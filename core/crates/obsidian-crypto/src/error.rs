#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("the system random number generator failed")]
    Random,
    #[error("the key is not derived for encryption")]
    WrongPurpose,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
    #[error("password key derivation failed")]
    PasswordKdf,
    #[error("the device wrapping key refused the operation")]
    DeviceKey,
    #[error("the public key is invalid")]
    InvalidPublicKey,
    #[error("the signature does not verify")]
    Signature,
}
