use obsidian_crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SshError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("this key type cannot be generated yet")]
    Unavailable,
    #[error("the key type or size is not supported")]
    Unsupported,
    #[error("the input is not a valid OpenSSH private key")]
    Malformed,
    #[error("the key is encrypted and needs its passphrase")]
    PassphraseRequired,
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    #[error("the key decrypted but its contents are damaged")]
    Damaged,
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    #[error("the key's passphrase work factor is above the supported limit")]
    KdfTooExpensive,
    #[error("the comment contains a control character")]
    InvalidComment,
    #[error("the key could not be generated")]
    Generation,
    #[error("the key could not be encoded")]
    Encoding,
    #[error("the requested public key does not match this key")]
    PublicKeyMismatch,
    #[error("the requested signature flags are not supported")]
    UnsupportedFlags,
    #[error("the signature could not be created")]
    Signing,
    #[error("the request was denied")]
    Denied,
}
