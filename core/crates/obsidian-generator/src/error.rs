use obsidian_crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GeneratorError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the length is outside the allowed range")]
    InvalidLength,
    #[error("no character class is selected")]
    NoCharacterClass,
    #[error("a selected character class has no characters left after exclusions")]
    EmptyCharacterClass,
    #[error("the length is shorter than the number of required character classes")]
    LengthBelowRequiredClasses,
    #[error("the word count is outside the allowed range")]
    InvalidWordCount,
    #[error("the separator is too long or contains a control character")]
    InvalidSeparator,
    #[error("the digit count is outside the allowed range")]
    InvalidDigitCount,
}
