#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    #[error("the encoding is too large")]
    TooLarge,
    #[error("the encoding is malformed")]
    Malformed,
    #[error("the encoding is not canonical")]
    NonCanonical,
    #[error("the format version is not supported")]
    UnsupportedVersion,
    #[error("a field holds an invalid value")]
    InvalidField,
    #[error("the item does not match the template")]
    TemplateMismatch,
}
