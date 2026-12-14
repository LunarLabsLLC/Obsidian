use std::io;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    #[error("the SSH agent frame is empty")]
    EmptyFrame,
    #[error("the SSH agent frame exceeds the maximum size")]
    FrameTooLarge,
    #[error("the SSH agent frame is truncated")]
    Truncated,
    #[error("the SSH agent message is malformed")]
    Malformed,
    #[error("the SSH agent message type {0} is not supported")]
    UnsupportedOpcode(u8),
    #[error("the SSH agent signature flags {0:#x} are not supported")]
    UnsupportedFlags(u32),
    #[error("the SSH agent response could not be encoded")]
    Encoding,
}

#[derive(Debug, thiserror::Error)]
pub enum AgentIoError {
    #[error(transparent)]
    Protocol(#[from] AgentError),
    #[error(transparent)]
    Io(#[from] io::Error),
}
