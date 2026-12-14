mod dispatch;
mod error;
mod protocol;
mod wire;

pub use dispatch::{AgentHandler, dispatch_frame, dispatch_payload, dispatch_request, serve_one};
pub use error::{AgentError, AgentIoError};
pub use protocol::{
    AGENT_FRAME_HEADER_LEN, AgentIdentity, AgentRequest, AgentResponse, MAX_AGENT_FRAME_LEN,
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SignRequest,
};
pub use wire::{decode_frame_len, frame_payload, read_frame_payload, unframe, write_frame};
