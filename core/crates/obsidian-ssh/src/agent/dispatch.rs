use std::io::{Read, Write};

use crate::SshError;

use super::error::{AgentError, AgentIoError};
use super::protocol::{AgentIdentity, AgentRequest, AgentResponse, SignRequest};
use super::wire::{read_frame_payload, unframe, write_frame};

pub trait AgentHandler {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError>;
    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError>;
}

pub fn dispatch_request<H: AgentHandler + ?Sized>(
    handler: &mut H,
    request: &AgentRequest,
) -> AgentResponse {
    match request {
        AgentRequest::RequestIdentities => match handler.identities() {
            Ok(identities) => AgentResponse::Identities(identities),
            Err(_) => AgentResponse::Failure,
        },
        AgentRequest::Sign(sign_request) => match handler.sign(sign_request) {
            Ok(signature) => AgentResponse::SignResponse(signature),
            Err(_) => AgentResponse::Failure,
        },
    }
}

pub fn dispatch_payload<H: AgentHandler + ?Sized>(
    handler: &mut H,
    payload: &[u8],
) -> Result<AgentResponse, AgentError> {
    match AgentRequest::decode_payload(payload) {
        Ok(request) => Ok(dispatch_request(handler, &request)),
        Err(AgentError::UnsupportedOpcode(_) | AgentError::UnsupportedFlags(_)) => {
            Ok(AgentResponse::Failure)
        }
        Err(error) => Err(error),
    }
}

pub fn dispatch_frame<H: AgentHandler + ?Sized>(
    handler: &mut H,
    frame: &[u8],
) -> Result<Vec<u8>, AgentError> {
    let payload = unframe(frame)?;
    let response = dispatch_payload(handler, payload)?;
    response.encode_frame()
}

pub fn serve_one<R: Read + ?Sized, W: Write + ?Sized, H: AgentHandler + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    handler: &mut H,
) -> Result<bool, AgentIoError> {
    let Some(payload) = read_frame_payload(reader)? else {
        return Ok(false);
    };
    let response = dispatch_payload(handler, &payload)?;
    write_frame(writer, &response)?;
    Ok(true)
}
