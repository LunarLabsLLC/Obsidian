use crate::{SignFlags, SshError, SshKey};

use super::error::AgentError;
use super::wire::{WireReader, WireWriter, frame_payload, unframe};

pub const MAX_AGENT_FRAME_LEN: usize = 256 * 1024;
pub const AGENT_FRAME_HEADER_LEN: usize = 4;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const MIN_ENCODED_IDENTITY_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub key_blob: Vec<u8>,
    pub comment: String,
}

impl AgentIdentity {
    pub fn from_key(key: &SshKey) -> Result<Self, SshError> {
        Ok(Self {
            key_blob: key.public_key_blob()?,
            comment: key.comment().to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest {
    pub key_blob: Vec<u8>,
    pub data: Vec<u8>,
    pub flags: SignFlags,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentRequest {
    RequestIdentities,
    Sign(SignRequest),
}

impl AgentRequest {
    pub fn decode_frame(frame: &[u8]) -> Result<Self, AgentError> {
        Self::decode_payload(unframe(frame)?)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, AgentError> {
        if payload.is_empty() {
            return Err(AgentError::EmptyFrame);
        }
        if payload.len() > MAX_AGENT_FRAME_LEN {
            return Err(AgentError::FrameTooLarge);
        }
        let mut reader = WireReader::new(payload);
        let opcode = reader.read_u8()?;
        match opcode {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                reader.finish()?;
                Ok(Self::RequestIdentities)
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let key_blob = reader.read_bytes()?.to_vec();
                let data = reader.read_bytes()?.to_vec();
                let raw_flags = reader.read_u32()?;
                reader.finish()?;
                let flags = SignFlags::from_bits(raw_flags)
                    .map_err(|_| AgentError::UnsupportedFlags(raw_flags))?;
                Ok(Self::Sign(SignRequest {
                    key_blob,
                    data,
                    flags,
                }))
            }
            other => Err(AgentError::UnsupportedOpcode(other)),
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, AgentError> {
        let mut writer = WireWriter::new();
        match self {
            Self::RequestIdentities => {
                writer.write_u8(SSH_AGENTC_REQUEST_IDENTITIES)?;
            }
            Self::Sign(request) => {
                writer.write_u8(SSH_AGENTC_SIGN_REQUEST)?;
                writer.write_bytes(&request.key_blob)?;
                writer.write_bytes(&request.data)?;
                writer.write_u32(request.flags.bits())?;
            }
        }
        writer.into_payload()
    }

    pub fn encode_frame(&self) -> Result<Vec<u8>, AgentError> {
        frame_payload(&self.encode_payload()?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentResponse {
    Failure,
    Identities(Vec<AgentIdentity>),
    SignResponse(Vec<u8>),
}

impl AgentResponse {
    pub fn decode_frame(frame: &[u8]) -> Result<Self, AgentError> {
        Self::decode_payload(unframe(frame)?)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, AgentError> {
        if payload.is_empty() {
            return Err(AgentError::EmptyFrame);
        }
        if payload.len() > MAX_AGENT_FRAME_LEN {
            return Err(AgentError::FrameTooLarge);
        }
        let mut reader = WireReader::new(payload);
        let opcode = reader.read_u8()?;
        match opcode {
            SSH_AGENT_FAILURE => {
                reader.finish()?;
                Ok(Self::Failure)
            }
            SSH_AGENT_IDENTITIES_ANSWER => {
                let count =
                    usize::try_from(reader.read_u32()?).map_err(|_| AgentError::Malformed)?;
                if count > reader.remaining_len() / MIN_ENCODED_IDENTITY_LEN {
                    return Err(AgentError::Malformed);
                }
                let mut identities = Vec::with_capacity(count);
                for _ in 0..count {
                    let key_blob = reader.read_bytes()?.to_vec();
                    let comment = reader.read_string()?.to_owned();
                    identities.push(AgentIdentity { key_blob, comment });
                }
                reader.finish()?;
                Ok(Self::Identities(identities))
            }
            SSH_AGENT_SIGN_RESPONSE => {
                let signature = reader.read_bytes()?.to_vec();
                reader.finish()?;
                Ok(Self::SignResponse(signature))
            }
            other => Err(AgentError::UnsupportedOpcode(other)),
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, AgentError> {
        let mut writer = WireWriter::new();
        match self {
            Self::Failure => {
                writer.write_u8(SSH_AGENT_FAILURE)?;
            }
            Self::Identities(identities) => {
                writer.write_u8(SSH_AGENT_IDENTITIES_ANSWER)?;
                let count = u32::try_from(identities.len()).map_err(|_| AgentError::Encoding)?;
                writer.write_u32(count)?;
                for identity in identities {
                    writer.write_bytes(&identity.key_blob)?;
                    writer.write_string(&identity.comment)?;
                }
            }
            Self::SignResponse(signature) => {
                writer.write_u8(SSH_AGENT_SIGN_RESPONSE)?;
                writer.write_bytes(signature)?;
            }
        }
        writer.into_payload()
    }

    pub fn encode_frame(&self) -> Result<Vec<u8>, AgentError> {
        frame_payload(&self.encode_payload()?)
    }
}
