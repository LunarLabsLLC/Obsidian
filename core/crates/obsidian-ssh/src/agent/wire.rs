use std::cmp::Ordering;
use std::io::{self, Read, Write};

use super::error::{AgentError, AgentIoError};
use super::protocol::{AGENT_FRAME_HEADER_LEN, AgentResponse, MAX_AGENT_FRAME_LEN};

pub fn decode_frame_len(header: [u8; AGENT_FRAME_HEADER_LEN]) -> Result<usize, AgentError> {
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| AgentError::FrameTooLarge)?;
    if len == 0 {
        return Err(AgentError::EmptyFrame);
    }
    if len > MAX_AGENT_FRAME_LEN {
        return Err(AgentError::FrameTooLarge);
    }
    Ok(len)
}

pub fn frame_payload(payload: &[u8]) -> Result<Vec<u8>, AgentError> {
    if payload.is_empty() {
        return Err(AgentError::EmptyFrame);
    }
    if payload.len() > MAX_AGENT_FRAME_LEN {
        return Err(AgentError::FrameTooLarge);
    }
    let len = u32::try_from(payload.len()).map_err(|_| AgentError::Encoding)?;
    let mut frame = Vec::with_capacity(AGENT_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn unframe(frame: &[u8]) -> Result<&[u8], AgentError> {
    let Some((header, rest)) = frame.split_first_chunk::<AGENT_FRAME_HEADER_LEN>() else {
        return Err(AgentError::Truncated);
    };
    let len = decode_frame_len(*header)?;
    match rest.len().cmp(&len) {
        Ordering::Less => Err(AgentError::Truncated),
        Ordering::Greater => Err(AgentError::Malformed),
        Ordering::Equal => Ok(rest),
    }
}

pub fn read_frame_payload<R: Read + ?Sized>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, AgentIoError> {
    let mut header = [0u8; AGENT_FRAME_HEADER_LEN];
    let mut read = 0;
    while read < AGENT_FRAME_HEADER_LEN {
        match reader.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(AgentIoError::Protocol(AgentError::Truncated)),
            Ok(n) => read += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AgentIoError::Io(error)),
        }
    }
    let len = decode_frame_len(header)?;
    let mut payload = vec![0u8; len];
    let mut offset = 0;
    while offset < len {
        match reader.read(&mut payload[offset..]) {
            Ok(0) => return Err(AgentIoError::Protocol(AgentError::Truncated)),
            Ok(n) => offset += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AgentIoError::Io(error)),
        }
    }
    Ok(Some(payload))
}

pub fn write_frame<W: Write + ?Sized>(
    writer: &mut W,
    response: &AgentResponse,
) -> Result<(), AgentIoError> {
    let frame = response.encode_frame()?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

pub(crate) struct WireReader<'a> {
    bytes: &'a [u8],
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub(crate) fn remaining_len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, AgentError> {
        let Some((&first, rest)) = self.bytes.split_first() else {
            return Err(AgentError::Malformed);
        };
        self.bytes = rest;
        Ok(first)
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, AgentError> {
        let Some((chunk, rest)) = self.bytes.split_first_chunk::<4>() else {
            return Err(AgentError::Malformed);
        };
        self.bytes = rest;
        Ok(u32::from_be_bytes(*chunk))
    }

    pub(crate) fn read_bytes(&mut self) -> Result<&'a [u8], AgentError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| AgentError::Malformed)?;
        if self.bytes.len() < len {
            return Err(AgentError::Malformed);
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    pub(crate) fn read_string(&mut self) -> Result<&'a str, AgentError> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| AgentError::Malformed)
    }

    pub(crate) fn finish(self) -> Result<(), AgentError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(AgentError::Malformed)
        }
    }
}

pub(crate) struct WireWriter {
    bytes: Vec<u8>,
}

impl WireWriter {
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub(crate) fn write_u8(&mut self, value: u8) -> Result<(), AgentError> {
        self.reserve_within_limit(1)?;
        self.bytes.push(value);
        Ok(())
    }

    pub(crate) fn write_u32(&mut self, value: u32) -> Result<(), AgentError> {
        self.reserve_within_limit(4)?;
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(crate) fn write_bytes(&mut self, value: &[u8]) -> Result<(), AgentError> {
        let additional = value
            .len()
            .checked_add(4)
            .ok_or(AgentError::FrameTooLarge)?;
        self.reserve_within_limit(additional)?;
        let len = u32::try_from(value.len()).map_err(|_| AgentError::Encoding)?;
        self.bytes.extend_from_slice(&len.to_be_bytes());
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    pub(crate) fn write_string(&mut self, value: &str) -> Result<(), AgentError> {
        self.write_bytes(value.as_bytes())
    }

    pub(crate) fn into_payload(self) -> Result<Vec<u8>, AgentError> {
        if self.bytes.is_empty() {
            return Err(AgentError::EmptyFrame);
        }
        if self.bytes.len() > MAX_AGENT_FRAME_LEN {
            return Err(AgentError::FrameTooLarge);
        }
        Ok(self.bytes)
    }

    fn reserve_within_limit(&self, additional: usize) -> Result<(), AgentError> {
        let next_len = self
            .bytes
            .len()
            .checked_add(additional)
            .ok_or(AgentError::FrameTooLarge)?;
        if next_len > MAX_AGENT_FRAME_LEN {
            return Err(AgentError::FrameTooLarge);
        }
        Ok(())
    }
}
