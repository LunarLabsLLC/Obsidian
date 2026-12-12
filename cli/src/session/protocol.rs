use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CliError;
use crate::secret::SecretJson;

const MAX_REQUEST_LEN: u64 = 1024 * 1024;
const MAX_REPLY_LEN: u64 = 512 * 1024 * 1024;
const CHUNK_LEN: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub argv: Vec<Zeroizing<String>>,
    pub secrets: Vec<Zeroizing<String>>,
    #[serde(default)]
    pub cwd: Option<std::path::PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub struct Response {
    pub text: Zeroizing<String>,
    pub json: SecretJson,
    pub error: Option<String>,
    pub copy: Option<Zeroizing<String>>,
}

impl Response {
    pub fn only_format(mut self, json: bool) -> Self {
        if json {
            self.text = Zeroizing::default();
        } else {
            self.json = SecretJson::default();
        }
        self
    }
}

pub struct WipingBuffer {
    bytes: Zeroizing<Vec<u8>>,
}

impl WipingBuffer {
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
        }
    }

    pub fn extend_from_slice(&mut self, data: &[u8]) {
        let needed = self.bytes.len() + data.len();
        if needed > self.bytes.capacity() {
            let capacity = needed.max(self.bytes.capacity().saturating_mul(2));
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.bytes);
            self.bytes = grown;
        }
        self.bytes.extend_from_slice(data);
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

impl std::ops::Deref for WipingBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

struct ChunkWriter<W: Write> {
    inner: W,
    chunk: Zeroizing<Vec<u8>>,
}

impl<W: Write> ChunkWriter<W> {
    fn new(inner: W, size: usize) -> Self {
        Self {
            inner,
            chunk: Zeroizing::new(Vec::with_capacity(size)),
        }
    }

    fn drain(&mut self) -> std::io::Result<()> {
        self.inner.write_all(&self.chunk)?;
        self.chunk.zeroize();
        self.chunk.clear();
        Ok(())
    }
}

impl<W: Write> Write for ChunkWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let room = self.chunk.capacity() - self.chunk.len();
        let taken = room.min(data.len());
        self.chunk.extend_from_slice(&data[..taken]);
        if self.chunk.len() == self.chunk.capacity() {
            self.drain()?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.drain()?;
        self.inner.flush()
    }
}

pub fn send<T: Serialize>(writer: impl Write, message: &T) -> Result<(), CliError> {
    let mut chunked = ChunkWriter::new(writer, CHUNK_LEN);
    serde_json::to_writer(&mut chunked, message)
        .map_err(|error| CliError::Agent(error.to_string()))?;
    chunked.write_all(b"\n")?;
    chunked.flush()?;
    Ok(())
}

pub fn receive<T: for<'de> Deserialize<'de>>(reader: impl Read) -> Result<T, CliError> {
    receive_up_to(reader, MAX_REQUEST_LEN)
}

pub fn receive_reply<T: for<'de> Deserialize<'de>>(reader: impl Read) -> Result<T, CliError> {
    receive_up_to(reader, MAX_REPLY_LEN)
}

fn read_line(reader: impl Read, limit: u64) -> Result<WipingBuffer, CliError> {
    let mut reader = reader.take(limit);
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK_LEN]);
    let mut line = WipingBuffer::new();
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if read == 0 {
            return Err(CliError::Agent("the message ended early".to_owned()));
        }
        if let Some(end) = chunk[..read].iter().position(|byte| *byte == b'\n') {
            line.extend_from_slice(&chunk[..=end]);
            return Ok(line);
        }
        line.extend_from_slice(&chunk[..read]);
    }
}

fn receive_up_to<T: for<'de> Deserialize<'de>>(
    reader: impl Read,
    limit: u64,
) -> Result<T, CliError> {
    let line = read_line(reader, limit)?;
    serde_json::from_slice(&line).map_err(|error| CliError::Agent(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> Response {
        Response {
            text: Zeroizing::new("hunter2".to_owned()),
            json: SecretJson(serde_json::json!({"password": "hunter2"})),
            error: None,
            copy: None,
        }
    }

    #[test]
    fn a_text_reply_carries_no_json() {
        let reply = response().only_format(false);
        assert_eq!(reply.text.as_str(), "hunter2");
        assert_eq!(reply.json.0, serde_json::Value::Null);
        let mut wire = Vec::new();
        send(&mut wire, &reply).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.contains(r#""json":null"#));
        assert_eq!(wire.matches("hunter2").count(), 1);
    }

    #[test]
    fn a_json_reply_carries_no_text() {
        let reply = response().only_format(true);
        assert_eq!(reply.text.as_str(), "");
        assert_eq!(reply.json.0["password"], "hunter2");
        let mut wire = Vec::new();
        send(&mut wire, &reply).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.contains(r#""text":"""#));
        assert_eq!(wire.matches("hunter2").count(), 1);
    }

    #[test]
    fn a_large_reply_round_trips_through_the_chunked_writer_and_reader() {
        let big = "x".repeat(CHUNK_LEN * 5 + 17);
        let reply = Response {
            text: Zeroizing::new(big.clone()),
            json: SecretJson::default(),
            error: None,
            copy: None,
        };
        let mut wire = Vec::new();
        send(&mut wire, &reply).unwrap();
        assert_eq!(wire.last(), Some(&b'\n'));
        let back: Response = receive_reply(wire.as_slice()).unwrap();
        assert_eq!(back.text.as_str(), big);
    }

    #[test]
    fn the_chunk_writer_never_grows_past_its_reserved_size() {
        let mut sink = Vec::new();
        let mut writer = ChunkWriter::new(&mut sink, 16);
        let reserved = writer.chunk.capacity();
        let data: Vec<u8> = (0..=200).collect();
        writer.write_all(&data).unwrap();
        assert_eq!(writer.chunk.capacity(), reserved);
        writer.flush().unwrap();
        assert_eq!(writer.chunk.capacity(), reserved);
        assert!(writer.chunk.is_empty());
        drop(writer);
        assert_eq!(sink, data);
    }

    #[test]
    fn the_wiping_buffer_keeps_its_contents_while_it_grows() {
        let mut buffer = WipingBuffer::new();
        let mut expected = Vec::new();
        let mut capacities = Vec::new();
        for step in 0..50u8 {
            let piece = vec![step; 37];
            buffer.extend_from_slice(&piece);
            expected.extend_from_slice(&piece);
            assert_eq!(&*buffer, expected.as_slice());
            assert!(buffer.capacity() >= expected.len());
            capacities.push(buffer.capacity());
        }
        assert!(capacities.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(capacities.windows(2).any(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn a_reply_without_a_newline_ends_early() {
        let result: Result<Response, _> = receive_reply(&b"{\"text\":\"\"}"[..]);
        assert!(result.is_err());
    }

    #[test]
    fn a_request_over_the_cap_is_refused() {
        let line = vec![b'a'; (MAX_REQUEST_LEN as usize) + 10];
        let result: Result<Request, _> = receive(line.as_slice());
        assert!(result.is_err());
    }
}
