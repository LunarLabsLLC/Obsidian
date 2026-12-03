use aead_stream::{NewStream, StreamBE32, StreamPrimitive};
use chacha20poly1305::aead::Payload;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::{CryptoError, Plaintext, Purpose, SubKey};

pub const STREAM_NONCE_LEN: usize = 19;

fn stream(
    key: &SubKey,
    nonce: &[u8; STREAM_NONCE_LEN],
) -> Result<StreamBE32<XChaCha20Poly1305>, CryptoError> {
    if key.purpose() != Purpose::Attachment {
        return Err(CryptoError::WrongPurpose);
    }
    Ok(StreamBE32::from_aead(
        XChaCha20Poly1305::new(key.expose().into()),
        nonce.into(),
    ))
}

pub fn seal_chunk(
    key: &SubKey,
    nonce: &[u8; STREAM_NONCE_LEN],
    position: u32,
    last: bool,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    stream(key, nonce)?
        .encrypt(
            position,
            last,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

pub fn open_chunk(
    key: &SubKey,
    nonce: &[u8; STREAM_NONCE_LEN],
    position: u32,
    last: bool,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Plaintext, CryptoError> {
    stream(key, nonce)?
        .decrypt(
            position,
            last,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Plaintext::from_bytes)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Nonce, SymmetricKey, TAG_LEN, decrypt};

    fn key() -> SubKey {
        SymmetricKey::from_bytes([3; 32]).derive(Purpose::Attachment)
    }

    #[test]
    fn a_chunk_opens_only_at_its_position_flag_and_aad() {
        let nonce = [9; STREAM_NONCE_LEN];
        let sealed = seal_chunk(&key(), &nonce, 4, false, b"aad", b"chunk").unwrap();
        assert_eq!(sealed.len(), b"chunk".len() + TAG_LEN);
        let open = |position, last, aad: &[u8], bytes: &[u8]| {
            open_chunk(&key(), &nonce, position, last, aad, bytes).map(|p| p.as_bytes().to_vec())
        };
        assert_eq!(open(4, false, b"aad", &sealed).unwrap(), b"chunk");
        assert_eq!(open(5, false, b"aad", &sealed), Err(CryptoError::Decrypt));
        assert_eq!(open(4, true, b"aad", &sealed), Err(CryptoError::Decrypt));
        assert_eq!(open(4, false, b"other", &sealed), Err(CryptoError::Decrypt));
        assert_eq!(
            open_chunk(&key(), &[8; STREAM_NONCE_LEN], 4, false, b"aad", &sealed).err(),
            Some(CryptoError::Decrypt)
        );
    }

    #[test]
    fn the_stream_nonce_is_prefix_counter_and_last_flag() {
        let prefix = [7; STREAM_NONCE_LEN];
        let sealed = seal_chunk(&key(), &prefix, 0x0102_0304, true, b"aad", b"chunk").unwrap();
        let mut full = [0; 24];
        full[..STREAM_NONCE_LEN].copy_from_slice(&prefix);
        full[STREAM_NONCE_LEN..23].copy_from_slice(&[1, 2, 3, 4]);
        full[23] = 1;
        let opened = decrypt(&key(), &Nonce::from_bytes(full), b"aad", &sealed).unwrap();
        assert_eq!(opened.as_bytes(), b"chunk");
    }

    #[test]
    fn only_the_attachment_purpose_streams() {
        let other = SymmetricKey::from_bytes([3; 32]).derive(Purpose::Item);
        let nonce = [0; STREAM_NONCE_LEN];
        assert_eq!(
            seal_chunk(&other, &nonce, 0, true, b"", b"x").err(),
            Some(CryptoError::WrongPurpose)
        );
        assert_eq!(
            open_chunk(&other, &nonce, 0, true, b"", &[0; 17]).err(),
            Some(CryptoError::WrongPurpose)
        );
    }
}
