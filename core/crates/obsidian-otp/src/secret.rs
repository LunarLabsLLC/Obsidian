use data_encoding::{BASE32_NOPAD, Encoding, Specification};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("secret is not valid base32")]
    InvalidBase32,
    #[error("secret length is outside the accepted range")]
    InvalidLength,
}

pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub const MIN_LEN: usize = 10;
    pub const MAX_LEN: usize = 128;

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SecretError> {
        Self::from_zeroizing(Zeroizing::new(bytes))
    }

    fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Result<Self, SecretError> {
        if (Self::MIN_LEN..=Self::MAX_LEN).contains(&bytes.len()) {
            Ok(Self(bytes))
        } else {
            Err(SecretError::InvalidLength)
        }
    }

    pub fn from_base32(text: &str) -> Result<Self, SecretError> {
        let unpadded = text.trim_end_matches('=');
        let padding = text.len() - unpadded.len();
        if padding != 0 && padding != (8 - unpadded.len() % 8) % 8 {
            return Err(SecretError::InvalidBase32);
        }
        if unpadded.len() > Self::MAX_LEN.div_ceil(5) * 8 {
            return Err(SecretError::InvalidLength);
        }
        let encoding = base32();
        let capacity = encoding
            .decode_len(unpadded.len())
            .map_err(|_| SecretError::InvalidBase32)?;
        let mut bytes = Zeroizing::new(vec![0u8; capacity]);
        let written = encoding
            .decode_mut(unpadded.as_bytes(), &mut bytes)
            .map_err(|_| SecretError::InvalidBase32)?;
        bytes.truncate(written);
        Self::from_zeroizing(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn to_base32(&self) -> Zeroizing<String> {
        Zeroizing::new(BASE32_NOPAD.encode(&self.0))
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Secret {}

fn base32() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
    spec.translate.from.push_str("abcdefghijklmnopqrstuvwxyz");
    spec.translate.to.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    spec.encoding().expect("the base32 specification is valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_decodes_into_an_exactly_sized_wiped_buffer() {
        let secret = Secret::from_base32("GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(secret.expose(), b"1234567890");
        assert_eq!(secret.0.capacity(), 10);
        assert_eq!(
            Secret::from_base32("GEZDGNBVGY3TQOJ1").err(),
            Some(SecretError::InvalidBase32)
        );
        assert_eq!(
            Secret::from_base32("GEZDGNBV").err(),
            Some(SecretError::InvalidLength)
        );
    }

    #[test]
    fn base32_padding_must_match_the_input_length() {
        let expected = b"12345678901";
        assert_eq!(
            Secret::from_base32("GEZDGNBVGY3TQOJQGE").unwrap().expose(),
            expected
        );
        assert_eq!(
            Secret::from_base32("GEZDGNBVGY3TQOJQGE======")
                .unwrap()
                .expose(),
            expected
        );
        for wrong in [
            "GEZDGNBVGY3TQOJQGE=",
            "GEZDGNBVGY3TQOJQGE=====",
            "GEZDGNBVGY3TQOJQGE=======",
            "GEZDGNBVGY3TQOJQ========",
        ] {
            assert_eq!(
                Secret::from_base32(wrong).err(),
                Some(SecretError::InvalidBase32),
                "{wrong}"
            );
        }
    }

    #[test]
    fn base32_trailing_bits_must_be_zero() {
        assert!(Secret::from_base32("GEZDGNBVGY3TQOJQGE").is_ok());
        for wrong in [
            "GEZDGNBVGY3TQOJQGF",
            "GEZDGNBVGY3TQOJQGH",
            "gezdgnbvgy3tqojqgf",
        ] {
            assert_eq!(
                Secret::from_base32(wrong).err(),
                Some(SecretError::InvalidBase32),
                "{wrong}"
            );
        }
    }
}
