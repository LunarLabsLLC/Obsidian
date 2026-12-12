use ::windows::Security::Cryptography::CryptographicBuffer;
use ::windows::Security::Cryptography::DataProtection::DataProtectionProvider;
use ::windows::core::HSTRING;
use zeroize::Zeroizing;

use super::{OPEN_TIMEOUT, SEAL_TIMEOUT, buffer_bytes, within};
use crate::Location;
use crate::protected::Protector;

const DESCRIPTOR: &str = "LOCAL=user";

pub(crate) struct Dpapi;

impl Protector for Dpapi {
    fn location(&self) -> Location {
        Location::Dpapi
    }

    fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let plaintext = Zeroizing::new(plaintext.to_vec());
        within(SEAL_TIMEOUT, move || {
            let provider =
                DataProtectionProvider::CreateOverloadExplicit(&HSTRING::from(DESCRIPTOR)).ok()?;
            let buffer = CryptographicBuffer::CreateFromByteArray(plaintext.as_slice()).ok()?;
            buffer_bytes(&provider.ProtectAsync(&buffer).ok()?.join().ok()?)
        })
    }

    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let sealed = sealed.to_vec();
        within(OPEN_TIMEOUT, move || {
            let provider = DataProtectionProvider::new().ok()?;
            let buffer = CryptographicBuffer::CreateFromByteArray(&sealed).ok()?;
            let plaintext = provider.UnprotectAsync(&buffer).ok()?.join().ok()?;
            Some(Zeroizing::new(buffer_bytes(&plaintext)?))
        })
    }
}
