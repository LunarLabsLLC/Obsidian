use std::path::Path;
use std::sync::OnceLock;

use ::windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use ::windows::Security::Cryptography::CryptographicBuffer;
use ::windows::core::HSTRING;
use data_encoding::HEXLOWER;
use obsidian_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey, decrypt, encrypt, sha256,
};
use zeroize::Zeroizing;

use super::{buffer_bytes, on_thread};
use crate::protected::Protector;
use crate::{Location, scope};

const CHALLENGE_LABEL: &[u8] = b"obsidian/v1/windows-hello-secret-key";
const NAME_LEN: usize = 16;

pub(crate) struct Hello {
    name: String,
    challenge: [u8; KEY_LEN],
    vault: String,
}

impl Hello {
    pub(crate) fn new(dir: &Path) -> Option<Self> {
        if !supported() {
            return None;
        }
        let vault = scope(dir);
        let name = format!(
            "gg.scala.obsidian.secret-key.{}",
            HEXLOWER.encode(&sha256(vault.as_bytes())[..NAME_LEN])
        );
        let challenge = sha256(&[CHALLENGE_LABEL, name.as_bytes()].concat());
        Some(Self {
            name,
            challenge,
            vault,
        })
    }

    fn wrapping_key(&self) -> Option<SubKey> {
        let signature = on_thread(|| sign(&self.name, &self.challenge)).flatten()?;
        let bytes = Zeroizing::new(sha256(&signature));
        Some(SymmetricKey::from_bytes(*bytes).derive(Purpose::KeyWrap))
    }
}

impl Protector for Hello {
    fn location(&self) -> Location {
        Location::WindowsHello
    }

    fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let key = self.wrapping_key()?;
        let nonce = Nonce::generate().ok()?;
        let mut sealed = nonce.as_bytes().to_vec();
        sealed.extend(encrypt(&key, &nonce, self.vault.as_bytes(), plaintext).ok()?);
        Some(sealed)
    }

    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let key = self.wrapping_key()?;
        let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE_LEN>()?;
        let plaintext = decrypt(
            &key,
            &Nonce::from_bytes(*nonce),
            self.vault.as_bytes(),
            ciphertext,
        )
        .ok()?;
        Some(Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}

fn supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        on_thread(|| {
            KeyCredentialManager::IsSupportedAsync()
                .and_then(|supported| supported.join())
                .unwrap_or(false)
        })
        .unwrap_or(false)
    })
}

fn sign(name: &str, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let credential = credential(&HSTRING::from(name))?;
    let buffer = CryptographicBuffer::CreateFromByteArray(challenge).ok()?;
    let signed = credential.RequestSignAsync(&buffer).ok()?.join().ok()?;
    if signed.Status().ok()? != KeyCredentialStatus::Success {
        return None;
    }
    Some(Zeroizing::new(buffer_bytes(&signed.Result().ok()?)?))
}

fn credential(name: &HSTRING) -> Option<KeyCredential> {
    let opened = KeyCredentialManager::OpenAsync(name).ok()?.join().ok()?;
    if opened.Status().ok()? == KeyCredentialStatus::Success {
        return opened.Credential().ok();
    }
    let created =
        KeyCredentialManager::RequestCreateAsync(name, KeyCredentialCreationOption::FailIfExists)
            .ok()?
            .join()
            .ok()?;
    if created.Status().ok()? != KeyCredentialStatus::Success {
        return None;
    }
    created.Credential().ok()
}
