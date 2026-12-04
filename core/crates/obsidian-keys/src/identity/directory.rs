use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, IdentityPublic, KeyError};

pub const DIRECTORY_LABEL: &str = "obsidian/v1/key-directory";
pub const DIRECTORY_CONTINUITY_LABEL: &str = "obsidian/v1/key-continuity";
const MAX_ENTRY_LEN: usize = 2048;
const MAX_PIN_LEN: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    account: AccountId,
    seq: u64,
    suite: u64,
    keys: IdentityPublic,
    previous: Option<Fingerprint>,
    continuity: Option<Signature>,
    signature: Signature,
}

impl DirectoryEntry {
    pub fn first(account: AccountId, keys: &IdentityKeys) -> Self {
        Self::signed(account, 1, keys, None)
    }

    pub fn rotate(&self, current: &IdentityKeys, next: &IdentityKeys) -> Result<Self, KeyError> {
        if current.public() != self.keys {
            return Err(KeyError::WrongKey);
        }
        let seq = self.seq.checked_add(1).ok_or(KeyError::Malformed)?;
        Ok(Self::signed(
            self.account,
            seq,
            next,
            Some((self.fingerprint(), current)),
        ))
    }

    fn signed(
        account: AccountId,
        seq: u64,
        keys: &IdentityKeys,
        previous: Option<(Fingerprint, &IdentityKeys)>,
    ) -> Self {
        let mut entry = Self {
            account,
            seq,
            suite: Suite::Two.id(),
            keys: keys.public(),
            previous: previous.map(|(fingerprint, _)| fingerprint),
            continuity: None,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        let body = entry.body();
        entry.signature = keys.signing().sign(&labelled(DIRECTORY_LABEL, &body));
        entry.continuity = previous.map(|(_, old)| {
            old.signing()
                .sign(&labelled(DIRECTORY_CONTINUITY_LABEL, &body))
        });
        entry
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn keys(&self) -> &IdentityPublic {
        &self.keys
    }

    pub fn previous(&self) -> Option<Fingerprint> {
        self.previous
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.keys.fingerprint()
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        encode(&self.wire(false))
    }

    fn check(&self) -> Result<(), KeyError> {
        let shape = match self.seq {
            0 => false,
            1 => self.previous.is_none() && self.continuity.is_none(),
            _ => self.previous.is_some() && self.continuity.is_some(),
        };
        if !shape {
            return Err(KeyError::Malformed);
        }
        self.keys
            .ask()
            .verify(&labelled(DIRECTORY_LABEL, &self.body()), &self.signature)?;
        Ok(())
    }

    fn continues(&self, seq: u64, fingerprint: Fingerprint, ask: VerifyingKey) -> bool {
        let signed = self.continuity.is_some_and(|continuity| {
            ask.verify(
                &labelled(DIRECTORY_CONTINUITY_LABEL, &self.body()),
                &continuity,
            )
            .is_ok()
        });
        Some(self.seq) == seq.checked_add(1) && self.previous == Some(fingerprint) && signed
    }

    fn wire(&self, signed: bool) -> WireEntry {
        WireEntry {
            v: FORMAT_VERSION,
            ask: ByteArray::new(self.keys.ask().to_bytes()),
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            uek: ByteArray::new(self.keys.uek().to_bytes()),
            suite: self.suite,
            cont: self
                .continuity
                .filter(|_| signed)
                .map(|continuity| ByteArray::new(continuity.to_bytes())),
            account: ByteArray::new(self.account.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            previous: self.previous.map(|previous| ByteArray::new(previous.0)),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireEntry = decode_canonical(bytes, MAX_ENTRY_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        let entry = Self {
            account: AccountId(wire.account.into_array()),
            seq: wire.seq,
            suite: wire.suite,
            keys: IdentityPublic::from_bytes(wire.uek.into_array(), &wire.ask.into_array())?,
            previous: wire
                .previous
                .map(|previous| Fingerprint(previous.into_array())),
            continuity: wire
                .cont
                .map(|continuity| Signature::from_bytes(continuity.into_array())),
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        };
        entry.check()?;
        Ok(entry)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    FirstUse,
    VerifiedOutOfBand,
    Pinned,
    Rotated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    account: AccountId,
    seq: u64,
    keys: IdentityPublic,
}

impl VerifiedIdentity {
    fn of(entry: &DirectoryEntry) -> Self {
        Self {
            account: entry.account,
            seq: entry.seq,
            keys: entry.keys.clone(),
        }
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn keys(&self) -> &IdentityPublic {
        &self.keys
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.keys.fingerprint()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    account: AccountId,
    seq: u64,
    suite: u64,
    fingerprint: Fingerprint,
    ask: VerifyingKey,
    out_of_band: bool,
}

impl Pin {
    fn of(entry: &DirectoryEntry, out_of_band: bool) -> Self {
        Self {
            account: entry.account,
            seq: entry.seq,
            suite: entry.suite,
            fingerprint: entry.fingerprint(),
            ask: entry.keys.ask(),
            out_of_band,
        }
    }

    pub fn trust_on_first_use(
        entry: &DirectoryEntry,
    ) -> Result<(Self, VerifiedIdentity, Trust), KeyError> {
        entry.check()?;
        Ok((
            Self::of(entry, false),
            VerifiedIdentity::of(entry),
            Trust::FirstUse,
        ))
    }

    pub fn verified_out_of_band(
        entry: &DirectoryEntry,
        compared: &Fingerprint,
    ) -> Result<(Self, VerifiedIdentity, Trust), KeyError> {
        entry.check()?;
        if entry.fingerprint() != *compared {
            return Err(KeyError::KeyChanged);
        }
        Ok((
            Self::of(entry, true),
            VerifiedIdentity::of(entry),
            Trust::VerifiedOutOfBand,
        ))
    }

    pub fn check(
        &self,
        chain: &[DirectoryEntry],
    ) -> Result<(Self, VerifiedIdentity, Trust), KeyError> {
        let latest = chain.last().ok_or(KeyError::Malformed)?;
        for entry in chain {
            if entry.account != self.account {
                return Err(KeyError::AccountMismatch);
            }
            if entry.suite < self.suite {
                return Err(KeyError::UnsupportedSuite);
            }
            entry.check()?;
        }
        if latest.seq < self.seq {
            return Err(KeyError::StaleDirectory);
        }
        if latest.seq == self.seq {
            return if latest.fingerprint() == self.fingerprint {
                Ok((*self, VerifiedIdentity::of(latest), Trust::Pinned))
            } else {
                Err(KeyError::KeyChanged)
            };
        }
        let (mut seq, mut fingerprint, mut ask) = (self.seq, self.fingerprint, self.ask);
        for entry in chain.iter().filter(|entry| entry.seq > self.seq) {
            if !entry.continues(seq, fingerprint, ask) {
                return Err(KeyError::KeyChanged);
            }
            (seq, fingerprint, ask) = (entry.seq, entry.fingerprint(), entry.keys.ask());
        }
        if seq != latest.seq || fingerprint != latest.fingerprint() {
            return Err(KeyError::KeyChanged);
        }
        Ok((
            Self::of(latest, self.out_of_band),
            VerifiedIdentity::of(latest),
            Trust::Rotated,
        ))
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn out_of_band(&self) -> bool {
        self.out_of_band
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WirePin {
            v: FORMAT_VERSION,
            ask: ByteArray::new(self.ask.to_bytes()),
            seq: self.seq,
            suite: self.suite,
            account: ByteArray::new(self.account.0),
            fingerprint: ByteArray::new(self.fingerprint.0),
            out_of_band: self.out_of_band,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WirePin = decode_canonical(bytes, MAX_PIN_LEN)?;
        check_header(wire.v, wire.suite)?;
        Ok(Self {
            account: AccountId(wire.account.into_array()),
            seq: wire.seq,
            suite: wire.suite,
            fingerprint: Fingerprint(wire.fingerprint.into_array()),
            ask: VerifyingKey::from_bytes(&wire.ask.into_array())?,
            out_of_band: wire.out_of_band,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    v: u64,
    ask: ByteArray<PUBLIC_KEY_LEN>,
    seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    uek: ByteArray<{ obsidian_crypto::SEALING_PUBLIC_KEY_LEN }>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cont: Option<ByteArray<SIGNATURE_LEN>>,
    suite: u64,
    account: ByteArray<ACCOUNT_ID_LEN>,
    sig_alg: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<ByteArray<FINGERPRINT_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WirePin {
    v: u64,
    ask: ByteArray<PUBLIC_KEY_LEN>,
    seq: u64,
    suite: u64,
    account: ByteArray<ACCOUNT_ID_LEN>,
    fingerprint: ByteArray<FINGERPRINT_LEN>,
    out_of_band: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_refuses_a_directory_chain_below_its_suite() {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(AccountId([2; ACCOUNT_ID_LEN]), &keys);
        let (pin, _, _) = Pin::trust_on_first_use(&entry).unwrap();
        assert_eq!(pin.suite, Suite::Two.id());
        assert_eq!(Pin::from_cbor(&pin.to_cbor()).unwrap(), pin);
        assert!(pin.check(std::slice::from_ref(&entry)).is_ok());
        let ahead = Pin {
            suite: Suite::Two.id() + 1,
            ..pin
        };
        assert_eq!(
            ahead.check(std::slice::from_ref(&entry)).err(),
            Some(KeyError::UnsupportedSuite)
        );
        let mut classical = pin.to_cbor();
        let suite = classical
            .windows(7)
            .position(|window| window == [0x65, b's', b'u', b'i', b't', b'e', 2])
            .unwrap();
        classical[suite + 6] = 1;
        assert_eq!(
            Pin::from_cbor(&classical).err(),
            Some(KeyError::UnsupportedSuite)
        );
    }
}
