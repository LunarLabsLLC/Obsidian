use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, random_bytes};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, ShareGrant, VaultKey,
    VerifiedIdentity,
};

use super::{AccountKind, MAX_SCOPE_VAULTS, ServiceRole, ServiceScope, VaultScope};

pub const SERVICE_ACCOUNT_LABEL: &str = "obsidian/v1/service-account";
pub const SERVICE_TOKEN_ID_LEN: usize = 16;
const MAX_SERVICE_GRANT_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceTokenId(pub [u8; SERVICE_TOKEN_ID_LEN]);

impl ServiceTokenId {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(random_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountSpec {
    pub token_id: ServiceTokenId,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scope: ServiceScope,
}

impl ServiceAccountSpec {
    pub fn new(
        token_id: ServiceTokenId,
        epoch: u64,
        issued_at: u64,
        expires_at: u64,
        scope: ServiceScope,
    ) -> Result<Self, KeyError> {
        check_epoch_and_window(epoch, issued_at, expires_at)?;
        Ok(Self {
            token_id,
            epoch,
            issued_at,
            expires_at,
            scope,
        })
    }
}

fn check_epoch_and_window(epoch: u64, issued_at: u64, expires_at: u64) -> Result<(), KeyError> {
    if epoch == 0 {
        return Err(KeyError::Malformed);
    }
    if issued_at == 0 || expires_at == 0 || expires_at <= issued_at {
        return Err(KeyError::InvalidExpiry);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountGrant {
    account: AccountId,
    account_fp: Fingerprint,
    token_id: ServiceTokenId,
    epoch: u64,
    issued_at: u64,
    expires_at: u64,
    scope: ServiceScope,
    issuer: AccountId,
    issuer_fp: Fingerprint,
    signature: Signature,
}

impl ServiceAccountGrant {
    pub fn issue(
        service: &VerifiedIdentity,
        spec: ServiceAccountSpec,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        let (issuer_keys, issuer_identity) = issuer;
        if issuer_keys.public_at(issuer_identity.keys().suite()) != *issuer_identity.keys() {
            return Err(KeyError::WrongSender);
        }
        if service.account() == issuer_identity.account()
            || service.fingerprint() == issuer_identity.fingerprint()
        {
            return Err(KeyError::WrongSender);
        }
        check_epoch_and_window(spec.epoch, spec.issued_at, spec.expires_at)?;
        let mut grant = Self {
            account: service.account(),
            account_fp: service.fingerprint(),
            token_id: spec.token_id,
            epoch: spec.epoch,
            issued_at: spec.issued_at,
            expires_at: spec.expires_at,
            scope: spec.scope,
            issuer: issuer_identity.account(),
            issuer_fp: issuer_identity.fingerprint(),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        grant.signature = issuer_keys
            .signing()
            .sign(&labelled(SERVICE_ACCOUNT_LABEL, &grant.body()));
        Ok(grant)
    }

    pub fn verify(
        &self,
        service: &VerifiedIdentity,
        issuer: &VerifiedIdentity,
        now: u64,
    ) -> Result<(), KeyError> {
        if service.account() != self.account || service.fingerprint() != self.account_fp {
            return Err(KeyError::WrongRecipient);
        }
        self.verify_issuer(issuer)?;
        self.check_time(now)
    }

    pub fn verify_issuer(&self, issuer: &VerifiedIdentity) -> Result<(), KeyError> {
        if issuer.account() != self.issuer || issuer.fingerprint() != self.issuer_fp {
            return Err(KeyError::WrongSender);
        }
        if self.account == self.issuer || self.account_fp == self.issuer_fp {
            return Err(KeyError::WrongSender);
        }
        issuer.keys().ask().verify(
            &labelled(SERVICE_ACCOUNT_LABEL, &self.body()),
            &self.signature,
        )?;
        Ok(())
    }

    pub fn renews(&self, previous: &Self) -> bool {
        self.epoch > previous.epoch
            && self.token_id == previous.token_id
            && self.account == previous.account
            && self.account_fp == previous.account_fp
            && self.issuer == previous.issuer
            && self.scope == previous.scope
            && self.issued_at == previous.issued_at
            && self.expires_at == previous.expires_at
    }

    pub fn check_time(&self, now: u64) -> Result<(), KeyError> {
        check_epoch_and_window(self.epoch, self.issued_at, self.expires_at)?;
        if now == 0 || now < self.issued_at {
            return Err(KeyError::ClockRollback);
        }
        if now >= self.expires_at {
            return Err(KeyError::Expired);
        }
        Ok(())
    }

    pub fn seal_vault_grant(
        &self,
        key: &VaultKey,
        service: &VerifiedIdentity,
        sender: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<ShareGrant, KeyError> {
        if service.account() != self.account || service.fingerprint() != self.account_fp {
            return Err(KeyError::WrongRecipient);
        }
        if sender.1.account() == self.account || sender.1.fingerprint() == self.account_fp {
            return Err(KeyError::WrongSender);
        }
        let role = self
            .scope
            .role(key.vault())
            .ok_or(KeyError::VaultOutOfScope)?;
        ShareGrant::seal(key, role.as_role(), sender, service)
    }

    pub const fn kind(&self) -> AccountKind {
        AccountKind::ServiceAccount
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn account_fingerprint(&self) -> Fingerprint {
        self.account_fp
    }

    pub fn token_id(&self) -> ServiceTokenId {
        self.token_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn scope(&self) -> &ServiceScope {
        &self.scope
    }

    pub fn issuer(&self) -> AccountId {
        self.issuer
    }

    pub fn issuer_fingerprint(&self) -> Fingerprint {
        self.issuer_fp
    }

    pub fn require_write(&self, vault: VaultId) -> Result<(), KeyError> {
        self.scope.require_write(vault)
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        encode(&self.wire(false))
    }

    pub(crate) fn wire(&self, signed: bool) -> WireServiceAccountGrant {
        WireServiceAccountGrant {
            v: FORMAT_VERSION,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: AccountKind::ServiceAccount.name().to_owned(),
            epoch: self.epoch,
            scope: self
                .scope
                .vaults()
                .map(|entry| WireVaultScope {
                    role: entry.role().name().to_owned(),
                    vault: ByteArray::new(entry.vault().0),
                })
                .collect(),
            suite: Suite::Two.id(),
            issuer: ByteArray::new(self.issuer.0),
            account: ByteArray::new(self.account.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            token_id: ByteArray::new(self.token_id.0),
            issued_at: self.issued_at,
            issuer_fp: ByteArray::new(self.issuer_fp.0),
            account_fp: ByteArray::new(self.account_fp.0),
            expires_at: self.expires_at,
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireServiceAccountGrant = decode_canonical(bytes, MAX_SERVICE_GRANT_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        match AccountKind::from_name(&wire.kind) {
            Some(AccountKind::ServiceAccount) => {}
            Some(AccountKind::User) => return Err(KeyError::WrongAccountKind),
            None => return Err(KeyError::Malformed),
        }
        check_epoch_and_window(wire.epoch, wire.issued_at, wire.expires_at)?;
        let account = AccountId(wire.account.into_array());
        let issuer = AccountId(wire.issuer.into_array());
        let account_fp = Fingerprint(wire.account_fp.into_array());
        let issuer_fp = Fingerprint(wire.issuer_fp.into_array());
        if account == issuer || account_fp == issuer_fp {
            return Err(KeyError::WrongSender);
        }
        if wire.scope.is_empty() {
            return Err(KeyError::EmptyScope);
        }
        if wire.scope.len() > MAX_SCOPE_VAULTS {
            return Err(KeyError::TooLarge);
        }
        let mut entries = Vec::with_capacity(wire.scope.len());
        let mut previous: Option<VaultId> = None;
        for entry in wire.scope {
            let vault = VaultId(entry.vault.into_array());
            if let Some(prev) = previous
                && vault <= prev
            {
                return Err(KeyError::InvalidScope);
            }
            previous = Some(vault);
            let role = match entry.role.as_str() {
                "manage" => return Err(KeyError::DisallowedRole),
                name => ServiceRole::from_name(name).ok_or(KeyError::Malformed)?,
            };
            entries.push(VaultScope::from_service_role(vault, role));
        }
        let scope = ServiceScope::new(entries)?;
        let signature = Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array());
        Ok(Self {
            account,
            account_fp,
            token_id: ServiceTokenId(wire.token_id.into_array()),
            epoch: wire.epoch,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            scope,
            issuer,
            issuer_fp,
            signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireVaultScope {
    pub(crate) role: String,
    pub(crate) vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireServiceAccountGrant {
    pub(crate) v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) epoch: u64,
    pub(crate) scope: Vec<WireVaultScope>,
    pub(crate) suite: u64,
    pub(crate) issuer: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) account: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) token_id: ByteArray<SERVICE_TOKEN_ID_LEN>,
    pub(crate) issued_at: u64,
    pub(crate) issuer_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) account_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) expires_at: u64,
}
