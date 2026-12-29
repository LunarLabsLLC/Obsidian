use obsidian_crypto::SymmetricKey;
use obsidian_vault::{
    AccountCredential, AccountId, SignInIdentity, SyncScope, SyncState, Unlock, VaultError,
    VaultStore, sign_in_identity_epoch,
};
use serde_bytes::ByteBuf;

use crate::account_keys::{AccountLogin, NextCredential};
use crate::auth::SignInIdentityRequest;
use crate::cbor::encode;
use crate::client::{Operation, exact_head};
use crate::session::{
    HttpRequest, MAX_SYNC_ATTEMPTS, PROOF_HEADER, Session, SessionError, Transport, refused, stamp,
};
use crate::{
    Client, ClientRequest, HeadRef, HttpMethod, PairingOffer, PairingPayload, PendingPairing,
    RegistryAppendRequest, RegistryAppendResponse, RequestProof, RequestStamp, SyncError,
    SyncErrorCode, VaultPin,
};

pub struct SignInSetup {
    request: ClientRequest,
    candidate: SyncState,
    upload: Vec<u8>,
}

impl SignInSetup {
    pub fn prepare(
        client: &Client,
        store: &VaultStore,
        credential: Unlock<'_>,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        let mut candidate = client.state().clone();
        let identity = store
            .prepare_sign_in_identity(&mut candidate, credential)
            .map_err(|error| match error {
                VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt) => {
                    SyncError::WrongCredential
                }
                error => error.into(),
            })?;
        let body = RegistryAppendRequest {
            deleted: Vec::new(),
            entries: vec![
                candidate
                    .registry_entries()
                    .last()
                    .ok_or(SyncError::InvalidField)?
                    .clone(),
            ],
        }
        .to_cbor()?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::PairingAppend,
            "/registry",
            stamp,
            body,
        )?;
        let upload = encode(&SignInIdentityRequest {
            identity: ByteBuf::from(identity),
            recovery: store.pairing_recovery_blob()?.map(ByteBuf::from),
        });
        Ok(Self {
            request,
            candidate,
            upload,
        })
    }

    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(
        self,
        client: &mut Client,
        store: &mut VaultStore,
        response: &[u8],
        upload_stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        let receipt = RegistryAppendResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)?;
        let upload = client.request(
            Some(&store.sync_signer()?),
            Operation::SignInIdentity,
            "/sign-in",
            upload_stamp,
            self.upload,
        )?;
        let mut candidate = self.candidate;
        store.persist_sync(&mut candidate, &receipt.to_cbor(), SyncScope::Pairing)?;
        client.state = candidate;
        Ok(upload)
    }
}

impl<T: Transport> Session<T> {
    pub fn store_sign_in_identity(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        credential: AccountCredential<'_>,
    ) -> Result<(), SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            let setup = SignInSetup::prepare(client, store, Unlock::Account(credential), stamp()?)?;
            let mut response = self.send(HttpRequest::from_client(setup.request()))?;
            if matches!(response.status, 200 | 201) {
                let upload = setup.accept(client, store, &response.body, stamp()?)?;
                response = self.send(HttpRequest::from_client(&upload))?;
            }
            if (200..300).contains(&response.status) {
                return Ok(());
            }
            match refused(&response) {
                SessionError::Refused {
                    code: Some(SyncErrorCode::HeadMoved | SyncErrorCode::EpochRequired),
                    ..
                } => self.pull(client, store)?,
                error => return Err(error),
            }
        }
        Err(SessionError::Contended)
    }

    pub(crate) fn check_sign_in_identity<'a>(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        login: &'a AccountLogin,
        with: &mut Option<&mut NextCredential<'_>>,
    ) -> Result<Option<&'a [u8]>, SessionError> {
        let stored: &[u8] = match login.finished.identity.as_deref() {
            Some(stored) => stored,
            None if store.sign_in_identity_was_used() => &[],
            None => return Ok(None),
        };
        if let Some(pending) = store.pending_linked_epoch()?
            && self.keys_landed(client, &pending)?
        {
            return Ok(Some(stored));
        }
        let resent = self.resume_landing(client, store, with)?;
        if store.holds_sign_in_identity(stored)? {
            return Ok(None);
        }
        if !resent {
            let known = store.epoch();
            self.pull(client, store)?;
            if store.holds_sign_in_identity(stored)? {
                return Ok(None);
            }
            if store.epoch() != known {
                return Err(SessionError::Contended);
            }
        }
        store.raise_sign_in_replaced(stored)?;
        Ok(None)
    }
}

pub struct SignIn {
    offer: PairingOffer,
    account: AccountId,
    user_key: SymmetricKey,
    identity: SignInIdentity,
    epoch: u64,
    recovery: Option<Vec<u8>>,
}

pub struct SignInAppend {
    sign_in: SignIn,
    state: SyncState,
    request: HttpRequest,
    jti: [u8; obsidian_vault::JTI_LEN],
}

impl SignIn {
    pub fn new(
        server: String,
        account: AccountId,
        (user_key, root_epoch): (SymmetricKey, u64),
        stored: &[u8],
        recovery: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Self, SyncError> {
        let (identity, epoch) =
            SignInIdentity::open(&user_key, account, stored).map_err(|error| match error {
                VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => error.into(),
                _ if sign_in_identity_epoch(stored).is_ok_and(|epoch| epoch > root_epoch) => {
                    SyncError::Tampered
                }
                _ => SyncError::SignInReplaced,
            })?;
        Ok(Self {
            offer: PairingOffer::for_sign_in(server, now_ms)?,
            account,
            user_key,
            identity,
            epoch,
            recovery,
        })
    }

    fn url(&self, path: &str) -> String {
        format!(
            "{}/v1{path}",
            self.offer.qr().server().trim_end_matches('/')
        )
    }

    fn proof(
        &self,
        method: HttpMethod,
        path: &str,
        body: &[u8],
        stamp: &RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        RequestProof::sign(
            self.identity.signing_key(),
            method,
            &self.url(path),
            stamp.now_secs,
            stamp.jti,
            body,
            self.account,
            self.identity.device(),
        )
    }

    pub fn registry_request(
        &self,
        after: Option<u64>,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        let query = after.map(|seq| format!("?after={seq}")).unwrap_or_default();
        self.proof(HttpMethod::Get, &format!("/registry{query}"), &[], &stamp)
    }

    pub fn append(
        self,
        entries: Vec<Vec<u8>>,
        stamp: RequestStamp,
    ) -> Result<SignInAppend, SyncError> {
        let mut state = SyncState::open_sign_in_registry(
            entries,
            self.account,
            &self.user_key,
            &self.identity,
            self.epoch,
        )?;
        let (server, _) = state.server_pin().ok_or(SyncError::Tampered)?;
        if server != self.offer.qr().server() {
            return Err(SyncError::Tampered);
        }
        let qr = self.offer.qr();
        state.sign_in_device(
            &self.identity,
            obsidian_vault::DeviceId(*qr.pairing_id()),
            qr.dsk_pub(),
            qr.dek_pub().clone(),
        )?;
        let body = RegistryAppendRequest {
            deleted: Vec::new(),
            entries: vec![
                state
                    .registry_entries()
                    .last()
                    .ok_or(SyncError::InvalidField)?
                    .clone(),
            ],
        }
        .to_cbor()?;
        let proof = self.proof(HttpMethod::Post, "/registry", &body, &stamp)?;
        let request = HttpRequest {
            method: HttpMethod::Post,
            url: proof.htu().to_owned(),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                (PROOF_HEADER, proof.to_header()),
            ],
            body,
        };
        Ok(SignInAppend {
            sign_in: self,
            state,
            request,
            jti: stamp.jti,
        })
    }
}

impl SignInAppend {
    pub fn request(&self) -> &HttpRequest {
        &self.request
    }

    pub fn accept(self, response: &[u8]) -> Result<PendingPairing, SyncError> {
        let receipt = RegistryAppendResponse::from_cbor(response)?.parsed_receipt()?;
        let (server, key) = self.state.server_pin().ok_or(SyncError::Tampered)?;
        receipt.verify_for_pin(server, &key, self.sign_in.account)?;
        if receipt.device != self.sign_in.identity.device() || receipt.jti != self.jti {
            return Err(SyncError::Tampered);
        }
        let (seq, hash) = self.state.registry_head();
        exact_head((seq, hash), receipt.registry)?;
        let vaults = receipt
            .vaults
            .iter()
            .map(|head| VaultPin {
                vault: head.vault,
                seq: head.seq,
                hash: head.hash,
            })
            .collect();
        let payload = PairingPayload::new(
            self.sign_in.user_key.into_zeroizing(),
            self.state.epoch(),
            self.sign_in.account,
            HeadRef { seq, hash },
            vaults,
            vec![receipt.to_cbor()],
        )?
        .with_recovery_blob(self.sign_in.recovery);
        Ok(PendingPairing {
            offer: self.sign_in.offer,
            approver: None,
            payload,
            signed_in: true,
        })
    }
}
