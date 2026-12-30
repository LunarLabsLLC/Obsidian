use std::collections::BTreeMap;
use std::sync::Arc;

use obsidian_account::SECRET_KEY_LEN;
use obsidian_crypto::{
    PUBLIC_KEY_LEN, SealingKey, SigningKey, SymmetricKey, VerifyingKey, random_bytes,
};
use obsidian_vault::{
    DeviceId, ProvenCredential, SyncRecord, SyncScope, SyncState, VaultError, VaultId, VaultStore,
};
#[cfg(not(target_arch = "wasm32"))]
use obsidian_vault::{FreshnessAnchor, Protection};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::client::{Operation, check_receipt_time, exact_head};
use crate::{
    Client, ClientRequest, HeadRef, HttpMethod, MailboxCreateRequest, MailboxCreateResponse,
    MailboxKind, MailboxReadResponse, PROOF_CLOCK_WINDOW_SECS, PairingPayload, PairingQr,
    PairingRevealRequest, READ_SECRET_LEN, RegistryAppendRequest, RegistryAppendResponse,
    RequestProof, RequestStamp, SealedPairingPayload, ServerReceipt, SyncError, VaultPin,
    VerificationCode, pairing_commitment, pairing_verification_code, validate_server_url,
};

pub const PAIRING_TTL_MS: u64 = 600_000;
const LONGEST_SCAN_MS: u64 = PAIRING_TTL_MS + PROOF_CLOCK_WINDOW_SECS * 1000;
const APPROVER_NONCE_LEN: usize = 32;

pub(crate) const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub struct PairingOffer {
    qr: PairingQr,
    signing: SigningKey,
    sealing_seed: SymmetricKey,
    nonce_new: Zeroizing<[u8; 32]>,
    revealed: Option<(VerificationCode, VerifyingKey)>,
    code: Option<VerificationCode>,
}

impl PairingOffer {
    pub fn new(server: String, now_ms: u64, info: &crate::ServerInfo) -> Result<Self, SyncError> {
        require_commit_reveal(info)?;
        Self::build(server, now_ms)
    }

    pub(crate) fn for_sign_in(server: String, now_ms: u64) -> Result<Self, SyncError> {
        Self::build(server, now_ms)
    }

    fn build(server: String, now_ms: u64) -> Result<Self, SyncError> {
        validate_server_url(&server)?;
        let signing = SigningKey::generate()?;
        let sealing_seed = SymmetricKey::generate()?;
        let nonce_new = Zeroizing::new(random_bytes()?);
        let qr = PairingQr::new(
            random_bytes()?,
            Zeroizing::new(random_bytes()?),
            SealingKey::from_seed(&sealing_seed)?.public_key(),
            signing.verifying_key(),
            server,
            now_ms
                .checked_add(PAIRING_TTL_MS)
                .ok_or(SyncError::InvalidField)?,
            pairing_commitment(&nonce_new),
        )?;
        Ok(Self {
            qr,
            signing,
            sealing_seed,
            nonce_new,
            revealed: None,
            code: None,
        })
    }

    pub fn qr(&self) -> &PairingQr {
        &self.qr
    }

    pub fn code(&self) -> Result<VerificationCode, SyncError> {
        self.code.ok_or(SyncError::InvalidField)
    }

    pub fn challenge_read(&self, now_ms: u64) -> Result<PairingRead<'_>, SyncError> {
        check_expiry(&self.qr, now_ms)?;
        let id = data_encoding::HEXLOWER.encode(&self.qr.challenge_id());
        Ok(PairingRead {
            url: format!(
                "{}/v1/mailboxes/{id}",
                self.qr.server().trim_end_matches('/')
            ),
            secret: self.qr.read_secret(),
        })
    }

    pub fn reveal_target(&self, now_ms: u64) -> Result<PairingRead<'_>, SyncError> {
        check_expiry(&self.qr, now_ms)?;
        let id = data_encoding::HEXLOWER.encode(&self.qr.challenge_id());
        Ok(PairingRead {
            url: format!(
                "{}/v1/pairing/reveals/{id}",
                self.qr.server().trim_end_matches('/')
            ),
            secret: self.qr.read_secret(),
        })
    }

    pub fn reveal(
        &mut self,
        challenge: &[u8],
        now_ms: u64,
    ) -> Result<(PairingRead<'_>, Vec<u8>, VerificationCode), SyncError> {
        check_expiry(&self.qr, now_ms)?;
        if self.code.is_some() {
            return Err(SyncError::InvalidField);
        }
        let mailbox = MailboxReadResponse::from_cbor(challenge)?;
        let (_, approver) = mailbox
            .blob
            .split_at_checked(APPROVER_NONCE_LEN)
            .ok_or(SyncError::InvalidField)?;
        let approver: [u8; PUBLIC_KEY_LEN] =
            approver.try_into().map_err(|_| SyncError::InvalidField)?;
        let approver = VerifyingKey::from_bytes(&approver)?;
        let code = pairing_verification_code(&self.qr, &self.nonce_new, &mailbox.blob)?;
        self.revealed = Some((code, approver));
        let target = self.reveal_target(now_ms)?;
        Ok((
            target,
            PairingRevealRequest {
                nonce: *self.nonce_new,
            }
            .to_cbor(),
            code,
        ))
    }

    pub fn accept_reveal(&mut self, status: u16, code: VerificationCode) -> Result<(), SyncError> {
        if status != 204
            || self.code.is_some()
            || self.revealed.map(|(revealed, _)| revealed) != Some(code)
        {
            return Err(SyncError::InvalidField);
        }
        self.code = Some(code);
        Ok(())
    }

    pub fn read(
        &self,
        confirmed_code: VerificationCode,
        now_ms: u64,
    ) -> Result<PairingRead<'_>, SyncError> {
        check_expiry(&self.qr, now_ms)?;
        check_code(self.code()?, confirmed_code)?;
        let id = data_encoding::HEXLOWER.encode(self.qr.pairing_id());
        Ok(PairingRead {
            url: format!(
                "{}/v1/mailboxes/{id}",
                self.qr.server().trim_end_matches('/')
            ),
            secret: self.qr.read_secret(),
        })
    }

    pub fn accept(
        self,
        confirmed_code: VerificationCode,
        response: &[u8],
        now_ms: u64,
    ) -> Result<PendingPairing, SyncError> {
        check_expiry(&self.qr, now_ms)?;
        check_code(self.code()?, confirmed_code)?;
        let mailbox = MailboxReadResponse::from_cbor(response)?;
        let payload = SealedPairingPayload::from_cbor(&mailbox.blob)?
            .open(&SealingKey::from_seed(&self.sealing_seed)?, &self.qr)?;
        let approver = self.revealed.ok_or(SyncError::InvalidField)?.1;
        Ok(PendingPairing {
            offer: self,
            approver: Some(approver),
            payload,
            signed_in: false,
        })
    }
}

pub struct PairingRead<'a> {
    pub url: String,
    pub secret: &'a [u8; READ_SECRET_LEN],
}

pub struct PairingScan {
    qr: Arc<PairingQr>,
    secret_key: Option<Zeroizing<[u8; SECRET_KEY_LEN]>>,
    nonce_approver: Zeroizing<[u8; APPROVER_NONCE_LEN]>,
    approver: Option<VerifyingKey>,
    code: Option<VerificationCode>,
}

impl PairingScan {
    pub fn new(
        client: &Client,
        bytes: &[u8],
        now_ms: u64,
        info: &crate::ServerInfo,
    ) -> Result<Self, SyncError> {
        require_commit_reveal(info)?;
        let qr = PairingQr::from_cbor(bytes)?;
        check_server(client, &qr)?;
        check_scanned(&qr, now_ms)?;
        Ok(Self {
            qr: Arc::new(qr),
            secret_key: None,
            nonce_approver: Zeroizing::new(random_bytes()?),
            approver: None,
            code: None,
        })
    }

    pub fn with_secret_key(mut self, secret_key: Zeroizing<[u8; SECRET_KEY_LEN]>) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    pub fn code(&self) -> Result<VerificationCode, SyncError> {
        self.code.ok_or(SyncError::InvalidField)
    }

    pub fn challenge(
        &mut self,
        client: &Client,
        store: &VaultStore,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        check_server(client, &self.qr)?;
        let signer = store.sync_signer()?;
        let approver = signer.verifying_key();
        let body = MailboxCreateRequest {
            kind: MailboxKind::PairingChallenge {
                id: self.qr.challenge_id(),
                read_secret_hash: self.qr.read_secret_hash(),
            },
            blob: self.challenge_blob(approver),
        }
        .to_cbor()?;
        let request = client.request(
            Some(&signer),
            Operation::PairingMailbox,
            "/mailboxes",
            stamp,
            body,
        )?;
        self.approver = Some(approver);
        Ok(request)
    }

    fn challenge_blob(&self, approver: VerifyingKey) -> Vec<u8> {
        [self.nonce_approver.as_slice(), &approver.to_bytes()].concat()
    }

    pub fn accept_challenge(&self, body: &[u8], now_ms: u64) -> Result<(), SyncError> {
        check_scanned(&self.qr, now_ms)?;
        let response = MailboxCreateResponse::from_cbor(body)?;
        if response.id != self.qr.challenge_id() {
            return Err(SyncError::Tampered);
        }
        if response.expires_at.is_none() {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }

    fn check_approver(&self, store: &VaultStore) -> Result<(), SyncError> {
        if self.approver != Some(store.sync_signer()?.verifying_key()) {
            return Err(SyncError::PairingKeysChanged);
        }
        Ok(())
    }

    pub fn reveal_read(
        &self,
        client: &Client,
        store: &VaultStore,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        check_server(client, &self.qr)?;
        check_scanned(&self.qr, now_ms)?;
        self.check_approver(store)?;
        let id = data_encoding::HEXLOWER.encode(&self.qr.challenge_id());
        client.request(
            Some(&store.sync_signer()?),
            Operation::PairingReveal,
            &format!("/pairing/reveals/{id}"),
            stamp,
            Vec::new(),
        )
    }

    pub fn accept_reveal(&mut self, body: &[u8], now_ms: u64) -> Result<(), SyncError> {
        check_scanned(&self.qr, now_ms)?;
        if self.code.is_some() {
            return Err(SyncError::InvalidField);
        }
        let reveal = PairingRevealRequest::from_cbor(body)?;
        self.code = Some(pairing_verification_code(
            &self.qr,
            &reveal.nonce,
            &self.challenge_blob(self.approver.ok_or(SyncError::InvalidField)?),
        )?);
        Ok(())
    }

    pub fn confirm<'a>(
        &self,
        client: &Client,
        store: &VaultStore,
        credential: impl Into<ProvenCredential<'a>>,
        confirmed_code: VerificationCode,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<PairingAppend, SyncError> {
        let qr = &self.qr;
        check_server(client, qr)?;
        check_scanned(qr, now_ms)?;
        check_code(self.code()?, confirmed_code)?;
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        self.check_approver(store)?;
        let mut candidate = client.state().clone();
        let key = store
            .prepare_pairing(
                &mut candidate,
                DeviceId(*qr.pairing_id()),
                qr.dsk_pub(),
                qr.dek_pub().clone(),
                credential.into(),
            )
            .map_err(pairing_credential_error)?;
        let mailbox = self.mailbox(store, &candidate, key)?;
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
        Ok(PairingAppend {
            qr: Arc::clone(qr),
            request,
            candidate,
            mailbox,
        })
    }

    pub fn resume<'a>(
        &self,
        client: &Client,
        store: &VaultStore,
        credential: impl Into<ProvenCredential<'a>>,
        confirmed_code: Option<VerificationCode>,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<PairingMailbox, SyncError> {
        let qr = &self.qr;
        check_server(client, qr)?;
        check_scanned(qr, now_ms)?;
        if let Some(confirmed) = confirmed_code {
            check_code(self.code()?, confirmed)?;
        }
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        let state = client.state();
        let key = store
            .resume_pairing(
                state,
                DeviceId(*qr.pairing_id()),
                qr.dsk_pub(),
                qr.dek_pub().clone(),
                credential.into(),
            )
            .map_err(pairing_credential_error)?;
        let mailbox = self.mailbox(store, state, key)?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::PairingMailbox,
            "/mailboxes",
            stamp,
            mailbox,
        )?;
        let receipt = state
            .registry_receipt()
            .ok_or(SyncError::StaleResponse)?
            .clone();
        Ok(PairingMailbox {
            qr: Arc::clone(qr),
            request,
            receipt,
        })
    }

    fn mailbox(
        &self,
        store: &VaultStore,
        state: &SyncState,
        key: SymmetricKey,
    ) -> Result<Vec<u8>, SyncError> {
        let qr = &self.qr;
        let mut vaults = Vec::new();
        let latest = state.registry_receipt().ok_or(SyncError::StaleResponse)?;
        let mut receipts = vec![latest.to_cbor()];
        for vault in state.vault_ids() {
            let (seq, hash, _) = state.vault_head(vault).ok_or(SyncError::MissingVault)?;
            let receipt = state
                .receipt(vault)
                .ok_or(SyncError::StaleResponse)?
                .to_cbor();
            let listed = latest
                .vaults
                .iter()
                .any(|head| (head.vault, head.seq, head.hash) == (vault, seq, hash));
            if !listed && !receipts.contains(&receipt) {
                receipts.push(receipt);
            }
            vaults.push(VaultPin { vault, seq, hash });
        }
        let (seq, hash) = state.registry_head();
        let payload = PairingPayload::new(
            key.into_zeroizing(),
            state.epoch(),
            state.account(),
            HeadRef { seq, hash },
            vaults,
            receipts,
        )?
        .with_recovery_blob(store.pairing_recovery_blob()?)
        .with_secret_key(self.secret_key.clone());
        MailboxCreateRequest {
            kind: MailboxKind::Pairing {
                id: *qr.pairing_id(),
                read_secret_hash: qr.read_secret_hash(),
            },
            blob: SealedPairingPayload::seal(qr, &payload)?.to_cbor(),
        }
        .to_cbor()
    }
}

pub(crate) fn pairing_credential_error(error: VaultError) -> SyncError {
    match error {
        VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt) | VaultError::UnknownSigner => {
            SyncError::WrongCredential
        }
        error => error.into(),
    }
}

pub struct PairingAppend {
    qr: Arc<PairingQr>,
    request: ClientRequest,
    candidate: SyncState,
    mailbox: Vec<u8>,
}

impl PairingAppend {
    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(
        self,
        client: &mut Client,
        store: &mut VaultStore,
        response: &[u8],
        now_ms: u64,
        mailbox_stamp: RequestStamp,
    ) -> Result<PairingMailbox, SyncError> {
        check_server(client, &self.qr)?;
        check_scanned(&self.qr, now_ms)?;
        let receipt = RegistryAppendResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::PairingMailbox,
            "/mailboxes",
            mailbox_stamp,
            self.mailbox,
        )?;
        let mut candidate = self.candidate;
        store.persist_sync(&mut candidate, &receipt.to_cbor(), SyncScope::Pairing)?;
        client.state = candidate;
        Ok(PairingMailbox {
            qr: self.qr,
            request,
            receipt,
        })
    }
}

pub struct PairingMailbox {
    qr: Arc<PairingQr>,
    request: ClientRequest,
    receipt: ServerReceipt,
}

impl PairingMailbox {
    pub fn request(&self, now_ms: u64) -> Result<&ClientRequest, SyncError> {
        check_scanned(&self.qr, now_ms)?;
        Ok(&self.request)
    }

    pub fn refresh_request(
        &mut self,
        client: &Client,
        store: &VaultStore,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<(), SyncError> {
        check_scanned(&self.qr, now_ms)?;
        check_server(client, &self.qr)?;
        let (server, key) = client.state().server_pin().ok_or(SyncError::Tampered)?;
        self.receipt
            .verify_for_pin(server, &key, client.state().account())?;
        if self.receipt.device != client.state().device()
            || client.state().registry_head() != self.receipt.registry
        {
            return Err(SyncError::Tampered);
        }
        self.request = client.request(
            Some(&store.sync_signer()?),
            Operation::PairingMailbox,
            "/mailboxes",
            stamp,
            self.request.body().to_vec(),
        )?;
        Ok(())
    }

    pub fn accept(&self, response: &[u8], now_ms: u64) -> Result<(), SyncError> {
        check_scanned(&self.qr, now_ms)?;
        let mailbox = MailboxCreateResponse::from_cbor(response)?;
        if mailbox.id != *self.qr.pairing_id() {
            return Err(SyncError::Tampered);
        }
        let expiry = mailbox.expires_at.ok_or(SyncError::InvalidField)?;
        if expiry <= now_ms {
            return Err(SyncError::Expired);
        }
        if expiry - now_ms > LONGEST_SCAN_MS {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

pub struct PendingPairing {
    pub(crate) offer: PairingOffer,
    pub(crate) approver: Option<VerifyingKey>,
    pub(crate) payload: PairingPayload,
    pub(crate) signed_in: bool,
}

impl PendingPairing {
    pub fn account(&self) -> obsidian_vault::AccountId {
        self.payload.account()
    }

    pub fn secret_key(&self) -> Option<Zeroizing<[u8; SECRET_KEY_LEN]>> {
        self.payload.secret_key()
    }

    pub fn registry(&self) -> HeadRef {
        self.payload.registry()
    }

    pub fn registry_request(
        &self,
        after: Option<u64>,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        if after.is_some_and(|seq| seq >= self.registry().seq) {
            return Err(SyncError::InvalidField);
        }
        self.read_proof("/registry", after, now_ms, stamp)
    }

    fn read_proof(
        &self,
        path: &str,
        after: Option<u64>,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        let query = after.map(|seq| format!("?after={seq}")).unwrap_or_default();
        self.proof(
            HttpMethod::Get,
            &format!("{path}{query}"),
            &[],
            now_ms,
            stamp,
        )
    }

    pub(crate) fn proof(
        &self,
        method: HttpMethod,
        path: &str,
        body: &[u8],
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        check_expiry(&self.offer.qr, now_ms)?;
        RequestProof::sign(
            &self.offer.signing,
            method,
            &self.url(path),
            stamp.now_secs,
            stamp.jti,
            body,
            self.payload.account(),
            DeviceId(*self.offer.qr.pairing_id()),
        )
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}/v1{path}", self.offer.qr.server().trim_end_matches('/'))
    }

    pub fn verify_registry(
        self,
        entries: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<PairingBootstrap, SyncError> {
        let qr = &self.offer.qr;
        check_expiry(qr, now_ms)?;
        let pin = self.payload.registry();
        let identity = (
            DeviceId(*qr.pairing_id()),
            qr.dsk_pub(),
            qr.dek_pub().clone(),
        );
        let state = if self.signed_in {
            SyncState::verify_sign_in_join(
                entries,
                (pin.seq, pin.hash),
                self.payload.account(),
                identity,
                self.payload.epoch(),
                &self.payload.user_key(),
            )
        } else {
            SyncState::verify_pairing_registry(
                entries,
                (pin.seq, pin.hash),
                self.payload.account(),
                identity,
                self.approver.ok_or(SyncError::InvalidField)?,
                self.payload.epoch(),
                &self.payload.user_key(),
            )
        }
        .map_err(pairing_vault_error)?;
        let (server, key) = state.server_pin().ok_or(SyncError::Tampered)?;
        if server != qr.server()
            || !state
                .vault_ids()
                .eq(self.payload.vaults().iter().map(|pin| pin.vault))
        {
            return Err(SyncError::Tampered);
        }
        let mut observed = BTreeMap::new();
        for bytes in self.payload.receipts() {
            let receipt = ServerReceipt::from_cbor(bytes)?;
            receipt.verify_for_pin(server, &key, state.account())?;
            let hash = state
                .registry_entry_hash(receipt.registry.0)
                .ok_or(SyncError::Tampered)?;
            exact_head(receipt.registry, (receipt.registry.0, hash))?;
            for head in receipt.vaults {
                let previous = observed.insert((head.vault, head.seq), head.hash);
                if previous.is_some_and(|hash| hash != head.hash) {
                    return Err(SyncError::Fork);
                }
            }
        }
        for pin in self.payload.vaults() {
            let hash = observed
                .get(&(pin.vault, pin.seq))
                .ok_or(SyncError::Tampered)?;
            exact_head((pin.seq, pin.hash), (pin.seq, *hash))?;
        }
        Ok(PairingBootstrap {
            pairing: self,
            state,
            snapshot_heads: None,
            registry_candidate: None,
        })
    }
}

pub struct PairingBootstrap {
    pairing: PendingPairing,
    state: SyncState,
    snapshot_heads: Option<Vec<obsidian_vault::ReceiptVault>>,
    registry_candidate: Option<((u64, crate::Hash), SyncState)>,
}

impl PairingBootstrap {
    pub fn into_pending(self) -> PendingPairing {
        self.pairing
    }

    pub fn vault_pins(&self) -> &[VaultPin] {
        self.pairing.payload.vaults()
    }

    pub fn history_request(
        &self,
        vault: VaultId,
        after: Option<u64>,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        let mut path = format!(
            "/vaults/{}/commits?history",
            crate::client::vault_path(vault)
        );
        if let Some(seq) = after {
            path.push_str(&format!("={seq}"));
        }
        self.pairing.read_proof(&path, None, now_ms, stamp)
    }

    pub fn snapshot_request(
        &self,
        vault: VaultId,
        page: Option<&str>,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        if !self.state.vault_ids().any(|id| id == vault) {
            return Err(SyncError::MissingVault);
        }
        let mut path = format!("/vaults/{}/snapshot", crate::client::vault_path(vault));
        if let Some(page) = page {
            if page.is_empty() || page.len() > crate::MAX_PAGE_TOKEN_LEN {
                return Err(SyncError::InvalidField);
            }
            path.push_str("?page=");
            path.push_str(&utf8_percent_encode(page, QUERY_VALUE).to_string());
        }
        self.pairing.read_proof(&path, None, now_ms, stamp)
    }

    pub fn registry_request(
        &self,
        after: u64,
        now_ms: u64,
        stamp: RequestStamp,
    ) -> Result<RequestProof, SyncError> {
        self.pairing
            .read_proof("/registry", Some(after), now_ms, stamp)
    }

    pub fn snapshot_registry(
        &self,
        proof: &RequestProof,
        receipt: &ServerReceipt,
    ) -> Result<Option<u64>, SyncError> {
        let (server, key) = self.state.server_pin().ok_or(SyncError::Tampered)?;
        receipt.verify_for_pin(server, &key, self.state.account())?;
        if receipt.device != self.state.device() || &receipt.jti != proof.jti() {
            return Err(SyncError::Tampered);
        }
        check_receipt_time(proof.iat(), receipt)?;
        let (seq, _) = self.state.registry_head();
        if receipt.registry.0 > seq {
            return Ok(Some(seq));
        }
        exact_head(self.state.registry_head(), receipt.registry)?;
        Ok(None)
    }

    pub fn receive_registry_page(
        &mut self,
        entries: &[Vec<u8>],
        target: (u64, crate::Hash),
    ) -> Result<Option<u64>, SyncError> {
        let mut candidate = match self.registry_candidate.take() {
            Some((pending_target, candidate)) if pending_target == target => candidate,
            _ => self.state.clone(),
        };
        let head_seq = candidate.registry_head().0;
        if head_seq >= target.0 || entries.is_empty() {
            return Err(SyncError::StaleResponse);
        }
        let remaining = target.0 - head_seq;
        let count = entries
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        candidate.receive_registry_page(&entries[..count], count as u64 == remaining)?;
        let advanced_seq = candidate.registry_head().0;
        if advanced_seq < target.0 {
            self.registry_candidate = Some((target, candidate));
            return Ok(Some(advanced_seq));
        }
        exact_head(target, candidate.registry_head())?;
        if candidate.epoch() != self.state.epoch()
            || !candidate.vault_ids().eq(self.state.vault_ids())
        {
            return Err(SyncError::HeadAdvanced);
        }
        self.state = candidate;
        Ok(None)
    }

    pub fn verify_snapshot_receipt(
        &mut self,
        proof: &RequestProof,
        receipt: &ServerReceipt,
    ) -> Result<(), SyncError> {
        if self.snapshot_registry(proof, receipt)?.is_some() {
            return Err(SyncError::HeadAdvanced);
        }
        if !self
            .vault_pins()
            .iter()
            .map(|pin| pin.vault)
            .eq(receipt.vaults.iter().map(|head| head.vault))
        {
            return Err(SyncError::MissingVault);
        }
        for (pin, head) in self.vault_pins().iter().zip(&receipt.vaults) {
            if head.seq <= pin.seq {
                exact_head((pin.seq, pin.hash), (head.seq, head.hash))?;
            }
            if let Some(drift) = obsidian_vault::counter_drift(0, head.counter) {
                return Err(SyncError::Counter(drift));
            }
        }
        if self
            .snapshot_heads
            .as_ref()
            .is_some_and(|heads| heads != &receipt.vaults)
        {
            return Err(SyncError::HeadAdvanced);
        }
        self.snapshot_heads = Some(receipt.vaults.clone());
        Ok(())
    }

    pub fn receive_snapshot(
        &mut self,
        vault: VaultId,
        history: &[Vec<u8>],
        records: Vec<SyncRecord>,
        receipt: ServerReceipt,
    ) -> Result<(), SyncError> {
        let pin = self
            .vault_pins()
            .iter()
            .find(|pin| pin.vault == vault)
            .ok_or(SyncError::MissingVault)?;
        if self.snapshot_heads.as_ref() != Some(&receipt.vaults) {
            return Err(SyncError::Tampered);
        }
        self.state
            .receive_pairing_snapshot(vault, (pin.seq, pin.hash), history, records, receipt)
            .map_err(pairing_vault_error)
    }

    pub fn finish(self, now_ms: u64) -> Result<VerifiedPairing, SyncError> {
        check_expiry(&self.pairing.offer.qr, now_ms)?;
        for pin in self.vault_pins() {
            let (seq, hash, _) = self
                .state
                .vault_head(pin.vault)
                .ok_or(SyncError::StaleResponse)?;
            if seq <= pin.seq {
                exact_head((pin.seq, pin.hash), (seq, hash))?;
            }
        }
        Ok(VerifiedPairing {
            state: self.state,
            user_key: self.pairing.payload.user_key(),
            signing_key: self.pairing.offer.signing,
            sealing_seed: self.pairing.offer.sealing_seed,
            receipts: self.pairing.payload.receipts().to_vec(),
            #[cfg(not(target_arch = "wasm32"))]
            recovery_blob: self.pairing.payload.recovery_blob().map(<[u8]>::to_vec),
        })
    }
}

pub struct VerifiedPairing {
    pub state: SyncState,
    pub user_key: SymmetricKey,
    pub signing_key: SigningKey,
    pub sealing_seed: SymmetricKey,
    pub receipts: Vec<Vec<u8>>,
    #[cfg(not(target_arch = "wasm32"))]
    recovery_blob: Option<Vec<u8>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl VerifiedPairing {
    pub fn install(
        self,
        path: &std::path::Path,
        protection: Protection<'_>,
        anchor: Option<std::sync::Arc<dyn FreshnessAnchor>>,
    ) -> Result<VaultStore, VaultError> {
        self.state.install_pairing(
            path,
            protection,
            anchor,
            (self.user_key, self.signing_key, self.sealing_seed),
            self.recovery_blob.as_deref(),
        )
    }
}

fn pairing_vault_error(error: VaultError) -> SyncError {
    match error {
        VaultError::Fork => SyncError::Fork,
        VaultError::Stale => SyncError::StaleResponse,
        _ => error.into(),
    }
}

fn check_server(client: &Client, qr: &PairingQr) -> Result<(), SyncError> {
    if client
        .state()
        .server_pin()
        .is_some_and(|(server, _)| server == qr.server())
    {
        Ok(())
    } else {
        Err(SyncError::OtherServer)
    }
}

pub(crate) fn check_expiry(qr: &PairingQr, now_ms: u64) -> Result<(), SyncError> {
    check_lifetime(qr, now_ms, PAIRING_TTL_MS)
}

fn check_scanned(qr: &PairingQr, now_ms: u64) -> Result<(), SyncError> {
    check_lifetime(qr, now_ms, LONGEST_SCAN_MS)
}

fn check_lifetime(qr: &PairingQr, now_ms: u64, longest_ms: u64) -> Result<(), SyncError> {
    let remaining = qr.expiry().checked_sub(now_ms).ok_or(SyncError::Expired)?;
    if remaining == 0 {
        return Err(SyncError::Expired);
    }
    if remaining > longest_ms {
        return Err(SyncError::InvalidField);
    }
    Ok(())
}

fn check_code(expected: VerificationCode, code: VerificationCode) -> Result<(), SyncError> {
    if expected != code {
        return Err(SyncError::Tampered);
    }
    Ok(())
}

fn require_commit_reveal(info: &crate::ServerInfo) -> Result<(), SyncError> {
    if info.pairing_commit_reveal && info.versions.contains(&crate::WIRE_VERSION) {
        Ok(())
    } else {
        Err(SyncError::UnsupportedVersion)
    }
}
