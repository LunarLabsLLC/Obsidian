use obsidian_vault::{
    DeviceId, PendingEpoch, PendingIdentity, PreparedVault, RestorePreview, Rotation, SyncState,
    VaultId, VaultStore, Via,
};
use serde_bytes::ByteBuf;

use crate::auth::{CredentialChangeFinishRequest, KeyChangeRequest};
use crate::cbor::encode;
use crate::client::{Operation, exact_head, vault_path};
use crate::session::HttpRequest;
use crate::{
    Client, ClientRequest, CommitWriteRequest, CommitWriteResponse, EpochVault, EpochWriteRequest,
    EpochWriteResponse, HttpMethod, RegistryAppendRequest, RegistryAppendResponse,
    RegistryResponse, RequestProof, RequestStamp, SyncError, VaultPin,
};

pub struct VaultCreate {
    request: ClientRequest,
    vault: VaultId,
    candidate: SyncState,
}

impl VaultCreate {
    pub fn prepare(
        client: &Client,
        store: &mut VaultStore,
        name: &str,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        let prepared = store.prepare_linked_vault(client.state(), name)?;
        Self::send_prepared(client, store, prepared, stamp)
    }

    pub fn prepare_restored(
        client: &Client,
        store: &mut VaultStore,
        preview: &RestorePreview,
        stamp: RequestStamp,
    ) -> Result<Option<Self>, SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        match store.prepare_restored_vault(client.state(), preview)? {
            Some(prepared) => Self::send_prepared(client, store, prepared, stamp).map(Some),
            None => Ok(None),
        }
    }

    fn send_prepared(
        client: &Client,
        store: &VaultStore,
        prepared: PreparedVault,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        let mut candidate = client.state().clone();
        candidate.receive_registry(&prepared.entries)?;
        candidate.receive_vault(
            prepared.vault,
            std::slice::from_ref(&prepared.commit),
            Vec::new(),
        )?;
        let body = CommitWriteRequest {
            commit: prepared.commit,
            history: Vec::new(),
            records: Vec::new(),
            upload: None,
            registry: prepared.entries,
        }
        .to_cbor()?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::CreateVault(prepared.vault),
            &format!("/vaults/{}/commits", vault_path(prepared.vault)),
            stamp,
            body,
        )?;
        Ok(Self {
            request,
            vault: prepared.vault,
            candidate,
        })
    }

    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(self, client: &Client, response: &[u8]) -> Result<VaultId, SyncError> {
        let receipt = CommitWriteResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)?;
        let (seq, hash, _) = self
            .candidate
            .vault_head(self.vault)
            .ok_or(SyncError::MissingVault)?;
        let head = receipt
            .vaults
            .iter()
            .find(|head| head.vault == self.vault)
            .ok_or(SyncError::MissingVault)?;
        exact_head((seq, hash), (head.seq, head.hash))?;
        Ok(self.vault)
    }
}

pub struct VaultRemoval {
    request: ClientRequest,
    candidate: SyncState,
}

impl VaultRemoval {
    pub fn prepare(
        client: &Client,
        store: &VaultStore,
        vault: VaultId,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        let entry = store.prepare_vault_delete(client.state(), vault)?;
        let (seq, hash, _) = client
            .state()
            .vault_head(vault)
            .ok_or(SyncError::MissingVault)?;
        let mut candidate = client.state().clone();
        candidate.receive_registry(std::slice::from_ref(&entry))?;
        let body = RegistryAppendRequest {
            entries: vec![entry],
            deleted: vec![VaultPin { vault, seq, hash }],
        }
        .to_cbor()?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::DeleteVault(vault),
            "/registry",
            stamp,
            body,
        )?;
        Ok(Self { request, candidate })
    }

    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(&self, client: &Client, response: &[u8]) -> Result<(), SyncError> {
        let receipt = RegistryAppendResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)
    }
}

pub struct IdentityRotation {
    request: ClientRequest,
    candidate: SyncState,
}

impl IdentityRotation {
    pub fn prepare(
        client: &Client,
        store: &mut VaultStore,
        via: Via,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        store.prepare_identity_rotation(client.state(), via)?;
        Self::resume(client, store, stamp)
    }

    pub fn resume(
        client: &Client,
        store: &VaultStore,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        let pending = store
            .pending_identity_rotation()?
            .ok_or(SyncError::InvalidField)?;
        let mut candidate = client.state().clone();
        candidate.receive_registry(pending.entries())?;
        let body = RegistryAppendRequest {
            entries: pending.entries().to_vec(),
            deleted: Vec::new(),
        }
        .to_cbor()?;
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::RotateIdentity,
            "/registry",
            stamp,
            body,
        )?;
        Ok(Self { request, candidate })
    }

    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(&self, client: &Client, response: &[u8]) -> Result<(), SyncError> {
        let receipt = RegistryAppendResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)
    }

    pub fn probe(
        client: &Client,
        pending: &PendingIdentity,
        stamp: RequestStamp,
    ) -> Result<HttpRequest, SyncError> {
        let (server, _) = client.state().server_pin().ok_or(SyncError::InvalidField)?;
        let url = format!(
            "{}/v1/registry?after={}",
            server.trim_end_matches('/'),
            pending.after()
        );
        let proof = RequestProof::sign(
            pending.signing_key(),
            HttpMethod::Get,
            &url,
            stamp.now_secs,
            stamp.jti,
            &[],
            client.state().account(),
            pending.device(),
        )?;
        Ok(HttpRequest::from_proof(&proof))
    }

    pub fn landed(
        pending: &PendingIdentity,
        status: u16,
        response: &[u8],
    ) -> Result<bool, SyncError> {
        match status {
            200 => {
                let page = RegistryResponse::from_cbor(response)?;
                if page.entries.starts_with(pending.entries()) {
                    Ok(true)
                } else {
                    Err(SyncError::Tampered)
                }
            }
            401 | 403 | 404 => Ok(false),
            _ => Err(SyncError::InvalidField),
        }
    }
}

pub struct EpochRotation {
    request: ClientRequest,
    candidate: SyncState,
}

impl EpochRotation {
    pub fn prepare(
        client: &Client,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
        sign_in: Option<DeviceId>,
        revoke: Option<DeviceId>,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        Self::stage(client, store, rotation, sign_in, revoke)?;
        Self::resume(client, store, None, stamp)
    }

    pub(crate) fn stage(
        client: &Client,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
        sign_in: Option<DeviceId>,
        revoke: Option<DeviceId>,
    ) -> Result<(), SyncError> {
        if client.needs_pull {
            return Err(SyncError::StaleResponse);
        }
        Ok(store.prepare_linked_epoch(client.state(), rotation, sign_in, revoke)?)
    }

    pub fn resume(
        client: &Client,
        store: &VaultStore,
        credential: Option<CredentialChangeFinishRequest>,
        stamp: RequestStamp,
    ) -> Result<Self, SyncError> {
        let pending = store
            .pending_linked_epoch()?
            .ok_or(SyncError::InvalidField)?;
        let mut candidate = client.state().clone();
        candidate.receive_registry(pending.entries())?;
        for staged in pending.vaults() {
            candidate.receive_vault(
                staged.vault,
                std::slice::from_ref(&staged.commit),
                staged.records.clone(),
            )?;
        }
        let epoch = Self::body(&pending)?;
        let (path, body) = match credential {
            Some(credential) => (
                "/epochs/credential",
                encode(&KeyChangeRequest {
                    epoch: ByteBuf::from(epoch),
                    credential,
                }),
            ),
            None => ("/epochs", epoch),
        };
        let request = client.request(
            Some(&store.sync_signer()?),
            Operation::RotateEpoch,
            path,
            stamp,
            body,
        )?;
        Ok(Self { request, candidate })
    }

    fn body(pending: &PendingEpoch) -> Result<Vec<u8>, SyncError> {
        let mut blobs = pending.blobs().to_vec();
        blobs.sort_by_key(|(device, _)| *device);
        let mut vaults: Vec<EpochVault> = pending
            .vaults()
            .iter()
            .map(|staged| EpochVault {
                vault: staged.vault,
                commit: staged.commit.clone(),
                records: staged.records.clone(),
            })
            .collect();
        vaults.sort_by_key(|vault| vault.vault);
        EpochWriteRequest {
            entries: pending.entries().to_vec(),
            blobs,
            recovery: pending.recovery().map(<[u8]>::to_vec),
            account_recovery: pending.account_recovery().map(<[u8]>::to_vec),
            sign_in: pending.sign_in().map(<[u8]>::to_vec),
            vaults,
        }
        .to_cbor()
    }

    pub fn request(&self) -> &ClientRequest {
        &self.request
    }

    pub fn accept(&self, client: &Client, response: &[u8]) -> Result<(), SyncError> {
        let receipt = EpochWriteResponse::from_cbor(response)?.parsed_receipt()?;
        client.verify_receipt(&self.request, &receipt)?;
        exact_head(self.candidate.registry_head(), receipt.registry)?;
        for head in &receipt.vaults {
            let (seq, hash, _) = self
                .candidate
                .vault_head(head.vault)
                .ok_or(SyncError::MissingVault)?;
            exact_head((seq, hash), (head.seq, head.hash))?;
        }
        Ok(())
    }

    pub fn probe(
        client: &Client,
        pending: &PendingEpoch,
        stamp: RequestStamp,
    ) -> Result<HttpRequest, SyncError> {
        let (server, _) = client.state().server_pin().ok_or(SyncError::InvalidField)?;
        let url = format!(
            "{}/v1/registry?after={}",
            server.trim_end_matches('/'),
            pending.after()
        );
        let proof = RequestProof::sign(
            pending.signing_key(),
            HttpMethod::Get,
            &url,
            stamp.now_secs,
            stamp.jti,
            &[],
            client.state().account(),
            pending.device(),
        )?;
        Ok(HttpRequest::from_proof(&proof))
    }

    pub fn landed(pending: &PendingEpoch, status: u16, response: &[u8]) -> Result<bool, SyncError> {
        match status {
            200 => {
                let page = RegistryResponse::from_cbor(response)?;
                if page.entries.starts_with(pending.entries()) {
                    Ok(true)
                } else {
                    Err(SyncError::Tampered)
                }
            }
            401 | 403 | 404 => Ok(false),
            _ => Err(SyncError::InvalidField),
        }
    }
}
