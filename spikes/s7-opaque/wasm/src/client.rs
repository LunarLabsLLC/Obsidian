use obsidian_account::{AccountId, CredentialSetup, LoginClient, RootKeySlot, SecretKey};
use obsidian_crypto::{Argon2Profile, RecoveryKey, SymmetricKey};
use serde_bytes::{ByteArray, ByteBuf};

use crate::wire::{
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    RegisterFinishRequest, RegisterStartRequest, RegisterStartResponse, decode, encode,
};
use crate::{fail, hex, unhex};

const EPOCH: u64 = 1;

pub struct Signup {
    setup: CredentialSetup,
    profile: Argon2Profile,
}

pub struct SignedUp {
    pub account: String,
    pub secret_key: String,
    pub root_fingerprint: String,
    pub finish_body: Vec<u8>,
}

impl Signup {
    pub fn start(password: &str, profile: &str) -> Result<(Self, Vec<u8>), String> {
        let profile = Argon2Profile::from_name(profile).ok_or("unknown profile")?;
        let (setup, request) = CredentialSetup::with_new_secret_key(password).map_err(fail)?;
        let body = encode(&RegisterStartRequest {
            request: ByteBuf::from(request),
        });
        Ok((Self { setup, profile }, body))
    }

    pub fn finish(self, response: &[u8]) -> Result<SignedUp, String> {
        let started: RegisterStartResponse = decode(response)?;
        let account = AccountId(started.account.into_array());
        let root_key = SymmetricKey::generate().map_err(fail)?;
        let credentials = self
            .setup
            .finish(
                account,
                EPOCH,
                &root_key,
                self.profile,
                Argon2Profile::Constrained,
                &started.response,
            )
            .map_err(fail)?;
        let recovery = RecoveryKey::generate().map_err(fail)?;
        let recovery_slot = RootKeySlot::seal_recovery(
            account,
            EPOCH,
            &root_key,
            &recovery.sealing_key().map_err(fail)?.public_key(),
            &recovery.recovery_id(),
        )
        .map_err(fail)?;
        let finish_body = encode(&RegisterFinishRequest {
            upload: ByteBuf::from(credentials.registration_upload),
            account: ByteArray::new(account.0),
            profile: self.profile.name().to_owned(),
            server_slot: ByteBuf::from(credentials.server_slot.to_cbor()),
            recovery_slot: ByteBuf::from(recovery_slot.to_cbor()),
        });
        Ok(SignedUp {
            account: hex(&account.0),
            secret_key: credentials.secret_key.encode(account).to_string(),
            root_fingerprint: fingerprint(&root_key),
            finish_body,
        })
    }
}

pub struct Login {
    client: LoginClient,
    account: AccountId,
}

impl Login {
    pub fn start(
        account: &str,
        secret_key: &str,
        password: &str,
    ) -> Result<(Self, Vec<u8>), String> {
        let account = AccountId(unhex(account)?);
        let secret_key = SecretKey::parse(secret_key, account).map_err(fail)?;
        let (client, request) = LoginClient::start(&secret_key, password).map_err(fail)?;
        let body = encode(&LoginStartRequest {
            account: ByteArray::new(account.0),
            request: ByteBuf::from(request),
        });
        Ok((Self { client, account }, body))
    }

    pub fn finish(self, response: &[u8]) -> Result<(Opener, Vec<u8>), String> {
        let started: LoginStartResponse = decode(response)?;
        let profile = Argon2Profile::from_name(&started.profile).ok_or("unknown profile")?;
        let outcome = self
            .client
            .finish(self.account, profile, &started.response)
            .map_err(fail)?;
        let body = encode(&LoginFinishRequest {
            login: started.login,
            finalization: ByteBuf::from(outcome.finalization),
        });
        Ok((
            Opener {
                account: self.account,
                export_key: outcome.export_key,
            },
            body,
        ))
    }
}

pub struct Opener {
    account: AccountId,
    export_key: obsidian_account::ExportKey,
}

impl Opener {
    pub fn open(&self, response: &[u8]) -> Result<String, String> {
        let finished: LoginFinishResponse = decode(response)?;
        let slot = RootKeySlot::from_cbor(&finished.server_slot).map_err(fail)?;
        let root_key = slot
            .open_server_password(self.account, &self.export_key)
            .map_err(fail)?;
        Ok(fingerprint(&root_key))
    }
}

fn fingerprint(key: &SymmetricKey) -> String {
    hex(&key.user_key_id())
}
