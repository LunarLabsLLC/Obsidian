use obsidian_crypto::{Argon2Profile, SymmetricKey};
use zeroize::Zeroizing;

use crate::{AccountError, AccountId, RegistrationClient, RootKeySlot, SecretKey};

pub struct CredentialSetup {
    registration: RegistrationClient,
    secret_key: SecretKey,
    password: Zeroizing<String>,
}

pub struct NewCredentials {
    pub registration_upload: Vec<u8>,
    pub server_slot: RootKeySlot,
    pub local_slot: RootKeySlot,
    pub secret_key: SecretKey,
}

impl CredentialSetup {
    pub fn with_new_secret_key(password: &str) -> Result<(Self, Vec<u8>), AccountError> {
        Self::start(SecretKey::generate()?, password)
    }

    pub fn with_new_password(
        secret_key: &SecretKey,
        new_password: &str,
    ) -> Result<(Self, Vec<u8>), AccountError> {
        Self::start(secret_key.duplicate(), new_password)
    }

    fn start(secret_key: SecretKey, password: &str) -> Result<(Self, Vec<u8>), AccountError> {
        let (registration, request) = RegistrationClient::start(&secret_key, password)?;
        Ok((
            Self {
                registration,
                secret_key,
                password: Zeroizing::new(password.to_owned()),
            },
            request,
        ))
    }

    pub fn finish(
        self,
        account: AccountId,
        epoch: u64,
        root_key: &SymmetricKey,
        opaque_profile: Argon2Profile,
        local_profile: Argon2Profile,
        response: &[u8],
    ) -> Result<NewCredentials, AccountError> {
        let outcome = self
            .registration
            .finish(account, opaque_profile, response)?;
        let server_slot =
            RootKeySlot::seal_server_password(account, epoch, root_key, &outcome.export_key)?;
        let local_slot = RootKeySlot::seal_local_password(
            account,
            epoch,
            root_key,
            &self.secret_key,
            &self.password,
            local_profile,
        )?;
        Ok(NewCredentials {
            registration_upload: outcome.upload,
            server_slot,
            local_slot,
            secret_key: self.secret_key,
        })
    }
}
