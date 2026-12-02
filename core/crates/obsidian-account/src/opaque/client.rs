use obsidian_crypto::{Argon2Profile, KEY_LEN};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use rand_core::OsRng;
use zeroize::Zeroizing;

use super::{
    AccountSuite, ExportKey, OPAQUE_CONTEXT, SessionKey, identifiers, key_stretching,
    protocol_error, take,
};
use crate::key::opaque_password;
use crate::{AccountError, AccountId, SecretKey};

pub struct RegistrationClient {
    state: ClientRegistration<AccountSuite>,
    password: Zeroizing<[u8; KEY_LEN]>,
}

pub struct RegistrationOutcome {
    pub upload: Vec<u8>,
    pub export_key: ExportKey,
}

impl RegistrationClient {
    pub fn start(secret_key: &SecretKey, password: &str) -> Result<(Self, Vec<u8>), AccountError> {
        let password = opaque_password(secret_key, password)?;
        let started = ClientRegistration::<AccountSuite>::start(&mut OsRng, password.as_slice())
            .map_err(protocol_error)?;
        let request = started.message.serialize().to_vec();
        Ok((
            Self {
                state: started.state,
                password,
            },
            request,
        ))
    }

    pub fn finish(
        self,
        account: AccountId,
        profile: Argon2Profile,
        response: &[u8],
    ) -> Result<RegistrationOutcome, AccountError> {
        let response = RegistrationResponse::deserialize(response).map_err(protocol_error)?;
        let stretching = key_stretching(profile)?;
        let finished = self
            .state
            .finish(
                &mut OsRng,
                self.password.as_slice(),
                response,
                ClientRegistrationFinishParameters::new(identifiers(&account), Some(&stretching)),
            )
            .map_err(protocol_error)?;
        Ok(RegistrationOutcome {
            upload: finished.message.serialize().to_vec(),
            export_key: ExportKey(take(finished.export_key)),
        })
    }
}

pub struct LoginClient {
    state: ClientLogin<AccountSuite>,
    password: Zeroizing<[u8; KEY_LEN]>,
}

pub struct LoginOutcome {
    pub finalization: Vec<u8>,
    pub session_key: SessionKey,
    pub export_key: ExportKey,
}

impl LoginClient {
    pub fn start(secret_key: &SecretKey, password: &str) -> Result<(Self, Vec<u8>), AccountError> {
        let password = opaque_password(secret_key, password)?;
        let started = ClientLogin::<AccountSuite>::start(&mut OsRng, password.as_slice())
            .map_err(protocol_error)?;
        let request = started.message.serialize().to_vec();
        Ok((
            Self {
                state: started.state,
                password,
            },
            request,
        ))
    }

    pub fn finish(
        self,
        account: AccountId,
        profile: Argon2Profile,
        response: &[u8],
    ) -> Result<LoginOutcome, AccountError> {
        let response = CredentialResponse::deserialize(response).map_err(protocol_error)?;
        let stretching = key_stretching(profile)?;
        let finished = self
            .state
            .finish(
                &mut OsRng,
                self.password.as_slice(),
                response,
                ClientLoginFinishParameters::new(
                    Some(OPAQUE_CONTEXT.as_bytes()),
                    identifiers(&account),
                    Some(&stretching),
                ),
            )
            .map_err(protocol_error)?;
        Ok(LoginOutcome {
            finalization: finished.message.serialize().to_vec(),
            session_key: SessionKey(take(finished.session_key)),
            export_key: ExportKey(take(finished.export_key)),
        })
    }
}
