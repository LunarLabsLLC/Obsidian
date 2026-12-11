use hmac::{Hmac, KeyInit, Mac};
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand_core::OsRng;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const DECOY_LABEL: &str = "obsidian/v1/login-decoy";

use super::{AccountSuite, OPAQUE_CONTEXT, SessionKey, identifiers, protocol_error, take};
use crate::{AccountError, AccountId};

pub struct OpaqueServer(ServerSetup<AccountSuite>);

impl OpaqueServer {
    pub fn generate() -> Self {
        Self(ServerSetup::new(&mut OsRng))
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut serialized = self.0.serialize();
        let bytes = Zeroizing::new(serialized.to_vec());
        zeroize::Zeroize::zeroize(serialized.as_mut_slice());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AccountError> {
        Ok(Self(deserialize_exact!(ServerSetup<AccountSuite>, bytes)))
    }

    pub fn decoy(&self, purpose: &str, input: &[u8]) -> [u8; 32] {
        let setup = self.to_bytes();
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&setup)
            .expect("HMAC-SHA-256 accepts a key of any length");
        mac.update(DECOY_LABEL.as_bytes());
        mac.update(&[0]);
        mac.update(purpose.as_bytes());
        mac.update(&[0]);
        mac.update(input);
        mac.finalize().into_bytes().into()
    }

    pub fn registration_response(
        &self,
        account: AccountId,
        request: &[u8],
    ) -> Result<Vec<u8>, AccountError> {
        let request = deserialize_exact!(RegistrationRequest<AccountSuite>, request);
        let started = ServerRegistration::<AccountSuite>::start(&self.0, request, &account.0)
            .map_err(protocol_error)?;
        Ok(started.message.serialize().to_vec())
    }

    pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>, AccountError> {
        let upload = deserialize_exact!(RegistrationUpload<AccountSuite>, upload);
        Ok(ServerRegistration::finish(upload).serialize().to_vec())
    }

    pub fn start_login(
        &self,
        account: AccountId,
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(LoginServer, Vec<u8>), AccountError> {
        let record = match record {
            Some(record) => Some(deserialize_exact!(ServerRegistration<AccountSuite>, record)),
            None => None,
        };
        let request = deserialize_exact!(CredentialRequest<AccountSuite>, request);
        let started = ServerLogin::start(
            &mut OsRng,
            &self.0,
            record,
            request,
            &account.0,
            ServerLoginParameters {
                context: Some(OPAQUE_CONTEXT.as_bytes()),
                identifiers: identifiers(&account),
            },
        )
        .map_err(protocol_error)?;
        let response = started.message.serialize().to_vec();
        Ok((
            LoginServer {
                state: started.state,
                account,
            },
            response,
        ))
    }
}

pub struct LoginServer {
    state: ServerLogin<AccountSuite>,
    account: AccountId,
}

impl LoginServer {
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut serialized = self.state.serialize();
        let bytes = Zeroizing::new(serialized.to_vec());
        zeroize::Zeroize::zeroize(serialized.as_mut_slice());
        bytes
    }

    pub fn from_bytes(account: AccountId, bytes: &[u8]) -> Result<Self, AccountError> {
        Ok(Self {
            state: deserialize_exact!(ServerLogin<AccountSuite>, bytes),
            account,
        })
    }

    pub fn finish(self, finalization: &[u8]) -> Result<SessionKey, AccountError> {
        let finalization = deserialize_exact!(CredentialFinalization<AccountSuite>, finalization);
        let finished = self
            .state
            .finish(
                finalization,
                ServerLoginParameters {
                    context: Some(OPAQUE_CONTEXT.as_bytes()),
                    identifiers: identifiers(&self.account),
                },
            )
            .map_err(protocol_error)?;
        Ok(SessionKey(take(finished.session_key)))
    }
}
