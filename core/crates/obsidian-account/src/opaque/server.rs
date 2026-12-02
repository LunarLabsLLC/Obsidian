use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand_core::OsRng;
use zeroize::Zeroizing;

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
        ServerSetup::deserialize(bytes)
            .map(Self)
            .map_err(protocol_error)
    }

    pub fn registration_response(
        &self,
        account: AccountId,
        request: &[u8],
    ) -> Result<Vec<u8>, AccountError> {
        let request = RegistrationRequest::deserialize(request).map_err(protocol_error)?;
        let started = ServerRegistration::<AccountSuite>::start(&self.0, request, &account.0)
            .map_err(protocol_error)?;
        Ok(started.message.serialize().to_vec())
    }

    pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>, AccountError> {
        let upload =
            RegistrationUpload::<AccountSuite>::deserialize(upload).map_err(protocol_error)?;
        Ok(ServerRegistration::finish(upload).serialize().to_vec())
    }

    pub fn start_login(
        &self,
        account: AccountId,
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(LoginServer, Vec<u8>), AccountError> {
        let record = record
            .map(ServerRegistration::deserialize)
            .transpose()
            .map_err(protocol_error)?;
        let request = CredentialRequest::deserialize(request).map_err(protocol_error)?;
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
    pub fn finish(self, finalization: &[u8]) -> Result<SessionKey, AccountError> {
        let finalization =
            CredentialFinalization::deserialize(finalization).map_err(protocol_error)?;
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
