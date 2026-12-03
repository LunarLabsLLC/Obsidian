use std::collections::HashMap;

use obsidian_account::{AccountId, LoginServer, OpaqueServer, RootKeySlot, SlotKind};
use obsidian_crypto::{Argon2Profile, random_bytes};
use serde_bytes::{ByteArray, ByteBuf};

use crate::fail;
use crate::wire::{
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    RegisterFinishRequest, RegisterFinishResponse, RegisterStartRequest, RegisterStartResponse,
    decode, encode,
};

struct Stored {
    record: Vec<u8>,
    profile: String,
    server_slot: Vec<u8>,
}

pub struct MemoryServer {
    opaque: OpaqueServer,
    registrations: Vec<AccountId>,
    accounts: HashMap<[u8; 16], Stored>,
    logins: HashMap<[u8; 16], (LoginServer, AccountId, bool)>,
}

impl MemoryServer {
    pub fn new() -> Self {
        Self {
            opaque: OpaqueServer::generate(),
            registrations: Vec::new(),
            accounts: HashMap::new(),
            logins: HashMap::new(),
        }
    }

    pub fn handle(&mut self, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        match path {
            "/v1/auth/opaque/register/start" => {
                let request: RegisterStartRequest = decode(body)?;
                let account = AccountId(random_bytes().map_err(fail)?);
                let response = self
                    .opaque
                    .registration_response(account, &request.request)
                    .map_err(fail)?;
                self.registrations.push(account);
                Ok(encode(&RegisterStartResponse {
                    account: ByteArray::new(account.0),
                    response: ByteBuf::from(response),
                }))
            }
            "/v1/auth/opaque/register/finish" => {
                let request: RegisterFinishRequest = decode(body)?;
                let account = AccountId(request.account.into_array());
                let pending = self
                    .registrations
                    .iter()
                    .position(|candidate| *candidate == account)
                    .ok_or("no pending registration")?;
                self.registrations.swap_remove(pending);
                Argon2Profile::from_name(&request.profile).ok_or("unknown profile")?;
                let record = OpaqueServer::registration_record(&request.upload).map_err(fail)?;
                let slot = RootKeySlot::from_cbor(&request.server_slot).map_err(fail)?;
                if slot.kind() != SlotKind::ServerPassword || slot.account() != account {
                    return Err("server slot does not match the account".into());
                }
                self.accounts.insert(
                    account.0,
                    Stored {
                        record,
                        profile: request.profile,
                        server_slot: request.server_slot.into_vec(),
                    },
                );
                Ok(encode(&RegisterFinishResponse {
                    account: ByteArray::new(account.0),
                }))
            }
            "/v1/auth/opaque/login/start" => {
                let request: LoginStartRequest = decode(body)?;
                let account = AccountId(request.account.into_array());
                let stored = self.accounts.get(&account.0);
                let (server, response) = self
                    .opaque
                    .start_login(
                        account,
                        stored.map(|stored| stored.record.as_slice()),
                        &request.request,
                    )
                    .map_err(fail)?;
                let profile = stored.map_or(Argon2Profile::Standard.name(), |stored| {
                    stored.profile.as_str()
                });
                let profile = profile.to_owned();
                let login = random_bytes().map_err(fail)?;
                self.logins
                    .insert(login, (server, account, stored.is_some()));
                Ok(encode(&LoginStartResponse {
                    login: ByteArray::new(login),
                    profile,
                    response: ByteBuf::from(response),
                }))
            }
            "/v1/auth/opaque/login/finish" => {
                let request: LoginFinishRequest = decode(body)?;
                let (server, account, known) = self
                    .logins
                    .remove(&request.login.into_array())
                    .ok_or("unknown login")?;
                server.finish(&request.finalization).map_err(fail)?;
                if !known {
                    return Err("unauthorized".into());
                }
                let stored = self.accounts.get(&account.0).ok_or("unauthorized")?;
                Ok(encode(&LoginFinishResponse {
                    server_slot: ByteBuf::from(stored.server_slot.clone()),
                }))
            }
            _ => Err(format!("no route {path}")),
        }
    }
}

impl Default for MemoryServer {
    fn default() -> Self {
        Self::new()
    }
}
