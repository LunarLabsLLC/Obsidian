use data_encoding::HEXLOWER;
use obsidian_crypto::{RecoveryKey, RecoveryKeyError};
use zeroize::Zeroizing;

use crate::{ACCOUNT_ID_LEN, AccountId, SecretKey, SecretKeyError};

pub const RECOVERY_KIT_SCHEME: &str = "obsidian-kit:";
pub const RECOVERY_KIT_PREFIX: &str = "obsidian-kit:1?";
pub const MAX_SERVER_URL_LEN: usize = 2048;

const FIELD_NAMES_LEN: usize = "account=&server=&sk=&rk=".len();

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKitError {
    #[error("the recovery kit payload is malformed")]
    Malformed,
    #[error("the recovery kit version is not supported")]
    UnsupportedVersion,
    #[error("the server address must be an https URL")]
    InvalidServer,
    #[error(transparent)]
    SecretKey(#[from] SecretKeyError),
    #[error(transparent)]
    RecoveryKey(#[from] RecoveryKeyError),
}

pub struct RecoveryKit {
    account: AccountId,
    server: String,
    secret_key: SecretKey,
    recovery_key: RecoveryKey,
}

impl RecoveryKit {
    pub fn new(
        account: AccountId,
        server: &str,
        secret_key: SecretKey,
        recovery_key: RecoveryKey,
    ) -> Result<Self, RecoveryKitError> {
        validate_server(server)?;
        Ok(Self {
            account,
            server: server.to_owned(),
            secret_key,
            recovery_key,
        })
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    pub fn recovery_key(&self) -> &RecoveryKey {
        &self.recovery_key
    }

    pub fn into_keys(self) -> (SecretKey, RecoveryKey) {
        (self.secret_key, self.recovery_key)
    }

    pub fn qr_payload(&self) -> Zeroizing<String> {
        let secret_key = self.secret_key.encode(self.account);
        let recovery_key = self.recovery_key.encode();
        let mut payload = Zeroizing::new(String::with_capacity(
            RECOVERY_KIT_PREFIX.len()
                + FIELD_NAMES_LEN
                + ACCOUNT_ID_LEN * 2
                + self.server.len()
                + secret_key.len()
                + recovery_key.len(),
        ));
        payload.push_str(RECOVERY_KIT_PREFIX);
        payload.push_str("account=");
        payload.push_str(&HEXLOWER.encode(&self.account.0));
        payload.push_str("&server=");
        payload.push_str(&self.server);
        payload.push_str("&sk=");
        payload.push_str(&secret_key);
        payload.push_str("&rk=");
        payload.push_str(&recovery_key);
        payload
    }

    pub fn parse_qr_payload(input: &str) -> Result<Self, RecoveryKitError> {
        let Some(query) = input.strip_prefix(RECOVERY_KIT_PREFIX) else {
            return Err(if input.starts_with(RECOVERY_KIT_SCHEME) {
                RecoveryKitError::UnsupportedVersion
            } else {
                RecoveryKitError::Malformed
            });
        };
        let mut fields = query.split('&');
        let mut field = |name: &str| {
            fields
                .next()
                .and_then(|field| field.strip_prefix(name))
                .and_then(|field| field.strip_prefix('='))
                .ok_or(RecoveryKitError::Malformed)
        };
        let account = parse_account(field("account")?)?;
        let server = field("server")?;
        let secret_key = SecretKey::parse(field("sk")?, account)?;
        let recovery_key = RecoveryKey::parse(field("rk")?)?;
        if fields.next().is_some() {
            return Err(RecoveryKitError::Malformed);
        }
        let kit = Self::new(account, server, secret_key, recovery_key)?;
        if kit.qr_payload().as_str() != input {
            return Err(RecoveryKitError::Malformed);
        }
        Ok(kit)
    }
}

fn parse_account(text: &str) -> Result<AccountId, RecoveryKitError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(AccountId)
        .ok_or(RecoveryKitError::Malformed)
}

fn validate_server(server: &str) -> Result<(), RecoveryKitError> {
    let address = server
        .strip_prefix("https://")
        .ok_or(RecoveryKitError::InvalidServer)?;
    let valid = !address.is_empty()
        && !address.starts_with('/')
        && server.len() <= MAX_SERVER_URL_LEN
        && address
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:/_~[]".contains(&byte));
    if valid {
        Ok(())
    } else {
        Err(RecoveryKitError::InvalidServer)
    }
}
