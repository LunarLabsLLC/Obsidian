use obsidian_account::SecretKey;
use obsidian_vault::{DeviceId, Unlock, VaultStore};

use crate::session::{HttpRequest, Session, SessionError, Transport, stamp};
use crate::{
    Client, PairingMailbox, PairingQr, PairingScan, ServerInfo, SyncError, VerificationCode,
};

pub const MAX_CODE_ATTEMPTS: u8 = 5;

pub struct PairingApproval {
    scan: PairingScan,
    device: DeviceId,
    needs_code: bool,
    attempts_left: u8,
    added: bool,
    mailbox: Option<PairingMailbox>,
}

impl PairingApproval {
    pub fn start<T: Transport>(
        session: &mut Session<T>,
        client: &mut Client,
        store: &mut VaultStore,
        request: &str,
        info: &ServerInfo,
        secret_key: &SecretKey,
        clock: impl Fn() -> u64,
    ) -> Result<Self, SessionError> {
        let qr = PairingQr::from_request(request)?;
        let device = DeviceId(*qr.pairing_id());
        session.sync(client, store)?;
        let mut scan = PairingScan::new(client, &qr.to_cbor()?, clock(), info)?
            .with_secret_key(secret_key.to_bytes());
        let added = store.active_devices().contains(&device);
        if !added {
            let challenge = scan.challenge(client, store, stamp()?)?;
            let created = session
                .expect_ok(HttpRequest::from_client(&challenge))
                .map_err(|error| match error {
                    SessionError::Refused { status: 409, .. } => SyncError::PairingOver.into(),
                    error => error,
                })?;
            scan.accept_challenge(&created, clock())?;
        }
        Ok(Self {
            scan,
            device,
            needs_code: !added,
            attempts_left: MAX_CODE_ATTEMPTS,
            added,
            mailbox: None,
        })
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn needs_code(&self) -> bool {
        self.needs_code
    }

    pub fn added(&self) -> bool {
        self.added
    }

    pub fn code(&self) -> Result<VerificationCode, SyncError> {
        self.scan.code()
    }

    pub fn ready<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        client: &Client,
        store: &VaultStore,
        clock: impl Fn() -> u64,
    ) -> Result<bool, SessionError> {
        self.require_open()?;
        if !self.needs_code || self.scan.code().is_ok() {
            return Ok(true);
        }
        let read = self.scan.reveal_read(client, store, clock(), stamp()?)?;
        let Some(body) = session.poll(HttpRequest::from_client(&read))? else {
            return Ok(false);
        };
        if let Err(error) = self.scan.accept_reveal(&body, clock()) {
            self.attempts_left = 0;
            return Err(error.into());
        }
        Ok(true)
    }

    pub fn approve<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        client: &mut Client,
        store: &mut VaultStore,
        typed_code: Option<&str>,
        credential: Unlock<'_>,
        clock: impl Fn() -> u64,
    ) -> Result<(), SessionError> {
        self.require_open()?;
        if self.needs_code {
            self.check_code(typed_code.unwrap_or_default())?;
        }
        if self.mailbox.is_some() {
            return Ok(());
        }
        session.pull(client, store)?;
        let mailbox = if store.active_devices().contains(&self.device) {
            self.added = true;
            self.scan
                .resume(client, store, credential, None, clock(), stamp()?)?
        } else {
            let code = self.scan.code()?;
            let append = self
                .scan
                .confirm(client, store, credential, code, clock(), stamp()?)?;
            let sent = session.expect_ok(HttpRequest::from_client(append.request()));
            self.added = !matches!(
                sent,
                Err(SessionError::Refused {
                    status: 400..=499,
                    ..
                })
            );
            append.accept(client, store, &sent?, clock(), stamp()?)?
        };
        self.mailbox = Some(mailbox);
        Ok(())
    }

    pub fn publish<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        client: &Client,
        store: &VaultStore,
        clock: impl Fn() -> u64,
    ) -> Result<(), SessionError> {
        let mailbox = self.mailbox.as_mut().ok_or(SyncError::PairingOver)?;
        mailbox.refresh_request(client, store, clock(), stamp()?)?;
        let created = session.expect_ok(HttpRequest::from_client(mailbox.request(clock())?))?;
        mailbox.accept(&created, clock())?;
        self.added = false;
        self.end();
        Ok(())
    }

    pub fn end(&mut self) -> Option<DeviceId> {
        self.attempts_left = 0;
        self.mailbox = None;
        self.added.then_some(self.device)
    }

    fn require_open(&self) -> Result<(), SyncError> {
        if self.attempts_left == 0 {
            return Err(SyncError::PairingOver);
        }
        Ok(())
    }

    fn check_code(&mut self, typed: &str) -> Result<(), SyncError> {
        let digits = |text: &str| -> String { text.chars().filter(char::is_ascii_digit).collect() };
        if digits(typed) == digits(&self.scan.code()?.formatted()) {
            return Ok(());
        }
        self.attempts_left -= 1;
        Err(SyncError::WrongCode)
    }
}
