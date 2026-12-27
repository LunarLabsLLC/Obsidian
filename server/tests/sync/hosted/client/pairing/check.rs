use obsidian_crypto::{SealingKey, SymmetricKey, random_bytes};
use obsidian_sync::auth::PasswordCheckRequest;
use obsidian_sync::cbor::encode;
use obsidian_sync::{RequestProof, pairing_commitment, pairing_verification_code};
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use super::*;

pub(super) const HEADS: &str = "/v1/heads";

pub(super) struct Paired<'a> {
    place: &'a Place,
    pub(super) key: SigningKey,
    pub(super) qr: PairingQr,
}

impl<'a> Paired<'a> {
    pub(super) fn new(place: &'a Place) -> Self {
        let key = SigningKey::generate().unwrap();
        let nonce = [9; 32];
        let qr = PairingQr::new(
            random_bytes().unwrap(),
            Zeroizing::new(random_bytes().unwrap()),
            SealingKey::from_seed(&SymmetricKey::generate().unwrap())
                .unwrap()
                .public_key(),
            key.verifying_key(),
            place.wire.server.to_owned(),
            now_ms() + TTL_MS,
            pairing_commitment(&nonce),
        )
        .unwrap();
        let request = qr.to_request().unwrap().as_bytes().to_vec().into();
        let scan = place
            .scan_as(&place.phone, &place.created, request)
            .unwrap();
        let paired = Self { place, key, qr };
        let challenge = HEXLOWER.encode(&paired.qr.challenge_id());
        let answer = paired.open(
            SyncMethod::Get,
            &format!("{MAILBOXES}/{challenge}"),
            Vec::new(),
        );
        let answer = MailboxReadResponse::from_cbor(&answer.body).unwrap();
        let code = pairing_verification_code(&paired.qr, &nonce, &answer.blob).unwrap();
        let reveal = PairingRevealRequest { nonce }.to_cbor();
        let revealed = paired.open(SyncMethod::Post, &format!("{REVEALS}{challenge}"), reveal);
        assert_eq!(revealed.status, 204);
        assert_eq!(place.ready(&scan), Ok(true));
        place.confirm(&scan, &code.formatted()).unwrap();
        paired
    }

    fn open(&self, method: SyncMethod, path: &str, body: Vec<u8>) -> SyncResponse {
        self.send(
            method,
            path,
            body,
            None,
            Some(self.qr.read_secret().to_vec().into()),
        )
    }

    fn send(
        &self,
        method: SyncMethod,
        path: &str,
        body: Vec<u8>,
        proof: Option<String>,
        mailbox_read_secret: Option<SecretBytes>,
    ) -> SyncResponse {
        let wire = &self.place.wire;
        wire.send(SyncRequest {
            method,
            url: format!("{}{path}", wire.server),
            body,
            proof,
            mailbox_read_secret,
            ticket: None,
            json: false,
        })
        .unwrap()
    }

    fn read_mailbox(&self) {
        let id = HEXLOWER.encode(self.qr.pairing_id());
        let answer = self.open(SyncMethod::Get, &format!("{MAILBOXES}/{id}"), Vec::new());
        assert_eq!(answer.status, 200);
    }

    fn guess(&self) -> u16 {
        let account: [u8; 16] = HEXLOWER
            .decode(self.place.created.account_id.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let secret_key = std::str::from_utf8(self.place.created.secret_key.bytes()).unwrap();
        let secret_key = SecretKey::parse(secret_key, AccountId(account)).unwrap();
        let (_, first) = obsidian_account::LoginClient::start(&secret_key, "a guess").unwrap();
        let body = encode(&PasswordCheckRequest {
            request: ByteBuf::from(first),
        });
        self.signed(SyncMethod::Post, CHECK, body)
    }

    pub(super) fn signed(&self, method: SyncMethod, path: &str, body: Vec<u8>) -> u16 {
        let account = HEXLOWER.decode(self.place.created.account_id.as_bytes());
        let proof = RequestProof::sign(
            &self.key,
            match method {
                SyncMethod::Get => HttpMethod::Get,
                _ => HttpMethod::Post,
            },
            &format!("{}{path}", self.place.wire.server),
            now_secs(),
            random_bytes().unwrap(),
            &body,
            obsidian_vault::AccountId(account.unwrap().try_into().unwrap()),
            obsidian_vault::DeviceId(*self.qr.pairing_id()),
        )
        .unwrap();
        self.send(method, path, body, Some(proof.to_header()), None)
            .status
    }

    fn mailbox(&self, sender: &[u8], expires_at: u64) {
        let changed = self.place.h.rt.block_on(async {
            sqlx::query("UPDATE sync_mailboxes SET device_id = $1, expires_at = $2 WHERE id = $3")
                .bind(sender.to_vec())
                .bind(i64::try_from(expires_at).unwrap())
                .bind(self.qr.pairing_id().to_vec())
                .execute(&self.place.h.server.state.db)
                .await
                .unwrap()
        });
        assert_eq!(changed.rows_affected(), 1);
    }

    fn sender(&self) -> Vec<u8> {
        self.place.h.rt.block_on(async {
            sqlx::query_scalar("SELECT device_id FROM sync_mailboxes WHERE id = $1")
                .bind(self.qr.pairing_id().to_vec())
                .fetch_one(&self.place.h.server.state.db)
                .await
                .unwrap()
        })
    }
}

#[test]
fn only_a_device_that_is_being_paired_can_check_a_password() {
    everywhere(|place| {
        let audited = || {
            [
                place.count("SELECT COUNT(*) FROM audit_log WHERE event = 'login.pairing.checked'"),
                place.count("SELECT COUNT(*) FROM audit_log WHERE event = 'login.pairing.refused'"),
            ]
        };
        let answered = if place.hosted { 200 } else { 404 };
        let new = Paired::new(place);
        assert_eq!(new.guess(), 404);
        new.read_mailbox();
        assert_eq!(new.guess(), answered);

        let other = Paired::new(place);
        other.read_mailbox();
        let sender = new.sender();
        let live = now_ms() + TTL_MS;
        new.mailbox(&sender, now_ms() - 1);
        assert_eq!(new.guess(), 404);
        new.mailbox(other.qr.pairing_id(), live);
        assert_eq!(new.guess(), 404);
        new.mailbox(new.qr.pairing_id(), live);
        assert_eq!(new.guess(), 404);
        new.mailbox(&sender, live);
        assert_eq!(new.guess(), answered);

        let hosted = i64::from(place.hosted);
        assert_eq!(audited(), [2 * hosted, 4 * hosted]);
    });
}

#[test]
fn the_password_check_ends_at_the_first_sync_of_the_new_device() {
    everywhere(|place| {
        let answered = if place.hosted { 200 } else { 404 };
        let new = Paired::new(place);
        let other = Paired::new(place);
        for device in [&new, &other] {
            device.read_mailbox();
            assert_eq!(device.guess(), answered);
            assert_eq!(device.signed(SyncMethod::Get, REGISTRY, Vec::new()), 200);
            assert_eq!(device.guess(), answered);
        }
        for _ in 0..2 {
            assert_eq!(new.signed(SyncMethod::Get, HEADS, Vec::new()), 200);
            assert_eq!(new.guess(), 404);
        }
        assert_eq!(other.guess(), answered);
    });
}
