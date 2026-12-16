use data_encoding::BASE32_NOPAD;
use obsidian_account::AccountId;
use obsidian_crypto::{CryptoError, random_bytes, sha256};
use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret, hotp};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::auth::sealed::Sealer;
use crate::store::admins::Factor;

pub const RECOVERY_CODES: usize = 10;
pub const ISSUER: &str = "Obsidian";
const SECRET_LEN: usize = 20;
const RECOVERY_CODE_BYTES: usize = 10;
const RECOVERY_CODE_CHARS: usize = 16;
const SEAL_LABEL: &[u8] = b"obsidian/v1/instance-admin-totp";
const RECOVERY_LABEL: &[u8] = b"obsidian/v1/instance-admin-recovery-code";

pub struct Enrolment {
    pub uri: Zeroizing<String>,
    pub recovery_codes: Vec<Zeroizing<String>>,
    pub factor: Factor,
}

pub enum Proof {
    Step(i64),
    RecoveryCode([u8; 32]),
}

fn seal_label(account: AccountId) -> Vec<u8> {
    [SEAL_LABEL, &account.0].concat()
}

fn recovery_hash(account: AccountId, normalized: &str) -> [u8; 32] {
    sha256(&[RECOVERY_LABEL, &account.0, normalized.as_bytes()].concat())
}

fn normalize_recovery_code(code: &str) -> Option<Zeroizing<String>> {
    let normalized: Zeroizing<String> = Zeroizing::new(
        code.chars()
            .filter(|character| *character != '-' && !character.is_whitespace())
            .map(|character| character.to_ascii_uppercase())
            .collect(),
    );
    (normalized.len() == RECOVERY_CODE_CHARS && BASE32_NOPAD.decode(normalized.as_bytes()).is_ok())
        .then_some(normalized)
}

pub fn enrol(sealer: &Sealer, account: AccountId) -> Result<Enrolment, CryptoError> {
    let secret = Zeroizing::new(random_bytes::<SECRET_LEN>()?);
    let sealed_secret = sealer.seal(&seal_label(account), secret.as_slice())?;
    let uri = OtpUri::new(
        OtpKind::Totp {
            period: Period::DEFAULT,
        },
        Secret::from_bytes(secret.to_vec()).expect("a 20-byte secret is a valid OTP secret"),
        Algorithm::Sha1,
        Digits::DEFAULT,
        Some(ISSUER.to_owned()),
        data_encoding::HEXLOWER.encode(&account.0),
    )
    .expect("a hex account label is valid OTP text")
    .to_uri();
    let mut recovery_codes = Vec::with_capacity(RECOVERY_CODES);
    let mut code_hashes = Vec::with_capacity(RECOVERY_CODES);
    for _ in 0..RECOVERY_CODES {
        let raw = Zeroizing::new(random_bytes::<RECOVERY_CODE_BYTES>()?);
        let encoded = Zeroizing::new(BASE32_NOPAD.encode(raw.as_slice()));
        code_hashes.push(recovery_hash(account, &encoded));
        let grouped = encoded
            .as_bytes()
            .chunks(4)
            .map(|group| std::str::from_utf8(group).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("-");
        recovery_codes.push(Zeroizing::new(grouped));
    }
    Ok(Enrolment {
        uri,
        recovery_codes,
        factor: Factor {
            sealed_secret,
            code_hashes,
        },
    })
}

pub fn check(
    sealer: &Sealer,
    account: AccountId,
    sealed_secret: &[u8],
    code: &str,
    now: u64,
) -> Option<Proof> {
    let digits = usize::from(Digits::DEFAULT.get());
    if code.len() != digits || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return normalize_recovery_code(code)
            .map(|normalized| Proof::RecoveryCode(recovery_hash(account, &normalized)));
    }
    let opened = sealer.open(&seal_label(account), sealed_secret).ok()?;
    let secret = Secret::from_bytes(opened.as_bytes().to_vec()).ok()?;
    let current = now / u64::from(Period::DEFAULT.seconds());
    (current.saturating_sub(1)..=current.saturating_add(1))
        .rev()
        .find(|step| {
            bool::from(
                hotp(&secret, *step, Algorithm::Sha1, Digits::DEFAULT)
                    .as_bytes()
                    .ct_eq(code.as_bytes()),
            )
        })
        .and_then(|step| i64::try_from(step).ok())
        .map(Proof::Step)
}

#[cfg(test)]
mod tests {
    use obsidian_account::OpaqueServer;
    use obsidian_otp::totp;

    use super::*;

    #[test]
    fn a_code_from_the_enrolled_secret_proves_its_step_and_nothing_else_does() {
        let sealer = Sealer::from_setup(&OpaqueServer::generate());
        let account = AccountId([7; 16]);
        let other = AccountId([8; 16]);
        let enrolment = enrol(&sealer, account).unwrap();
        let parsed = OtpUri::parse(&enrolment.uri).unwrap();
        let secret = parsed.secret();
        let sealed = &enrolment.factor.sealed_secret;
        let now = 1_800_000_015;
        let code = totp(
            secret,
            now,
            Period::DEFAULT,
            Algorithm::Sha1,
            Digits::DEFAULT,
        );
        let step = i64::try_from(now / 30).unwrap();
        assert!(
            matches!(check(&sealer, account, sealed, &code, now), Some(Proof::Step(s)) if s == step)
        );
        assert!(
            matches!(check(&sealer, account, sealed, &code, now + 30), Some(Proof::Step(s)) if s == step)
        );
        assert!(check(&sealer, account, sealed, &code, now + 90).is_none());
        assert!(check(&sealer, other, sealed, &code, now).is_none());
        let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
        assert!(check(&sealer, account, sealed, &wrong, now).is_none());
        assert!(check(&sealer, account, sealed, "12345", now).is_none());
    }

    #[test]
    fn recovery_codes_are_shown_grouped_and_stored_only_as_account_bound_hashes() {
        let sealer = Sealer::from_setup(&OpaqueServer::generate());
        let account = AccountId([7; 16]);
        let enrolment = enrol(&sealer, account).unwrap();
        assert_eq!(enrolment.recovery_codes.len(), RECOVERY_CODES);
        assert_eq!(enrolment.factor.code_hashes.len(), RECOVERY_CODES);
        let shown = &enrolment.recovery_codes[3];
        assert_eq!(shown.len(), 19);
        assert!(
            !enrolment
                .factor
                .code_hashes
                .iter()
                .any(|hash| hash.as_slice() == shown.as_bytes())
        );
        let sealed = &enrolment.factor.sealed_secret;
        let typed = format!(" {} ", shown.to_ascii_lowercase().replace('-', " "));
        let Some(Proof::RecoveryCode(hash)) = check(&sealer, account, sealed, &typed, 0) else {
            panic!("a recovery code was not recognised");
        };
        assert_eq!(hash, enrolment.factor.code_hashes[3]);
        let Some(Proof::RecoveryCode(other)) = check(&sealer, AccountId([8; 16]), sealed, shown, 0)
        else {
            panic!("a recovery code was not recognised");
        };
        assert_ne!(other, hash);
        assert!(check(&sealer, account, sealed, "not-a-code", 0).is_none());
    }
}
