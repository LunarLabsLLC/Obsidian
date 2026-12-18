use data_encoding::HEXLOWER;
use obsidian_account::{AccountId, RecoveryKit, SecretKey};
use obsidian_crypto::RecoveryKey;

use crate::{ObsidianError, SecretBytes};

#[derive(uniffi::Record)]
pub struct RecoveryKitView {
    pub account_id: String,
    pub server_url: String,
    pub secret_key: SecretBytes,
    pub recovery_key: SecretBytes,
}

#[uniffi::export]
pub fn parse_recovery_kit_qr(payload: SecretBytes) -> Result<RecoveryKitView, ObsidianError> {
    let kit = RecoveryKit::parse_qr_payload(payload.text()?)?;
    let account = kit.account();
    let secret_key = kit.secret_key().encode(account);
    let recovery_key = kit.recovery_key().encode();
    Ok(RecoveryKitView {
        account_id: HEXLOWER.encode(&account.0),
        server_url: kit.server().to_owned(),
        secret_key: SecretBytes::from(secret_key.as_bytes().to_vec()),
        recovery_key: SecretBytes::from(recovery_key.as_bytes().to_vec()),
    })
}

#[uniffi::export]
pub fn format_recovery_kit_qr(
    account_id: String,
    server_url: String,
    secret_key: SecretBytes,
    recovery_key: SecretBytes,
) -> Result<SecretBytes, ObsidianError> {
    let account = AccountId::parse(&account_id).ok_or(ObsidianError::InvalidInput)?;
    let secret_key = SecretKey::parse(secret_key.text()?, account)?;
    let recovery_key = RecoveryKey::parse(recovery_key.text()?)?;
    let kit = RecoveryKit::new(account, &server_url, secret_key, recovery_key)?;
    let payload = kit.qr_payload();
    Ok(SecretBytes::from(payload.as_bytes().to_vec()))
}

#[uniffi::export]
pub fn verify_secret_key(secret_key: SecretBytes, account_id: String) -> Result<(), ObsidianError> {
    let account = AccountId::parse(&account_id).ok_or(ObsidianError::InvalidInput)?;
    SecretKey::parse(secret_key.text()?, account)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_kit() -> (String, SecretBytes, SecretBytes) {
        let account = AccountId([0x42; 16]);
        let account_hex = HEXLOWER.encode(&account.0);
        let secret_key = SecretKey::generate().unwrap().encode(account);
        let recovery_key = RecoveryKey::generate().unwrap().encode();
        (
            account_hex,
            SecretBytes::from(secret_key.as_bytes().to_vec()),
            SecretBytes::from(recovery_key.as_bytes().to_vec()),
        )
    }

    #[test]
    fn recovery_kit_qr_roundtrips_and_validates_secret_key() {
        let (account_id, secret_key, recovery_key) = sample_kit();
        let expected_sk = secret_key.bytes().to_vec();
        let expected_rk = recovery_key.bytes().to_vec();

        verify_secret_key(SecretBytes::from(expected_sk.clone()), account_id.clone()).unwrap();

        let payload = format_recovery_kit_qr(
            account_id.clone(),
            "https://vault.example.com".to_owned(),
            secret_key,
            recovery_key,
        )
        .unwrap();
        let parsed = parse_recovery_kit_qr(payload).unwrap();

        assert_eq!(parsed.account_id, account_id);
        assert_eq!(parsed.server_url, "https://vault.example.com");
        assert_eq!(parsed.secret_key.bytes(), expected_sk.as_slice());
        assert_eq!(parsed.recovery_key.bytes(), expected_rk.as_slice());
    }

    #[test]
    fn recovery_kit_and_secret_key_reject_invalid_inputs() {
        let (account_id, secret_key, recovery_key) = sample_kit();
        let wrong_account = HEXLOWER.encode(&[0x99; 16]);

        assert_eq!(
            verify_secret_key(
                SecretBytes::from(secret_key.bytes().to_vec()),
                wrong_account,
            ),
            Err(ObsidianError::InvalidInput)
        );
        assert_eq!(
            verify_secret_key(
                SecretBytes::from(b"S2-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".to_vec()),
                account_id.clone(),
            ),
            Err(ObsidianError::Unsupported)
        );
        assert_eq!(
            verify_secret_key(SecretBytes::from(vec![0xFF, 0xFE]), account_id.clone()),
            Err(ObsidianError::InvalidInput)
        );

        assert_eq!(
            format_recovery_kit_qr(
                account_id.clone(),
                "http://vault.example.com".to_owned(),
                SecretBytes::from(secret_key.bytes().to_vec()),
                SecretBytes::from(recovery_key.bytes().to_vec()),
            )
            .err(),
            Some(ObsidianError::InvalidInput)
        );

        assert_eq!(
            parse_recovery_kit_qr(SecretBytes::from(
                b"obsidian-kit:2?account=00&server=https://x&sk=a&rk=b".to_vec()
            ))
            .err(),
            Some(ObsidianError::Unsupported)
        );
        assert_eq!(
            parse_recovery_kit_qr(SecretBytes::from(b"not-a-kit".to_vec())).err(),
            Some(ObsidianError::InvalidInput)
        );
        assert_eq!(
            parse_recovery_kit_qr(SecretBytes::from(vec![0xFF])).err(),
            Some(ObsidianError::InvalidInput)
        );

        let mut bad_rk = recovery_key.bytes().to_vec();
        let last = bad_rk.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        assert_eq!(
            format_recovery_kit_qr(
                account_id,
                "https://vault.example.com".to_owned(),
                secret_key,
                SecretBytes::from(bad_rk),
            )
            .err(),
            Some(ObsidianError::RecoveryKeyMistyped)
        );
    }
}
