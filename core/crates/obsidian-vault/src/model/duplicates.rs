use obsidian_otp::OtpUri;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    Distinct,
    Duplicate,
    PossibleSeedSwap,
}

pub fn classify(existing: &OtpUri, candidate: &OtpUri) -> Match {
    let same_account = account_key(existing) == account_key(candidate);
    match (same_account, existing.secret() == candidate.secret()) {
        (false, _) => Match::Distinct,
        (true, true) => Match::Duplicate,
        (true, false) => Match::PossibleSeedSwap,
    }
}

pub(crate) fn account_key(otp: &OtpUri) -> (String, String) {
    (
        normalize(otp.issuer().unwrap_or_default()),
        normalize(otp.account()),
    )
}

fn normalize(text: &str) -> String {
    text.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsidian_otp::{Algorithm, Digits, OtpKind, Period, Secret};

    fn otp(issuer: Option<&str>, account: &str, secret: &[u8]) -> OtpUri {
        OtpUri::new(
            OtpKind::Totp {
                period: Period::DEFAULT,
            },
            Secret::from_bytes(secret.to_vec()).unwrap(),
            Algorithm::Sha1,
            Digits::DEFAULT,
            issuer.map(str::to_owned),
            account.to_owned(),
        )
        .unwrap()
    }

    #[test]
    fn only_the_same_service_account_and_secret_is_a_duplicate() {
        let first = otp(Some("GitHub"), "luna@example.com", b"0123456789");
        assert_eq!(
            classify(
                &first,
                &otp(Some("github"), "Luna@Example.com", b"0123456789")
            ),
            Match::Duplicate
        );
        assert_eq!(
            classify(
                &first,
                &otp(Some("GitHub"), "luna@example.com", b"9876543210")
            ),
            Match::PossibleSeedSwap
        );
        assert_eq!(
            classify(
                &first,
                &otp(Some("GitHub"), "work@example.com", b"0123456789")
            ),
            Match::Distinct
        );
        assert_eq!(
            classify(
                &first,
                &otp(Some("GitLab"), "luna@example.com", b"0123456789")
            ),
            Match::Distinct
        );
        assert_eq!(
            classify(&first, &otp(None, "luna@example.com", b"0123456789")),
            Match::Distinct
        );
    }

    #[test]
    fn three_accounts_on_one_service_are_never_duplicates() {
        let accounts =
            ["personal", "work", "bot"].map(|account| otp(Some("GitHub"), account, b"0123456789"));
        for (index, first) in accounts.iter().enumerate() {
            for second in &accounts[index + 1..] {
                assert_eq!(classify(first, second), Match::Distinct);
            }
        }
    }
}
