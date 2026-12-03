use obsidian_generator::{MASTER_PASSWORD_POLICY, MAX_SCORE, PolicyViolation};

use crate::VaultError;
use crate::keys::password::normalize_password;

pub const MAX_PASSWORD_LEN: usize = 1024;

#[cfg(test)]
thread_local! {
    pub(crate) static STRICTER_ESTIMATOR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

pub fn password_strength(password: &[u8]) -> PasswordStrength {
    #[cfg(test)]
    if STRICTER_ESTIMATOR.get() {
        return PasswordStrength::Weak;
    }
    if password.len() > MAX_PASSWORD_LEN {
        return PasswordStrength::Weak;
    }
    let normalized = normalize_password(password);
    let Ok(text) = std::str::from_utf8(&normalized) else {
        return PasswordStrength::Weak;
    };
    match MASTER_PASSWORD_POLICY.check(text, &[]) {
        Ok(()) if obsidian_generator::score(text, &[]) == MAX_SCORE => PasswordStrength::VeryStrong,
        Ok(()) => PasswordStrength::Strong,
        Err(PolicyViolation::TooWeak { score, min_score }) if score + 1 == min_score => {
            PasswordStrength::Fair
        }
        Err(_) => PasswordStrength::Weak,
    }
}

pub(crate) fn require_strength(password: &[u8]) -> Result<(), VaultError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(VaultError::TooLarge);
    }
    match password_strength(password) {
        PasswordStrength::Strong | PasswordStrength::VeryStrong => Ok(()),
        _ => Err(VaultError::WeakPassword),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratings_follow_the_master_password_policy() {
        let cases: [(&[u8], PasswordStrength); 10] = [
            (b"", PasswordStrength::Weak),
            (b"7 chars", PasswordStrength::Weak),
            (b"8 letter", PasswordStrength::Weak),
            (b"aaaaaaaaaaaaaaaaaaaa", PasswordStrength::Weak),
            (b"password1234", PasswordStrength::Weak),
            (b"\xff\xfe password over twelve", PasswordStrength::Weak),
            (b"Tr0ub4dour&3", PasswordStrength::Fair),
            (b"backup password", PasswordStrength::Strong),
            (b"correct horse battery", PasswordStrength::VeryStrong),
            (
                "\u{00e9}t\u{00e9} \u{00e0} l'\u{00ee}le verte".as_bytes(),
                PasswordStrength::VeryStrong,
            ),
        ];
        for (password, strength) in cases {
            assert_eq!(
                password_strength(password),
                strength,
                "{}",
                String::from_utf8_lossy(password)
            );
        }
        assert_eq!(MASTER_PASSWORD_POLICY.min_length(), 12);
        assert_eq!(MASTER_PASSWORD_POLICY.min_score(), 3);
        assert_eq!(
            require_strength(b"Tr0ub4dour&3"),
            Err(VaultError::WeakPassword)
        );
        assert_eq!(require_strength(b"backup password"), Ok(()));
        assert_eq!(
            password_strength("\u{1f511}".repeat(11).as_bytes()),
            PasswordStrength::Weak
        );
    }

    #[test]
    fn a_password_longer_than_the_cap_is_refused_before_any_work() {
        let long = "correct horse battery staple ".repeat(64);
        assert!(long.len() > MAX_PASSWORD_LEN);
        assert_eq!(password_strength(long.as_bytes()), PasswordStrength::Weak);
        assert_eq!(
            require_strength(long.as_bytes()).err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(
            crate::PasswordSlot::seal(
                long.as_bytes(),
                obsidian_crypto::Argon2Profile::Constrained,
                crate::PasswordTarget::UserKey,
                &obsidian_crypto::SymmetricKey::generate().unwrap(),
            )
            .err(),
            Some(VaultError::TooLarge)
        );
        let at_cap = &long.as_bytes()[..MAX_PASSWORD_LEN];
        assert_eq!(password_strength(at_cap), PasswordStrength::VeryStrong);
    }
}
