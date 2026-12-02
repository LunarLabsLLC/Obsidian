use crate::VaultError;
use crate::keys::password::normalize_password;

pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MIN_DISTINCT_CHARS: usize = 5;
pub const MAX_PASSWORD_LEN: usize = 1024;
const STRONG_PASSWORD_CHARS: usize = 20;
const VERY_STRONG_PASSWORD_CHARS: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

pub fn password_strength(password: &[u8]) -> PasswordStrength {
    if password.len() > MAX_PASSWORD_LEN {
        return PasswordStrength::Weak;
    }
    let normalized = normalize_password(password);
    let Ok(text) = std::str::from_utf8(&normalized) else {
        return PasswordStrength::Weak;
    };
    let length = text.chars().count();
    if length < MIN_PASSWORD_CHARS || !has_distinct_chars(text) {
        PasswordStrength::Weak
    } else if length < STRONG_PASSWORD_CHARS {
        PasswordStrength::Fair
    } else if length < VERY_STRONG_PASSWORD_CHARS {
        PasswordStrength::Strong
    } else {
        PasswordStrength::VeryStrong
    }
}

pub(crate) fn require_strength(password: &[u8]) -> Result<(), VaultError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(VaultError::TooLarge);
    }
    match password_strength(password) {
        PasswordStrength::Weak => Err(VaultError::WeakPassword),
        _ => Ok(()),
    }
}

fn has_distinct_chars(text: &str) -> bool {
    text.char_indices()
        .filter(|(index, symbol)| !text[..*index].contains(*symbol))
        .nth(MIN_DISTINCT_CHARS - 1)
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratings_follow_the_length_and_distinct_character_minimums() {
        let cases: [(&[u8], PasswordStrength); 11] = [
            (b"", PasswordStrength::Weak),
            (b"7 chars", PasswordStrength::Weak),
            (
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                PasswordStrength::Weak,
            ),
            (b"abababababababababababab", PasswordStrength::Weak),
            (b"abcdabcdabcdabcdabcd", PasswordStrength::Weak),
            (b"\xff\xfe password over eight", PasswordStrength::Weak),
            (b"8 letter", PasswordStrength::Fair),
            (b"backup password", PasswordStrength::Fair),
            (b"correct horse battery", PasswordStrength::Strong),
            (
                b"correct horse battery staple again",
                PasswordStrength::VeryStrong,
            ),
            (
                "\u{00e9}t\u{00e9} \u{00e0} l'\u{00ee}le verte".as_bytes(),
                PasswordStrength::Fair,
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
        assert_eq!(require_strength(b"7 chars"), Err(VaultError::WeakPassword));
        assert_eq!(require_strength(b"8 letter"), Ok(()));
        assert_eq!(
            password_strength("\u{1f511}".repeat(7).as_bytes()),
            PasswordStrength::Weak
        );
        let composed = "caf\u{e9} ok";
        let decomposed = "cafe\u{301} ok";
        assert_eq!(composed.chars().count(), 7);
        assert_eq!(decomposed.chars().count(), 8);
        assert_eq!(
            password_strength(decomposed.as_bytes()),
            PasswordStrength::Weak
        );
        let ligature = "\u{fb01}ve ok!";
        assert_eq!(ligature.chars().count(), 7);
        assert_eq!(
            password_strength(ligature.as_bytes()),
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
