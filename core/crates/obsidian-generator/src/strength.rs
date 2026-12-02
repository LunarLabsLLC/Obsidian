pub const MAX_SCORE: u8 = 4;
pub const MAX_ESTIMATED_CHARS: usize = 256;
pub const MASTER_PASSWORD_POLICY: PasswordPolicy = PasswordPolicy {
    min_length: 12,
    min_score: 3,
};

pub fn score(password: &str, user_inputs: &[&str]) -> u8 {
    let estimated = match password.char_indices().nth(MAX_ESTIMATED_CHARS) {
        Some((end, _)) => &password[..end],
        None => password,
    };
    u8::from(zxcvbn::zxcvbn(estimated, user_inputs).score())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    min_length: usize,
    min_score: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyViolation {
    #[error("the password is shorter than {min_length} characters")]
    TooShort { min_length: usize },
    #[error("the password scores {score} of 4, the policy needs {min_score}")]
    TooWeak { score: u8, min_score: u8 },
}

impl PasswordPolicy {
    pub fn new(min_length: usize, min_score: u8) -> Option<Self> {
        (min_score <= MAX_SCORE).then_some(Self {
            min_length,
            min_score,
        })
    }

    pub fn min_length(&self) -> usize {
        self.min_length
    }

    pub fn min_score(&self) -> u8 {
        self.min_score
    }

    pub fn strictest(self, other: Self) -> Self {
        Self {
            min_length: self.min_length.max(other.min_length),
            min_score: self.min_score.max(other.min_score),
        }
    }

    pub fn check(&self, password: &str, user_inputs: &[&str]) -> Result<(), PolicyViolation> {
        if password.chars().count() < self.min_length {
            return Err(PolicyViolation::TooShort {
                min_length: self.min_length,
            });
        }
        let score = score(password, user_inputs);
        if score < self.min_score {
            return Err(PolicyViolation::TooWeak {
                score,
                min_score: self.min_score,
            });
        }
        Ok(())
    }
}
