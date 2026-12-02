use super::passphrase::push_word;
use super::wordlist::{WORDLIST_LEN, wordlist};
use crate::GeneratorError;
use crate::random::{self, Source, below};

pub const MAX_USERNAME_WORDS: usize = 3;
pub const MAX_USERNAME_DIGITS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameOptions {
    pub words: usize,
    pub capitalize: bool,
    pub digits: usize,
}

impl Default for UsernameOptions {
    fn default() -> Self {
        Self {
            words: 2,
            capitalize: false,
            digits: 4,
        }
    }
}

pub fn username(options: &UsernameOptions) -> Result<String, GeneratorError> {
    generate_username(options, &mut random::os())
}

pub(crate) fn generate_username(
    options: &UsernameOptions,
    source: &mut impl Source,
) -> Result<String, GeneratorError> {
    if !(1..=MAX_USERNAME_WORDS).contains(&options.words) {
        return Err(GeneratorError::InvalidWordCount);
    }
    if options.digits > MAX_USERNAME_DIGITS {
        return Err(GeneratorError::InvalidDigitCount);
    }
    let mut name = String::new();
    for _ in 0..options.words {
        let word = wordlist()[below(source, WORDLIST_LEN)?].replace('-', "");
        push_word(&mut name, &word, options.capitalize);
    }
    for _ in 0..options.digits {
        let digit = u32::try_from(below(source, 10)?).expect("a digit");
        name.push(char::from_digit(digit, 10).expect("a digit"));
    }
    Ok(name)
}
