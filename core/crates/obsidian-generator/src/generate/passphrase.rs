use zeroize::Zeroizing;

use super::wordlist::{LONGEST_WORD_LEN, WORDLIST_LEN, wordlist};
use crate::GeneratorError;
use crate::random::{self, Source, below};

pub const MIN_PASSPHRASE_WORDS: usize = 3;
pub const MAX_PASSPHRASE_WORDS: usize = 20;
pub const MAX_SEPARATOR_CHARS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_digit: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_owned(),
            capitalize: false,
            include_digit: false,
        }
    }
}

impl PassphraseOptions {
    pub fn entropy_bits(&self) -> Result<f64, GeneratorError> {
        self.validate()?;
        let words = self.words as f64;
        let digit = if self.include_digit {
            (10.0 * words).log2()
        } else {
            0.0
        };
        Ok(words * (WORDLIST_LEN as f64).log2() + digit)
    }

    fn validate(&self) -> Result<(), GeneratorError> {
        if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&self.words) {
            return Err(GeneratorError::InvalidWordCount);
        }
        if self.separator.chars().count() > MAX_SEPARATOR_CHARS
            || self.separator.chars().any(char::is_control)
        {
            return Err(GeneratorError::InvalidSeparator);
        }
        Ok(())
    }
}

pub fn passphrase(options: &PassphraseOptions) -> Result<Zeroizing<String>, GeneratorError> {
    generate_passphrase(options, &mut random::os())
}

pub(crate) fn generate_passphrase(
    options: &PassphraseOptions,
    source: &mut impl Source,
) -> Result<Zeroizing<String>, GeneratorError> {
    options.validate()?;
    let capacity = options.words * (LONGEST_WORD_LEN + 1 + options.separator.len());
    let mut phrase = Zeroizing::new(String::with_capacity(capacity));
    let digit_slot = if options.include_digit {
        let word = below(source, options.words)?;
        let digit = below(source, 10)?;
        Some((
            word,
            char::from_digit(u32::try_from(digit).expect("a digit"), 10).expect("a digit"),
        ))
    } else {
        None
    };
    for index in 0..options.words {
        if index > 0 {
            phrase.push_str(&options.separator);
        }
        push_word(
            &mut phrase,
            wordlist()[below(source, WORDLIST_LEN)?],
            options.capitalize,
        );
        if let Some((_, digit)) = digit_slot.filter(|(word, _)| *word == index) {
            phrase.push(digit);
        }
    }
    debug_assert_eq!(phrase.capacity(), capacity);
    Ok(phrase)
}

pub(crate) fn push_word(target: &mut String, word: &str, capitalize: bool) {
    let mut chars = word.chars();
    if let (true, Some(first)) = (capitalize, chars.next()) {
        target.push(first.to_ascii_uppercase());
        target.push_str(chars.as_str());
    } else {
        target.push_str(word);
    }
}
