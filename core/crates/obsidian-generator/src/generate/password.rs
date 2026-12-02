use zeroize::Zeroizing;

use crate::GeneratorError;
use crate::random::{self, Source, below};

pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
pub const AMBIGUOUS_CHARACTERS: &str = "0O1Il|";
pub const MAX_PASSWORD_LENGTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    pub exclude: String,
    pub require_each_class: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            exclude: String::new(),
            require_each_class: true,
        }
    }
}

impl PasswordOptions {
    pub fn entropy_bits(&self) -> Result<f64, GeneratorError> {
        let classes = self.classes()?;
        let alphabet: usize = classes.iter().map(Vec::len).sum();
        let length = i32::try_from(self.length).expect("the length is at most 128");
        let mut bits = f64::from(length) * (alphabet as f64).log2();
        if self.require_each_class {
            bits += valid_fraction(&classes, alphabet, length).log2();
        }
        Ok(bits)
    }

    pub(crate) fn classes(&self) -> Result<Vec<Vec<char>>, GeneratorError> {
        if self.length == 0 || self.length > MAX_PASSWORD_LENGTH {
            return Err(GeneratorError::InvalidLength);
        }
        let classes: Vec<Vec<char>> = [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(selected, _)| *selected)
        .map(|(_, class)| class.chars().filter(|&c| !self.excludes(c)).collect())
        .collect();
        if classes.is_empty() {
            return Err(GeneratorError::NoCharacterClass);
        }
        if classes.iter().any(Vec::is_empty) {
            return Err(GeneratorError::EmptyCharacterClass);
        }
        if self.require_each_class && classes.len() > self.length {
            return Err(GeneratorError::LengthBelowRequiredClasses);
        }
        Ok(classes)
    }

    fn excludes(&self, c: char) -> bool {
        (self.exclude_ambiguous && AMBIGUOUS_CHARACTERS.contains(c)) || self.exclude.contains(c)
    }
}

fn valid_fraction(classes: &[Vec<char>], alphabet: usize, length: i32) -> f64 {
    (0..1u32 << classes.len())
        .map(|missing_mask| {
            let missing: usize = classes
                .iter()
                .enumerate()
                .filter(|(index, _)| missing_mask >> index & 1 == 1)
                .map(|(_, class)| class.len())
                .sum();
            let sign = if missing_mask.count_ones() % 2 == 0 {
                1.0
            } else {
                -1.0
            };
            sign * ((alphabet - missing) as f64 / alphabet as f64).powi(length)
        })
        .sum()
}

pub fn password(options: &PasswordOptions) -> Result<Zeroizing<String>, GeneratorError> {
    generate_password(options, &mut random::os())
}

pub(crate) fn generate_password(
    options: &PasswordOptions,
    source: &mut impl Source,
) -> Result<Zeroizing<String>, GeneratorError> {
    let classes = options.classes()?;
    let alphabet = classes.concat();
    loop {
        let mut candidate = Zeroizing::new(String::with_capacity(options.length));
        for _ in 0..options.length {
            candidate.push(alphabet[below(source, alphabet.len())?]);
        }
        let complete = !options.require_each_class
            || classes
                .iter()
                .all(|class| candidate.chars().any(|c| class.contains(&c)));
        if complete {
            return Ok(candidate);
        }
    }
}
