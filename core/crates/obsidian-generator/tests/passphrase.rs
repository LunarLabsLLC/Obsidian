use obsidian_generator::{
    GeneratorError, MAX_PASSPHRASE_WORDS, MAX_SEPARATOR_CHARS, MIN_PASSPHRASE_WORDS,
    PassphraseOptions, WORDLIST_LEN, passphrase, wordlist,
};

#[test]
fn the_vendored_wordlist_is_the_eff_large_list() {
    let words = wordlist();
    assert_eq!(words.len(), WORDLIST_LEN);
    assert_eq!(words[0], "abacus");
    assert_eq!(words[WORDLIST_LEN - 1], "zoom");
    let mut unique = words.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), WORDLIST_LEN);
}

#[test]
fn the_default_passphrase_is_six_listed_words() {
    let phrase = passphrase(&PassphraseOptions::default()).unwrap();
    let words: Vec<&str> = phrase.split('-').collect();
    assert!(words.len() >= 6);
    assert!(
        wordlist()
            .iter()
            .any(|word| phrase.starts_with(&format!("{word}-")))
    );
}

#[test]
fn separators_capitalisation_and_digits_apply() {
    let options = PassphraseOptions {
        words: 5,
        separator: " · ".to_owned(),
        capitalize: true,
        include_digit: true,
    };
    for _ in 0..200 {
        let phrase = passphrase(&options).unwrap();
        let words: Vec<&str> = phrase.split(" · ").collect();
        assert_eq!(words.len(), 5);
        assert!(
            words
                .iter()
                .all(|word| word.starts_with(|c: char| c.is_ascii_uppercase()))
        );
        assert_eq!(phrase.chars().filter(char::is_ascii_digit).count(), 1);
        for word in words {
            let bare = word
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_lowercase();
            assert!(wordlist().contains(&bare.as_str()), "{bare}");
        }
    }
}

#[test]
fn an_empty_separator_is_allowed() {
    let options = PassphraseOptions {
        separator: String::new(),
        capitalize: true,
        ..PassphraseOptions::default()
    };
    let phrase = passphrase(&options).unwrap();
    assert_eq!(phrase.chars().filter(char::is_ascii_uppercase).count(), 6);
}

#[test]
fn invalid_options_are_refused() {
    let cases = [
        (
            PassphraseOptions {
                words: MIN_PASSPHRASE_WORDS - 1,
                ..PassphraseOptions::default()
            },
            GeneratorError::InvalidWordCount,
        ),
        (
            PassphraseOptions {
                words: MAX_PASSPHRASE_WORDS + 1,
                ..PassphraseOptions::default()
            },
            GeneratorError::InvalidWordCount,
        ),
        (
            PassphraseOptions {
                separator: "-".repeat(MAX_SEPARATOR_CHARS + 1),
                ..PassphraseOptions::default()
            },
            GeneratorError::InvalidSeparator,
        ),
        (
            PassphraseOptions {
                separator: "\n".to_owned(),
                ..PassphraseOptions::default()
            },
            GeneratorError::InvalidSeparator,
        ),
    ];
    for (invalid, error) in cases {
        assert_eq!(passphrase(&invalid), Err(error));
        assert_eq!(invalid.entropy_bits(), Err(error));
    }
}

#[test]
fn entropy_is_words_times_log2_of_7776_plus_the_digit_choice() {
    let six = PassphraseOptions::default().entropy_bits().unwrap();
    assert!((six - 77.548_875_02).abs() < 1e-6, "{six}");
    let with_digit = PassphraseOptions {
        include_digit: true,
        ..PassphraseOptions::default()
    }
    .entropy_bits()
    .unwrap();
    assert!((with_digit - six - 60f64.log2()).abs() < 1e-9);
}
