use obsidian_generator::{
    GeneratorError, MAX_USERNAME_DIGITS, MAX_USERNAME_WORDS, UsernameOptions, username,
};

#[test]
fn the_default_username_is_two_words_and_four_digits() {
    for _ in 0..200 {
        let name = username(&UsernameOptions::default()).unwrap();
        let (letters, digits) = name.split_at(name.len() - 4);
        assert!(digits.chars().all(|c| c.is_ascii_digit()));
        assert!(letters.chars().all(|c| c.is_ascii_lowercase()), "{name}");
    }
}

#[test]
fn capitalisation_marks_each_word() {
    let options = UsernameOptions {
        words: 3,
        capitalize: true,
        digits: 0,
    };
    let name = username(&options).unwrap();
    assert_eq!(name.chars().filter(char::is_ascii_uppercase).count(), 3);
    assert!(name.chars().all(|c| c.is_ascii_alphabetic()));
}

#[test]
fn invalid_options_are_refused() {
    for (invalid, error) in [
        (
            UsernameOptions {
                words: 0,
                ..UsernameOptions::default()
            },
            GeneratorError::InvalidWordCount,
        ),
        (
            UsernameOptions {
                words: MAX_USERNAME_WORDS + 1,
                ..UsernameOptions::default()
            },
            GeneratorError::InvalidWordCount,
        ),
        (
            UsernameOptions {
                digits: MAX_USERNAME_DIGITS + 1,
                ..UsernameOptions::default()
            },
            GeneratorError::InvalidDigitCount,
        ),
    ] {
        assert_eq!(username(&invalid), Err(error));
    }
}
