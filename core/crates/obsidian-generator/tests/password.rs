use obsidian_generator::{
    AMBIGUOUS_CHARACTERS, DIGITS, GeneratorError, LOWERCASE, MAX_PASSWORD_LENGTH, PasswordOptions,
    SYMBOLS, UPPERCASE, password,
};

fn options() -> PasswordOptions {
    PasswordOptions::default()
}

#[test]
fn the_default_password_has_every_class_and_the_requested_length() {
    for _ in 0..200 {
        let generated = password(&options()).unwrap();
        assert_eq!(generated.chars().count(), 20);
        for class in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
            assert!(
                generated.chars().any(|c| class.contains(c)),
                "{class} missing"
            );
        }
    }
}

#[test]
fn only_selected_classes_appear() {
    let digits_only = PasswordOptions {
        lowercase: false,
        uppercase: false,
        symbols: false,
        length: 64,
        ..options()
    };
    assert!(
        password(&digits_only)
            .unwrap()
            .chars()
            .all(|c| DIGITS.contains(c))
    );
}

#[test]
fn ambiguous_characters_never_appear_when_excluded() {
    let excluded = PasswordOptions {
        exclude_ambiguous: true,
        length: MAX_PASSWORD_LENGTH,
        ..options()
    };
    for _ in 0..200 {
        let generated = password(&excluded).unwrap();
        assert!(!generated.chars().any(|c| AMBIGUOUS_CHARACTERS.contains(c)));
    }
}

#[test]
fn custom_exclusions_never_appear() {
    let excluded = PasswordOptions {
        exclude: "aeiouAEIOU0123{}[]".to_owned(),
        length: MAX_PASSWORD_LENGTH,
        ..options()
    };
    for _ in 0..200 {
        let generated = password(&excluded).unwrap();
        assert!(!generated.chars().any(|c| excluded.exclude.contains(c)));
    }
}

#[test]
fn a_class_with_one_character_left_is_still_required() {
    let narrow = PasswordOptions {
        lowercase: false,
        uppercase: false,
        symbols: false,
        exclude: "012345678".to_owned(),
        length: 1,
        ..options()
    };
    assert_eq!(password(&narrow).unwrap().as_str(), "9");
}

#[test]
fn a_length_below_the_required_classes_is_refused() {
    let short = PasswordOptions {
        length: 3,
        ..options()
    };
    assert_eq!(
        password(&short),
        Err(GeneratorError::LengthBelowRequiredClasses)
    );
    let unrequired = PasswordOptions {
        require_each_class: false,
        ..short
    };
    assert_eq!(password(&unrequired).unwrap().len(), 3);
}

#[test]
fn invalid_options_are_refused() {
    let cases = [
        (
            PasswordOptions {
                length: 0,
                ..options()
            },
            GeneratorError::InvalidLength,
        ),
        (
            PasswordOptions {
                length: MAX_PASSWORD_LENGTH + 1,
                ..options()
            },
            GeneratorError::InvalidLength,
        ),
        (
            PasswordOptions {
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
                ..options()
            },
            GeneratorError::NoCharacterClass,
        ),
        (
            PasswordOptions {
                exclude: DIGITS.to_owned(),
                ..options()
            },
            GeneratorError::EmptyCharacterClass,
        ),
    ];
    for (invalid, error) in cases {
        assert_eq!(password(&invalid), Err(error));
        assert_eq!(invalid.entropy_bits(), Err(error));
    }
}

#[test]
fn entropy_counts_the_alphabet_and_the_required_classes() {
    let free = PasswordOptions {
        require_each_class: false,
        ..options()
    };
    let alphabet = (LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len()) as f64;
    assert!((free.entropy_bits().unwrap() - 20.0 * alphabet.log2()).abs() < 1e-9);

    let two_classes = PasswordOptions {
        length: 4,
        uppercase: false,
        symbols: false,
        ..options()
    };
    let valid = 36f64.powi(4) - 26f64.powi(4) - 10f64.powi(4);
    assert!((two_classes.entropy_bits().unwrap() - valid.log2()).abs() < 1e-9);

    let one_of_each = PasswordOptions {
        length: 4,
        exclude:
            "bcdefghijklmnopqrstuvwxyzBCDEFGHIJKLMNOPQRSTUVWXYZ123456789#$%&()*+,-./:;<=>?@[]^_{|}~"
                .to_owned(),
        ..options()
    };
    assert!((one_of_each.entropy_bits().unwrap() - 24f64.log2()).abs() < 1e-9);
}
