#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_generator::{
    AMBIGUOUS_CHARACTERS, DIGITS, LOWERCASE, PassphraseOptions, PasswordOptions, SYMBOLS,
    UPPERCASE, UsernameOptions, passphrase, password, username,
};

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, length, words, digits], rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let text = String::from_utf8_lossy(rest).into_owned();
    let options = PasswordOptions {
        length: usize::from(length),
        lowercase: flags & 1 != 0,
        uppercase: flags & 2 != 0,
        digits: flags & 4 != 0,
        symbols: flags & 8 != 0,
        exclude_ambiguous: flags & 16 != 0,
        exclude: text.clone(),
        require_each_class: flags & 32 != 0,
    };
    match password(&options) {
        Ok(generated) => {
            assert_eq!(generated.chars().count(), options.length);
            assert!(!generated.chars().any(|c| options.exclude.contains(c)));
            if options.exclude_ambiguous {
                assert!(!generated.chars().any(|c| AMBIGUOUS_CHARACTERS.contains(c)));
            }
            let classes = [
                (options.lowercase, LOWERCASE),
                (options.uppercase, UPPERCASE),
                (options.digits, DIGITS),
                (options.symbols, SYMBOLS),
            ];
            for (selected, class) in classes {
                let present = generated.chars().any(|c| class.contains(c));
                assert!(selected || !present);
                assert!(!(selected && options.require_each_class) || present);
            }
            let bits = options
                .entropy_bits()
                .expect("valid options have an entropy");
            assert!(bits.is_finite() && bits >= 0.0);
        }
        Err(error) => assert_eq!(options.entropy_bits(), Err(error)),
    }

    let phrase_options = PassphraseOptions {
        words: usize::from(words % 32),
        separator: text.chars().take(10).collect(),
        capitalize: flags & 64 != 0,
        include_digit: flags & 128 != 0,
    };
    match passphrase(&phrase_options) {
        Ok(phrase) => {
            let bits = phrase_options
                .entropy_bits()
                .expect("valid options have an entropy");
            assert!(bits.is_finite() && bits > 0.0);
            assert!(phrase.len() >= phrase_options.words * 3);
        }
        Err(error) => assert_eq!(phrase_options.entropy_bits(), Err(error)),
    }

    let name_options = UsernameOptions {
        words: usize::from(words % 5),
        capitalize: flags & 64 != 0,
        digits: usize::from(digits % 8),
    };
    if let Ok(name) = username(&name_options) {
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(name.ends_with(|c: char| c.is_ascii_digit()) == (name_options.digits > 0));
    }
});
