use std::collections::HashMap;

use crate::generate::{generate_passphrase, generate_password};
use crate::random::{Source, below};
use crate::{DIGITS, PassphraseOptions, PasswordOptions, WORDLIST_LEN, wordlist};

fn seeded(seed: u64) -> impl Source {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok(((mixed ^ (mixed >> 31)) >> 32) as u32)
    }
}

fn assert_uniform(counts: &[u64]) {
    let total: u64 = counts.iter().sum();
    let expected = total as f64 / counts.len() as f64;
    let chi_square: f64 = counts
        .iter()
        .map(|&observed| (observed as f64 - expected).powi(2) / expected)
        .sum();
    let freedom = (counts.len() - 1) as f64;
    let limit = freedom + 6.0 * (2.0 * freedom).sqrt();
    assert!(
        chi_square < limit,
        "chi-square {chi_square:.1} exceeds {limit:.1} for {} bins",
        counts.len()
    );
}

#[test]
fn values_in_the_biased_zone_are_rejected() {
    let mut drawn = [u32::MAX, 5].into_iter();
    let mut calls = 0;
    let mut source = || {
        calls += 1;
        Ok(drawn.next().unwrap())
    };
    assert_eq!(below(&mut source, 3).unwrap(), 2);
    assert_eq!(calls, 2);
}

#[test]
fn a_bound_of_two_to_the_32_takes_every_value() {
    let mut source = || Ok(u32::MAX);
    assert_eq!(below(&mut source, 1 << 32).unwrap(), u32::MAX as usize);
}

#[test]
fn bounded_draws_are_uniform() {
    let mut source = seeded(1);
    for bound in [3, 10, 90, 7776] {
        let mut counts = vec![0u64; bound];
        for _ in 0..bound * 200 {
            counts[below(&mut source, bound).unwrap()] += 1;
        }
        assert_uniform(&counts);
    }
}

#[test]
fn password_characters_are_uniform_over_the_alphabet() {
    let options = PasswordOptions {
        length: 128,
        require_each_class: false,
        ..PasswordOptions::default()
    };
    let alphabet: Vec<char> = options.classes().unwrap().concat();
    let mut counts: HashMap<char, u64> = alphabet.iter().map(|&c| (c, 0)).collect();
    let mut source = seeded(2);
    for _ in 0..2_000 {
        for c in generate_password(&options, &mut source).unwrap().chars() {
            *counts.get_mut(&c).unwrap() += 1;
        }
    }
    let counts: Vec<u64> = alphabet.iter().map(|c| counts[c]).collect();
    assert_uniform(&counts);
}

#[test]
fn required_classes_do_not_bias_any_position() {
    let options = PasswordOptions {
        length: 4,
        uppercase: false,
        symbols: false,
        ..PasswordOptions::default()
    };
    let runs = 200_000u64;
    let mut digits_at = [0u64; 4];
    let mut source = seeded(3);
    for _ in 0..runs {
        let password = generate_password(&options, &mut source).unwrap();
        for (position, c) in password.chars().enumerate() {
            if DIGITS.contains(c) {
                digits_at[position] += 1;
            }
        }
    }
    let valid = 36f64.powi(4) - 26f64.powi(4) - 10f64.powi(4);
    let probability = 10.0 * (36f64.powi(3) - 10f64.powi(3)) / valid;
    let sigma = (runs as f64 * probability * (1.0 - probability)).sqrt();
    for count in digits_at {
        let deviation = (count as f64 - runs as f64 * probability).abs();
        assert!(
            deviation < 6.0 * sigma,
            "{digits_at:?} against {probability}"
        );
    }
}

#[test]
fn passphrase_words_are_uniform_over_the_wordlist() {
    let index: HashMap<&str, usize> = wordlist()
        .iter()
        .enumerate()
        .map(|(i, &w)| (w, i))
        .collect();
    let options = PassphraseOptions {
        words: 20,
        separator: " ".to_owned(),
        ..PassphraseOptions::default()
    };
    let mut counts = vec![0u64; WORDLIST_LEN];
    let mut source = seeded(4);
    for _ in 0..WORDLIST_LEN * 10 {
        for word in generate_passphrase(&options, &mut source)
            .unwrap()
            .split(' ')
        {
            counts[index[word]] += 1;
        }
    }
    assert_uniform(&counts);
}

#[test]
fn the_passphrase_digit_is_uniform_over_words_and_values() {
    let options = PassphraseOptions {
        include_digit: true,
        separator: " ".to_owned(),
        ..PassphraseOptions::default()
    };
    let mut counts = vec![0u64; options.words * 10];
    let mut source = seeded(5);
    for _ in 0..60_000 {
        let phrase = generate_passphrase(&options, &mut source).unwrap();
        let (position, word) = phrase
            .split(' ')
            .enumerate()
            .find(|(_, word)| word.ends_with(|c: char| c.is_ascii_digit()))
            .unwrap();
        let digit = word.chars().last().unwrap().to_digit(10).unwrap() as usize;
        counts[position * 10 + digit] += 1;
    }
    assert_uniform(&counts);
}
