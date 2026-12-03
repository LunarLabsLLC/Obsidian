use obsidian_generator::{MAX_SCORE, PassphraseOptions, PasswordOptions, UsernameOptions};
use serde_json::json;
use zeroize::Zeroizing;

use super::Reply;
use crate::args::GenerateCommand;
use crate::error::CliError;

pub fn generate(kind: &GenerateCommand, copy: bool, json: bool) -> Result<Reply, CliError> {
    let (value, entropy_bits) = match kind {
        GenerateCommand::Password {
            length,
            no_lowercase,
            no_uppercase,
            no_digits,
            no_symbols,
            exclude_ambiguous,
            exclude,
            any_class,
        } => {
            let options = PasswordOptions {
                length: *length,
                lowercase: !no_lowercase,
                uppercase: !no_uppercase,
                digits: !no_digits,
                symbols: !no_symbols,
                exclude_ambiguous: *exclude_ambiguous,
                exclude: exclude.clone(),
                require_each_class: !any_class,
            };
            (
                obsidian_generator::password(&options)?,
                Some(options.entropy_bits()?),
            )
        }
        GenerateCommand::Passphrase {
            words,
            separator,
            capitalize,
            include_digit,
        } => {
            let options = PassphraseOptions {
                words: *words,
                separator: separator.clone(),
                capitalize: *capitalize,
                include_digit: *include_digit,
            };
            (
                obsidian_generator::passphrase(&options)?,
                Some(options.entropy_bits()?),
            )
        }
        GenerateCommand::Username {
            words,
            capitalize,
            digits,
        } => (
            Zeroizing::new(obsidian_generator::username(&UsernameOptions {
                words: *words,
                capitalize: *capitalize,
                digits: *digits,
            })?),
            None,
        ),
    };
    let mut reply = Reply::new(
        if copy {
            String::new()
        } else {
            format!("{}\n", value.as_str())
        },
        json!({"value": value.as_str()}),
    );
    if let Some(bits) = entropy_bits {
        let score = obsidian_generator::score(&value, &[]);
        reply.json["entropy_bits"] = json!(bits);
        reply.json["score"] = json!(score);
        if !json {
            eprintln!("{bits:.0} bits of entropy, strength {score} of {MAX_SCORE}");
        }
    }
    if copy {
        reply.copy = Some(value);
    }
    Ok(reply)
}
