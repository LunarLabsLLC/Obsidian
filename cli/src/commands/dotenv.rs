use std::io::Read;
use std::path::Path;

use obsidian_model::MAX_MULTILINE_LEN as LIMIT;
use zeroize::Zeroizing;

use crate::error::CliError;

pub type Entries = Vec<(String, Zeroizing<String>)>;

pub fn read(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let unreadable = || CliError::Invalid(format!("cannot read {}", path.display()));
    let file = std::fs::File::open(path).map_err(|_| unreadable())?;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::take(file, LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() > LIMIT {
        return Err(CliError::Invalid(format!(
            "{} is larger than the {LIMIT} bytes a .env file may hold",
            path.display()
        )));
    }
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            CliError::Invalid(format!("{} is not UTF-8 text", path.display()))
        })
}

pub const SHAPE: &str = "NAME=VALUE on one line, a plain, 'single quoted' or \"double quoted\" value; a value spanning lines is not read yet";

pub fn parse(text: &str, label: &str) -> Result<Entries, CliError> {
    let mut entries: Entries = Vec::new();
    for (index, line) in text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .enumerate()
    {
        if line.contains('\r') {
            return Err(CliError::Invalid(format!(
                "line {} of {label} has a carriage return that does not end the line",
                index + 1
            )));
        }
        if line.contains('\0') {
            return Err(CliError::Invalid(format!(
                "line {} of {label} has a NUL byte",
                index + 1
            )));
        }
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
            _ => line,
        };
        let refused = || CliError::Invalid(format!("line {} of {label} is not {SHAPE}", index + 1));
        let (name, raw) = line.split_once('=').ok_or_else(refused)?;
        let name = name.trim_end();
        if !is_name(name) {
            return Err(refused());
        }
        let value = value(raw).ok_or_else(refused)?;
        entries.retain(|(seen, _)| seen != name);
        entries.push((name.to_owned(), value));
    }
    Ok(entries)
}

fn is_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|rest| rest.is_ascii_alphanumeric() || rest == '_')
}

fn value(raw: &str) -> Option<Zeroizing<String>> {
    let raw = raw.trim_start();
    for quote in ['\'', '"'] {
        let Some(body) = raw.strip_prefix(quote) else {
            continue;
        };
        let mut value = Zeroizing::new(String::with_capacity(body.len()));
        let mut escaped = false;
        for (index, symbol) in body.char_indices() {
            if escaped {
                unescape(&mut value, symbol);
                escaped = false;
            } else if quote == '"' && symbol == '\\' {
                escaped = true;
            } else if symbol == quote {
                let tail = body[index + symbol.len_utf8()..].trim_start();
                return (tail.is_empty() || tail.starts_with('#')).then_some(value);
            } else {
                value.push(symbol);
            }
        }
        return None;
    }
    Some(Zeroizing::new(raw.trim_end().to_owned()))
}

fn unescape(value: &mut String, symbol: char) {
    match symbol {
        'n' => value.push('\n'),
        'r' => value.push('\r'),
        't' => value.push('\t'),
        '\\' | '"' => value.push(symbol),
        other => {
            value.push('\\');
            value.push(other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Vec<(String, String)> {
        parse(text, ".env")
            .unwrap()
            .into_iter()
            .map(|(name, value)| (name, value.as_str().to_owned()))
            .collect()
    }

    #[test]
    fn plain_lines_keep_their_value() {
        assert_eq!(
            parsed("A=1\nB = two words \nC=\n"),
            [
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "two words".to_owned()),
                ("C".to_owned(), String::new()),
            ]
        );
    }

    #[test]
    fn an_export_prefix_is_dropped() {
        assert_eq!(
            parsed("export A=1\nexport\tB=2\nexportC=3\n"),
            [
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "2".to_owned()),
                ("exportC".to_owned(), "3".to_owned()),
            ]
        );
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        assert_eq!(
            parsed("# a note\n\n   # indented\nA=1\n"),
            [("A".to_owned(), "1".to_owned())]
        );
    }

    #[test]
    fn an_unquoted_value_keeps_a_hash_and_its_spaces() {
        assert_eq!(
            parsed("A=one # two\n"),
            [("A".to_owned(), "one # two".to_owned())]
        );
    }

    #[test]
    fn quoted_values_keep_their_spaces_and_drop_a_trailing_comment() {
        assert_eq!(
            parsed("A=' spaced '  # note\nB=\" also \"\n"),
            [
                ("A".to_owned(), " spaced ".to_owned()),
                ("B".to_owned(), " also ".to_owned()),
            ]
        );
    }

    #[test]
    fn single_quotes_keep_every_backslash() {
        assert_eq!(
            parsed(r"A='a\nb\'"),
            [("A".to_owned(), r"a\nb\".to_owned())]
        );
    }

    #[test]
    fn double_quotes_take_escapes() {
        assert_eq!(
            parsed("A=\"a\\nb\\tc\\\\d\\\"e\\q\"\n"),
            [("A".to_owned(), "a\nb\tc\\d\"e\\q".to_owned())]
        );
    }

    #[test]
    fn the_last_of_two_equal_names_wins() {
        assert_eq!(
            parsed("A=first\nB=kept\nA=second\n"),
            [
                ("B".to_owned(), "kept".to_owned()),
                ("A".to_owned(), "second".to_owned()),
            ]
        );
    }

    #[test]
    fn a_value_may_hold_an_equals_sign() {
        assert_eq!(parsed("A=b=c\n"), [("A".to_owned(), "b=c".to_owned())]);
    }

    #[test]
    fn a_nul_in_a_value_is_refused_without_showing_it() {
        let error = parse("A=1\nB=secret\0canary\n", ".env")
            .unwrap_err()
            .to_string();
        assert!(error.contains("line 2 of .env"), "{error}");
        assert!(error.contains("NUL"), "{error}");
        assert!(!error.contains("canary"), "{error}");
    }

    #[test]
    fn a_file_over_the_limit_is_refused_by_name_and_a_file_at_it_is_read() {
        let dir = std::env::temp_dir().join(format!(
            "obsidian-dotenv-{}",
            data_encoding::HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fits = dir.join("fits.env");
        let line = format!("A={}\n", "x".repeat(LIMIT - 3));
        assert_eq!(line.len(), LIMIT);
        std::fs::write(&fits, &line).unwrap();
        assert_eq!(read(&fits).unwrap().len(), LIMIT);

        let over = dir.join("over.env");
        std::fs::write(&over, format!("{line}B=secret-canary\n")).unwrap();
        let error = read(&over).unwrap_err().to_string();
        assert!(error.contains("over.env"), "{error}");
        assert!(error.contains("is larger than"), "{error}");
        assert!(!error.contains("canary"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_leading_byte_order_mark_is_accepted() {
        assert_eq!(
            parsed("\u{feff}A=1\nB=2\n"),
            [
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "2".to_owned()),
            ]
        );
    }

    #[test]
    fn a_lone_carriage_return_is_refused_and_crlf_is_not() {
        assert_eq!(
            parsed("A=1\r\nB=2\r\n"),
            [
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "2".to_owned()),
            ]
        );
        for (text, line) in [("A=1\rB=secret-canary\n", 1), ("A=1\nB=2\rC=3\n", 2)] {
            let error = parse(text, ".env").unwrap_err().to_string();
            assert!(error.contains(&format!("line {line} of .env")), "{error}");
            assert!(error.contains("carriage return"), "{error}");
            assert!(!error.contains("canary"), "{error}");
        }
    }

    #[test]
    fn broken_lines_are_refused_without_showing_the_line() {
        for (text, line) in [
            ("A=1\nnot a pair\n", 2),
            ("1A=secret-canary\n", 1),
            ("A B=secret-canary\n", 1),
            ("=secret-canary\n", 1),
            ("A='secret-canary\n", 1),
            ("A='secret'canary\n", 1),
        ] {
            let error = parse(text, ".env").unwrap_err().to_string();
            assert!(error.contains(&format!("line {line} of .env")), "{error}");
            assert!(!error.contains("canary"), "{error}");
        }
    }
}
