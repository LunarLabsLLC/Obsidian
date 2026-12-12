use std::io::Read;
use std::path::Path;
use std::str::Lines;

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

pub const SHAPE: &str = "NAME=VALUE with a plain, 'single quoted' or \"double quoted\" value; only a quoted value may span lines, up to its closing quote";

pub fn parse(text: &str, label: &str) -> Result<Entries, CliError> {
    let mut entries: Entries = Vec::new();
    let mut lines = text.strip_prefix('\u{feff}').unwrap_or(text).lines();
    let mut number = 0;
    while let Some(line) = lines.next() {
        number += 1;
        check_line(line, number, label)?;
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
            _ => line,
        };
        let refused = || CliError::Invalid(format!("line {number} of {label} is not {SHAPE}"));
        let (name, raw) = line.split_once('=').ok_or_else(refused)?;
        let name = name.trim_end();
        if !is_name(name) {
            return Err(refused());
        }
        let (value, further) = value(raw, lines.clone()).ok_or_else(refused)?;
        for line in lines.by_ref().take(further) {
            number += 1;
            check_line(line, number, label)?;
        }
        entries.retain(|(seen, _)| seen != name);
        entries.push((name.to_owned(), value));
    }
    Ok(entries)
}

fn check_line(line: &str, number: usize, label: &str) -> Result<(), CliError> {
    let found = if line.contains('\r') {
        "a carriage return that does not end the line"
    } else if line.contains('\0') {
        "a NUL byte"
    } else {
        return Ok(());
    };
    Err(CliError::Invalid(format!(
        "line {number} of {label} has {found}"
    )))
}

fn is_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|rest| rest.is_ascii_alphanumeric() || rest == '_')
}

fn value<'a>(raw: &'a str, following: Lines<'a>) -> Option<(Zeroizing<String>, usize)> {
    let raw = raw.trim_start();
    for quote in ['\'', '"'] {
        let Some(body) = raw.strip_prefix(quote) else {
            continue;
        };
        let mut value = Zeroizing::new(String::new());
        let mut escaped = false;
        for (further, part) in std::iter::once(body).chain(following).enumerate() {
            let mut larger = Zeroizing::new(String::with_capacity(value.len() + part.len() + 1));
            larger.push_str(&value);
            value = larger;
            if further > 0 {
                value.push('\n');
            }
            for (index, symbol) in part.char_indices() {
                if escaped {
                    unescape(&mut value, symbol);
                    escaped = false;
                } else if quote == '"' && symbol == '\\' {
                    escaped = true;
                } else if symbol == quote {
                    let tail = part[index + symbol.len_utf8()..].trim_start();
                    return (tail.is_empty() || tail.starts_with('#')).then_some((value, further));
                } else {
                    value.push(symbol);
                }
            }
            if escaped {
                value.push('\\');
                escaped = false;
            }
        }
        return None;
    }
    Some((Zeroizing::new(raw.trim_end().to_owned()), 0))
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
        let error = parse("A='one\nsecret\0canary'\n", ".env")
            .unwrap_err()
            .to_string();
        assert!(error.contains("line 2 of .env has a NUL"), "{error}");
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
        for (text, line) in [
            ("A=1\rB=secret-canary\n", 1),
            ("A=1\nB=2\rC=3\n", 2),
            ("A='one\nsecret\rcanary'\n", 2),
            ("A='one\nsecret\r\r\ncanary'\n", 2),
            ("A='one\ntwo'\nB=\"secret\n\ncanary\"\r", 5),
        ] {
            let error = parse(text, ".env").unwrap_err().to_string();
            assert!(error.contains(&format!("line {line} of .env")), "{error}");
            assert!(error.contains("carriage return"), "{error}");
            assert!(!error.contains("canary"), "{error}");
        }
    }

    #[test]
    fn a_quoted_value_may_span_lines_in_both_quote_styles() {
        let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n\n  indented # kept\n-----END PRIVATE KEY-----\n";
        let blob = "{\n  \"name\": \"demo\",\n  \"tags\": [\"a\", \"b\"]\n}";
        for end in ["\n", "\r\n"] {
            let text = format!(
                "A=1\nexport KEY='{key}' # note\nSAME=\"{key}\"\nBLOB='{blob}'\nESCAPED=\"{}\"\nB=2\n",
                blob.replace('"', "\\\"")
            )
            .replace('\n', end);
            let expected = [
                ("A", "1"),
                ("KEY", key),
                ("SAME", key),
                ("BLOB", blob),
                ("ESCAPED", blob),
                ("B", "2"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
            assert_eq!(parsed(&text), expected);
        }
    }

    #[test]
    fn a_backslash_before_a_line_break_joins_nothing() {
        for quote in ['\'', '"'] {
            assert_eq!(
                parsed(&format!("A={quote}one\\\ntwo{quote}\n")),
                [("A".to_owned(), "one\\\ntwo".to_owned())]
            );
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
            ("A=1\nB='secret\ncanary\nC=3\n", 2),
            ("A=1\nB=\"secret\ncanary\\\"\nC=3", 2),
            ("A='secret\n'canary\n", 1),
            ("A='one\ntwo'\nB=\"secret-canary", 3),
            ("A='one\ntwo'\nnot a pair", 3),
        ] {
            let error = parse(text, ".env").unwrap_err().to_string();
            assert!(error.contains(&format!("line {line} of .env")), "{error}");
            assert!(!error.contains("canary"), "{error}");
        }
    }
}
