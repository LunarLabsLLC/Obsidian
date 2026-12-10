use obsidian_model::is_valid_display_text;
use obsidian_otp::{MAX_TEXT_LEN, is_invisible};

pub(crate) fn display(text: &str) -> Option<String> {
    clean(text, false).or_else(|| clean(text, true))
}

pub(crate) fn printable(text: &str) -> String {
    display(text).unwrap_or_default()
}

fn clean(text: &str, strip_invisible: bool) -> Option<String> {
    let mut cleaned = String::with_capacity(text.len().min(MAX_TEXT_LEN));
    for symbol in text.trim().chars() {
        let symbol = match symbol {
            symbol if symbol.is_control() => ' ',
            symbol if strip_invisible && is_invisible(symbol) => continue,
            symbol => symbol,
        };
        if cleaned.len() + symbol.len_utf8() > MAX_TEXT_LEN {
            break;
        }
        cleaned.push(symbol);
    }
    let trimmed = cleaned.trim();
    is_valid_display_text(trimmed).then(|| trimmed.to_owned())
}

pub(crate) fn non_empty(text: Option<&str>) -> Option<&str> {
    text.filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned_to_valid_display_text() {
        assert_eq!(display("  Work\nGitHub "), Some("Work GitHub".to_owned()));
        assert_eq!(display("Bank\u{200B}"), Some("Bank".to_owned()));
        assert_eq!(display(" \u{200B} "), None);
        assert_eq!(display(&"é".repeat(400)).unwrap().len(), MAX_TEXT_LEN);
    }
}
