use obsidian_model::cleaned_display_text;
use obsidian_otp::MAX_TEXT_LEN;

pub(crate) fn display(text: &str) -> Option<String> {
    cleaned_display_text(text, MAX_TEXT_LEN)
}

pub(crate) fn printable(text: &str) -> String {
    display(text).unwrap_or_default()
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
