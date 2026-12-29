use obsidian_otp::{MAX_TEXT_LEN, is_invisible, is_joiner};

pub fn is_valid_text(text: &str) -> bool {
    is_bounded_text(text) && !text.chars().any(is_invisible)
}

pub fn is_valid_display_text(text: &str) -> bool {
    let mut previous_joiner = true;
    for character in text.chars() {
        let joiner = is_joiner(character);
        if (joiner && previous_joiner) || (is_invisible(character) && !joiner) {
            return false;
        }
        previous_joiner = joiner;
    }
    is_bounded_text(text) && !previous_joiner
}

pub fn edited<'a>(text: &'a str, opened: Option<&str>) -> Option<&'a str> {
    (opened.map(str::trim) != Some(text.trim())).then_some(text)
}

pub fn is_bounded_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT_LEN
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

pub fn cleaned_display_text(text: &str, max_len: usize) -> Option<String> {
    clean(text, max_len, false).or_else(|| clean(text, max_len, true))
}

fn clean(text: &str, max_len: usize, strip_invisible: bool) -> Option<String> {
    let mut cleaned = String::with_capacity(text.len().min(max_len));
    for symbol in text.trim().chars() {
        let symbol = match symbol {
            symbol if symbol.is_control() => ' ',
            symbol if strip_invisible && is_invisible(symbol) => continue,
            symbol => symbol,
        };
        if cleaned.len() + symbol.len_utf8() > max_len {
            break;
        }
        cleaned.push(symbol);
    }
    let trimmed = cleaned.trim();
    is_valid_display_text(trimmed).then(|| trimmed.to_owned())
}
