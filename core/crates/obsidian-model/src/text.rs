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

pub fn is_bounded_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT_LEN
        && text.trim() == text
        && !text.chars().any(char::is_control)
}
