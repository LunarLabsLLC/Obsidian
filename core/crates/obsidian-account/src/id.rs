pub const ACCOUNT_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(pub [u8; ACCOUNT_ID_LEN]);

pub const ACCOUNT_ID_REFUSED: &str = "that is not an Account ID; it has 32 characters, 0-9 and a-f, and is on the Account ID line of the recovery kit";

impl AccountId {
    pub fn parse(text: &str) -> Option<Self> {
        let typed: String = text
            .chars()
            .filter(|character| !character.is_whitespace() && *character != '-')
            .map(|character| character.to_ascii_lowercase())
            .collect();
        data_encoding::HEXLOWER
            .decode(typed.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
    }
}
