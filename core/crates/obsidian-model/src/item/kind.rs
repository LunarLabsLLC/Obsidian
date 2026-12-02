#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ItemKind {
    Login,
    Password,
    Note,
    Card,
    Identity,
    Alias,
    Passkey,
    SshKey,
    ApiCredential,
    Database,
    Server,
    License,
    Wifi,
    RecoveryCodes,
    CryptoWallet,
    Document,
    Certificate,
    EnvFile,
    Custom,
    Unknown(String),
}

impl ItemKind {
    pub const KNOWN: [Self; 19] = [
        Self::Login,
        Self::Password,
        Self::Note,
        Self::Card,
        Self::Identity,
        Self::Alias,
        Self::Passkey,
        Self::SshKey,
        Self::ApiCredential,
        Self::Database,
        Self::Server,
        Self::License,
        Self::Wifi,
        Self::RecoveryCodes,
        Self::CryptoWallet,
        Self::Document,
        Self::Certificate,
        Self::EnvFile,
        Self::Custom,
    ];

    pub fn name(&self) -> &str {
        match self {
            Self::Login => "login",
            Self::Password => "password",
            Self::Note => "note",
            Self::Card => "card",
            Self::Identity => "identity",
            Self::Alias => "alias",
            Self::Passkey => "passkey",
            Self::SshKey => "ssh-key",
            Self::ApiCredential => "api-credential",
            Self::Database => "database",
            Self::Server => "server",
            Self::License => "license",
            Self::Wifi => "wifi",
            Self::RecoveryCodes => "recovery-codes",
            Self::CryptoWallet => "crypto-wallet",
            Self::Document => "document",
            Self::Certificate => "certificate",
            Self::EnvFile => "env-file",
            Self::Custom => "custom",
            Self::Unknown(name) => name,
        }
    }

    pub fn from_name(name: &str) -> Self {
        Self::KNOWN
            .into_iter()
            .find(|kind| kind.name() == name)
            .unwrap_or_else(|| Self::Unknown(name.to_owned()))
    }

    pub fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldKind {
    Text,
    Hidden,
    Url,
    Email,
    Phone,
    Date,
    Number,
    Boolean,
    Totp,
    Attachment,
    Reference,
    Multiline,
    Unknown(String),
}

impl FieldKind {
    pub const KNOWN: [Self; 12] = [
        Self::Text,
        Self::Hidden,
        Self::Url,
        Self::Email,
        Self::Phone,
        Self::Date,
        Self::Number,
        Self::Boolean,
        Self::Totp,
        Self::Attachment,
        Self::Reference,
        Self::Multiline,
    ];

    pub fn name(&self) -> &str {
        match self {
            Self::Text => "text",
            Self::Hidden => "hidden",
            Self::Url => "url",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Date => "date",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Totp => "totp",
            Self::Attachment => "attachment",
            Self::Reference => "reference",
            Self::Multiline => "multiline",
            Self::Unknown(name) => name,
        }
    }

    pub fn from_name(name: &str) -> Self {
        Self::KNOWN
            .into_iter()
            .find(|kind| kind.name() == name)
            .unwrap_or_else(|| Self::Unknown(name.to_owned()))
    }

    pub fn is_concealed(&self) -> bool {
        matches!(self, Self::Hidden | Self::Totp)
    }
}
