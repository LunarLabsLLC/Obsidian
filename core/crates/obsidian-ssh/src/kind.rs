#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NewKey {
    #[default]
    Ed25519,
    Rsa3072,
    Rsa4096,
    MlDsa44Ed25519,
}

impl NewKey {
    pub const OFFERED: [Self; 3] = [Self::Ed25519, Self::Rsa3072, Self::Rsa4096];

    pub fn key_type(self) -> KeyType {
        match self {
            Self::Ed25519 => KeyType::Ed25519,
            Self::Rsa3072 | Self::Rsa4096 => KeyType::Rsa,
            Self::MlDsa44Ed25519 => KeyType::MlDsa44Ed25519,
        }
    }

    pub fn is_compatibility(self) -> bool {
        matches!(self, Self::Rsa3072 | Self::Rsa4096)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    Ed25519,
    Rsa,
    MlDsa44Ed25519,
}

impl KeyType {
    pub fn algorithm(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::Rsa => "ssh-rsa",
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    pub fn advisory(self) -> Advisory {
        match self {
            Self::Ed25519 => Advisory::Ed25519NotQuantumResistant,
            Self::Rsa => Advisory::NotQuantumResistant,
            Self::MlDsa44Ed25519 => Advisory::EarlyPostQuantum,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Advisory {
    NotQuantumResistant,
    Ed25519NotQuantumResistant,
    EarlyPostQuantum,
}

impl Advisory {
    pub fn is_warning(self) -> bool {
        matches!(self, Self::NotQuantumResistant)
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::NotQuantumResistant => {
                "RSA and ECDSA keys are not quantum-resistant. CISA, NSA and NIST advise preparing to move to post-quantum cryptography. Prefer Ed25519, or the post-quantum key on OpenSSH 10.6 or newer."
            }
            Self::Ed25519NotQuantumResistant => {
                "Ed25519 is not quantum-resistant either; it is the most widely supported modern key."
            }
            Self::EarlyPostQuantum => "Early post-quantum, OpenSSH 10.6 or newer",
        }
    }
}
