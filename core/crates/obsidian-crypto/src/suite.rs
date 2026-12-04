#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    Two,
}

impl Suite {
    pub const fn id(self) -> u64 {
        match self {
            Self::Two => 2,
        }
    }

    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            2 => Some(Self::Two),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    Ed25519,
}

impl SignatureAlgorithm {
    pub const fn id(self) -> u64 {
        match self {
            Self::Ed25519 => 1,
        }
    }

    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::Ed25519),
            _ => None,
        }
    }
}
