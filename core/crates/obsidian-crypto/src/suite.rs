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
