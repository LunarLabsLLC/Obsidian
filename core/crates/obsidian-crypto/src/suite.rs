#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    One,
}

impl Suite {
    pub const fn id(self) -> u64 {
        match self {
            Self::One => 1,
        }
    }

    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::One),
            _ => None,
        }
    }
}
