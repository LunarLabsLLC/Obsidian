use crate::GeneratorError;

pub(crate) trait Source: FnMut() -> Result<u32, GeneratorError> {}

impl<F: FnMut() -> Result<u32, GeneratorError>> Source for F {}

pub(crate) fn os() -> impl Source {
    || Ok(u32::from_le_bytes(obsidian_crypto::random_bytes::<4>()?))
}

pub(crate) fn below(source: &mut impl Source, bound: usize) -> Result<usize, GeneratorError> {
    let bound = u64::try_from(bound).expect("bounds fit in u64");
    assert!(
        bound > 0 && bound <= 1 << 32,
        "the bound is between 1 and 2^32"
    );
    let span = 1u64 << 32;
    let limit = span - span % bound;
    loop {
        let value = u64::from(source()?);
        if value < limit {
            return Ok(usize::try_from(value % bound).expect("indices fit in usize"));
        }
    }
}
