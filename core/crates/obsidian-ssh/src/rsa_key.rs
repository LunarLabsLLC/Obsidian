use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, PrivateKey};
use ssh_key::Mpint;
use ssh_key::private::{KeypairData, RsaKeypair, RsaPrivateKey};
use ssh_key::public::RsaPublicKey;
use zeroize::Zeroizing;

use crate::SshError;

pub const MIN_RSA_BITS: u32 = 2048;
pub const MAX_RSA_BITS: u32 = 8192;

pub(crate) fn generate(bits: usize) -> Result<KeypairData, SshError> {
    let key = PrivateKey::new(&mut getrandom::SysRng, bits).map_err(|_| SshError::Generation)?;
    let [p, q] = key.primes() else {
        return Err(SshError::Generation);
    };
    let iqmp = Zeroizing::new(key.crt_coefficient().ok_or(SshError::Generation)?);
    Ok(KeypairData::Rsa(RsaKeypair {
        public: RsaPublicKey {
            e: to_mpint(key.e())?,
            n: to_mpint(key.n())?,
        },
        private: RsaPrivateKey {
            d: to_mpint(key.d())?,
            iqmp: to_mpint(&iqmp)?,
            p: to_mpint(p)?,
            q: to_mpint(q)?,
        },
    }))
}

pub(crate) fn validate(pair: &RsaKeypair) -> Result<u32, SshError> {
    let n = BoxedUint::from_be_slice_vartime(positive(&pair.public.n)?);
    let bits = n.bit_width();
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(SshError::Unsupported);
    }
    let precision = n.bits_precision();
    let secret = |value: &Mpint| {
        BoxedUint::from_be_slice(positive(value)?, precision).map_err(|_| SshError::Malformed)
    };
    let e = BoxedUint::from_be_slice_vartime(positive(&pair.public.e)?);
    let primes = vec![secret(&pair.private.p)?, secret(&pair.private.q)?];
    let key = PrivateKey::from_components(n, e, secret(&pair.private.d)?, primes)
        .map_err(|_| SshError::Malformed)?;
    let iqmp = Zeroizing::new(secret(&pair.private.iqmp)?);
    match key.crt_coefficient().map(Zeroizing::new) {
        Some(expected) if *expected == *iqmp => Ok(bits),
        _ => Err(SshError::Malformed),
    }
}

fn to_mpint(value: &BoxedUint) -> Result<Mpint, SshError> {
    let bytes = Zeroizing::new(value.to_be_bytes());
    Mpint::from_positive_bytes(&bytes).map_err(|_| SshError::Encoding)
}

fn positive(value: &Mpint) -> Result<&[u8], SshError> {
    value.as_positive_bytes().ok_or(SshError::Malformed)
}
