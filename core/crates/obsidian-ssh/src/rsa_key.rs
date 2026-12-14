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

pub(crate) fn checked_modulus(public: &RsaPublicKey) -> Result<BoxedUint, SshError> {
    let n = BoxedUint::from_be_slice_vartime(positive(&public.n)?);
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&n.bit_width()) {
        return Err(SshError::Unsupported);
    }
    Ok(n)
}

pub(crate) fn validate(pair: &RsaKeypair) -> Result<u32, SshError> {
    let (_, bits) = private_key(pair)?;
    Ok(bits)
}

pub(crate) fn sign_sha256(pair: &RsaKeypair, data: &[u8]) -> Result<Vec<u8>, SshError> {
    let (key, _) = private_key(pair)?;
    key.pkcs1v15_sign_with_rng::<rsa::sha2::Sha256, _>(&mut getrandom::SysRng, data)
        .map_err(|_| SshError::Signing)
}

pub(crate) fn sign_sha512(pair: &RsaKeypair, data: &[u8]) -> Result<Vec<u8>, SshError> {
    let (key, _) = private_key(pair)?;
    key.pkcs1v15_sign_with_rng::<rsa::sha2::Sha512, _>(&mut getrandom::SysRng, data)
        .map_err(|_| SshError::Signing)
}

fn private_key(pair: &RsaKeypair) -> Result<(PrivateKey, u32), SshError> {
    let n = checked_modulus(&pair.public)?;
    let bits = n.bit_width();
    let half = bits.div_ceil(2);
    let e = BoxedUint::from_be_slice_vartime(positive(&pair.public.e)?);
    let mut p = secret(&pair.private.p, half)?;
    let mut q = secret(&pair.private.q, half)?;
    let mut d = secret(&pair.private.d, bits)?;
    let iqmp = secret(&pair.private.iqmp, half)?;
    let key = PrivateKey::from_components(n, e, take(&mut d), vec![take(&mut p), take(&mut q)])
        .map_err(|_| SshError::Malformed)?;
    match key.crt_coefficient().map(Zeroizing::new) {
        Some(expected) if *expected == *iqmp => Ok((key, bits)),
        _ => Err(SshError::Malformed),
    }
}

fn secret(value: &Mpint, precision: u32) -> Result<Zeroizing<BoxedUint>, SshError> {
    BoxedUint::from_be_slice(positive(value)?, precision)
        .map(Zeroizing::new)
        .map_err(|_| SshError::Malformed)
}

fn take(value: &mut Zeroizing<BoxedUint>) -> BoxedUint {
    std::mem::replace(value, BoxedUint::zero())
}

fn to_mpint(value: &BoxedUint) -> Result<Mpint, SshError> {
    let bytes = Zeroizing::new(value.to_be_bytes());
    Mpint::from_positive_bytes(&bytes).map_err(|_| SshError::Encoding)
}

fn positive(value: &Mpint) -> Result<&[u8], SshError> {
    value.as_positive_bytes().ok_or(SshError::Malformed)
}
