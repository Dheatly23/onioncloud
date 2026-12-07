//! KDF functions and wrappers.

use digest::{ExtendableOutput, XofReader};
use hkdf::{GenericHkdf, HmacImpl};
use zerocopy::{FromBytes, IntoBytes};

use crate::error::CryptoError;

pub trait Kdf {
    /// Derives keys into bytes slice.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operation failed.
    fn derive_bytes(self, buf: &mut [u8]) -> Result<(), CryptoError>;

    /// Derives keys.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operation failed.
    #[inline]
    fn derive_keys<K: FromBytes + IntoBytes>(self) -> Result<K, CryptoError>
    where
        Self: Sized,
    {
        let mut ret = K::new_zeroed();
        self.derive_bytes(ret.as_mut_bytes())?;
        Ok(ret)
    }
}

/// Wraps [`hkdf::Hkdf`].
#[derive(Debug, Clone)]
pub struct HkdfWrapper<'a, H> {
    kdf: H,
    info: &'a [&'a [u8]],
}

impl<'a, H: HmacImpl> HkdfWrapper<'a, GenericHkdf<H>> {
    /// Creates new [`HkdfWrapper`].
    #[inline]
    #[must_use]
    pub fn new(kdf: GenericHkdf<H>, info: &'a [&'a [u8]]) -> Self {
        Self { kdf, info }
    }
}

impl<H: HmacImpl> Kdf for HkdfWrapper<'_, GenericHkdf<H>> {
    #[inline]
    fn derive_bytes(self, buf: &mut [u8]) -> Result<(), CryptoError> {
        self.kdf
            .expand_multi_info(self.info, buf)
            .map_err(|_| CryptoError)
    }
}

/// Wraps [`XofReader`].
#[derive(Debug, Clone)]
pub struct XofWrapper<H>(H);

impl<H: ExtendableOutput> From<H> for XofWrapper<H::Reader> {
    #[inline]
    fn from(hash: H) -> Self {
        Self::new(hash)
    }
}

impl<H: XofReader> XofWrapper<H> {
    /// Creates new [`XofWrapper`].
    #[inline]
    #[must_use]
    pub fn new<T: ExtendableOutput<Reader = H>>(hash: T) -> Self {
        Self(hash.finalize_xof())
    }

    /// Creates [`XofReader`] from reader.
    #[inline]
    #[must_use]
    pub fn from_reader(reader: H) -> Self {
        Self(reader)
    }
}

impl<H: XofReader> Kdf for XofWrapper<H> {
    #[inline]
    fn derive_bytes(mut self, buf: &mut [u8]) -> Result<(), CryptoError> {
        self.0.read(buf);
        Ok(())
    }
}
