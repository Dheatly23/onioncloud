//! Defines RSA → Ed25519 cross-certificate.

use std::time::{Duration, SystemTime};

use digest::Digest;
use rsa::pkcs1v15::Pkcs1v15Sign;
use zerocopy::byteorder::big_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::error::{CertFormatError, CertValidateError, CertValidateErrorInner};
use crate::{EdPublicKey, RsaPublicKey, Sha256};

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RsaCertHead {
    key: EdPublicKey,
    exp: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RsaCertData {
    head: RsaCertHead,
    siglen: u8,
    sig: [u8],
}

static PREFIX: &[u8] = b"Tor TLS RSA/Ed25519 cross-certificate";

/// RSA cross-certificate.
///
/// # Validation Procedure
///
/// 1. Cast from byte slice using [`TryFrom`].
/// 2. Check certified key and expiry.
/// 3. Verify signature with [`verify`].
///
/// # Example
///
/// ```no_run
/// # use onioncloud_ll_crypto::{RsaPublicKey, certs::rsa::RsaCert};
/// fn verify_cert(bytes: &[u8], pk: &RsaPublicKey) {
///     // Cast
///     let mut cert = RsaCert::try_from(bytes).unwrap();
///
///     // Verify
///     cert.verify(pk).unwrap();
/// }
/// ```
#[derive(Clone)]
pub struct RsaCert<'a> {
    msg: &'a RsaCertData,
}

impl<'a> TryFrom<&'a [u8]> for RsaCert<'a> {
    type Error = CertFormatError;

    #[inline]
    fn try_from(b: &'a [u8]) -> Result<Self, Self::Error> {
        let msg = RsaCertData::ref_from_bytes(b).map_err(|_| CertFormatError)?;
        if msg.siglen as usize != msg.sig.len() {
            return Err(CertFormatError);
        }
        Ok(Self { msg })
    }
}

impl<'a> RsaCert<'a> {
    /// Gets certified key.
    #[inline]
    #[must_use]
    pub fn key(&self) -> &'a EdPublicKey {
        &self.msg.head.key
    }

    /// Gets expiration time, in hours since epoch.
    #[inline]
    #[must_use]
    pub fn expiry(&self) -> u32 {
        self.msg.head.exp.get()
    }

    /// Gets expiration time.
    #[inline]
    #[must_use]
    pub fn expiry_time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_hours(self.expiry().into())
    }

    /// Verifies certificate.
    ///
    /// **NOTE:** It **DOES NOT** perform expiry validation.
    ///
    /// # Errors
    ///
    /// Returns error if signature verification fails.
    ///
    /// # Panics
    ///
    /// Panics if it's format is invalid.
    #[inline]
    pub fn verify(&self, pk: &RsaPublicKey) -> Result<(), CertValidateError> {
        debug_assert_eq!(self.msg.siglen as usize, self.msg.sig.len());
        let mut hasher = Sha256::new();
        hasher.update(PREFIX);
        hasher.update(self.msg.head.as_bytes());
        pk.verify(
            Pkcs1v15Sign::new_unprefixed(),
            &hasher.finalize(),
            &self.msg.sig,
        )
        .map_err(|_| CertValidateErrorInner::Signature.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use test_log::test;
    use tracing::{info, instrument};

    use crate::test_keys::test_rsa_keypair;

    #[test]
    fn test_cert_validation() {
        #[instrument]
        fn test() {
            // SAFETY: We're in unit test.
            let (sk, pk) = unsafe { test_rsa_keypair() };

            info!("creating certificate");
            let mut buf = Vec::new();
            buf.extend_from_slice(
                RsaCertHead {
                    key: [123; 32],
                    exp: 0.into(),
                }
                .as_bytes(),
            );
            let mut hasher = Sha256::new();
            hasher.update(PREFIX);
            hasher.update(&buf);
            let sig = sk
                .sign(Pkcs1v15Sign::new_unprefixed(), &hasher.finalize())
                .unwrap();
            buf.push(sig.len().try_into().unwrap());
            buf.extend_from_slice(&sig);
            drop(sig);

            info!("validating certificate");

            let cert = RsaCert::try_from(&buf[..]).unwrap();

            assert_eq!(cert.expiry(), 0);
            assert_eq!(*cert.key(), [123; 32]);

            info!("validating signature");

            cert.verify(&pk).unwrap();
        }

        test();
    }
}
