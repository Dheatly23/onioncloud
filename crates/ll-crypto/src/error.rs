//! Error types

use signature::Error as SignatureError;
use thiserror::Error;

#[derive(Error, Debug, Default)]
#[error("certificate format error")]
#[non_exhaustive]
pub struct CertFormatError;

#[derive(Error, Debug, Default)]
#[error("certificate validation error: {}", self.0)]
#[must_use]
#[non_exhaustive]
pub struct CertValidateError(CertValidateErrorInner);

#[derive(Error, Debug, Default)]
pub(crate) enum CertValidateErrorInner {
    #[error("unknown error")]
    #[default]
    Unknown,
    #[error("invalid format")]
    Format,
    #[error("certificate signature mismatch")]
    Signature,
    #[error("certificate expired")]
    Expired,
}

impl From<CertValidateErrorInner> for CertValidateError {
    #[inline]
    fn from(v: CertValidateErrorInner) -> Self {
        Self(v)
    }
}

impl From<SignatureError> for CertValidateError {
    #[inline]
    fn from(v: SignatureError) -> Self {
        let _ = v;
        Self(CertValidateErrorInner::Signature)
    }
}

impl From<CertFormatError> for CertValidateError {
    #[inline]
    fn from(v: CertFormatError) -> Self {
        let _ = v;
        Self(CertValidateErrorInner::Format)
    }
}

impl CertValidateError {
    /// Certificate is expired.
    #[inline]
    pub fn expired() -> Self {
        Self(CertValidateErrorInner::Expired)
    }
}

#[derive(Error, Debug, Default)]
#[error("handshake error")]
#[non_exhaustive]
pub struct HandshakeError;
