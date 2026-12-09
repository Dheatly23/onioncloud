//! Error types

use cipher::StreamCipherError;
use signature::Error as SignatureError;
use thiserror::Error;

/// Certificate format error.
///
/// Can be casted into [`CertValidateError`].
#[derive(Error, Debug, Default)]
#[error("certificate format error")]
#[non_exhaustive]
pub struct CertFormatError;

/// Certificate validation error.
///
/// The [`default`](`Self::default`) constructor is for unknown validation error.
///
/// Can be casted from [`CertFormatError`].
#[derive(Error, Debug, Default)]
#[error("certificate validation failed: {}", self.0)]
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

/// Ntor handshake error.
#[derive(Error, Debug, Default)]
#[error("handshake error")]
#[non_exhaustive]
pub struct HandshakeError;

/// Generic type for all cryptographic error.
#[derive(Error, Debug, Default)]
#[error("unknown cryptographic error")]
#[non_exhaustive]
pub struct CryptoError;

impl From<SignatureError> for CryptoError {
    #[inline]
    fn from(v: SignatureError) -> Self {
        let _ = v;
        Self
    }
}

impl From<StreamCipherError> for CryptoError {
    #[inline]
    fn from(v: StreamCipherError) -> Self {
        let _ = v;
        Self
    }
}

/// Extension not fit error.
#[derive(Error, Debug, Default)]
#[error("extension data does not fit")]
#[non_exhaustive]
pub struct ExtNotFitError;

/// Additional data format error.
#[derive(Error, Debug, Default)]
#[error("additional data format error")]
#[non_exhaustive]
pub struct DataFormatError;
