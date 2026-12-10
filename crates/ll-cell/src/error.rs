//! Error types.

use std::fmt::{Display, Formatter, Result as FmtResult};
use std::io::Error as IoError;
use std::num::NonZeroUsize;

use thiserror::Error;

/// Variable cell is too long.
#[derive(Error, Debug)]
#[error("variable cell is too long ({} > 65535)", self.len)]
#[non_exhaustive]
pub struct VariableCellTooLong {
    // Use nonzero for better niching.
    // (Should always be > 65535 but this is acceptable for now).
    pub(crate) len: NonZeroUsize,
}

impl Default for VariableCellTooLong {
    fn default() -> Self {
        Self {
            len: NonZeroUsize::MAX,
        }
    }
}

/// Cell data does not fit.
#[derive(Error, Debug, Default)]
#[non_exhaustive]
pub struct CellNotFitError {
    /// Expected size.
    /// Set to None if expected length can't be determined.
    pub(crate) len: Option<NonZeroUsize>,
}

impl Display for CellNotFitError {
    fn fmt(&self, f: &mut Formatter) -> FmtResult {
        write!(f, "cell data does not fit ")?;
        match &self.len {
            None => write!(f, "(unknown length)"),
            Some(i) => write!(f, "(expected length is {i})"),
        }
    }
}

impl CellNotFitError {
    /// Creates [`CellNotFitError`] with expected length.
    #[inline]
    #[must_use]
    pub fn with_expected_len(len: usize) -> Self {
        Self {
            len: NonZeroUsize::new(len),
        }
    }
}

#[derive(Error, Debug, Default)]
#[error("unknown IO error")]
#[non_exhaustive]
pub(crate) struct UnknownIoError;

/// Invalid cell format.
#[derive(Error, Debug, Default)]
#[error("invalid cell format")]
#[non_exhaustive]
pub struct CellFormatError;

/// Circuit ID is not zero.
#[derive(Error, Debug, Default)]
#[error("circuit ID is not zero")]
#[non_exhaustive]
pub struct NonZeroCircID;

/// Circuit ID is zero.
#[derive(Error, Debug, Default)]
#[error("circuit ID is zero")]
#[non_exhaustive]
pub struct ZeroCircID;

/// Cell is fixed-sized.
#[derive(Error, Debug, Default)]
#[error("cell is fixed-sized")]
#[non_exhaustive]
pub struct CellIsFixed;

/// Cell is variable-sized.
#[derive(Error, Debug, Default)]
#[error("cell is variable-sized")]
#[non_exhaustive]
pub struct CellIsVariable;

/// Cell reading is finished.
///
/// Will be the error source of [`CellReadError::Io`] if cell reading is finished.
#[derive(Error, Debug, Default)]
#[error("finished reading cell")]
#[non_exhaustive]
pub struct CellFinished;

/// Cell read error.
#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum CellReadError {
    /// IO error.
    Io(#[from] IoError),
    CellFormatError(#[from] CellFormatError),
}

/// Cell write error.
#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum CellWriteError {
    /// IO error.
    Io(#[from] IoError),
    CellFormatError(#[from] CellFormatError),
}

/// Cell cast error.
#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum CellCastError {
    CellFormatError(#[from] CellFormatError),
    NonZeroCircID(#[from] NonZeroCircID),
    ZeroCircID(#[from] ZeroCircID),
    CellIsFixed(#[from] CellIsFixed),
    CellIsVariable(#[from] CellIsVariable),
}
