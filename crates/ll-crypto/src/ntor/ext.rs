//! Additional data used in ntor handshake.
//!
//! Some handshake (ntor3 and hs-ntor) allows for additional data to be exchanged.
//! Those extra data format is defined in this module.
//!
//! See also:
//! - [spec](https://spec.torproject.org/tor-spec/create-created-cells.html#additional-data).

use arrayvec::ArrayVec;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, SplitAt, Unaligned};

use crate::error::{DataFormatError, ExtNotFitError};

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, SplitAt)]
#[repr(C)]
struct Data {
    n_ext: u8,
    rest: [u8],
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct ExtFieldHeader {
    ty: u8,
    len: u8,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, SplitAt)]
#[repr(C)]
struct ExtField {
    header: ExtFieldHeader,
    rest: [u8],
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct SubprotoVersionData {
    id: u8,
    version: u8,
}

/// Trait for buffer that can be used for [`DataBuilder`].
pub trait Buffer: AsRef<[u8]> + AsMut<[u8]> {
    /// Try to extend buffer from slice.
    ///
    /// Returns `true` if succeed, `false` otherwise.
    fn try_extend_from_slice(&mut self, source: &[u8]) -> bool;
}

impl Buffer for Vec<u8> {
    #[inline]
    fn try_extend_from_slice(&mut self, source: &[u8]) -> bool {
        self.extend_from_slice(source);
        true
    }
}

impl<const N: usize> Buffer for ArrayVec<u8, N> {
    #[inline]
    fn try_extend_from_slice(&mut self, source: &[u8]) -> bool {
        ArrayVec::try_extend_from_slice(self, source).is_ok()
    }
}

/// Additional data builder.
#[must_use]
pub struct DataBuilder<T> {
    buf: T,
    start_ix: usize,
    empty: bool,
}

impl<T: Buffer + Default> Default for DataBuilder<T> {
    #[inline]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: Buffer> DataBuilder<T> {
    /// Creates new [`DataBuilder`].
    #[inline]
    pub fn new(buffer: T) -> Self {
        Self {
            empty: true,
            start_ix: buffer.as_ref().len(),
            buf: buffer,
        }
    }

    /// Finalize [`DataBuilder`] and returns inner buffer.
    #[inline]
    pub fn finalize(self) -> T {
        self.buf
    }

    /// Pushes an extension.
    ///
    /// Extensions _should_ be pushed in order of type ID.
    /// There _should not_ be duplicate extensions.
    ///
    /// # Errors
    ///
    /// Returns error if buffer is full.
    ///
    /// # Panics
    ///
    /// Panics if `data` length is > 255.
    #[expect(clippy::needless_pass_by_value)]
    pub fn push(&mut self, data: ExtData<'_>) -> Result<(), ExtNotFitError> {
        self.init()?;

        if !(self.buf.try_extend_from_slice(
            ExtFieldHeader {
                ty: data.ty,
                len: data.data.len().try_into().expect("data is too long"),
            }
            .as_bytes(),
        ) && self.buf.try_extend_from_slice(data.data))
        {
            return Err(ExtNotFitError);
        }

        let p = &mut self.buf.as_mut()[self.start_ix];
        *p = (*p).checked_add(1).ok_or(ExtNotFitError)?;
        Ok(())
    }

    /// Pushes subprotocol request extension.
    ///
    /// It's type ID is 3. See [`Self::push`] for details on pushing extensions.
    ///
    /// Subprotocols _should_ be sorted.
    ///
    /// See also:
    /// - [spec](https://spec.torproject.org/tor-spec/create-created-cells.html#subproto-request).
    ///
    /// # Errors
    ///
    /// Returns error if buffer is full.
    pub fn push_subproto(
        &mut self,
        subproto: impl IntoIterator<Item = SubprotoVersion>,
    ) -> Result<(), ExtNotFitError> {
        self.init()?;

        let ix = self.buf.as_ref().len();
        if !self
            .buf
            .try_extend_from_slice(ExtFieldHeader { ty: 3, len: 0 }.as_bytes())
        {
            return Err(ExtNotFitError);
        }

        let mut n = 0u8;
        for v in subproto {
            if !self.buf.try_extend_from_slice(
                SubprotoVersionData {
                    id: v.id,
                    version: v.version,
                }
                .as_bytes(),
            ) {
                return Err(ExtNotFitError);
            }
            n = n.checked_add(2).ok_or(ExtNotFitError)?;
        }
        self.buf.as_mut()[ix + 1] = n;

        let p = &mut self.buf.as_mut()[self.start_ix];
        *p = (*p).checked_add(1).ok_or(ExtNotFitError)?;
        Ok(())
    }

    fn init(&mut self) -> Result<(), ExtNotFitError> {
        if self.empty {
            if !self.buf.try_extend_from_slice(&[0]) {
                return Err(ExtNotFitError);
            }
            self.empty = false;
        }
        Ok(())
    }
}

/// Additional data parser.
///
/// ```rust
/// # use onioncloud_ll_crypto::ntor::ext::DataParser;
///
/// let a: &[u8] = &[1, 2, 3, 4, 5, 6];
///
/// for i in DataParser::from(a) {
///     let i = i.unwrap();
///     assert_eq!(i.ty, 2);
///     assert_eq!(i.data, &[4, 5, 6]);
/// }
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct DataParser<'a> {
    n: u8,
    rest: Option<&'a [u8]>,
}

impl<'a> From<&'a [u8]> for DataParser<'a> {
    fn from(v: &'a [u8]) -> Self {
        if let Ok(data) = Data::ref_from_bytes(v) {
            Self {
                n: data.n_ext,
                rest: Some(&data.rest),
            }
        } else if v.is_empty() {
            Self { n: 0, rest: None }
        } else {
            Self {
                n: 255,
                rest: Some(&[]),
            }
        }
    }
}

impl<'a> Iterator for DataParser<'a> {
    type Item = Result<ExtData<'a>, DataFormatError>;

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.rest?;

        let Some(n) = self.n.checked_sub(1) else {
            self.rest = None;
            return if data.is_empty() {
                None
            } else {
                Some(Err(DataFormatError))
            };
        };
        self.n = n;

        Some(
            if let Ok(data) = ExtField::ref_from_bytes(data)
                && let Some(data) = data.split_at(data.header.len.into())
            {
                let (data, rest) = data.via_immutable();
                self.rest = Some(rest);
                Ok(ExtData {
                    ty: data.header.ty,
                    data: &data.rest,
                })
            } else {
                self.rest = None;
                Err(DataFormatError)
            },
        )
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.rest.is_none() {
            (0, Some(0))
        } else {
            ((self.n > 0).into(), Some(usize::from(self.n) + 1))
        }
    }
}

/// Extension data.
#[derive(Debug, Clone)]
pub struct ExtData<'a> {
    pub ty: u8,
    pub data: &'a [u8],
}

/// Subprotocol version.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubprotoVersion {
    pub id: u8,
    pub version: u8,
}

impl ExtData<'_> {
    /// Parses extension data.
    ///
    /// # Errors
    ///
    /// Returns error if extension type is not 3 or extension data format is invalid.
    #[inline]
    pub fn parse_subproto(
        self,
    ) -> Result<impl DoubleEndedIterator<Item = SubprotoVersion> + ExactSizeIterator, DataFormatError>
    {
        if self.ty != 3 {
            return Err(DataFormatError);
        }
        let data =
            <[SubprotoVersionData]>::ref_from_bytes(self.data).map_err(|_| DataFormatError)?;
        Ok(data.iter().map(|v| SubprotoVersion {
            id: v.id,
            version: v.version,
        }))
    }
}

pub(crate) fn split_ext(data: &mut [u8]) -> Option<(&mut [u8], &mut [u8])> {
    let ext = Data::ref_from_bytes(data).ok()?;
    let n = ext.n_ext;
    let mut s = &ext.rest;
    for _ in 0..n {
        let data = ExtField::ref_from_bytes(s).ok()?;
        s = data.split_at(data.header.len.into())?.via_immutable().1;
    }
    let l = s.len();
    data.split_at_mut_checked(data.len() - l)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    use test_log::test;
    use tracing::{info, instrument};

    #[test]
    fn test_data_parser() {
        #[instrument]
        fn test() {
            let mut p = DataParser::from(&[1, 2, 3, 4, 5, 6][..]);
            info!("iterates parser: {p:?}");

            assert_eq!(p.size_hint(), (1, Some(2)));
            assert_matches!(
                p.next(),
                Some(Ok(ExtData {
                    ty: 2,
                    data: &[4, 5, 6],
                }))
            );
            assert_eq!(p.size_hint(), (0, Some(1)));
            assert_matches!(p.next(), None);
            assert_eq!(p.size_hint(), (0, Some(0)));
        }

        test()
    }

    #[test]
    fn test_data_parser_excess() {
        #[instrument]
        fn test() {
            let mut p = DataParser::from(&[1, 2, 3, 4, 5, 6, 7][..]);
            info!("iterates parser: {p:?}");

            assert_eq!(p.size_hint(), (1, Some(2)));
            assert_matches!(
                p.next(),
                Some(Ok(ExtData {
                    ty: 2,
                    data: &[4, 5, 6],
                }))
            );
            assert_eq!(p.size_hint(), (0, Some(1)));
            assert_matches!(p.next(), Some(Err(_)));
            assert_eq!(p.size_hint(), (0, Some(0)));
            assert_matches!(p.next(), None);
            assert_eq!(p.size_hint(), (0, Some(0)));
        }

        test()
    }

    #[test]
    fn test_data_parser_truncated() {
        #[instrument]
        fn test() {
            let mut p = DataParser::from(&[2, 2, 3, 4, 5, 6][..]);
            info!("iterates parser: {p:?}");

            assert_eq!(p.size_hint(), (1, Some(3)));
            assert_matches!(
                p.next(),
                Some(Ok(ExtData {
                    ty: 2,
                    data: &[4, 5, 6],
                }))
            );
            assert_eq!(p.size_hint(), (1, Some(2)));
            assert_matches!(p.next(), Some(Err(_)));
            assert_eq!(p.size_hint(), (0, Some(0)));
            assert_matches!(p.next(), None);
            assert_eq!(p.size_hint(), (0, Some(0)));
        }

        test()
    }
}
