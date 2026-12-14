//! `INTRODUCE1` and `INTRODUCE2` relay cells.

use std::mem::size_of;
use std::ptr::{from_mut, from_ref};

use onioncloud_ll_cell::error::CellNotFitError;
use onioncloud_ll_cell::fixed::FixedCell;
use zerocopy::byteorder::big_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, NonZeroStreamID};
use crate::traits::{DynRelayVersion, TryFromRelay};
use crate::v0::V0;
use crate::v1::V1;

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct IntroduceHeader {
    old_key_id: [u8; 20],
    auth_key_ty: u8,
    auth_key_len: U16,
}

/// `INTRODUCE1` relay cell.
pub struct Introduce1<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Introduce1<V> {
    type Error = CellCastError;

    fn try_from_relay_versioned(
        version: V,
        cell: &mut Option<FixedCell>,
    ) -> Result<Option<Self>, Self::Error> {
        let Some(cell) = AutoReturnCell::new(cell) else {
            return Ok(None);
        };
        let c = cell.cell();
        if version.command(c) != Self::ID {
            return Ok(None);
        }
        if version.stream_id(c) != 0 {
            return Err(NonZeroStreamID.into());
        }
        version
            .data_checked(c)
            .filter(|&v| check_data(v))
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Introduce1<V>> for FixedCell {
    #[inline]
    fn from(v: Introduce1<V>) -> FixedCell {
        v.into_inner()
    }
}

impl Introduce1<V0> {
    /// Create new [`Introduce1`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, auth_key: &[u8; 32], rest_len: usize) -> Self {
        Self::new(cell, V0, auth_key, rest_len)
    }
}

impl Introduce1<V1> {
    /// Create new [`Introduce1`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, auth_key: &[u8; 32], rest_len: usize) -> Self {
        Self::new(cell, V1, auth_key, rest_len)
    }
}

impl<V: DynRelayVersion> Introduce1<V> {
    /// Create new [`Introduce1`].
    ///
    /// # Panics
    ///
    /// Panics if data does not fit cell.
    #[inline]
    #[must_use]
    pub fn new(cell: FixedCell, version: V, auth_key: &[u8; 32], rest_len: usize) -> Self {
        Self::new_checked(cell, version, auth_key, rest_len).expect("data does not fit cell")
    }

    /// Create new [`Introduce1`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit cell.
    ///
    /// # Panics
    ///
    /// Panics if `rest_len` is zero.
    pub fn new_checked(
        mut cell: FixedCell,
        version: V,
        auth_key: &[u8; 32],
        rest_len: usize,
    ) -> Result<Self, CellNotFitError> {
        assert_ne!(rest_len, 0, "extension data must not be zero");
        let data = version.data_padding_mut(&mut cell);
        let (header, data) = IntroduceHeader::mut_from_prefix(data)
            .map_err(|_| CellNotFitError::with_expected_len(size_of::<IntroduceHeader>() + 33))?;
        header.old_key_id = [0; 20];
        header.auth_key_ty = 2;
        header.auth_key_len.set(32);
        let (key, data) = data
            .split_first_chunk_mut::<32>()
            .ok_or_else(|| CellNotFitError::with_expected_len(size_of::<IntroduceHeader>() + 33))?;
        *key = *auth_key;

        let exp_len = rest_len.saturating_add(size_of::<IntroduceHeader>() + 32);
        if data.len() >= exp_len
            && let Ok(len) = u16::try_from(exp_len)
        {
            version.set_len(&mut cell, len);
        } else {
            return Err(CellNotFitError::with_expected_len(exp_len));
        }
        debug_assert!(check_data(version.data(&cell)), "invalid cell format");

        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, 0);
        Ok(Self { cell, version })
    }

    /// Gets auth key.
    #[inline]
    #[must_use]
    pub fn auth_key(&self) -> &[u8; 32] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { auth_key(self.version.data_unchecked(&self.cell)) }
    }

    /// Sets auth key.
    #[inline]
    pub fn set_auth_key(&mut self, auth_key: &[u8; 32]) {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        let out = unsafe { auth_key_mut(self.version.data_mut_unchecked(&mut self.cell)) };
        *out = *auth_key;
    }

    /// Gets reference to unencrypted extension data and encrypted payload.
    #[inline]
    #[must_use]
    pub fn rest(&self) -> &[u8] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { rest(self.version.data_unchecked(&self.cell)) }
    }

    /// Gets mutable reference to unencrypted extension data and encrypted payload.
    #[inline]
    #[must_use]
    pub fn rest_mut(&mut self) -> &mut [u8] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { rest_mut(self.version.data_mut_unchecked(&mut self.cell)) }
    }
}

impl<V> Introduce1<V> {
    /// `INTRODUCE1` relay ID.
    pub const ID: u8 = 34;

    /// Gets reference to relay version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> &V {
        &self.version
    }

    /// Unwraps into inner cell.
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> FixedCell {
        self.cell
    }
}

/// `INTRODUCE2` relay cell.
///
/// Can be created from [`Introduce1`].
pub struct Introduce2<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Introduce2<V> {
    type Error = CellCastError;

    fn try_from_relay_versioned(
        version: V,
        cell: &mut Option<FixedCell>,
    ) -> Result<Option<Self>, Self::Error> {
        let Some(cell) = AutoReturnCell::new(cell) else {
            return Ok(None);
        };
        let c = cell.cell();
        if version.command(c) != Self::ID {
            return Ok(None);
        }
        if version.stream_id(c) != 0 {
            return Err(NonZeroStreamID.into());
        }
        version
            .data_checked(c)
            .filter(|&v| check_data(v))
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Introduce2<V>> for FixedCell {
    #[inline]
    fn from(v: Introduce2<V>) -> FixedCell {
        v.into_inner()
    }
}

impl<V> From<Introduce1<V>> for Introduce2<V> {
    #[inline]
    fn from(v: Introduce1<V>) -> Self {
        Self {
            cell: v.cell,
            version: v.version,
        }
    }
}

impl<V: DynRelayVersion> Introduce2<V> {
    /// Gets auth key.
    #[inline]
    #[must_use]
    pub fn auth_key(&self) -> &[u8; 32] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { auth_key(self.version.data_unchecked(&self.cell)) }
    }

    /// Sets auth key.
    #[inline]
    pub fn set_auth_key(&mut self, auth_key: &[u8; 32]) {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        let out = unsafe { auth_key_mut(self.version.data_mut_unchecked(&mut self.cell)) };
        *out = *auth_key;
    }

    /// Gets reference to unencrypted extension data and encrypted payload.
    #[inline]
    #[must_use]
    pub fn rest(&self) -> &[u8] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { rest(self.version.data_unchecked(&self.cell)) }
    }

    /// Gets mutable reference to unencrypted extension data and encrypted payload.
    #[inline]
    #[must_use]
    pub fn rest_mut(&mut self) -> &mut [u8] {
        // SAFETY: RelayVersion safety contract means data reference must be consistent.
        unsafe { rest_mut(self.version.data_mut_unchecked(&mut self.cell)) }
    }
}

impl<V> Introduce2<V> {
    /// `INTRODUCE2` relay ID.
    pub const ID: u8 = 35;

    /// Gets reference to relay version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> &V {
        &self.version
    }

    /// Unwraps into inner cell.
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> FixedCell {
        self.cell
    }
}

fn check_data(s: &[u8]) -> bool {
    let Ok((
        IntroduceHeader {
            old_key_id: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            auth_key_ty: 2,
            auth_key_len: len,
        },
        rest,
    )) = IntroduceHeader::ref_from_prefix(s)
    else {
        return false;
    };
    let len = usize::from(len.get());
    rest.len() > len
}

#[inline]
unsafe fn auth_key(s: &[u8]) -> &[u8; 32] {
    unsafe {
        &*from_ref(s.get_unchecked(size_of::<IntroduceHeader>()..size_of::<IntroduceHeader>() + 32))
            .cast()
    }
}

#[inline]
unsafe fn auth_key_mut(s: &mut [u8]) -> &mut [u8; 32] {
    unsafe {
        &mut *from_mut(
            s.get_unchecked_mut(size_of::<IntroduceHeader>()..size_of::<IntroduceHeader>() + 32),
        )
        .cast()
    }
}

unsafe fn rest(s: &[u8]) -> &[u8] {
    unsafe { s.get_unchecked(size_of::<IntroduceHeader>() + 32..) }
}

unsafe fn rest_mut(s: &mut [u8]) -> &mut [u8] {
    unsafe { s.get_unchecked_mut(size_of::<IntroduceHeader>() + 32..) }
}
