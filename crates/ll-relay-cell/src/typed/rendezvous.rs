//! `RENDEZVOUS1` and `RENDEZVOUS2` relay cells.

use std::mem::size_of;

use onioncloud_ll_cell::error::CellNotFitError;
use onioncloud_ll_cell::fixed::FixedCell;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, transmute_ref};

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, NonZeroStreamID};
use crate::traits::{DynRelayVersion, RelayVersion, TryFromRelay};
use crate::utils::CellWithPadding;
use crate::v0::V0;
use crate::v1::V1;

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Rendezvous1Header {
    cookie: [u8; 20],
}

/// `RENDEZVOUS1` relay cell.
pub struct Rendezvous1<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Rendezvous1<V> {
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
            .filter(|v| check_data(v))
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Rendezvous1<V>> for FixedCell {
    #[inline]
    fn from(v: Rendezvous1<V>) -> FixedCell {
        v.into_inner()
    }
}

impl Rendezvous1<V0> {
    /// Create new [`Rendezvous1`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, data: Rendezvous1Data<'_>) -> Self {
        Self::new(cell, V0, data)
    }
}

impl Rendezvous1<V1> {
    /// Create new [`Rendezvous1`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, data: Rendezvous1Data<'_>) -> Self {
        Self::new(cell, V1, data)
    }
}

impl<V: DynRelayVersion> Rendezvous1<V> {
    /// Create new [`Rendezvous1`].
    ///
    /// # Panics
    ///
    /// Panics if data does not fit cell.
    #[inline]
    #[must_use]
    pub fn new(cell: FixedCell, version: V, data: Rendezvous1Data<'_>) -> Self {
        Self::new_checked(cell, version, data).expect("data does not fit cell")
    }

    /// Create new [`Rendezvous1`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit cell.
    #[inline]
    #[expect(clippy::needless_pass_by_value)]
    pub fn new_checked(
        mut cell: FixedCell,
        version: V,
        data: Rendezvous1Data<'_>,
    ) -> Result<Self, CellNotFitError> {
        let exp_len = data
            .handshake_payload
            .len()
            .saturating_add(size_of::<Rendezvous1Header>());
        let len =
            u16::try_from(exp_len).map_err(|_| CellNotFitError::with_expected_len(exp_len))?;
        let (header, rest) =
            Rendezvous1Header::mut_from_prefix(version.data_padding_mut(&mut cell))
                .map_err(|_| CellNotFitError::with_expected_len(exp_len))?;
        header.cookie = *data.cookie;
        let rest = rest
            .get_mut(..data.handshake_payload.len())
            .ok_or_else(|| CellNotFitError::with_expected_len(exp_len))?;
        rest.copy_from_slice(data.handshake_payload);

        version.set_len(&mut cell, len);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, 0);
        debug_assert!(check_data(version.data(&cell)), "invalid cell format");

        Ok(Self { cell, version })
    }

    /// Gets cell data.
    #[inline]
    #[must_use]
    #[expect(clippy::missing_panics_doc)]
    pub fn data_dyn(&self) -> Rendezvous1Data<'_> {
        // SAFETY: RelayVersion safety contract means cell data format must always be valid.
        let s = unsafe { self.version.data_unchecked(&self.cell) };
        let (header, rest) = Rendezvous1Header::ref_from_prefix(s).unwrap();
        Rendezvous1Data {
            cookie: &header.cookie,
            handshake_payload: rest,
        }
    }
}

impl<V: RelayVersion> Rendezvous1<V> {
    /// Gets cell data.
    #[inline]
    #[must_use]
    pub fn data(&self) -> Rendezvous1Data<'_> {
        let len = usize::from(self.version.len(&self.cell));
        let t: &CellWithPadding<Rendezvous1Header> =
            transmute_ref!(self.version.data_padding(&self.cell));
        Rendezvous1Data {
            cookie: &t.data.cookie,
            // SAFETY: RelayVersion safety contract means cell data format must always be valid.
            handshake_payload: unsafe {
                t.padding
                    .get_unchecked(..len - size_of::<Rendezvous1Header>())
            },
        }
    }
}

impl<V> Rendezvous1<V> {
    /// `RENDEZVOUS1` relay ID.
    pub const ID: u8 = 36;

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

/// [`Rendezvous1`] data.
pub struct Rendezvous1Data<'a> {
    /// Rendezvous cookie.
    pub cookie: &'a [u8; 20],
    /// Handshake response payload.
    pub handshake_payload: &'a [u8],
}

fn check_data(s: &[u8]) -> bool {
    s.len() >= 20
}

/// `RENDEZVOUS2` relay cell.
pub struct Rendezvous2<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Rendezvous2<V> {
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
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Rendezvous2<V>> for FixedCell {
    #[inline]
    fn from(v: Rendezvous2<V>) -> FixedCell {
        v.into_inner()
    }
}

impl<V: DynRelayVersion> From<Rendezvous1<V>> for Rendezvous2<V> {
    #[inline]
    fn from(v: Rendezvous1<V>) -> Self {
        let Rendezvous1 { mut cell, version } = v;

        // SAFETY: RelayVersion safety contract means cell data format must always be valid.
        let data = unsafe { version.data_mut_unchecked(&mut cell) };
        data.copy_within(size_of::<Rendezvous1Header>().., 0);
        let len = data.len() - size_of::<Rendezvous1Header>();

        version.set_len(&mut cell, len.try_into().unwrap());
        version.set_command(&mut cell, Self::ID);

        Self { cell, version }
    }
}

impl Rendezvous2<V0> {
    /// Create new [`Rendezvous2`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, handshake_payload: &[u8]) -> Self {
        Self::new(cell, V0, handshake_payload)
    }
}

impl Rendezvous2<V1> {
    /// Create new [`Rendezvous2`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, handshake_payload: &[u8]) -> Self {
        Self::new(cell, V1, handshake_payload)
    }
}

impl<V: DynRelayVersion> Rendezvous2<V> {
    /// Create new [`Rendezvous2`].
    ///
    /// # Panics
    ///
    /// Panics if data does not fit cell.
    #[inline]
    #[must_use]
    pub fn new(cell: FixedCell, version: V, handshake_payload: &[u8]) -> Self {
        Self::new_checked(cell, version, handshake_payload).expect("data does not fit cell")
    }

    /// Create new [`Rendezvous2`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit cell.
    #[inline]
    pub fn new_checked(
        mut cell: FixedCell,
        version: V,
        handshake_payload: &[u8],
    ) -> Result<Self, CellNotFitError> {
        let exp_len = handshake_payload.len();
        let len =
            u16::try_from(exp_len).map_err(|_| CellNotFitError::with_expected_len(exp_len))?;
        let data = version
            .data_padding_mut(&mut cell)
            .get_mut(..exp_len)
            .ok_or_else(|| CellNotFitError::with_expected_len(exp_len))?;
        data.copy_from_slice(handshake_payload);

        version.set_len(&mut cell, len);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, 0);
        debug_assert_eq!(
            version.data(&cell),
            handshake_payload,
            "invalid cell format"
        );

        Ok(Self { cell, version })
    }

    /// Gets cell data.
    #[inline]
    #[must_use]
    pub fn data(&self) -> &[u8] {
        // SAFETY: RelayVersion safety contract means cell data format must always be valid.
        unsafe { self.version.data_unchecked(&self.cell) }
    }

    /// Gets cell data.
    #[inline]
    #[must_use]
    pub fn data_mut(&mut self) -> &mut [u8] {
        // SAFETY: RelayVersion safety contract means cell data format must always be valid.
        unsafe { self.version.data_mut_unchecked(&mut self.cell) }
    }
}

impl<V> Rendezvous2<V> {
    /// `Rendezvous2` relay ID.
    pub const ID: u8 = 37;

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
