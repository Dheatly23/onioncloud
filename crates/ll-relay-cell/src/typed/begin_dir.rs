//! `BEGIN_DIR` relay cell.

use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::num::NonZeroU16;

use onioncloud_ll_cell::fixed::FixedCell;

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, ZeroStreamID};
use crate::traits::{DynRelayVersion, TryFromRelay};
use crate::v0::V0;
use crate::v1::V1;

/// `BEGIN_DIR` relay cell.
pub struct BeginDir<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: Debug + DynRelayVersion> Debug for BeginDir<V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("BeginDir")
            .field("version", &self.version)
            .field("stream_id", &self.version.stream_id(&self.cell))
            .finish_non_exhaustive()
    }
}

impl<V: DynRelayVersion> TryFromRelay<V> for BeginDir<V> {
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
        if version.stream_id(c) == 0 {
            return Err(ZeroStreamID.into());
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

impl<V> From<BeginDir<V>> for FixedCell {
    #[inline]
    fn from(v: BeginDir<V>) -> FixedCell {
        v.into_inner()
    }
}

impl BeginDir<V0> {
    /// Create new [`BeginDir`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, stream_id: NonZeroU16) -> Self {
        Self::new(cell, V0, stream_id)
    }
}

impl BeginDir<V1> {
    /// Create new [`BeginDir`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, stream_id: NonZeroU16) -> Self {
        Self::new(cell, V1, stream_id)
    }
}

impl<V: DynRelayVersion> BeginDir<V> {
    /// Create new [`BeginDir`].
    #[must_use]
    pub fn new(mut cell: FixedCell, version: V, stream_id: NonZeroU16) -> Self {
        version.set_len(&mut cell, 0);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, stream_id.into());
        debug_assert_eq!(version.stream_id(&cell), stream_id.into());
        Self { cell, version }
    }

    /// Gets stream ID.
    #[inline]
    #[must_use]
    pub fn stream_id(&self) -> NonZeroU16 {
        // SAFETY: RelayVersion safety contract means if stream_id is nonzero it'll be forever nonzero.
        unsafe { NonZeroU16::new_unchecked(self.version.stream_id(&self.cell)) }
    }

    /// Sets stream ID.
    #[inline]
    pub fn set_stream_id(&mut self, stream_id: NonZeroU16) {
        self.version.set_stream_id(&mut self.cell, stream_id.into());
    }
}

impl<V> BeginDir<V> {
    /// `BEGIN_DIR` relay ID.
    pub const ID: u8 = 13;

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
