//! `CONNECTED` relay cell.

use std::mem::size_of;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::ptr::from_ref;

use onioncloud_ll_cell::fixed::FixedCell;
use zerocopy::byteorder::big_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, transmute_ref};

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, ZeroStreamID};
use crate::traits::{DynRelayVersion, RelayVersion, TryFromRelay};
use crate::utils::{CellWithPadding, usize_to_u16};
use crate::v0::V0;
use crate::v1::V1;

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct ConnectedIpv4 {
    ip: [u8; 4],
    ttl: U32,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct ConnectedIpv6 {
    zeros: [u8; 4],
    ty: u8,
    ip: [u8; 16],
    ttl: U32,
}

/// `CONNECTED` relay cell.
pub struct Connected<V = V0> {
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Connected<V> {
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
            .filter(|&s| check_data(s))
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Connected<V>> for FixedCell {
    #[inline]
    fn from(v: Connected<V>) -> FixedCell {
        v.into_inner()
    }
}

impl Connected<V0> {
    /// Create new [`Connected`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, stream_id: NonZeroU16, data: ConnectedData) -> Self {
        Self::new(cell, V0, stream_id, data)
    }

    /// Create new empty [`Connected`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_empty_v0(cell: FixedCell, stream_id: NonZeroU16) -> Self {
        Self::new_empty(cell, V0, stream_id)
    }
}

impl Connected<V1> {
    /// Create new [`Connected`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, stream_id: NonZeroU16, data: ConnectedData) -> Self {
        Self::new(cell, V1, stream_id, data)
    }

    /// Create new empty [`Connected`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_empty_v1(cell: FixedCell, stream_id: NonZeroU16) -> Self {
        Self::new_empty(cell, V1, stream_id)
    }
}

impl<V: DynRelayVersion> Connected<V> {
    /// Create new [`Connected`].
    #[must_use]
    pub fn new(
        mut cell: FixedCell,
        version: V,
        stream_id: NonZeroU16,
        data: ConnectedData,
    ) -> Self {
        let cell_data = version.data_padding_mut(&mut cell);
        match data {
            ConnectedData {
                ip: IpAddr::V4(ip),
                ttl,
            } => {
                let s = ConnectedIpv4 {
                    ip: ip.octets(),
                    ttl: U32::new(ttl),
                };
                let s = s.as_bytes();
                cell_data[..s.len()].copy_from_slice(s);
                version.set_len(
                    &mut cell,
                    const { usize_to_u16(size_of::<ConnectedIpv4>()) },
                );
            }
            ConnectedData {
                ip: IpAddr::V6(ip),
                ttl,
            } => {
                let s = ConnectedIpv6 {
                    zeros: [0; 4],
                    ty: 6,
                    ip: ip.octets(),
                    ttl: U32::new(ttl),
                };
                let s = s.as_bytes();
                cell_data[..s.len()].copy_from_slice(s);
                version.set_len(
                    &mut cell,
                    const { usize_to_u16(size_of::<ConnectedIpv6>()) },
                );
            }
        }

        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, stream_id.into());
        debug_assert!(check_data(version.data(&cell)), "invalid cell format");
        debug_assert_eq!(version.stream_id(&cell), stream_id.into());

        Self { cell, version }
    }

    /// Create empty [`Connected`].
    #[must_use]
    pub fn new_empty(mut cell: FixedCell, version: V, stream_id: NonZeroU16) -> Self {
        version.set_len(&mut cell, 0);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, stream_id.into());
        debug_assert!(check_data(version.data(&cell)), "invalid cell format");
        debug_assert_eq!(version.stream_id(&cell), stream_id.into());

        Self { cell, version }
    }

    /// Gets cell data.
    ///
    /// Returns [`None`] if no data is given.
    #[inline]
    #[must_use]
    pub fn data_dyn(&self) -> Option<ConnectedData> {
        let s = self.version.data_padding(&self.cell);
        let l = usize::from(self.version.len(&self.cell));
        debug_assert!(s.len() >= l, "s.len() < l ({} < {l})", s.len());

        if l == size_of::<ConnectedIpv6>() {
            // SAFETY: s.len() >= l
            let s: &[u8; const { size_of::<ConnectedIpv6>() }] = unsafe { &*from_ref(s).cast() };
            let s: &ConnectedIpv6 = transmute_ref!(s);
            Some(s.to_data())
        } else if l == size_of::<ConnectedIpv4>() {
            // SAFETY: s.len() >= l
            let s: &[u8; const { size_of::<ConnectedIpv4>() }] = unsafe { &*from_ref(s).cast() };
            let s: &ConnectedIpv4 = transmute_ref!(s);
            Some(s.to_data())
        } else {
            None
        }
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

impl<V: RelayVersion> Connected<V> {
    /// Gets cell data.
    ///
    /// Returns [`None`] if no data is given.
    #[inline]
    #[must_use]
    pub fn data(&self) -> Option<ConnectedData> {
        let s = self.version.data_padding(&self.cell);
        let l = usize::from(self.version.len(&self.cell));
        debug_assert!(
            s.as_ref().len() >= l,
            "s.len() < l ({} < {l})",
            s.as_ref().len()
        );

        if l == size_of::<ConnectedIpv6>() {
            let s: &CellWithPadding<ConnectedIpv6> = transmute_ref!(s);
            Some(s.data.to_data())
        } else if l == size_of::<ConnectedIpv4>() {
            let s: &CellWithPadding<ConnectedIpv4> = transmute_ref!(s);
            Some(s.data.to_data())
        } else {
            None
        }
    }
}

impl<V> Connected<V> {
    /// `CONNECTED` relay ID.
    pub const ID: u8 = 4;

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

/// `CONNECTED` cell content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectedData {
    /// IP address.
    pub ip: IpAddr,
    /// Time to live.
    pub ttl: u32,
}

impl ConnectedIpv4 {
    fn to_data(&self) -> ConnectedData {
        ConnectedData {
            ip: self.ip.into(),
            ttl: self.ttl.get(),
        }
    }
}

impl ConnectedIpv6 {
    fn to_data(&self) -> ConnectedData {
        ConnectedData {
            ip: self.ip.into(),
            ttl: self.ttl.get(),
        }
    }
}

fn check_data(s: &[u8]) -> bool {
    if s.is_empty() {
        true
    } else if let Ok(s) = ConnectedIpv6::ref_from_bytes(s)
        && s.zeros == [0; 4]
    {
        s.ty == 6
    } else {
        ConnectedIpv4::ref_from_bytes(s).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::hint::black_box;

    #[test]
    fn test_connected_v0() {
        let mut cell = black_box(Connected::new_v0(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            ConnectedData {
                ip: IpAddr::from([1; 4]),
                ttl: 1,
            },
        ));
        assert_eq!(
            cell.data(),
            Some(ConnectedData {
                ip: IpAddr::from([1; 4]),
                ttl: 1,
            })
        );

        cell = black_box(Connected::new_v0(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            ConnectedData {
                ip: IpAddr::from([1; 16]),
                ttl: 1,
            },
        ));
        assert_eq!(
            cell.data(),
            Some(ConnectedData {
                ip: IpAddr::from([1; 16]),
                ttl: 1,
            })
        );

        cell = black_box(Connected::new_empty_v0(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
        ));
        assert_eq!(cell.data(), None);
    }

    #[test]
    fn test_connected_v1() {
        let mut cell = black_box(Connected::new_v1(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            ConnectedData {
                ip: IpAddr::from([1; 4]),
                ttl: 1,
            },
        ));
        assert_eq!(
            cell.data(),
            Some(ConnectedData {
                ip: IpAddr::from([1; 4]),
                ttl: 1,
            })
        );

        cell = black_box(Connected::new_v1(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            ConnectedData {
                ip: IpAddr::from([1; 16]),
                ttl: 1,
            },
        ));
        assert_eq!(
            cell.data(),
            Some(ConnectedData {
                ip: IpAddr::from([1; 16]),
                ttl: 1,
            })
        );

        cell = black_box(Connected::new_empty_v1(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
        ));
        assert_eq!(cell.data(), None);
    }
}
