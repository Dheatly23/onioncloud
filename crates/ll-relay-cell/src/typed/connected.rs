//! `CONNECTED` relay cell.

use std::mem::size_of;
use std::net::IpAddr;
use std::num::NonZeroU16;

use onioncloud_ll_cell::fixed::FixedCell;
use zerocopy::byteorder::big_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, ZeroStreamID};
use crate::traits::{DynRelayVersion, TryFromRelay};
use crate::utils::usize_to_u16;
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
    stream_id: NonZeroU16,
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
        let stream_id = NonZeroU16::new(version.stream_id(c)).ok_or(ZeroStreamID)?;
        version
            .data_checked(c)
            .filter(|&s| check_data(s))
            .ok_or_else(CellFormatError::default)?;
        Ok(Some(Self {
            stream_id,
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

        Self {
            stream_id,
            cell,
            version,
        }
    }

    /// Create empty [`Connected`].
    #[must_use]
    pub fn new_empty(mut cell: FixedCell, version: V, stream_id: NonZeroU16) -> Self {
        version.set_len(&mut cell, 0);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, stream_id.into());
        debug_assert!(check_data(version.data(&cell)), "invalid cell format");

        Self {
            stream_id,
            cell,
            version,
        }
    }

    /// Gets connected IP address.
    ///
    /// Returns [`None`] if no data is given.
    #[inline]
    #[must_use]
    pub fn data(&self) -> Option<ConnectedData> {
        let s = self.version.data(&self.cell);
        if let Ok(s) = ConnectedIpv6::ref_from_bytes(s)
            && s.zeros == [0; 4]
        {
            Some(ConnectedData {
                ip: IpAddr::from(s.ip),
                ttl: s.ttl.get(),
            })
        } else if let Ok(s) = ConnectedIpv4::ref_from_bytes(s) {
            Some(ConnectedData {
                ip: IpAddr::from(s.ip),
                ttl: s.ttl.get(),
            })
        } else {
            None
        }
    }

    /// Gets stream ID.
    #[inline]
    #[must_use]
    pub fn stream_id(&self) -> NonZeroU16 {
        self.stream_id
    }

    /// Sets stream ID.
    #[inline]
    pub fn set_stream_id(&mut self, stream_id: NonZeroU16) {
        self.stream_id = stream_id;
        self.version.set_stream_id(&mut self.cell, stream_id.into());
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
