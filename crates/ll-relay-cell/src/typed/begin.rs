//! `BEGIN` relay cell.
#![allow(clippy::cast_possible_truncation)]

use std::net::IpAddr;
use std::num::NonZeroU16;
use std::ops::{BitOr, BitOrAssign};
use std::ptr::from_ref;
use std::str::{from_utf8, from_utf8_unchecked};

use onioncloud_ll_cell::error::CellNotFitError;
use onioncloud_ll_cell::fixed::FixedCell;
use zerocopy::byteorder::big_endian::U32;
use zerocopy::{transmute_mut, transmute_ref};

use crate::AutoReturnCell;
use crate::error::{CellCastError, CellFormatError, ZeroStreamID};
use crate::traits::{DynRelayVersion, TryFromRelay};
use crate::v0::V0;
use crate::v1::V1;

/// `BEGIN` relay cell.
pub struct Begin<V = V0> {
    len: u16,
    cell: FixedCell,
    version: V,
}

impl<V: DynRelayVersion> TryFromRelay<V> for Begin<V> {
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
        let len = version
            .data_checked(c)
            .and_then(check_data)
            .ok_or_else(CellFormatError::default)?;

        Ok(Some(Self {
            len,
            cell: cell.into_inner(),
            version,
        }))
    }
}

impl<V> From<Begin<V>> for FixedCell {
    #[inline]
    fn from(v: Begin<V>) -> FixedCell {
        v.into_inner()
    }
}

impl Begin<V0> {
    /// Create new [`Begin`] with relay version 0.
    #[inline]
    #[must_use]
    pub fn new_v0(cell: FixedCell, stream_id: NonZeroU16, data: BeginData<'_>) -> Self {
        Self::new(cell, V0, stream_id, data)
    }
}

impl Begin<V1> {
    /// Create new [`Begin`] with relay version 1.
    #[inline]
    #[must_use]
    pub fn new_v1(cell: FixedCell, stream_id: NonZeroU16, data: BeginData<'_>) -> Self {
        Self::new(cell, V1, stream_id, data)
    }
}

impl<V: DynRelayVersion> Begin<V> {
    /// Create new [`Begin`].
    ///
    /// # Panics
    ///
    /// Panics if data does not fit cell.
    #[inline]
    #[must_use]
    pub fn new(cell: FixedCell, version: V, stream_id: NonZeroU16, data: BeginData<'_>) -> Self {
        Self::new_checked(cell, version, stream_id, data).expect("data does not fit cell")
    }

    /// Create new [`Begin`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit cell.
    pub fn new_checked(
        mut cell: FixedCell,
        version: V,
        stream_id: NonZeroU16,
        data: BeginData<'_>,
    ) -> Result<Self, CellNotFitError> {
        let mut exp_len = data.addr.len().saturating_add(1);
        let Some((addr, [z, rest @ ..])) = version
            .data_padding_mut(&mut cell)
            .split_at_mut_checked(data.addr.len())
        else {
            return Err(CellNotFitError::with_expected_len(exp_len));
        };

        let mut len = u16::try_from(addr.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| CellNotFitError::with_expected_len(exp_len))?;
        if let Flags(f @ 1..) = data.flags {
            exp_len = exp_len.saturating_add(4);
            len = len
                .checked_add(4)
                .ok_or_else(|| CellNotFitError::with_expected_len(exp_len))?;
            let b: &mut U32 = transmute_mut!(
                rest.first_chunk_mut::<4>()
                    .ok_or_else(|| CellNotFitError::with_expected_len(exp_len))?
            );
            b.set(f);
        }
        addr.copy_from_slice(data.addr.as_bytes());
        *z = 0;

        version.set_len(&mut cell, len);
        version.set_command(&mut cell, Self::ID);
        version.set_stream_id(&mut cell, stream_id.into());
        debug_assert_eq!(
            check_data(version.data(&cell)).map(usize::from),
            Some(data.addr.len()),
            "invalid cell format"
        );
        debug_assert_eq!(version.stream_id(&cell), stream_id.into());
        Ok(Self {
            len: data.addr.len() as _,
            cell,
            version,
        })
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

    /// Gets cell data.
    #[inline]
    pub fn data(&self) -> BeginData<'_> {
        unsafe fn f(s: &[u8], len: u16) -> BeginData<'_> {
            let (addr, r) = unsafe { s.split_at_unchecked(usize::from(len)) };
            let flags = Flags(if r.len() <= 1 {
                0
            } else {
                // SAFETY: Flags must follow.
                let t: &U32 =
                    transmute_ref!(<&[u8; 4]>::try_from(unsafe { r.get_unchecked(1..5) }).unwrap());
                t.get()
            });

            BeginData {
                // SAFETY: Address has been checked to be UTF-8
                addr: unsafe { from_utf8_unchecked(addr) },
                flags,
            }
        }

        // SAFETY: RelayVersion safety contract means cell data format must always be valid.
        unsafe { f(self.version.data_unchecked(&self.cell), self.len) }
    }
}

impl<V> Begin<V> {
    /// `BEGIN` relay ID.
    pub const ID: u8 = 1;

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

/// `BEGIN` cell content.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BeginData<'a> {
    /// Address and port in format of `ADDR:PORT`.
    ///
    /// NOTE: Address format is not validated when creating cell. Manually check using [`validate_addr`].
    pub addr: &'a str,
    /// Flags.
    pub flags: Flags,
}

/// Flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Flags(u32);

impl From<Flags> for u32 {
    fn from(v: Flags) -> u32 {
        v.into_inner()
    }
}

impl BitOr for Flags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for Flags {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl Flags {
    pub const IPV6_OK: Self = Self(1 << 0);
    pub const IPV4_NOT_OK: Self = Self(1 << 1);
    pub const IPV6_PREFER: Self = Self(1 << 2);

    /// Unwraps into inner value.
    #[inline]
    #[must_use]
    pub const fn into_inner(self) -> u32 {
        self.0
    }
}

fn check_data(s: &[u8]) -> Option<u16> {
    let l = u16::try_from(s.iter().position(|c| *c == 0)?).ok()?;

    let a = &s[..l as usize];
    if a.iter().any(|c| *c > 127) {
        return None;
    }
    let t = from_utf8(a);
    debug_assert!(t.is_ok(), "non-ascii string: {}", t.unwrap_err());
    // TODO: Check address format.

    let s = &s[l as usize + 1..];
    if matches!(s.len(), 1..4) {
        return None;
    }
    Some(l)
}

/// Valid address and port.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidAddrPort<'a> {
    /// Address.
    pub addr: ValidAddr<'a>,
    /// Port.
    pub port: u16,
}

/// Valid address.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidAddr<'a> {
    /// Parsed IP address.
    Ip(IpAddr),
    /// DNS hostname.
    Host(&'a str),
}

/// Checks if address is a valid address.
///
/// ```
/// # use std::assert_matches;
/// # use onioncloud_ll_relay_cell::typed::begin::{validate_addr, ValidAddr};
///
/// // Valid address.
/// let addr = validate_addr("example.com:9001").unwrap();
/// assert_eq!(addr.addr, ValidAddr::Host("example.com"));
/// assert_eq!(addr.port, 9001);
///
/// // Invalid address.
/// assert_matches!(validate_addr("abc..com:123"), None);
/// ```
#[expect(clippy::many_single_char_names)]
#[inline]
#[must_use]
pub fn validate_addr(addr: &str) -> Option<ValidAddrPort<'_>> {
    let s = addr.as_bytes();
    let a = if let Some(s) = s.last_chunk::<8>() {
        *s
    } else {
        let mut v = [0u8; 8];
        v[..s.len()].copy_from_slice(s);
        v
    };

    // Use USIMD
    let v = u64::from_le_bytes(a);
    let mut t = eq::<b':'>(v);
    let j @ 1..8 = t.leading_zeros() as u8 / 8 else {
        return None;
    };
    let i = (7 - j) as usize + s.len().saturating_sub(8);

    if v & 0x8080_8080_8080_8080 != 0 {
        return None;
    }
    let sh = 8 - s.len().min(8) as u8;
    let s @ 3..8 = 8 - j + sh else { return None };
    let m = u64::MAX >> (s * 8);
    t = v.swap_bytes() >> (sh * 8);
    t += const { bcast(128 - b'0') };
    if !t & m & 0x8080_8080_8080_8080 != 0 {
        return None;
    }
    t &= m & 0x7f7f_7f7f_7f7f_7f7f;
    if let Some(s) = 6u8.checked_sub(s)
        && t >> (s * 8) < 0x0100
    {
        return None;
    }
    let u = (t | 0x8080_8080_8080_8080) - const { bcast(10) };
    if u & 0x8080_8080_8080_8080 != 0 {
        return None;
    }
    t += (t * 10) >> 8;
    t &= 0x00ff_00ff_00ff;
    let mut port = t as u32 & 0xffff;
    port = port.checked_add(((t >> 16) as u32 & 0xffff) * 100)?;
    port = port.checked_add((t >> 32) as u32 * 10_000)?;
    let port = u16::try_from(port).ok()?;

    let a = &addr[..i];
    let addr = if let Ok(v) = a.parse::<IpAddr>() {
        ValidAddr::Ip(v)
    } else if matches!(a.as_bytes(), [] | [b'.', ..] | [.., b'.']) || !check_addr(a.as_bytes()) {
        return None;
    } else {
        ValidAddr::Host(a)
    };

    Some(ValidAddrPort { addr, port })
}

#[inline]
const fn bcast(v: u8) -> u64 {
    let mut c = v as u64;
    c |= c << 8;
    c |= c << 16;
    c |= c << 32;
    c
}

#[inline]
const fn eq<const C: u8>(v: u64) -> u64 {
    let mut t = v ^ !bcast(C);
    t &= t >> 4;
    t &= t >> 2;
    t &= t >> 1;
    t & 0x0101_0101_0101_0101
}

#[inline]
const fn between<const A: u8, const Z: u8>(v: u64) -> u64 {
    let mut t = bcast(128 - A) + v;
    t &= bcast(128 + Z) - v;
    t >>= 7;
    t & 0x0101_0101_0101_0101
}

#[expect(
    clippy::inline_always,
    clippy::many_single_char_names,
    clippy::cast_ptr_alignment
)]
#[inline(always)]
fn check_addr(s: &[u8]) -> bool {
    let mut ends_dot = false;
    let mut has_dot = false;

    let mut i = 0;
    while let Some(p) = s.get(i)
        && !from_ref(p).cast::<u128>().is_aligned()
    {
        let v = *p;
        i += 1;

        let is_dot = v == b'.';
        if ends_dot && is_dot {
            return false;
        }
        has_dot = has_dot || is_dot;
        ends_dot = is_dot;

        if !matches!(v, b'.' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z') {
            return false;
        }
    }

    while let Some(p) = s.get(i..i + 16) {
        let p = from_ref(p).cast::<u128>();
        debug_assert!(p.is_aligned(), "pointer {p:?} is not aligned");
        // SAFETY: Pointer is aligned.
        let v = u128::from_le(unsafe { *p });
        i += 16;

        if v & 0x8080_8080_8080_8080_8080_8080_8080_8080 != 0 {
            return false;
        }
        let v1 = v as u64;
        let v2 = (v >> 64) as u64;

        let is_dot1 = eq::<b'.'>(v1);
        let is_dot2 = eq::<b'.'>(v2);

        let t = u128::from(is_dot1) | (u128::from(is_dot2) << 64);
        has_dot = has_dot || t != 0;
        if t & ((t << 8) | u128::from(ends_dot)) != 0 {
            return false;
        }
        ends_dot = (is_dot2 >> 56) as u8 != 0;

        let is_num1 = between::<b'0', b'9'>(v1);
        let is_num2 = between::<b'0', b'9'>(v2);

        let is_lower1 = between::<b'a', b'z'>(v1);
        let is_lower2 = between::<b'a', b'z'>(v2);

        let is_upper1 = between::<b'A', b'Z'>(v1);
        let is_upper2 = between::<b'A', b'Z'>(v2);

        let is_invalid1 = !(is_dot1 | is_num1 | is_lower1 | is_upper1) & 0x0101_0101_0101_0101;
        let is_invalid2 = !(is_dot2 | is_num2 | is_lower2 | is_upper2) & 0x0101_0101_0101_0101;
        if is_invalid1 != 0 || is_invalid2 != 0 {
            return false;
        }
    }

    while let Some(&v) = s.get(i) {
        i += 1;

        let is_dot = v == b'.';
        if ends_dot && is_dot {
            return false;
        }
        has_dot = has_dot || is_dot;
        ends_dot = is_dot;

        if !matches!(v, b'.' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z') {
            return false;
        }
    }

    has_dot
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::hint::black_box;

    #[test]
    fn test_begin_v0() {
        let cell = black_box(Begin::new_v0(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            BeginData {
                addr: "example.com:9973",
                flags: Flags(0),
            },
        ));
        assert_eq!(
            cell.data(),
            BeginData {
                addr: "example.com:9973",
                flags: Flags(0),
            }
        );
    }

    #[test]
    fn test_begin_v1() {
        let cell = black_box(Begin::new_v1(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            BeginData {
                addr: "example.com:9973",
                flags: Flags(0),
            },
        ));
        assert_eq!(
            cell.data(),
            BeginData {
                addr: "example.com:9973",
                flags: Flags(0),
            }
        );
    }

    #[test]
    #[should_panic(expected = "data does not fit cell")]
    fn test_begin_too_long() {
        let cell = Begin::new_v0(
            Default::default(),
            NonZeroU16::new(10).unwrap(),
            BeginData {
                addr: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com:1",
                flags: Flags(1),
            },
        );
        println!("Cell: {}", FixedCell::from(cell));
    }
}
