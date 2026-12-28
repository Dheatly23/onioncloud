//! USIMD implementation.

use super::FmtHex;

pub struct I;

impl FmtHex for I {
    #[inline]
    unsafe fn fmt_hex(&self, mut o: *mut u8, mut i: *const u8, mut l: usize) {
        // SAFETY: Safety requirement is satisfied.
        unsafe {
            while l >= 16 {
                let v = u128::from_le_bytes(*i.cast());
                i = i.add(16);
                l -= 16;

                for i in 0..4 {
                    let mut v = ((v >> (32 * i)) & 0xffff_ffff) as u64;

                    // Interleave with 4 0s
                    v = ((v << 16) | v) & 0xffff_0000_ffff;
                    v = ((v << 8) | v) & 0x00ff_00ff_00ff_00ff;
                    v = ((v & 0x00f0_00f0_00f0_00f0) >> 4) | ((v & 0x000f_000f_000f_000f) << 8);

                    // >= 10
                    let mut f = v.wrapping_add(bcast_u8x8(6));
                    f >>= 4;
                    f &= bcast_u8x8(1);

                    // Digits
                    let mut t = v.wrapping_add(bcast_u8x8(b'0'));

                    // Tens (uppercase)
                    t = t.wrapping_add(f.wrapping_mul(u64::from(b'A' - b'0' - 10)));

                    // Write
                    *o.cast() = t.to_le_bytes();
                    o = o.add(8);
                }
            }

            fmt_hex_tail(o, i, l);
        }
    }
}

const fn bcast_u8x8(c: u8) -> u64 {
    (c as u64) * 0x0101_0101_0101_0101
}

/// # Safety
///
/// Same safety requirement as [`FmtHex::fmt_hex`].
#[expect(clippy::inline_always)]
#[inline(always)]
pub(crate) unsafe fn fmt_hex_tail(mut o: *mut u8, mut i: *const u8, mut l: usize) {
    // SAFETY: Safety requirement is satisfied.
    unsafe {
        while l > 0 {
            let mut v = u16::from(*i);
            i = i.add(1);
            l -= 1;

            // Split nibbles
            v = (((v << 12) | v) >> 4) & 0x0f0f;

            // >= 10
            let mut f = v.wrapping_add(bcast_u8x2(6));
            f >>= 4;
            f &= bcast_u8x2(1);

            // Digits
            let mut t = v.wrapping_add(bcast_u8x2(b'0'));

            // Tens (uppercase)
            t = t.wrapping_add(f.wrapping_mul(u16::from(b'A' - b'0' - 10)));

            // Write
            *o.cast() = t.to_le_bytes();
            o = o.add(2);
        }
    }
}

const fn bcast_u8x2(v: u8) -> u16 {
    v as u16 * 0x0101
}
