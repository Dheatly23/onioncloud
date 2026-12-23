//! aarch64 NEON implementation.

use core::arch::aarch64::*;

use super::FmtHex;

pub struct I;

impl FmtHex for I {
    #[target_feature(enable = "neon")]
    unsafe fn fmt_hex(&self, mut o: *mut u8, mut i: *const u8, mut l: usize) {
        // SAFETY: Safety requirement is satisfied.
        unsafe {
            while l >= 16 {
                let v = vld1q_u8(i);
                i = i.add(16);
                l -= 16;

                // Split nibbles
                let c = vdupq_n_u8(15);
                let v0 = vandq_u8(vshrq_n_u8(v, 4), c);
                let v1 = vandq_u8(v, c);

                // >= 10
                let c = vdupq_n_u8(9);
                let f0 = vcgtq_u8(v0, c);
                let f1 = vcgtq_u8(v1, c);

                // Digit
                let c = vdupq_n_u8(b'0');
                let mut t0 = vaddq_u8(v0, c);
                let mut t1 = vaddq_u8(v0, c);
                // Tens (uppercase)
                let c = vdupq_n_u8(b'A' - b'0' - 10);
                t0 = vaddq_u8(v0, vandq_u8(f0, c));
                t1 = vaddq_u8(v1, vandq_u8(f1, c));

                // Interleave
                let t = vzipq_u8(t0, t1);

                // Write
                vst2q_u8(o, t);
                o = o.add(32);
            }

            // Tail
            while l > 0 {
                let mut v = *i as u16;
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
                t = t.wrapping_add(f * u16::from(b'A' - b'0' - 10));

                // Write
                *o = t as u8;
                *o.add(1) = (t >> 8) as u8;
                o = o.add(2);
            }
        }
    }
}

const fn bcast_u8x2(v: u8) -> u16 {
    v as u16 * 0x0101
}
