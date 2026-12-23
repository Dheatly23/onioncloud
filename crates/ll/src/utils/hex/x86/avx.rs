//! x86 AVX2 implementation.

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

use super::FmtHex;

pub struct I;

impl FmtHex for I {
    #[target_feature(enable = "avx2")]
    unsafe fn fmt_hex(&self, mut o: *mut u8, mut i: *const u8, mut l: usize) {
        // SAFETY: Safety requirement is satisfied.
        unsafe {
            while l >= 32 {
                let v = _mm256_loadu_si256(i.cast());
                i = i.add(32);
                l -= 32;

                // Split nibbles
                let c = _mm256_set1_epi8(15);
                let v0 = _mm256_and_si256(_mm256_srli_epi16(v, 4), c);
                let v1 = _mm256_and_si256(v, c);

                // >= 10
                let c = _mm256_set1_epi8(9);
                let f0 = _mm256_cmpgt_epi8(v0, c);
                let f1 = _mm256_cmpgt_epi8(v1, c);

                // Digits
                let c = _mm256_set1_epi8(b'0' as _);
                let mut t0 = _mm256_add_epi8(v0, c);
                let mut t1 = _mm256_add_epi8(v1, c);

                // Tens (uppercase)
                let c = _mm256_set1_epi8((b'A' - b'0' - 10) as _);
                t0 = _mm256_add_epi8(t0, _mm256_and_si256(f0, c));
                t1 = _mm256_add_epi8(t1, _mm256_and_si256(f1, c));

                // Interleave
                (t0, t1) = (_mm256_unpacklo_epi8(t0, t1), _mm256_unpackhi_epi8(t0, t1));
                (t0, t1) = (
                    _mm256_permute2x128_si256(t0, t1, 0x20),
                    _mm256_permute2x128_si256(t0, t1, 0x31),
                );

                // Write
                _mm256_storeu_si256(o.cast(), t0);
                _mm256_storeu_si256(o.add(32).cast(), t1);
                o = o.add(64);
            }

            while l >= 8 {
                let mut v = _mm_loadu_si64(i.cast());
                i = i.add(8);
                l -= 8;

                // Split nibbles and interleave
                v = _mm_unpacklo_epi8(_mm_srli_epi16(v, 4), v);
                v = _mm_and_si128(v, _mm_set1_epi8(15));

                // >= 10
                let f = _mm_cmpgt_epi8(v, _mm_set1_epi8(9));

                // Digits
                let mut t = _mm_add_epi8(v, _mm_set1_epi8(b'0' as _));

                // Tens (uppercase)
                t = _mm_add_epi8(t, _mm_and_si128(f, _mm_set1_epi8((b'A' - b'0' - 10) as _)));

                // Write
                _mm_storeu_si128(o.cast(), t);
                o = o.add(16);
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
