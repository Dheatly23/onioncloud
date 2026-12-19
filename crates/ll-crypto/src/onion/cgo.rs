//! CGO version of onion layer.
//!
//!
//! See also:
//! - [proposal](https://spec.torproject.org/proposals/359-cgo-redux.html).

use std::mem::replace;
use std::slice::from_ref;

use aes::Aes128;
use onioncloud_ll_cell::fixed::FixedCell;
use onioncloud_ll_relay_cell::v1::{PAYLOAD_SIZE, V1};
use polyval::Polyval;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{
    OnionFirstLayerForward, OnionLastLayerBackward, OnionLayerBackward, OnionLayerForward,
};
use crate::CipherKey128;
use crate::error::CryptoError;
use crate::prelude::*;

/// Tag type.
pub type Tag = [u8; 16];

/// Derived keys for CGO.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct CgoKeys {
    pub(crate) forward: UivData,
    pub(crate) backward: UivData,
}

impl Default for CgoKeys {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

/// CGO onion layer algorithm.
pub struct CgoOnionLayerForward {
    forward: CgoCore,
    backward: CgoCore,
}

impl CgoOnionLayerForward {
    /// Creates new [`CgoOnionLayerForward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &CgoKeys) -> Self {
        CgoOnionFirstLayerForward::new(keys).strip_first()
    }
}

impl OnionLayerForward for CgoOnionLayerForward {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(0, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec(0, cell);
        Ok(())
    }

    #[inline]
    fn encrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(1, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec(1, cell);
        Ok(())
    }
}

/// CGO onion layer algorithm.
pub struct CgoOnionFirstLayerForward {
    forward: CgoCoreEnd,
    backward: CgoCoreEnd,
}

impl CgoOnionFirstLayerForward {
    /// Creates new [`CgoOnionFirstLayerForward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &CgoKeys) -> Self {
        Self {
            forward: CgoCoreEnd::new(keys.forward),
            backward: CgoCoreEnd::new(keys.backward),
        }
    }
}

impl OnionLayerForward for CgoOnionFirstLayerForward {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(0, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec_check(0, cell)
    }

    #[inline]
    fn encrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(1, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec_check(1, cell)
    }
}

impl OnionFirstLayerForward for CgoOnionFirstLayerForward {
    type Digest = Tag;

    type Stripped = CgoOnionLayerForward;

    #[inline]
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError> {
        Ok(self.forward.last_tag)
    }

    #[inline]
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError> {
        Ok(self.backward.last_tag)
    }

    #[inline]
    fn strip_first(self) -> Self::Stripped {
        CgoOnionLayerForward {
            forward: self.forward.not_end(),
            backward: self.backward.not_end(),
        }
    }
}

/// CGO onion layer algorithm.
pub struct CgoOnionLayerBackward {
    forward: CgoCore,
    backward: CgoCore,
}

impl CgoOnionLayerBackward {
    /// Creates new [`CgoOnionLayerBackward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &CgoKeys) -> Self {
        CgoOnionLastLayerBackward::new(keys).strip_last()
    }
}

impl OnionLayerBackward for CgoOnionLayerBackward {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(0, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc(0, cell);
        Ok(())
    }

    #[inline]
    fn encrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(1, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc(1, cell);
        Ok(())
    }
}

/// CGO onion layer algorithm.
pub struct CgoOnionLastLayerBackward {
    forward: CgoCoreEnd,
    backward: CgoCoreEnd,
}

impl CgoOnionLastLayerBackward {
    /// Creates new [`CgoOnionLastLayerBackward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &CgoKeys) -> Self {
        Self {
            forward: CgoCoreEnd::new(keys.forward),
            backward: CgoCoreEnd::new(keys.backward),
        }
    }
}

impl OnionLayerBackward for CgoOnionLastLayerBackward {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(0, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc_check(0, cell)
    }

    #[inline]
    fn encrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(1, cell);
        Ok(())
    }

    #[inline]
    fn decrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc_check(1, cell)
    }
}

impl OnionLastLayerBackward for CgoOnionLastLayerBackward {
    type Digest = Tag;

    type Stripped = CgoOnionLayerBackward;

    #[inline]
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError> {
        Ok(self.forward.last_tag)
    }

    #[inline]
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError> {
        Ok(self.backward.last_tag)
    }

    #[inline]
    fn strip_last(self) -> Self::Stripped {
        CgoOnionLayerBackward {
            forward: self.forward.not_end(),
            backward: self.backward.not_end(),
        }
    }
}

struct CgoCore {
    uiv: UivState,
    last_tag: Tag,
}

impl CgoCore {
    #[inline]
    fn dec(&mut self, ad: u8, cell: &mut FixedCell) {
        let tag = replace(&mut self.last_tag, *V1.tag(cell));
        self.uiv.dec(&tag, ad, cell);
    }

    #[inline]
    fn enc(&mut self, ad: u8, cell: &mut FixedCell) {
        self.uiv.enc(&self.last_tag, ad, cell);
        self.last_tag = *V1.tag(cell);
    }
}

struct CgoCoreEnd {
    uiv: UivData,
    last_tag: Tag,
}

impl CgoCoreEnd {
    #[inline]
    fn new(data: UivData) -> Self {
        Self {
            uiv: data,
            last_tag: [0; _],
        }
    }

    #[inline]
    fn dec(&mut self, ad: u8, cell: &mut FixedCell) {
        let tag = V1.tag_mut(cell);
        *tag = self.uiv.n;
        let tag = replace(&mut self.last_tag, *tag);
        UivState::new(&self.uiv).dec_update_always(&mut self.uiv, &tag, ad, cell);
    }

    #[inline]
    fn enc(&mut self, ad: u8, cell: &mut FixedCell) {
        let tag = V1.tag_mut(cell);
        *tag = self.uiv.n;
        let tag = replace(&mut self.last_tag, *tag);
        UivState::new(&self.uiv).enc_update_always(&mut self.uiv, &tag, ad, cell);
    }

    #[inline]
    fn dec_check(&mut self, ad: u8, cell: &mut FixedCell) -> Result<(), CryptoError> {
        if !UivState::new(&self.uiv).dec_update(&mut self.uiv, &self.last_tag, ad, cell) {
            return Err(CryptoError);
        }
        self.last_tag = replace(V1.tag_mut(cell), [0; _]);
        Ok(())
    }

    #[inline]
    fn enc_check(&mut self, ad: u8, cell: &mut FixedCell) -> Result<(), CryptoError> {
        if !UivState::new(&self.uiv).enc_update(&mut self.uiv, &self.last_tag, ad, cell) {
            return Err(CryptoError);
        }
        self.last_tag = replace(V1.tag_mut(cell), [0; _]);
        Ok(())
    }

    #[inline]
    fn not_end(self) -> CgoCore {
        CgoCore {
            last_tag: self.last_tag,
            uiv: UivState::new(&self.uiv),
        }
    }
}

const BLK_LEN: usize = 16;

type Block = [u8; BLK_LEN];
type Payload = [u8; PAYLOAD_SIZE];
type PolyvalKey = Block;

type EtTweak<'a> = (&'a Block, u8, &'a Payload);

struct EtState {
    kb: Aes128,
    ku: Polyval,
}

impl EtState {
    #[inline]
    fn calc_hash(mut ku: Polyval, t: EtTweak<'_>) -> Block {
        ku.update(from_ref(t.0.into()));

        let mut block1 = [0; BLK_LEN];
        block1[0] = t.1;
        *<&mut [u8; 15]>::try_from(&mut block1[1..]).unwrap() = t.2[..15].try_into().unwrap();

        ku.update(from_ref((&block1).into()));
        ku.update_padded(&t.2[15..]);
        ku.finalize().into()
    }

    #[inline]
    fn enc_inner(kb: &Aes128, hash: Block, m: &mut Block) {
        xor_bytes(m, &hash);
        kb.encrypt_block(m.into());
        xor_bytes(m, &hash);
    }

    #[inline]
    fn enc(&self, t: EtTweak<'_>, m: &mut Block) {
        Self::enc_inner(&self.kb, Self::calc_hash(self.ku.clone(), t), m);
    }

    #[inline]
    fn enc_final(self, t: EtTweak<'_>, m: &mut Block) {
        Self::enc_inner(&self.kb, Self::calc_hash(self.ku, t), m);
    }

    #[inline]
    fn dec_inner(kb: &Aes128, hash: Block, m: &mut Block) {
        xor_bytes(m, &hash);
        kb.decrypt_block(m.into());
        xor_bytes(m, &hash);
    }

    #[inline]
    fn dec(&self, t: EtTweak<'_>, m: &mut Block) {
        Self::dec_inner(&self.kb, Self::calc_hash(self.ku.clone(), t), m);
    }

    #[inline]
    fn dec_final(self, t: EtTweak<'_>, m: &mut Block) {
        Self::dec_inner(&self.kb, Self::calc_hash(self.ku, t), m);
    }

    #[inline]
    fn new(data: &EtData) -> Self {
        Self {
            kb: Aes128::new((&data.kb).into()),
            ku: Polyval::new((&data.ku).into()),
        }
    }
}

type PrfTweak = Block;

struct PrfState {
    k: Aes128,
    b: Polyval,
}

impl PrfState {
    #[inline]
    fn make_iv(mut b: Polyval, t: &PrfTweak) -> [u8; 16] {
        b.update(&[(*t).into()]);
        let mut iv: [u8; 16] = b.finalize().into();
        iv[15] &= 0xC0;
        iv
    }

    #[inline]
    fn make_cipher_borrow(k: &Aes128, iv: Block, n: u8) -> impl '_ + cipher::StreamCipher {
        use cipher::{InnerIvInit as _, StreamCipherSeek as _};

        let mut ret: ctr::Ctr128BE<_> = cipher::StreamCipherCoreWrapper::from_core(
            ctr::CtrCore::inner_iv_init(k, (&iv).into()),
        );
        ret.seek(usize::from(n) * (31 * 16));
        ret
    }

    #[inline]
    fn make_cipher(k: Aes128, iv: Block, n: u8) -> impl cipher::StreamCipher {
        use cipher::{InnerIvInit as _, StreamCipherSeek as _};

        let mut ret: ctr::Ctr128BE<_> = cipher::StreamCipherCoreWrapper::from_core(
            ctr::CtrCore::inner_iv_init(k, (&iv).into()),
        );
        ret.seek(usize::from(n) * (31 * 16));
        ret
    }

    #[inline]
    fn cipher_borrow<'a>(&'a self, t: &PrfTweak, n: u8) -> impl 'a + cipher::StreamCipher {
        let iv = Self::make_iv(self.b.clone(), t);
        Self::make_cipher_borrow(&self.k, iv, n)
    }

    #[inline]
    fn new(data: &PrfData) -> Self {
        Self {
            k: Aes128::new((&data.k).into()),
            b: Polyval::new((&data.b).into()),
        }
    }
}

struct UivState {
    j: EtState,
    s: PrfState,
}

impl UivState {
    #[inline]
    fn enc(&self, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let (tag, data) = V1.split_tag_payload_mut(cell);
        self.j.enc((tweak, ad, data), tag);
        self.s.cipher_borrow(tag, 0).unchecked_apply_keystream(data);
    }

    #[inline]
    fn enc_update_always(self, data: &mut UivData, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let Self { j, s } = self;
        let (tag, payload) = V1.split_tag_payload_mut(cell);
        j.enc_final((tweak, ad, payload), tag);
        let iv = PrfState::make_iv(s.b, tag);
        PrfState::make_cipher_borrow(&s.k, iv, 0).unchecked_apply_keystream(payload);
        Self::update_inner(s.k, iv, data);
    }

    #[inline]
    fn enc_update(self, data: &mut UivData, tweak: &Block, ad: u8, cell: &mut FixedCell) -> bool {
        let Self { j, s } = self;
        let (tag, payload) = V1.split_tag_payload_mut(cell);
        j.enc_final((tweak, ad, payload), tag);
        let iv = PrfState::make_iv(s.b, tag);
        PrfState::make_cipher_borrow(&s.k, iv, 0).unchecked_apply_keystream(payload);
        let is_eq = bool::from(tag.ct_eq(&data.n));
        if is_eq {
            Self::update_inner(s.k, iv, data);
        }
        is_eq
    }

    #[inline]
    fn dec(&self, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let (tag, data) = V1.split_tag_payload_mut(cell);
        self.s.cipher_borrow(tag, 0).unchecked_apply_keystream(data);
        self.j.dec((tweak, ad, data), tag);
    }

    #[inline]
    fn dec_update_always(self, data: &mut UivData, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let Self { j, s } = self;
        let (tag, payload) = V1.split_tag_payload_mut(cell);
        let iv = PrfState::make_iv(s.b, tag);
        PrfState::make_cipher_borrow(&s.k, iv, 0).unchecked_apply_keystream(payload);
        j.dec_final((tweak, ad, payload), tag);
        Self::update_inner(s.k, iv, data);
    }

    #[inline]
    fn dec_update(self, data: &mut UivData, tweak: &Block, ad: u8, cell: &mut FixedCell) -> bool {
        let Self { j, s } = self;
        let (tag, payload) = V1.split_tag_payload_mut(cell);
        let iv = PrfState::make_iv(s.b, tag);
        PrfState::make_cipher_borrow(&s.k, iv, 0).unchecked_apply_keystream(payload);
        j.dec_final((tweak, ad, payload), tag);
        let is_eq = bool::from(tag.ct_eq(&data.n));
        if is_eq {
            Self::update_inner(s.k, iv, data);
        }
        is_eq
    }

    #[inline]
    fn update_inner(k: Aes128, iv: Block, out: &mut UivData) {
        let mut c = PrfState::make_cipher(k, iv, 1);
        c.unchecked_write_keystream(out.as_mut_bytes());
    }

    #[inline]
    fn new(data: &UivData) -> Self {
        Self {
            j: EtState::new(&data.j),
            s: PrfState::new(&data.s),
        }
    }
}

mod private {
    use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

    use super::{Block, CipherKey128, PolyvalKey};

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
    #[repr(C)]
    pub struct EtData {
        pub(crate) kb: CipherKey128,
        pub(crate) ku: PolyvalKey,
    }

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
    #[repr(C)]
    pub struct PrfData {
        pub(crate) k: CipherKey128,
        pub(crate) b: PolyvalKey,
    }

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
    #[repr(C)]
    pub struct UivData {
        pub(crate) j: EtData,
        pub(crate) s: PrfData,
        pub(crate) n: Block,
    }
}

pub(crate) use private::{EtData, PrfData, UivData};

#[inline]
fn xor_bytes<const N: usize>(a: &mut [u8; N], b: &[u8; N]) {
    for i in 0..N {
        a[i] ^= b[i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hex_literal::hex;
    use onioncloud_ll_relay_cell::RelayVersion;
    use onioncloud_ll_relay_cell::v1::DATA_SIZE;
    use test_log::test;
    use tracing::{info, instrument};
    use zerocopy::transmute_ref;

    use crate::test_keys::test_onion_keys_cgo;

    #[test]
    fn test_et() {
        #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
        #[repr(C)]
        struct Tweak {
            tag: Block,
            ad: u8,
            data: Payload,
        }

        static VECTORS: &[(bool, [u8; 32], [u8; 510], [u8; 16], [u8; 16])] = &[
            // Zeroes, encrypt
            (
                // Encrypt
                true,
                // (KB,KU)
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                // T
                hex!(
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                ),
                // M
                hex!("00000000000000000000000000000000"),
                // OUTPUT
                hex!("66e94bd4ef8a2c3b884cfa59ca342b2e"),
            ),
            // Zeroes, decrypt
            (
                // Encrypt
                false,
                // (KB,KU)
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                // T
                hex!(
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                ),
                // M
                hex!("00000000000000000000000000000000"),
                // OUTPUT
                hex!("140f0f1011b5223d79587717ffd9ec3a"),
            ),
            // Ones, encrypt
            (
                // Encrypt
                true,
                // (KB,KU)
                hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                // T
                hex!(
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                ),
                // M
                hex!("ffffffffffffffffffffffffffffffff"),
                // OUTPUT
                hex!("7209baed4b605b158b7eb25de2200e83"),
            ),
            // Ones, decrypt
            (
                // Encrypt
                false,
                // (KB,KU)
                hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                // T
                hex!(
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                ),
                // M
                hex!("ffffffffffffffffffffffffffffffff"),
                // OUTPUT
                hex!("6b218260381a7543b5ab33b11cbde49b"),
            ),
            // Pseudorandom 1, Encrypt
            (
                // Encrypt
                true,
                // (KB,KU)
                hex!("39dd87e0b958cec5d2ba04a17fad9f134770f20f14038bdcd751056a7f16041f"),
                // T
                hex!(
                    "fbf69df9bfc3bec7e4a5dd0c9785dd18727dab2b11baf2898b3b775baed777d209812a71e8d5a1f624a4c2c3ccd91064f494f5deb2b7ab362cda53df3e0291cc439052a05cdbc8fe259f7190792b637eeaf0c5ebdf7d02ec6b89beecf131a916f5c6989267e28defaa5937b35f0a1ce1ef91838c408b2d199170f29e76ae21b8b62a733e4de9d281e6935d20d991e3e1801907f6477f9fd40bd4e72de681336e603bb7ec17d512728864b7cebc9bc6bbc0629082830fa3702cb2eff0fb289b7431d4e1b0b6109599c91c4c78540792331e592fe8c0c190ea18275386ec3d85f68996b6891e484ad4b0601008ead6ed60145f8d01b81d1cf31556744b1676f6c5caea56c5cd424350e0bc3c478efc2e11d868ddf73185627c778ba8b7d684f3d0b9dfe7e1b63985bb43e37a2e5938cae8b1741cb58aea2b383de9bf0531e344a5651f7f145aad1656e695e30ee6483b5e18e43b0aa6e308f2e1c8cfdd85a118476c9ca91c8ca993563b2df014289738c4b6ce772e2ac36a26547b97ba26673e28e634f88a91007e220f1beaa97ae00972954fc705de30642014fa5c4c07792a0f0b4a8ef3c6f0584b1029171a28cd5898e760c91f71c5f9610747ae21f30f1b1bfa7e4df9aedfa8b006f29e89e5b182ac9957067f86767ed5620abcb2c50a41c423e48a676864a2d151c5bf2442f3b90bfd7c047f92cd112367d0579c9f02"
                ),
                // M
                hex!("40f417ba5a4c78a23e6540b52b68e1e6"),
                // OUTPUT
                hex!("84bfff8347889f1a9f2cf930c82677be"),
            ),
            // Pseudorandom 1, Decrypt
            (
                // Encrypt
                false,
                // (KB,KU)
                hex!("39dd87e0b958cec5d2ba04a17fad9f134770f20f14038bdcd751056a7f16041f"),
                // T
                hex!(
                    "fbf69df9bfc3bec7e4a5dd0c9785dd18727dab2b11baf2898b3b775baed777d209812a71e8d5a1f624a4c2c3ccd91064f494f5deb2b7ab362cda53df3e0291cc439052a05cdbc8fe259f7190792b637eeaf0c5ebdf7d02ec6b89beecf131a916f5c6989267e28defaa5937b35f0a1ce1ef91838c408b2d199170f29e76ae21b8b62a733e4de9d281e6935d20d991e3e1801907f6477f9fd40bd4e72de681336e603bb7ec17d512728864b7cebc9bc6bbc0629082830fa3702cb2eff0fb289b7431d4e1b0b6109599c91c4c78540792331e592fe8c0c190ea18275386ec3d85f68996b6891e484ad4b0601008ead6ed60145f8d01b81d1cf31556744b1676f6c5caea56c5cd424350e0bc3c478efc2e11d868ddf73185627c778ba8b7d684f3d0b9dfe7e1b63985bb43e37a2e5938cae8b1741cb58aea2b383de9bf0531e344a5651f7f145aad1656e695e30ee6483b5e18e43b0aa6e308f2e1c8cfdd85a118476c9ca91c8ca993563b2df014289738c4b6ce772e2ac36a26547b97ba26673e28e634f88a91007e220f1beaa97ae00972954fc705de30642014fa5c4c07792a0f0b4a8ef3c6f0584b1029171a28cd5898e760c91f71c5f9610747ae21f30f1b1bfa7e4df9aedfa8b006f29e89e5b182ac9957067f86767ed5620abcb2c50a41c423e48a676864a2d151c5bf2442f3b90bfd7c047f92cd112367d0579c9f02"
                ),
                // M
                hex!("40f417ba5a4c78a23e6540b52b68e1e6"),
                // OUTPUT
                hex!("e2c0bfdef28b5504cf0ec708a6866a17"),
            ),
        ];

        for (ix, (e, i, t, m, o)) in VECTORS.iter().enumerate() {
            let i: &EtData = transmute_ref!(i);
            let t: &Tweak = transmute_ref!(t);
            let t = (&t.tag, t.ad, &t.data);
            let mut m = *m;

            let s = EtState::new(&i);
            if *e {
                s.enc_final(t, &mut m);
            } else {
                s.dec_final(t, &mut m);
            }
            assert_eq!(m, *o, "mismatch at index {ix}");
        }
    }

    #[test]
    fn test_prf() {
        static VECTORS0: &[([u8; 32], [u8; 16], [u8; 493])] = &[
            // All zeros, t=0
            (
                // K,B
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                // t
                hex!("00000000000000000000000000000000"),
                // OUTPUT
                hex!(
                    "66e94bd4ef8a2c3b884cfa59ca342b2e58e2fccefa7e3061367f1d57a4e7455a0388dace60b6a392f328c2b971b2fe78f795aaab494b5923f7fd89ff948bc1e0200211214e7394da2089b6acd093abe0c94da219118e297d7b7ebcbcc9c388f28ade7d85a8ee35616f7124a9d527029195b84d1b96c690ff2f2de30bf2ec89e00253786e126504f0dab90c48a30321de3345e6b0461e7c9e6c6b7afedde83f40deb3fa6794f8fd8f55a88dcbda9d68f2137cc9c83420077e7cf28ab2696b0df05d11452b58ac50aa2eb3a195b61b87e5c65a6dd5d7f7a84065d5a17ff46273086002496db63fa4b91bee387fa3030c95a73f8d0437e0915fbce5d7a62d8dab0a58b2431bc0bede02550f40238969ec780410befccde6944b69dd007debe39a9dbc5e24f519a4bdf478b1d9ec0b67125f28b06efaa55d79412ad628d45089c3c304f94db3a21df6cdaf6d2e2e3b355441eff64ad90527e752a4b2ebb4d0a1070ce2e2982e272fdb7cf4b584b095a0f957fdb828689437e37dc48b2ad379c6f3c6e957ee77afb88c65949ba12eec45c22865e4907ae42aee813898acdf91e2e4c21d828e0a76de2bb6bb6f869e5eef1f618dedd27562812b9a14e8996a5c352df3817e60d6ec20119a52c80a61ec195622627240212decca515feab63e2734587948a836a7de205cfec0c288351c"
                ),
            ),
            // All ones, t=0
            (
                // K,B
                hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                // t
                hex!("ffffffffffffffffffffffffffffffff"),
                // OUTPUT
                hex!(
                    "3ae902931ae8d3ba07a2efdbf0411525c966356463673443646d3ed3e5ba68a61ccd8ae0d8f8d84adca5c0023f02efd10cc7bc7c9fbfd169bf47a792bbba07d6c9338101d0c28e476e99520413a37c3c9045909a8d37c6cba7f9e33254ff0b2ea11ccd6d0a6eed028bb3acccb38fe0a50ea2ca51dc35dc12541f5ce00611336ef966d9a9027a6342c09590d056880e79bfd1a271aff821114649e33a6b4d83be0883b3ad4b315ac6b77017c748a8bb71a981678ff9c6ca086507efb6e8850043767bea06d66ee5e9b2870107474150044488a2d00bd1d5154e0f1aeac5af0b73049004f8717baa13c1ae0088f2dfdf8e08a612aa11a8bb64ab2a4d292967504a6cb451a56275b756c2d7f65aab728617154693a7b31d048802b0ce635754977fb851bb21dddcd9564795e31523fcc35ccfc066b9542508b4daa65b4c9083b12a5cd08f7c45906523d5d7131f279959900473a756e48ababa93fb42663401d84bef93c6cfd6e02fc17797a7004671d21d3bc35cb2e9a344da0a16c300f3c977b6c892e0c2a9517862bec47a51fd49c5a4d46620ea5df9a055e89c2d54abffb00704c1219175433bc1683d93c75ffd7feccc605092b197c5aa5aa995ba0c0e33870b0f513a5eefd9d64fc6e89862709ca9876df86c189181e70e4eed2d876a12480b64afaffe54ba4ac8f23043d8"
                ),
            ),
            // Pseudorandom 1, t=0
            (
                // K,B
                hex!("908bf9a158c67f9cd5cb5cee476a4b30b9ec92756d94b1f9f40073c185c39780"),
                // t
                hex!("d5d73799a0f37a1c7ff3ceb187ebd059"),
                // OUTPUT
                hex!(
                    "0573c27e297dad58e84942c498d3c376c1f8423dea1df70338259814f2b939ffe074b22fae1385e2d453aca882cb6257ec4fc86915f05be11ae36df4d8678ff29f68c45797c2a4158c4c30c703faeda452858ae37b7735f47b2924cd6f6040e7f6b19958f6d5a12aae72b589d6f85e5a3267881b2916da948fe1626d68ee60a13c90599b40f8a14fd8d1354bc5beb23f38043d7e547b879f618302426dd7785bc2caf44b31a2e1ec5d4dcb4047415d0bbc6900dfdfa01e61c4aa3624f6d7f03cc1641610bd0d6f155cae7465a3d1e0ae8db7d5a00afd27824fd35b65a91728981566c7a046f1773210b76a449b76b5684eb3532a06225d89b70aae1d20c27d03c528b00051a3eb74f3b217b3d474076b8c4bab837476c6191bc7ae8266328d5a65f6a2c55c30999984e2747b7dc45af9e43533b750d9196cd2d64947b6dcf839821002441a428bbbeee45de052502aa76385b47aedbdbeed500c359fdd1ba042a5c9956a1b2e3e456472665f7a674d898a9c5ee58e6288304a323986f0d09b731ae401ac5f8ebeaf808cecce9945439ec76cccb5aafb875faf1274bc29beb29413e01ef72cb37eebc06428c24221f8af3c5ea742fc41506d501d8e45bed5d982ab16669da486c985a3e140eb55c754aaf3d7923d76519f8bac02e0e0c0961411d8c010d1c58498caeae8c69c62"
                ),
            ),
        ];

        static VECTORS1: &[([u8; 32], [u8; 16], [u8; 80])] = &[
            // All zeros, t=1
            (
                // K,B
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                // t
                hex!("00000000000000000000000000000000"),
                // OUTPUT
                hex!(
                    "7941dd0a63d994703e63d94a446804213ab4fb1d2b7ba376590a2c241d1f508dc6a7f418a14503deb89b17aadb2806f73fc06e5d14e675f5ec880023d4f7329612dce4a0e5bc792b5b5a55f9c2f30e07"
                ),
            ),
            // All ones, t=1
            (
                // K,B
                hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                // t
                hex!("ffffffffffffffffffffffffffffffff"),
                // OUTPUT
                hex!(
                    "be938fc23009440bfb5d7bba1d28428ec0897793bb878b8e1eb3ec1257b88024d551d770b56c9312de3dd4ac64e194c91185a89f2ba01f90b03b3acb93f634df4b263f03af0acda2f9721d0f4c0783c7"
                ),
            ),
            // Pseudorandom 1, t=1
            (
                // K,B
                hex!("908bf9a158c67f9cd5cb5cee476a4b30b9ec92756d94b1f9f40073c185c39780"),
                // t
                hex!("d5d73799a0f37a1c7ff3ceb187ebd059"),
                // OUTPUT
                hex!(
                    "75c5c6787bd0edf325cf772b8c09478df5094f093eddda9d4b7c2ab4ebcdd84c87192038ade81b8560ef7f5a3eb89a4957cf9bd138c575b6951f9940d44d443f47616dfdaf73be7a4664aa46bc279c20"
                ),
            ),
        ];

        for (ix, (i, t, o)) in VECTORS0.iter().enumerate() {
            let i: &PrfData = transmute_ref!(i);

            let mut r = [0; 493];
            PrfState::new(&i)
                .cipher_borrow(&t, 0)
                .unchecked_write_keystream(&mut r);
            assert_eq!(r, *o, "mismatch at index {ix}");
        }

        for (ix, (i, t, o)) in VECTORS1.iter().enumerate() {
            let i: &PrfData = transmute_ref!(i);

            let mut r = [0; 80];
            PrfState::new(&i)
                .cipher_borrow(&t, 1)
                .unchecked_write_keystream(&mut r);
            assert_eq!(r, *o, "mismatch at index {ix}");
        }
    }

    #[test]
    fn test_onion_cgo() {
        #[instrument]
        fn test() {
            info!("creating onion layer");
            // SAFETY: We're in unit test.
            let mut layer = CgoOnionFirstLayerForward::new(&unsafe { test_onion_keys_cgo(0) });

            // SAFETY: We're in unit test.
            let mut end_layer = CgoOnionLastLayerBackward::new(&unsafe { test_onion_keys_cgo(0) });

            for _ in 0..10 {
                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V1.data_padding_mut(&mut cell).fill(0xa5);
                    V1.set_len(&mut cell, DATA_SIZE as _);
                    V1.set_command(&mut cell, 0x5d);
                    V1.set_stream_id(&mut cell, 0x5d);
                    info!(cell = &cell.data()[..], "created cell");

                    info!("sending cell forward");
                    let orig = cell.clone();
                    layer.encrypt_forward(&mut cell).unwrap();

                    info!("receiving cell forward");
                    end_layer.decrypt_forward(&mut cell).unwrap();
                    assert_eq!(cell, orig);
                    assert_eq!(
                        layer.get_forward_digest().unwrap(),
                        end_layer.get_forward_digest().unwrap()
                    );
                }

                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V1.data_padding_mut(&mut cell).fill(0x5a);
                    V1.set_len(&mut cell, DATA_SIZE as _);
                    V1.set_command(&mut cell, 0x5d);
                    V1.set_stream_id(&mut cell, 0x5d);

                    info!("sending cell backward");
                    let orig = cell.clone();
                    end_layer.encrypt_backward(&mut cell).unwrap();

                    info!("receiving cell backward");
                    layer.decrypt_backward(&mut cell).unwrap();
                    assert_eq!(cell, orig);
                    assert_eq!(
                        layer.get_forward_digest().unwrap(),
                        end_layer.get_forward_digest().unwrap()
                    );
                }

                assert_ne!(
                    layer.get_forward_digest().unwrap(),
                    layer.get_backward_digest().unwrap()
                );
                assert_ne!(
                    end_layer.get_forward_digest().unwrap(),
                    end_layer.get_backward_digest().unwrap()
                );
            }
        }

        test();
    }

    #[test]
    fn test_onion_cgo_many() {
        #[instrument]
        fn test() {
            info!("creating onion layer");
            // SAFETY: We're in unit test.
            let mut layer = CgoOnionFirstLayerForward::new(&unsafe { test_onion_keys_cgo(0) });

            // SAFETY: We're in unit test.
            let mut layer1 =
                CgoOnionFirstLayerForward::new(&unsafe { test_onion_keys_cgo(1) }).strip_first();

            // SAFETY: We're in unit test.
            let mut end_layer1 =
                CgoOnionLastLayerBackward::new(&unsafe { test_onion_keys_cgo(1) }).strip_last();

            // SAFETY: We're in unit test.
            let mut end_layer = CgoOnionLastLayerBackward::new(&unsafe { test_onion_keys_cgo(0) });

            for _ in 0..10 {
                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V1.data_padding_mut(&mut cell).fill(0xa5);
                    V1.set_len(&mut cell, DATA_SIZE as _);
                    V1.set_command(&mut cell, 0x5d);
                    V1.set_stream_id(&mut cell, 0x5d);
                    info!(cell = &cell.data()[..], "created cell");

                    info!("sending cell forward");
                    let orig = cell.clone();
                    layer.encrypt_forward(&mut cell).unwrap();
                    layer1.encrypt_forward(&mut cell).unwrap();

                    info!("receiving cell forward");
                    end_layer1.decrypt_forward(&mut cell).unwrap();
                    end_layer.decrypt_forward(&mut cell).unwrap();
                    assert_eq!(cell, orig);
                    assert_eq!(
                        layer.get_forward_digest().unwrap(),
                        end_layer.get_forward_digest().unwrap()
                    );
                }

                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V1.data_padding_mut(&mut cell).fill(0x5a);
                    V1.set_len(&mut cell, DATA_SIZE as _);
                    V1.set_command(&mut cell, 0x5d);
                    V1.set_stream_id(&mut cell, 0x5d);

                    info!("sending cell backward");
                    let orig = cell.clone();
                    end_layer.encrypt_backward(&mut cell).unwrap();
                    end_layer1.encrypt_backward(&mut cell).unwrap();

                    info!("receiving cell backward");
                    layer1.decrypt_backward(&mut cell).unwrap();
                    layer.decrypt_backward(&mut cell).unwrap();
                    assert_eq!(cell, orig);
                    assert_eq!(
                        layer.get_backward_digest().unwrap(),
                        end_layer.get_backward_digest().unwrap()
                    );
                }

                assert_ne!(
                    layer.get_forward_digest().unwrap(),
                    layer.get_backward_digest().unwrap()
                );
                assert_ne!(
                    end_layer.get_forward_digest().unwrap(),
                    end_layer.get_backward_digest().unwrap()
                );
            }
        }

        test();
    }
}
