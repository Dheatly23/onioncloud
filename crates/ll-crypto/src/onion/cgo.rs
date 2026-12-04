//! CGO version of onion layer.
//!
//!
//! See also:
//! - [proposal](https://spec.torproject.org/proposals/359-cgo-redux.html).

use std::mem::replace;
use std::slice::from_ref;

use aes::Aes128;
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use onioncloud_ll_cell::fixed::{FIXED_CELL_SIZE, FixedCell};
use onioncloud_ll_relay_cell::RelayVersion;
use onioncloud_ll_relay_cell::v1::{PAYLOAD_SIZE, V1};
use polyval::Polyval;
use universal_hash::UniversalHash;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{
    OnionFirstLayerForward, OnionLastLayerBackward, OnionLayerBackward, OnionLayerForward,
};
use crate::error::CryptoError;
use crate::{CipherKey128, ConstantTimeEq, Digest, KeyIvInit, StreamCipher};

/// Tag type.
pub type Tag = [u8; 16];

/// Derived keys for CGO.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct CgoKeys {
    forward: UivData,
    backward: UivData,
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
    pub fn new(keys: CgoKeys) -> Self {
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
    pub fn new(keys: CgoKeys) -> Self {
        Self {
            forward: CgoCoreEnd::new(keys.forward),
            backward: CgoCoreEnd::new(keys.backward),
        }
    }
}

impl OnionLayerForward for CgoOnionFirstLayerForward {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(0, cell)
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec(0, cell)
    }

    #[inline]
    fn encrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.dec(1, cell)
    }

    #[inline]
    fn decrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.dec(1, cell)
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
    pub fn new(keys: CgoKeys) -> Self {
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
    pub fn new(keys: CgoKeys) -> Self {
        Self {
            forward: CgoCoreEnd::new(keys.forward),
            backward: CgoCoreEnd::new(keys.backward),
        }
    }
}

impl OnionLayerBackward for CgoOnionLastLayerBackward {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(0, cell)
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc(0, cell)
    }

    #[inline]
    fn encrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward.enc(1, cell)
    }

    #[inline]
    fn decrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward.enc(1, cell)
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
        let tag = replace(&mut self.last_tag, *V1.tag(cell));
        self.uiv.enc(&tag, ad, cell);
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
    fn dec(&mut self, ad: u8, cell: &mut FixedCell) -> Result<(), CryptoError> {
        let tag = replace(&mut self.last_tag, *V1.tag(cell));
        if !UivState::new(&self.uiv).dec_update(&mut self.uiv, &tag, ad, cell) {
            return Err(CryptoError);
        }
        Ok(())
    }

    #[inline]
    fn enc(&mut self, ad: u8, cell: &mut FixedCell) -> Result<(), CryptoError> {
        let tag = replace(&mut self.last_tag, *V1.tag(cell));
        if !UivState::new(&self.uiv).enc_update(&mut self.uiv, &tag, ad, cell) {
            return Err(CryptoError);
        }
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

const KLEN_UIV: usize = 64;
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
    #[inline(always)]
    fn calc_hash(mut ku: Polyval, t: EtTweak<'_>) -> Block {
        ku.update(from_ref(t.0.into()));

        let mut block1 = [0; BLK_LEN];
        block1[0] = t.1;
        *<&mut [u8; 15]>::try_from(&mut block1[1..]).unwrap() = t.2[..15].try_into().unwrap();

        ku.update(from_ref((&block1).into()));
        ku.update_padded(&t.2[15..]);
        ku.finalize().into()
    }

    #[inline(always)]
    fn enc_inner(kb: &Aes128, hash: Block, m: &mut Block) {
        xor_bytes(m, &hash);
        kb.encrypt_block(m.into());
        xor_bytes(m, &hash);
    }

    #[inline(always)]
    fn enc(&self, t: EtTweak<'_>, m: &mut Block) {
        Self::enc_inner(&self.kb, Self::calc_hash(self.ku.clone(), t), m);
    }

    #[inline(always)]
    fn enc_final(self, t: EtTweak<'_>, m: &mut Block) {
        Self::enc_inner(&self.kb, Self::calc_hash(self.ku, t), m);
    }

    #[inline(always)]
    fn dec_inner(kb: &Aes128, hash: Block, m: &mut Block) {
        xor_bytes(m, &hash);
        kb.decrypt_block(m.into());
        xor_bytes(m, &hash);
    }

    #[inline(always)]
    fn dec(&self, t: EtTweak<'_>, m: &mut Block) {
        Self::dec_inner(&self.kb, Self::calc_hash(self.ku.clone(), t), m);
    }

    #[inline(always)]
    fn dec_final(self, t: EtTweak<'_>, m: &mut Block) {
        Self::dec_inner(&self.kb, Self::calc_hash(self.ku, t), m);
    }

    #[inline(always)]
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
    #[inline(always)]
    fn make_iv(mut b: Polyval, t: &PrfTweak) -> [u8; 16] {
        b.update(&[(*t).into()]);
        let mut iv: [u8; 16] = b.finalize().into();
        iv[15] &= 0xC0;
        iv
    }

    #[inline(always)]
    fn make_cipher_borrow(k: &Aes128, iv: Block, n: u8) -> impl '_ + StreamCipher {
        use cipher::{InnerIvInit as _, StreamCipherSeek as _};

        let mut ret: ctr::Ctr128BE<_> = cipher::StreamCipherCoreWrapper::from_core(
            ctr::CtrCore::inner_iv_init(k, (&iv).into()),
        );
        ret.seek(usize::from(n) * 31);
        ret
    }

    #[inline(always)]
    fn make_cipher(k: Aes128, iv: Block, n: u8) -> impl StreamCipher {
        use cipher::{InnerIvInit as _, StreamCipherSeek as _};

        let mut ret: ctr::Ctr128BE<_> = cipher::StreamCipherCoreWrapper::from_core(
            ctr::CtrCore::inner_iv_init(k, (&iv).into()),
        );
        ret.seek(usize::from(n) * 31);
        ret
    }

    #[inline(always)]
    fn cipher_borrow<'a>(&'a self, t: &PrfTweak, n: u8) -> impl 'a + StreamCipher {
        let iv = Self::make_iv(self.b.clone(), t);
        Self::make_cipher_borrow(&self.k, iv, n)
    }

    #[inline(always)]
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
    #[inline(always)]
    fn enc(&self, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let (tag, data) = V1.split_tag_payload_mut(cell);
        self.j.enc((tweak, ad, data), tag);
        self.s.cipher_borrow(tag, 0).unchecked_apply_keystream(data);
    }

    #[inline(always)]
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

    #[inline(always)]
    fn dec(&self, tweak: &Block, ad: u8, cell: &mut FixedCell) {
        let (tag, data) = V1.split_tag_payload_mut(cell);
        self.s.cipher_borrow(tag, 0).unchecked_apply_keystream(data);
        self.j.dec((tweak, ad, data), tag);
    }

    #[inline(always)]
    fn dec_update(self, data: &mut UivData, tweak: &Block, ad: u8, cell: &mut FixedCell) -> bool {
        let Self { j, s } = self;
        let (tag, payload) = V1.split_tag_payload_mut(cell);
        let iv = PrfState::make_iv(s.b, tag);
        PrfState::make_cipher_borrow(&s.k, iv, 0).unchecked_apply_keystream(payload);
        let is_eq = bool::from(tag.ct_eq(&data.n));
        j.dec_final((tweak, ad, payload), tag);
        if is_eq {
            Self::update_inner(s.k, iv, data);
        }
        is_eq
    }

    #[inline(always)]
    fn update_inner(k: Aes128, iv: Block, out: &mut UivData) {
        let mut c = PrfState::make_cipher(k, iv, 1);
        c.unchecked_write_keystream(out.as_mut_bytes());
    }

    #[inline(always)]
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

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
    #[repr(C)]
    pub struct EtData {
        pub(super) kb: CipherKey128,
        pub(super) ku: PolyvalKey,
    }

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
    #[repr(C)]
    pub struct PrfData {
        pub(super) k: CipherKey128,
        pub(super) b: PolyvalKey,
    }

    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
    #[repr(C)]
    pub struct UivData {
        pub(super) j: EtData,
        pub(super) s: PrfData,
        pub(super) n: Block,
    }
}

use private::{EtData, PrfData, UivData};

#[inline]
fn xor_bytes<const N: usize>(a: &mut [u8; N], b: &[u8; N]) {
    for i in 0..N {
        a[i] ^= b[i];
    }
}
