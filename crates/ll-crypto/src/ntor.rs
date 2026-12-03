//! Ntor handshake.
#![allow(clippy::default_trait_access)]

use std::mem::size_of;
use std::num::NonZeroU32;

use onioncloud_ll_cell::cache::{Cached, CellCache};
use onioncloud_ll_cell::error::CellNotFitError;
use onioncloud_ll_cell::typed::{Create2, Created2};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::error::HandshakeError;
use crate::{
    Cipher256, CipherKey256, ConstantTimeEq, CurvePublicKey, CurveSecretKey, CurveSharedSecret,
    Digest, EdPublicKey, ExtendableOutput, KeyIvInit, Sha3, Sha3Output, Shake256, StreamCipher,
};

const NTOR3_EXTRA_LEN: usize = size_of::<Ntor3ReqHeader>() + size_of::<Sha3Output>();

/// Handshake type of ntor v3.
pub const HANDSHAKE_NTOR3: u16 = 3;

struct Ntor3Inner {
    relay_id: EdPublicKey,
    pk_b: CurvePublicKey,
    pk_x: CurvePublicKey,
    xb: CurveSharedSecret,
}

struct Ntor3ClientInner {
    i: Ntor3Inner,
    sk_x: CurveSecretKey,
}

/// Ntor V3 handshake client init.
pub struct Ntor3ClientInit {
    i: Ntor3ClientInner,
    enc: CipherKey256,
    mac: Sha3Output,
}

/// Ntor V3 handshake client request.
pub struct Ntor3ClientRequest {
    i: Ntor3ClientInner,
    mac: Sha3Output,
}

impl Ntor3ClientInit {
    /// Initialize client handshake request.
    #[must_use]
    pub fn new(relay_id: &EdPublicKey, key_id: &EdPublicKey) -> Self {
        let pk_b = CurvePublicKey::from(*key_id);
        let sk_x = CurveSecretKey::random_from_rng(&mut UnwrapErr(SysRng));

        let xb = sk_x.diffie_hellman(&pk_b);
        let pk_x = CurvePublicKey::from(&sk_x);

        let i = Ntor3ClientInner {
            i: Ntor3Inner {
                relay_id: *relay_id,
                pk_b,
                pk_x,
                xb,
            },
            sk_x,
        };
        let Ntor3Phase1 { enc, mac } = ntor3_phase1(&i.i);

        Self { i, enc, mac }
    }

    /// Make CREATE2 request.
    ///
    /// This consumes self and produces [`Ntor3ClientRequest`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit in cell.
    pub fn with_create2<C>(
        self,
        cache: C,
        circuit: NonZeroU32,
        client_msg: &[u8],
    ) -> Result<(Ntor3ClientRequest, Cached<Create2, C>), CellNotFitError>
    where
        C: CellCache,
    {
        let cell = Create2::with_len(
            circuit,
            cache.get_cached(),
            HANDSHAKE_NTOR3,
            client_msg.len() + NTOR3_EXTRA_LEN,
        )?;
        let mut cell = Cached::new(cache, cell);
        let ret = self.handshake(cell.payload_mut(), client_msg);
        Ok((ret, cell))
    }

    fn handshake(self, data: &mut [u8], client_msg: &[u8]) -> Ntor3ClientRequest {
        let (head, data) = Ntor3ReqHeader::mut_from_prefix(data).unwrap();
        head.id = self.i.i.relay_id;
        head.b = self.i.i.pk_b.to_bytes();
        let (data, tail) = Sha3Output::mut_from_suffix(data).unwrap();
        data.copy_from_slice(client_msg);

        Cipher256::new(&self.enc.into(), &Default::default()).unchecked_apply_keystream(data);
        *tail = ntor3_client_mac(&self.i.i, &self.mac, data);
        Ntor3ClientRequest {
            i: self.i,
            mac: *tail,
        }
    }
}

impl Ntor3ClientRequest {
    /// Finalize handshake with CREATED2 response.
    pub fn handshake_created2(self, cell: &mut Created2) -> Result<(&mut [u8],), HandshakeError> {
        self.handshake(cell.payload_mut())
    }

    fn handshake(self, data: &mut [u8]) -> Result<(&mut [u8],), HandshakeError> {
        let (head, data) = Ntor3ResHeader::mut_from_prefix(data).map_err(|_| HandshakeError)?;

        let pk_y = CurvePublicKey::from(head.y);
        let xy = self.i.sk_x.diffie_hellman(&pk_y);

        let auth = ntor3_auth(&self.i.i, &xy, pk_y.as_bytes(), &self.mac, data)?;
        if bool::from(auth.ct_ne(&head.auth)) {
            return Err(HandshakeError);
        }

        let Ntor3DerivedKeys { enc } = ntor3_keystream(&self.i.i, &xy, pk_y.as_bytes());
        Cipher256::new(&enc.into(), &Default::default()).unchecked_apply_keystream(data);

        Ok((data,))
    }
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Ntor3ReqHeader {
    id: EdPublicKey,
    b: EdPublicKey,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Ntor3ResHeader {
    y: EdPublicKey,
    auth: Sha3Output,
}

static PROTOID3: &[u8] = b"ntor3-curve25519-sha3_256-1";

/// Prepend digest with total byte length.
#[inline]
fn update_encap(out: &mut impl digest::Update, data: &[&[u8]]) {
    let len = data.iter().map(|v| v.len() as u64).sum::<u64>();
    out.update(&len.to_be_bytes());
    for v in data {
        out.update(v);
    }
}

#[inline]
fn ntor3_hash(key_suffix: &[u8]) -> Sha3 {
    let mut hasher = Sha3::new();
    update_encap(&mut hasher, &[PROTOID3, key_suffix]);
    hasher
}

#[inline]
fn ntor3_kdf(key_suffix: &[u8]) -> Shake256 {
    let mut hasher = Shake256::default();
    update_encap(&mut hasher, &[PROTOID3, key_suffix]);
    hasher
}

#[inline]
fn ntor3_mac(key_suffix: &[u8], key: &[u8]) -> Sha3 {
    let mut hasher = Sha3::new();
    update_encap(&mut hasher, &[PROTOID3, key_suffix]);
    update_encap(&mut hasher, &[key]);
    hasher
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Ntor3Phase1 {
    enc: CipherKey256,
    mac: Sha3Output,
}

/// Derives phase 1 MAC and encryption key.
#[inline]
fn ntor3_phase1(inner: &Ntor3Inner) -> Ntor3Phase1 {
    use digest::Update;

    let mut kdf = ntor3_kdf(b":kdf_phase1");
    kdf.update(inner.xb.as_bytes());
    kdf.update(&inner.relay_id);
    kdf.update(inner.pk_x.as_bytes());
    kdf.update(inner.pk_b.as_bytes());
    kdf.update(PROTOID3);
    kdf.update(&[0; 8]);

    let mut out = Ntor3Phase1::new_zeroed();
    kdf.finalize_xof_into(out.as_mut_bytes());
    out
}

/// Derive client message MAC.
#[inline]
fn ntor3_client_mac(inner: &Ntor3Inner, mac: &Sha3Output, client_msg: &[u8]) -> Sha3Output {
    let mut mac = ntor3_mac(b":msg_mac", mac);
    mac.update(inner.relay_id);
    mac.update(inner.pk_b.as_bytes());
    mac.update(inner.pk_x.as_bytes());
    mac.update(client_msg);
    mac.finalize().into()
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Ntor3DerivedKeys {
    enc: CipherKey256,
    // TODO: KDF data
}

/// Derive server encryption onion keys.
#[inline]
fn ntor3_keystream(
    inner: &Ntor3Inner,
    xy: &CurveSharedSecret,
    y: &EdPublicKey,
) -> Ntor3DerivedKeys {
    let mut hasher = ntor3_hash(b":key_seed");
    hasher.update(xy.as_bytes());
    hasher.update(inner.xb.as_bytes());
    hasher.update(inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(y);
    hasher.update(PROTOID3);
    hasher.update([0; 8]);
    let seed = Sha3Output::from(hasher.finalize());

    {
        use digest::Update;

        let mut kdf = ntor3_kdf(b":kdf_phase1");
        kdf.update(&seed);

        let mut out = Ntor3DerivedKeys::new_zeroed();
        kdf.finalize_xof_into(out.as_mut_bytes());
        out
    }
}

/// Derive auth tag.
#[inline]
fn ntor3_auth(
    inner: &Ntor3Inner,
    xy: &CurveSharedSecret,
    y: &EdPublicKey,
    mac: &Sha3Output,
    msg: &[u8],
) -> Result<Sha3Output, HandshakeError> {
    if !xy.was_contributory() || !inner.xb.was_contributory() {
        return Err(HandshakeError);
    }

    let mut hasher = ntor3_hash(b":verify");
    hasher.update(xy.as_bytes());
    hasher.update(inner.xb.as_bytes());
    hasher.update(inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(y);
    hasher.update(PROTOID3);
    hasher.update([0; 8]);
    let verify = Sha3Output::from(hasher.finalize());

    hasher = ntor3_hash(b":auth");
    hasher.update(verify);
    hasher.update(inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(y);
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(mac);
    update_encap(&mut hasher, &[msg]);
    hasher.update(PROTOID3);
    hasher.update(b"Server");
    Ok(hasher.finalize().into())
}
