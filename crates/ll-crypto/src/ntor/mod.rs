//! Ntor handshake.
#![allow(clippy::default_trait_access)]
#![allow(clippy::needless_borrows_for_generic_args)]

pub mod ext;

use std::num::NonZeroU32;

use arrayvec::ArrayVec;
use onioncloud_ll_cell::cache::{Cached, CellCache};
use onioncloud_ll_cell::error::CellNotFitError;
use onioncloud_ll_cell::typed::{Create2, Created2};
use onioncloud_ll_relay_cell::DynRelayVersion;
use onioncloud_ll_relay_cell::typed::rendezvous::Rendezvous1Data;
use onioncloud_ll_relay_cell::typed::{Introduce1, Introduce2, Rendezvous1, Rendezvous2};
use rand::CryptoRng;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use shake::Shake256Reader;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::error::HandshakeError;
use crate::kdf::{Kdf, XofWrapper};
use crate::prelude::*;
use crate::{
    Cipher256, CipherKey256, CurvePublicKey, CurveSecretKey, CurveSharedSecret, EdPublicKey, Sha3,
    Sha3Output, Shake256,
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
#[must_use]
pub struct Ntor3ClientInit {
    i: Ntor3ClientInner,
    enc: CipherKey256,
    mac: Sha3Output,
}

/// Ntor V3 handshake client request.
#[must_use]
pub struct Ntor3ClientRequest {
    i: Ntor3ClientInner,
    mac: Sha3Output,
}

impl Ntor3ClientInit {
    /// Initialize client handshake request.
    #[inline]
    pub fn new(relay_id: &EdPublicKey, key_id: &EdPublicKey) -> Self {
        Self::with_rng(&mut UnwrapErr(SysRng), relay_id, key_id)
    }

    /// Initialize client handshake request with provided RNG.
    pub fn with_rng<R: CryptoRng + ?Sized>(
        rng: &mut R,
        relay_id: &EdPublicKey,
        key_id: &EdPublicKey,
    ) -> Self {
        let pk_b = CurvePublicKey::from(*key_id);
        let sk_x = CurveSecretKey::random_from_rng(rng);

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
        head.x = self.i.i.pk_x.to_bytes();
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
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    pub fn handshake_created2(
        self,
        cell: &mut Created2,
    ) -> Result<(&mut [u8], impl use<> + Kdf + Clone), HandshakeError> {
        self.handshake(cell.payload_mut())
    }

    fn handshake(
        self,
        data: &mut [u8],
    ) -> Result<(&mut [u8], impl use<> + Kdf + Clone), HandshakeError> {
        let (head, data) = Ntor3ResHeader::mut_from_prefix(data).map_err(|_| HandshakeError)?;

        let pk_y = CurvePublicKey::from(head.y);
        let xy = self.i.sk_x.diffie_hellman(&pk_y);

        let verify = ntor3_verify(&self.i.i, &xy, pk_y.as_bytes())?;
        let auth = ntor3_auth(&self.i.i, pk_y.as_bytes(), &self.mac, &verify, data);
        if bool::from(auth.ct_ne(&head.auth)) {
            return Err(HandshakeError);
        }

        let (Ntor3DerivedKeys { enc }, kdf) = ntor3_keystream(&self.i.i, &xy, pk_y.as_bytes());
        Cipher256::new(&enc.into(), &Default::default()).unchecked_apply_keystream(data);

        Ok((data, XofWrapper::from_reader(kdf)))
    }
}

#[derive(Clone)]
struct ServerOnionKey {
    sk: CurveSecretKey,
    pk: CurvePublicKey,
}

/// Ntor V3 handshake server init.
///
/// # Reusabilty
///
/// Unlike [`Ntor3ClientInit`], [`Ntor3ServerInit`] is reusable across threads.
/// Synchronizing new onion key is left to user.
/// It's recommended to use `left_right` or `tokio::sync::watch`.
#[derive(Clone)]
#[must_use]
pub struct Ntor3ServerInit {
    relay_id: EdPublicKey,
    keys: ArrayVec<ServerOnionKey, MAX_ONION_KEYS>,
}

/// Ntor V3 handshake server request.
///
/// Only used as intermediate value.
#[must_use]
pub struct Ntor3ServerRequest<'a> {
    head: &'a Ntor3ReqHeader,
    data: &'a mut [u8],
    tail: &'a Sha3Output,
    sk_b: CurveSecretKey,
}

/// Ntor V3 handshake server response.
#[must_use]
pub struct Ntor3ServerResponse {
    i: Ntor3Inner,
    pk_y: CurvePublicKey,
    mac: Sha3Output,
    verify: Sha3Output,
    enc: CipherKey256,
}

const MAX_ONION_KEYS: usize = 2;

impl Ntor3ServerInit {
    /// Creates new [`Ntor3ServerInit`] with no onion keys.
    #[inline]
    pub fn new(relay_id: EdPublicKey) -> Self {
        Self {
            relay_id,
            keys: ArrayVec::new(),
        }
    }

    /// Creates new [`Ntor3ServerInit`] with supplied keys.
    ///
    /// Only the last 2 keys are retained, the rest is discarded.
    #[inline]
    pub fn with_onion_keys(
        relay_id: EdPublicKey,
        keys: impl IntoIterator<Item = CurveSecretKey>,
    ) -> Self {
        let mut k = ArrayVec::<CurveSecretKey, MAX_ONION_KEYS>::new();
        let mut i = 0;
        for s in keys {
            let Err(s) = k.try_push(s) else { continue };
            k[i] = s.element();
            i = (i + 1) % MAX_ONION_KEYS;
        }

        k.rotate_left(i);
        Self {
            relay_id,
            keys: k
                .into_iter()
                .map(|sk| ServerOnionKey {
                    pk: (&sk).into(),
                    sk,
                })
                .collect(),
        }
    }

    /// Clones [`Ntor3ServerInit`] with pushed onion key.
    #[inline]
    pub fn clone_push_onion_key(&self, sk: CurveSecretKey) -> Self {
        let mut ret = Self {
            relay_id: self.relay_id,
            keys: self.keys[1..].iter().cloned().collect(),
        };
        ret.keys.push(ServerOnionKey {
            pk: (&sk).into(),
            sk,
        });
        ret
    }

    /// Pushes new onion key.
    #[inline]
    pub fn push_onion_key(&mut self, sk: CurveSecretKey) {
        let Err(s) = self.keys.try_push(ServerOnionKey {
            pk: (&sk).into(),
            sk,
        }) else {
            return;
        };
        let s = s.element();
        self.keys.rotate_left(1);
        self.keys[MAX_ONION_KEYS - 1] = s;
    }

    /// Iterates over onion keys.
    ///
    /// Keys are sorted from oldest to newest.
    #[inline]
    pub fn onion_keys(
        &self,
    ) -> impl '_ + DoubleEndedIterator<Item = (&'_ CurveSecretKey, &'_ CurvePublicKey)> {
        self.keys.iter().map(|s| (&s.sk, &s.pk))
    }

    /// Gets reference to relay ID.
    #[inline]
    #[must_use]
    pub fn relay_id(&self) -> &EdPublicKey {
        &self.relay_id
    }

    /// Starts handshake with [`Create2`] cell.
    ///
    /// It's designed to be fast so if you used any locks it shouldn't lock for very long.
    ///
    /// Returns [`None`] if handshake type is not [`HANDSHAKE_NTOR3`].
    ///
    /// # Errors
    ///
    /// Returns error if payload format does not fit, relay ID mismatch, or onion key is not found.
    pub fn with_create2<'a>(
        &self,
        cell: &'a mut Create2,
    ) -> Result<Option<Ntor3ServerRequest<'a>>, HandshakeError> {
        if cell.handshake_ty() != HANDSHAKE_NTOR3 {
            return Ok(None);
        }
        self.handshake(cell.payload_mut())
    }

    fn handshake<'a>(
        &self,
        data: &'a mut [u8],
    ) -> Result<Option<Ntor3ServerRequest<'a>>, HandshakeError> {
        let (head, data) = Ntor3ReqHeader::mut_from_prefix(data).map_err(|_| HandshakeError)?;
        let (data, tail) = Sha3Output::mut_from_suffix(data).map_err(|_| HandshakeError)?;
        if head.id != self.relay_id {
            return Err(HandshakeError);
        }
        let b = self
            .keys
            .iter()
            .find(|v| *v.pk.as_bytes() == head.b)
            .ok_or(HandshakeError)?;
        Ok(Some(Ntor3ServerRequest {
            head,
            data,
            tail,
            sk_b: b.sk.clone(),
        }))
    }
}

impl<'a> Ntor3ServerRequest<'a> {
    /// Do the handshake.
    ///
    /// Returns decrypted client message, [`Ntor3ServerResponse`], and KDF.
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    #[inline]
    pub fn handshake(
        self,
    ) -> Result<(&'a mut [u8], Ntor3ServerResponse, impl use<> + Kdf + Clone), HandshakeError> {
        self.handshake_with_rng(&mut UnwrapErr(SysRng))
    }

    /// Do the handshake with provided RNG.
    ///
    /// Returns decrypted client message, [`Ntor3ServerResponse`], and KDF.
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    pub fn handshake_with_rng<R: CryptoRng + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<(&'a mut [u8], Ntor3ServerResponse, impl use<R> + Kdf + Clone), HandshakeError>
    {
        let pk_b = CurvePublicKey::from(self.head.b);
        let pk_x = CurvePublicKey::from(self.head.x);

        let sk_y = CurveSecretKey::random_from_rng(rng);
        let pk_y = CurvePublicKey::from(&sk_y);

        let xy = sk_y.diffie_hellman(&pk_x);
        let xb = self.sk_b.diffie_hellman(&pk_x);
        let i = Ntor3Inner {
            relay_id: self.head.id,
            pk_b,
            pk_x,
            xb,
        };

        let Ntor3Phase1 { enc, mac } = ntor3_phase1(&i);
        let mac = ntor3_client_mac(&i, &mac, self.data);
        if bool::from(mac.ct_ne(self.tail)) {
            return Err(HandshakeError);
        }

        Cipher256::new(&enc.into(), &Default::default()).unchecked_apply_keystream(self.data);

        let verify = ntor3_verify(&i, &xy, pk_y.as_bytes())?;
        let (Ntor3DerivedKeys { enc }, kdf) = ntor3_keystream(&i, &xy, pk_y.as_bytes());

        let res = Ntor3ServerResponse {
            i,
            pk_y,
            mac,
            verify,
            enc,
        };
        Ok((self.data, res, XofWrapper::from_reader(kdf)))
    }
}

impl Ntor3ServerResponse {
    /// Make CREATED2 request.
    ///
    /// This consumes self.
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit in cell.
    pub fn with_created2<C>(
        self,
        cache: C,
        circuit: NonZeroU32,
        server_msg: &[u8],
    ) -> Result<Cached<Created2, C>, CellNotFitError>
    where
        C: CellCache,
    {
        let cell = Created2::with_len(
            circuit,
            cache.get_cached(),
            server_msg.len() + size_of::<Ntor3ResHeader>(),
        )?;
        let mut cell = Cached::new(cache, cell);
        self.handshake(cell.payload_mut(), server_msg);
        Ok(cell)
    }

    fn handshake(self, data: &mut [u8], msg: &[u8]) {
        let (head, data) = Ntor3ResHeader::mut_from_prefix(data).unwrap();
        data.copy_from_slice(msg);

        Cipher256::new((&self.enc).into(), &Default::default()).unchecked_apply_keystream(data);

        head.y = self.pk_y.to_bytes();
        head.auth = ntor3_auth(&self.i, self.pk_y.as_bytes(), &self.mac, &self.verify, data);
    }
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Ntor3ReqHeader {
    id: EdPublicKey,
    b: EdPublicKey,
    x: EdPublicKey,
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
    mac.update(&inner.relay_id);
    mac.update(inner.pk_b.as_bytes());
    mac.update(inner.pk_x.as_bytes());
    mac.update(client_msg);
    mac.finalize().into()
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Ntor3DerivedKeys {
    enc: CipherKey256,
}

/// Derive server encryption onion keys.
#[inline]
fn ntor3_keystream(
    inner: &Ntor3Inner,
    xy: &CurveSharedSecret,
    y: &EdPublicKey,
) -> (Ntor3DerivedKeys, Shake256Reader) {
    let mut hasher = ntor3_hash(b":key_seed");
    hasher.update(xy.as_bytes());
    hasher.update(inner.xb.as_bytes());
    hasher.update(&inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(y);
    hasher.update(PROTOID3);
    hasher.update([0; 8]);
    let seed = Sha3Output::from(hasher.finalize());

    let mut kdf = ntor3_kdf(b":kdf_phase1");
    digest::Update::update(&mut kdf, &seed);

    let mut kdf = kdf.finalize_xof();
    let mut out = Ntor3DerivedKeys::new_zeroed();
    kdf.read(out.as_mut_bytes());
    (out, kdf)
}

/// Derive verification hash.
#[inline]
fn ntor3_verify(
    inner: &Ntor3Inner,
    xy: &CurveSharedSecret,
    y: &EdPublicKey,
) -> Result<Sha3Output, HandshakeError> {
    if !xy.was_contributory() || !inner.xb.was_contributory() {
        return Err(HandshakeError);
    }

    let mut hasher = ntor3_hash(b":verify");
    hasher.update(xy.as_bytes());
    hasher.update(inner.xb.as_bytes());
    hasher.update(&inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(y);
    hasher.update(PROTOID3);
    hasher.update([0; 8]);
    Ok(hasher.finalize().into())
}

/// Derive auth tag.
#[inline]
fn ntor3_auth(
    inner: &Ntor3Inner,
    y: &EdPublicKey,
    mac: &Sha3Output,
    verify: &Sha3Output,
    msg: &[u8],
) -> Sha3Output {
    let mut hasher = ntor3_hash(b":auth");
    hasher.update(verify);
    hasher.update(inner.relay_id);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(y);
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(mac);
    update_encap(&mut hasher, &[msg]);
    hasher.update(PROTOID3);
    hasher.update(b"Server");
    hasher.finalize().into()
}

struct NtorHSInner {
    auth_key: EdPublicKey,
    pk_b: CurvePublicKey,
    pk_x: CurvePublicKey,
    xb: CurveSharedSecret,
}

struct NtorHSClientInner {
    i: NtorHSInner,
    sk_x: CurveSecretKey,
}

#[must_use]
pub struct NtorHSClientInit {
    i: NtorHSClientInner,
    enc: CipherKey256,
    mac: Sha3Output,
}

#[must_use]
pub struct NtorHSClientRequest {
    i: NtorHSClientInner,
}

impl NtorHSClientInit {
    /// Initialize client handshake request.
    #[inline]
    pub fn new(auth_key: &EdPublicKey, onion_key: &EdPublicKey, subcred: &Sha3Output) -> Self {
        Self::with_rng(&mut UnwrapErr(SysRng), auth_key, onion_key, subcred)
    }

    /// Initialize client handshake request with provided RNG.
    pub fn with_rng<R: CryptoRng + ?Sized>(
        rng: &mut R,
        auth_key: &EdPublicKey,
        onion_key: &EdPublicKey,
        subcred: &Sha3Output,
    ) -> Self {
        let pk_b = CurvePublicKey::from(*onion_key);
        let sk_x = CurveSecretKey::random_from_rng(rng);

        let xb = sk_x.diffie_hellman(&pk_b);
        let pk_x = CurvePublicKey::from(&sk_x);

        let i = NtorHSClientInner {
            i: NtorHSInner {
                auth_key: *auth_key,
                pk_b,
                pk_x,
                xb,
            },
            sk_x,
        };
        let Ntor3Phase1 { enc, mac } = ntor_hs_phase1(&i.i, subcred);

        Self { i, enc, mac }
    }

    /// Make INTRODUCE1 request.
    ///
    /// This consumes self and produces [`NtorHSClientRequest`].
    ///
    /// **NOTE:** It does not validate `ext_data`. Ensure it follows the extra data format in [`ext`].
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit in cell.
    pub fn with_intro1<V, C>(
        self,
        version: V,
        cache: C,
        ext_data: &[u8],
        client_msg: &[u8],
    ) -> Result<(NtorHSClientRequest, Cached<Introduce1<V>, C>), CellNotFitError>
    where
        V: DynRelayVersion,
        C: CellCache,
    {
        let len = ext_data
            .len()
            .saturating_add(client_msg.len())
            .saturating_add(32 + 32);
        let cell = Introduce1::new_checked(
            cache.get_cached(),
            version,
            &self.i.i.auth_key,
            Self::pad_len(len)?,
        )?;
        let mut cell = Cached::new(cache, cell);
        let ret = self.handshake(cell.rest_mut(), ext_data, client_msg);
        Ok((ret, cell))
    }

    fn handshake(self, data: &mut [u8], ext: &[u8], client_msg: &[u8]) -> NtorHSClientRequest {
        let (data, tail) = Sha3Output::mut_from_suffix(data).unwrap();
        let (e, data) = data.split_at_mut(ext.len());
        e.copy_from_slice(ext);
        let (header, msg) = NtorHSReqHeader::mut_from_prefix(data).unwrap();

        msg[..client_msg.len()].copy_from_slice(client_msg);
        Cipher256::new((&self.enc).into(), &Default::default()).unchecked_apply_keystream(msg);

        header.x = *self.i.i.pk_x.as_bytes();
        *tail = ntor_hs_client_mac(&self.i.i, self.mac, e, msg);

        NtorHSClientRequest { i: self.i }
    }

    #[inline]
    fn pad_len(len: usize) -> Result<usize, CellNotFitError> {
        for l in NTOR_HS_LENGTH {
            if len <= l {
                return Ok(l);
            }
        }
        Err(CellNotFitError::default())
    }
}

impl NtorHSClientRequest {
    /// Finalize handshake with RENDEZVOUS2 response.
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    #[inline]
    pub fn handshake_rend2<V: DynRelayVersion>(
        self,
        cell: &mut Rendezvous2<V>,
    ) -> Result<impl use<V> + Kdf + Clone, HandshakeError> {
        self.handshake(cell.data())
    }

    fn handshake(self, data: &[u8]) -> Result<impl use<> + Kdf + Clone, HandshakeError> {
        let data = NtorHSResData::ref_from_bytes(data).map_err(|_| HandshakeError)?;

        let pk_y = CurvePublicKey::from(data.y);
        let xy = self.i.sk_x.diffie_hellman(&pk_y);

        let (seed, verify) = ntor_hs_verify(&self.i.i, &xy, pk_y.as_bytes())?;
        let auth = ntor_hs_auth(&self.i.i, pk_y.as_bytes(), &verify);
        if bool::from(auth.ct_ne(&data.auth)) {
            return Err(HandshakeError);
        }

        Ok(XofWrapper::from_reader(ntor_hs_keystream(&seed)))
    }
}

/// Ntor HS handshake server init.
#[derive(Clone)]
#[must_use]
pub struct NtorHSServerInit {
    auth_key: EdPublicKey,

    sk_b: CurveSecretKey,
    pk_b: CurvePublicKey,

    subcred: Sha3Output,
}

/// Ntor HS handshake server request.
///
/// Only used as intermediate value.
#[must_use]
pub struct NtorHSServerRequest<'a, 'b> {
    data: &'a mut [u8],
    tail: &'a Sha3Output,
    init: &'b NtorHSServerInit,
}

/// Ntor HS handshake server response.
#[must_use]
pub struct NtorHSServerResponse {
    pk_y: CurvePublicKey,
    auth: Sha3Output,
}

impl NtorHSServerInit {
    /// Creates new [`NtorHSServerInit`].
    #[inline]
    pub fn new(auth_key: EdPublicKey, onion_key: CurveSecretKey, subcred: Sha3Output) -> Self {
        Self {
            auth_key,
            subcred,
            pk_b: (&onion_key).into(),
            sk_b: onion_key,
        }
    }

    /// Gets reference to auth public key.
    #[inline]
    #[must_use]
    pub fn auth_key(&self) -> &EdPublicKey {
        &self.auth_key
    }

    /// Gets reference to onion secret key.
    #[inline]
    #[must_use]
    pub fn onion_secret_key(&self) -> &CurveSecretKey {
        &self.sk_b
    }

    /// Gets reference to onion public key.
    #[inline]
    #[must_use]
    pub fn onion_key(&self) -> &CurvePublicKey {
        &self.pk_b
    }

    /// Gets reference to subcredential.
    #[inline]
    #[must_use]
    pub fn subcred(&self) -> &Sha3Output {
        &self.subcred
    }

    /// Starts handshake with [`Introduce2`] cell.
    ///
    /// # Errors
    ///
    /// Returns error if payload format does not fit or auth key mismatch.
    pub fn with_intro2<'a, 'b>(
        &'b self,
        cell: &'a mut Introduce2,
    ) -> Result<NtorHSServerRequest<'a, 'b>, HandshakeError> {
        if *cell.auth_key() != self.auth_key {
            return Err(HandshakeError);
        }
        self.handshake(cell.rest_mut())
    }

    fn handshake<'a, 'b>(
        &'b self,
        data: &'a mut [u8],
    ) -> Result<NtorHSServerRequest<'a, 'b>, HandshakeError> {
        let (data, tail) = Sha3Output::mut_from_suffix(data).map_err(|_| HandshakeError)?;
        Ok(NtorHSServerRequest {
            data,
            tail,
            init: self,
        })
    }
}

impl<'a> NtorHSServerRequest<'a, '_> {
    /// Do the handshake.
    ///
    /// Returns unencrypted extension data, decrypted client message, [`NtorHSServerResponse`], and KDF.
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    #[inline]
    pub fn handshake(
        self,
    ) -> Result<
        (
            &'a mut [u8],
            &'a mut [u8],
            NtorHSServerResponse,
            impl use<> + Kdf + Clone,
        ),
        HandshakeError,
    > {
        self.handshake_with_rng(&mut UnwrapErr(SysRng))
    }

    /// Do the handshake with provided RNG.
    ///
    /// Returns decrypted client message, [`NtorHSServerResponse`], and KDF.
    ///
    /// # Errors
    ///
    /// Returns error if handshake failed.
    pub fn handshake_with_rng<R: CryptoRng + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<
        (
            &'a mut [u8],
            &'a mut [u8],
            NtorHSServerResponse,
            impl use<R> + Kdf + Clone,
        ),
        HandshakeError,
    > {
        use ext::split_ext;

        let (ext, data) = split_ext(self.data).ok_or(HandshakeError)?;
        let (head, data) = NtorHSReqHeader::mut_from_prefix(data).map_err(|_| HandshakeError)?;

        let pk_x = CurvePublicKey::from(head.x);

        let sk_y = CurveSecretKey::random_from_rng(rng);
        let pk_y = CurvePublicKey::from(&sk_y);

        let xy = sk_y.diffie_hellman(&pk_x);
        let xb = self.init.sk_b.diffie_hellman(&pk_x);
        let i = NtorHSInner {
            auth_key: self.init.auth_key,
            pk_b: self.init.pk_b,
            pk_x,
            xb,
        };

        let NtorHSPhase1 { enc, mac } = ntor_hs_phase1(&i, &self.init.subcred);
        let mac = ntor_hs_client_mac(&i, mac, ext, data);
        if bool::from(mac.ct_ne(self.tail)) {
            return Err(HandshakeError);
        }

        Cipher256::new(&enc.into(), &Default::default()).unchecked_apply_keystream(data);

        let (seed, verify) = ntor_hs_verify(&i, &xy, pk_y.as_bytes())?;
        let auth = ntor_hs_auth(&i, pk_y.as_bytes(), &verify);
        let kdf = ntor_hs_keystream(&seed);

        let res = NtorHSServerResponse { pk_y, auth };
        Ok((ext, data, res, XofWrapper::from_reader(kdf)))
    }
}

impl NtorHSServerResponse {
    /// Make RENDEZVOUS1 request.
    ///
    /// This consumes self.
    ///
    /// # Errors
    ///
    /// Returns error if data does not fit in cell.
    pub fn with_rend1<V, C>(
        self,
        version: V,
        cache: C,
        cookie: &[u8; 20],
    ) -> Result<Cached<Rendezvous1<V>, C>, CellNotFitError>
    where
        V: DynRelayVersion,
        C: CellCache,
    {
        let cell = Rendezvous1::new_checked(
            cache.get_cached(),
            version,
            Rendezvous1Data {
                cookie,
                handshake_payload: NtorHSResData {
                    y: self.pk_y.to_bytes(),
                    auth: self.auth,
                }
                .as_bytes(),
            },
        )?;
        Ok(Cached::new(cache, cell))
    }
}

static PROTOIDHS: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1";

const NTOR_HS_INTRO_HEADER: usize = 20 + 3 + 32;
const NTOR_HS_LENGTH: [usize; 2] = [246 - NTOR_HS_INTRO_HEADER, 490 - NTOR_HS_INTRO_HEADER];

type NtorHSPhase1 = Ntor3Phase1;

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct NtorHSReqHeader {
    x: EdPublicKey,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct NtorHSResData {
    y: EdPublicKey,
    auth: Sha3Output,
}

/// Derive phase 1 keys.
#[inline]
fn ntor_hs_phase1(inner: &NtorHSInner, subcred: &Sha3Output) -> NtorHSPhase1 {
    use digest::Update;

    let mut kdf = Shake256::default();
    kdf.update(inner.xb.as_bytes());
    kdf.update(&inner.auth_key);
    kdf.update(inner.pk_x.as_bytes());
    kdf.update(inner.pk_b.as_bytes());
    kdf.update(PROTOIDHS);
    kdf.update(PROTOIDHS);
    kdf.update(b":hs_key_extract");
    kdf.update(PROTOIDHS);
    kdf.update(b":hs_key_expand");
    kdf.update(subcred);

    let mut out = NtorHSPhase1::new_zeroed();
    kdf.finalize_xof_into(out.as_mut_bytes());
    out
}

#[inline]
fn ntor_hs_client_mac(inner: &NtorHSInner, mac: Sha3Output, ext: &[u8], data: &[u8]) -> Sha3Output {
    let mut hasher = Sha3::new();
    hasher.update((mac.len() as u64).to_be_bytes());
    hasher.update(mac);
    hasher.update([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 32,
    ]);
    hasher.update(&inner.auth_key);
    hasher.update(ext);
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(data);
    hasher.finalize().into()
}

/// Derive key seed and verification hash.
#[inline]
fn ntor_hs_verify(
    inner: &NtorHSInner,
    xy: &CurveSharedSecret,
    y: &EdPublicKey,
) -> Result<(Sha3Output, Sha3Output), HandshakeError> {
    const LEN: [u8; 8] = ((size_of::<CurveSharedSecret>() * 2
        + size_of::<EdPublicKey>() * 4
        + PROTOIDHS.len()) as u64)
        .to_be_bytes();

    if !xy.was_contributory() || !inner.xb.was_contributory() {
        return Err(HandshakeError);
    }

    let mut hasher = Sha3::new();
    hasher.update(&LEN);
    hasher.update(xy.as_bytes());
    hasher.update(inner.xb.as_bytes());
    hasher.update(&inner.auth_key);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(y);
    hasher.update(PROTOIDHS);
    hasher.update(PROTOIDHS);

    let mut ks = hasher.clone();
    ks.update(b":hs_key_extract");
    hasher.update(b":hs_verify");
    Ok((ks.finalize().into(), hasher.finalize().into()))
}

/// Derive auth tag.
#[inline]
fn ntor_hs_auth(inner: &NtorHSInner, y: &EdPublicKey, verify: &Sha3Output) -> Sha3Output {
    const LEN: [u8; 8] =
        ((size_of::<Sha3Output>() + size_of::<EdPublicKey>() * 4 + PROTOIDHS.len() + 5) as u64)
            .to_be_bytes();

    let mut hasher = Sha3::new();
    hasher.update(&LEN);
    hasher.update(verify);
    hasher.update(&inner.auth_key);
    hasher.update(inner.pk_b.as_bytes());
    hasher.update(y);
    hasher.update(inner.pk_x.as_bytes());
    hasher.update(PROTOIDHS);
    hasher.update(b"Server");
    hasher.update(PROTOIDHS);
    hasher.update(b":hs_mac");
    hasher.finalize().into()
}

/// Derive KDF.
#[inline]
fn ntor_hs_keystream(seed: &Sha3Output) -> Shake256Reader {
    use digest::Update;

    let mut kdf = Shake256::default();
    kdf.update(seed);
    kdf.update(PROTOIDHS);
    kdf.update(b":hs_key_expand");
    kdf.finalize_xof()
}

#[cfg(test)]
mod tests {
    use super::*;

    use onioncloud_ll_cell::cache::StandardCellCache;
    use onioncloud_ll_relay_cell::v0::V0;
    use test_log::test;
    use tracing::{info, instrument};

    #[test]
    fn test_ntor_v3() {
        #[instrument]
        fn test() {
            let cache = StandardCellCache::default();

            info!("creating server init");
            let relay_id = [1; 32];
            let server_init = Ntor3ServerInit::with_onion_keys(
                relay_id,
                [CurveSecretKey::random_from_rng(&mut UnwrapErr(SysRng))],
            );

            info!("creating client init");
            let client_init = Ntor3ClientInit::new(
                &relay_id,
                server_init.onion_keys().next().unwrap().1.as_bytes(),
            );

            info!("sending CREATE2 request");
            let client_msg = b"message from client to server";
            let (client_req, mut cell) = client_init
                .with_create2(cache.clone(), NonZeroU32::new(1).unwrap(), client_msg)
                .unwrap();

            info!("receiving CREATE2 request");
            let (msg, server_res, server_kdf) = server_init
                .with_create2(&mut cell)
                .unwrap()
                .expect("handshake should be ntor3")
                .handshake()
                .unwrap();
            assert_eq!(msg, client_msg);
            drop(cell);

            info!("sending CREATED2 response");
            let server_msg = b"message from server to client";
            let mut cell = server_res
                .with_created2(cache.clone(), NonZeroU32::new(1).unwrap(), server_msg)
                .unwrap();

            info!("receiving CREATED2 response");
            let (msg, client_kdf) = client_req.handshake_created2(&mut cell).unwrap();
            assert_eq!(msg, server_msg);
            drop(cell);

            info!("checking generated KDFs");
            let mut client_buf = [0; 256];
            let mut server_buf = [0; 256];
            client_kdf.derive_bytes(&mut client_buf).unwrap();
            server_kdf.derive_bytes(&mut server_buf).unwrap();
            assert_eq!(client_buf, server_buf);
        }

        test();
    }

    #[test]
    fn test_ntor_hs() {
        #[instrument]
        fn test() {
            let cache = StandardCellCache::default();

            info!("creating server init");
            let auth_key = [1; 32];
            let subcred = [2; 32];
            let server_init = NtorHSServerInit::new(
                auth_key,
                CurveSecretKey::random_from_rng(&mut UnwrapErr(SysRng)),
                subcred,
            );

            info!("creating client init");
            let client_init =
                NtorHSClientInit::new(&auth_key, server_init.onion_key().as_bytes(), &subcred);

            info!("sending INTRODUCE1 request");
            let ext_data: &[u8] = &[1u8, 200, 2, 0, 1];
            let client_msg = b"message from client to server";
            let (client_req, cell) = client_init
                .with_intro1(V0, cache.clone(), ext_data, client_msg)
                .unwrap();

            info!("receiving INTRODUCE2 request");
            let mut cell = Cached::map_into::<Introduce2>(cell);
            let (ext, msg, server_res, server_kdf) = server_init
                .with_intro2(&mut cell)
                .unwrap()
                .handshake()
                .unwrap();
            assert_eq!(ext, ext_data);
            assert_eq!(&msg[..client_msg.len()], client_msg);
            let padding = &msg[client_msg.len()..];
            assert!(
                padding.iter().all(|&v| v == 0),
                "nonzero byte detected in {padding:?}"
            );
            drop(cell);

            info!("sending RENDEZVOUS1 response");
            let cell = server_res.with_rend1(V0, cache.clone(), &[0; _]).unwrap();

            info!("receiving RENDEZVOUS2 response");
            let mut cell = Cached::map_into::<Rendezvous2>(cell);
            let client_kdf = client_req.handshake_rend2(&mut cell).unwrap();
            drop(cell);

            info!("checking generated KDFs");
            let mut client_buf = [0; 256];
            let mut server_buf = [0; 256];
            client_kdf.derive_bytes(&mut client_buf).unwrap();
            server_kdf.derive_bytes(&mut server_buf).unwrap();
            assert_eq!(client_buf, server_buf);
        }

        test();
    }
}
