//! Defines onion layer.
//!
//! # Cell Directions
//!
//! Cells can flow in two direction: forward (client → relay) and backward (relay → client).
//! Each end is capped with digest.
//! Client uses [`OnionFirstLayerForward`] for the first layer and one or more [`OnionLayerForward`] layers.
//! End relay uses one or more [`OnionLayerBackward`] layers and ends with zero or one [`OnionLastLayerBackward`].
//!
//! See also:
//! - [spec](https://spec.torproject.org/tor-spec/routing-relay-cells.html).
#![allow(clippy::default_trait_access)]

#[cfg(feature = "cgo")]
pub mod cgo;

use onioncloud_ll_cell::fixed::FixedCell;
use onioncloud_ll_relay_cell::v0::V0;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::error::CryptoError;
use crate::{
    Cipher128, CipherKey128, ConstantTimeEq, Digest, KeyIvInit, Sha1, Sha1Output, StreamCipher,
};

/// Onion layer that faces in forward direction.
pub trait OnionLayerForward {
    /// Encrypt cell content in forward direction.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError>;

    /// Decrypt cell content in backward direction.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError>;

    /// Encrypt `RELAY_EARLY` cell content in forward direction.
    ///
    /// This is used on CGO layer. By default it forwards to [`encrypt_forward`].
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    #[inline]
    fn encrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.encrypt_forward(cell)
    }

    /// Decrypt `RELAY_EARLY` cell content in backward direction.
    ///
    /// This is used on CGO layer. By default it forwards to [`decrypt_backward`].
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    #[inline]
    fn decrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.decrypt_backward(cell)
    }
}

/// Extends [`OnionLayerForward`] with digest and validation.
///
/// # Digest Validation
///
/// Implementers is expected that [`OnionFirstLayerForward::decrypt_backward`] does digest validation.
pub trait OnionFirstLayerForward: OnionLayerForward {
    /// Digest value.
    ///
    /// Should be array.
    type Digest: 'static + Clone + Copy + AsRef<[u8]>;

    /// Stripped version of self.
    ///
    /// Used when circuit is extended, thus this layer is no longer the first layer.
    /// Stripped layer **must not** do digest validation.
    type Stripped: OnionLayerForward;

    /// Get current accumulated forward digest.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError>;

    /// Get current accumulated backward digest.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError>;

    /// Extends circuit, thus stripping this layer of it's first layer status.
    fn strip_first(self) -> Self::Stripped;
}

/// Onion layer that faces in backward direction.
pub trait OnionLayerBackward {
    /// Encrypt cell content in backward direction.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError>;

    /// Decrypt cell content in forward direction.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError>;

    /// Encrypt `RELAY_EARLY` cell content in backward direction.
    ///
    /// This is used on CGO layer. By default it forwards to [`encrypt_backward`].
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn encrypt_backward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.encrypt_backward(cell)
    }

    /// Decrypt `RELAY_EARLY` cell content in forward direction.
    ///
    /// This is used on CGO layer. By default it forwards to [`decrypt_forward`].
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn decrypt_forward_relay_early(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.decrypt_forward(cell)
    }
}

/// Extends [`OnionLayerBackward`] with digest and validation.
///
/// # Digest Validation
///
/// Implementers is expected that [`OnionLayerBackward::decrypt_forward`] does digest validation.
pub trait OnionLastLayerBackward: OnionLayerBackward {
    /// Digest value.
    ///
    /// Should be array.
    type Digest: 'static + Clone + Copy + AsRef<[u8]>;

    /// Stripped version of self.
    ///
    /// Used when circuit is extended, thus this layer is no longer the first layer.
    /// Stripped layer **must not** do digest validation.
    type Stripped: OnionLayerBackward;

    /// Get current accumulated forward digest.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError>;

    /// Get current accumulated backward digest.
    ///
    /// # Errors
    ///
    /// Returns error if cryptographic operations encounter error.
    /// In typical operation, it should not happen.
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError>;

    /// Extends circuit, thus stripping this layer of it's last layer status.
    ///
    /// Returned value **must not** do digest validation.
    fn strip_last(self) -> Self::Stripped;
}

/// Onion digest algorithm for Tor (pre-CGO).
///
/// Must be used **before** encryption and **after** decryption.
struct V1OnionDigest {
    forward: Sha1,
    backward: Sha1,
}

impl V1OnionDigest {
    /// Creates new [`V1OnionDigest`].
    ///
    /// # Parameters
    ///
    /// All paraneters should be obtained through circuit creation/extension.
    ///
    /// - `df` : Seed for forward digest.
    /// - `db` : Seed for backward digest.
    #[inline]
    #[must_use]
    fn new(df: &Sha1Output, db: &Sha1Output) -> Self {
        Self {
            forward: Sha1::new_with_prefix(df),
            backward: Sha1::new_with_prefix(db),
        }
    }

    #[inline]
    #[expect(clippy::unnecessary_wraps)]
    fn get_forward_digest(&self) -> Result<Sha1Output, CryptoError> {
        Ok(self.forward.clone().finalize().into())
    }

    #[inline]
    #[expect(clippy::unnecessary_wraps)]
    fn get_backward_digest(&self) -> Result<Sha1Output, CryptoError> {
        Ok(self.backward.clone().finalize().into())
    }

    #[inline]
    fn digest_forward(&mut self, cell: &FixedCell) -> Result<Sha1Output, CryptoError> {
        self.forward.update(cell);
        self.get_forward_digest()
    }

    #[inline]
    fn digest_backward(&mut self, cell: &FixedCell) -> Result<Sha1Output, CryptoError> {
        self.backward.update(cell);
        self.get_backward_digest()
    }
}

struct V1OnionLayerInner {
    forward: Cipher128,
    backward: Cipher128,
}

impl V1OnionLayerInner {
    #[inline]
    #[must_use]
    fn new(kf: &CipherKey128, kb: &CipherKey128) -> Self {
        Self {
            forward: Cipher128::new(kf.into(), &Default::default()),
            backward: Cipher128::new(kb.into(), &Default::default()),
        }
    }
}

impl OnionLayerForward for V1OnionLayerInner {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward
            .try_apply_keystream(cell.as_mut())
            .map_err(CryptoError::from)
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward
            .try_apply_keystream(cell.as_mut())
            .map_err(CryptoError::from)
    }
}

impl OnionLayerBackward for V1OnionLayerInner {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.backward
            .try_apply_keystream(cell.as_mut())
            .map_err(CryptoError::from)
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.forward
            .try_apply_keystream(cell.as_mut())
            .map_err(CryptoError::from)
    }
}

/// Onion layer algorithm for Tor (pre-CGO).
pub struct V1OnionLayerForward(V1OnionLayerInner);

impl V1OnionLayerForward {
    /// Creates new [`V1OnionLayerForward`].
    ///
    /// # Parameters
    ///
    /// All paraneters should be obtained through circuit creation/extension.
    ///
    /// - `kf` : Seed for forward key.
    /// - `kb` : Seed for backward key.
    #[inline]
    #[must_use]
    pub fn new(kf: &CipherKey128, kb: &CipherKey128) -> Self {
        Self(V1OnionLayerInner::new(kf, kb))
    }
}

impl OnionLayerForward for V1OnionLayerForward {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.encrypt_forward(cell)
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.decrypt_backward(cell)
    }
}

/// Onion layer algorithm for Tor (pre-CGO).
pub struct V1OnionLayerBackward(V1OnionLayerInner);

impl V1OnionLayerBackward {
    /// Creates new [`V1OnionLayerBackward`].
    ///
    /// # Parameters
    ///
    /// All paraneters should be obtained through circuit creation/extension.
    ///
    /// - `kf` : Seed for forward key.
    /// - `kb` : Seed for backward key.
    #[inline]
    #[must_use]
    pub fn new(kf: &CipherKey128, kb: &CipherKey128) -> Self {
        Self(V1OnionLayerInner::new(kf, kb))
    }
}

impl OnionLayerBackward for V1OnionLayerBackward {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.encrypt_backward(cell)
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.decrypt_forward(cell)
    }
}

/// Derived keys for onion layer.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct OnionKeys {
    pub df: Sha1Output,
    pub db: Sha1Output,
    pub kf: CipherKey128,
    pub kb: CipherKey128,
}

impl Default for OnionKeys {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

/// Onion layer algorithm for Tor (pre-CGO).
pub struct V1OnionFirstLayerForward(V1OnionLayerInner, V1OnionDigest);

impl V1OnionFirstLayerForward {
    /// Creates new [`V1OnionFirstLayerForward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &OnionKeys) -> Self {
        Self(
            V1OnionLayerInner::new(&keys.kf, &keys.kb),
            V1OnionDigest::new(&keys.df, &keys.db),
        )
    }
}

impl OnionLayerForward for V1OnionFirstLayerForward {
    #[inline]
    fn encrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        V0.set_recognized(cell, [0; 2]);
        V0.set_digest(cell, [0; 4]);
        let d = self.1.digest_forward(cell)?;
        V0.set_digest(cell, d[..4].try_into().unwrap());
        self.0.encrypt_forward(cell)
    }

    #[inline]
    fn decrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.decrypt_backward(cell)?;

        if V0.recognized(cell) != [0; 2] {
            return Err(CryptoError);
        }
        let d = V0.digest(cell);
        V0.set_digest(cell, [0; 4]);
        let ed = self.1.digest_backward(cell)?;
        if bool::from(ed[..4].ct_ne(&d)) {
            return Err(CryptoError);
        }

        Ok(())
    }
}

impl OnionFirstLayerForward for V1OnionFirstLayerForward {
    type Digest = Sha1Output;

    type Stripped = V1OnionLayerForward;

    #[inline]
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError> {
        self.1.get_forward_digest()
    }

    #[inline]
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError> {
        self.1.get_backward_digest()
    }

    #[inline]
    fn strip_first(self) -> Self::Stripped {
        V1OnionLayerForward(self.0)
    }
}

/// Onion layer algorithm for Tor (pre-CGO).
pub struct V1OnionLastLayerBackward(V1OnionLayerInner, V1OnionDigest);

impl V1OnionLastLayerBackward {
    /// Creates new [`V1OnionLastLayerBackward`].
    #[inline]
    #[must_use]
    pub fn new(keys: &OnionKeys) -> Self {
        Self(
            V1OnionLayerInner::new(&keys.kf, &keys.kb),
            V1OnionDigest::new(&keys.df, &keys.db),
        )
    }
}

impl OnionLayerBackward for V1OnionLastLayerBackward {
    #[inline]
    fn encrypt_backward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        V0.set_recognized(cell, [0; 2]);
        V0.set_digest(cell, [0; 4]);
        let d = self.1.digest_backward(cell)?;
        V0.set_digest(cell, d[..4].try_into().unwrap());
        self.0.encrypt_backward(cell)
    }

    #[inline]
    fn decrypt_forward(&mut self, cell: &mut FixedCell) -> Result<(), CryptoError> {
        self.0.decrypt_forward(cell)?;

        if V0.recognized(cell) != [0; 2] {
            return Err(CryptoError);
        }
        let d = V0.digest(cell);
        V0.set_digest(cell, [0; 4]);
        let ed = self.1.digest_forward(cell)?;
        if bool::from(ed[..4].ct_ne(&d)) {
            return Err(CryptoError);
        }

        Ok(())
    }
}

impl OnionLastLayerBackward for V1OnionLastLayerBackward {
    type Digest = Sha1Output;

    type Stripped = V1OnionLayerBackward;

    #[inline]
    fn get_forward_digest(&self) -> Result<Self::Digest, CryptoError> {
        self.1.get_forward_digest()
    }

    #[inline]
    fn get_backward_digest(&self) -> Result<Self::Digest, CryptoError> {
        self.1.get_backward_digest()
    }

    #[inline]
    fn strip_last(self) -> Self::Stripped {
        V1OnionLayerBackward(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use onioncloud_ll_relay_cell::RelayVersion;
    use onioncloud_ll_relay_cell::v0::DATA_SIZE;
    use test_log::test;
    use tracing::{info, instrument};

    use crate::test_keys::test_onion_keys;

    #[test]
    fn test_onion_v1() {
        #[instrument]
        fn test() {
            info!("creating onion layer");
            // SAFETY: We're in unit test.
            let mut layer = V1OnionFirstLayerForward::new(&unsafe { test_onion_keys(0) });
            assert_ne!(
                layer.get_forward_digest().unwrap(),
                layer.get_backward_digest().unwrap()
            );

            // SAFETY: We're in unit test.
            let mut end_layer = V1OnionLastLayerBackward::new(&unsafe { test_onion_keys(0) });
            assert_ne!(
                end_layer.get_forward_digest().unwrap(),
                end_layer.get_backward_digest().unwrap()
            );

            for _ in 0..10 {
                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V0.data_padding_mut(&mut cell).fill(0xa5);
                    V0.set_len(&mut cell, DATA_SIZE as _);
                    V0.set_command(&mut cell, 0x5d);
                    V0.set_stream_id(&mut cell, 0x5d);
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
                    V0.data_padding_mut(&mut cell).fill(0x5a);
                    V0.set_len(&mut cell, DATA_SIZE as _);
                    V0.set_command(&mut cell, 0x5d);
                    V0.set_stream_id(&mut cell, 0x5d);

                    info!("sending cell backward");
                    let orig = cell.clone();
                    end_layer.encrypt_backward(&mut cell).unwrap();

                    info!("receiving cell backward");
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

    #[test]
    fn test_onion_v1_many() {
        #[instrument]
        fn test() {
            info!("creating onion layer");
            // SAFETY: We're in unit test.
            let mut layer = V1OnionFirstLayerForward::new(&unsafe { test_onion_keys(0) });
            assert_ne!(
                layer.get_forward_digest().unwrap(),
                layer.get_backward_digest().unwrap()
            );

            // SAFETY: We're in unit test.
            let mut layer1 =
                V1OnionFirstLayerForward::new(&unsafe { test_onion_keys(1) }).strip_first();

            // SAFETY: We're in unit test.
            let mut end_layer1 =
                V1OnionLastLayerBackward::new(&unsafe { test_onion_keys(1) }).strip_last();

            // SAFETY: We're in unit test.
            let mut end_layer = V1OnionLastLayerBackward::new(&unsafe { test_onion_keys(0) });
            assert_ne!(
                end_layer.get_forward_digest().unwrap(),
                end_layer.get_backward_digest().unwrap()
            );

            for _ in 0..10 {
                for _ in 0..10 {
                    info!("creating cell");
                    let mut cell = FixedCell::default();
                    V0.data_padding_mut(&mut cell).fill(0xa5);
                    V0.set_len(&mut cell, DATA_SIZE as _);
                    V0.set_command(&mut cell, 0x5d);
                    V0.set_stream_id(&mut cell, 0x5d);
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
                    V0.data_padding_mut(&mut cell).fill(0x5a);
                    V0.set_len(&mut cell, DATA_SIZE as _);
                    V0.set_command(&mut cell, 0x5d);
                    V0.set_stream_id(&mut cell, 0x5d);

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
