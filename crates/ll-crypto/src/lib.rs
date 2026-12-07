//! Lowlevel crypto operations.

pub mod certs;
pub mod error;
pub mod kdf;
pub mod ntor;
pub mod onion;
#[cfg(any(test, feature = "test-keys"))]
pub mod test_keys;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;

#[doc(no_inline)]
pub use cipher::{KeyIvInit, StreamCipher};
#[doc(no_inline)]
pub use digest::{Digest, ExtendableOutput};
#[doc(no_inline)]
pub use ed25519_dalek::{SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
#[doc(no_inline)]
pub use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
#[doc(no_inline)]
pub use sha1::Sha1;
#[doc(no_inline)]
pub use sha2::Sha256;
#[doc(no_inline)]
pub use sha3::Sha3_256 as Sha3;
#[doc(no_inline)]
pub use shake::Shake256;
#[doc(no_inline)]
pub use signature::{Signer, Verifier};
#[doc(no_inline)]
pub use subtle::ConstantTimeEq;
#[doc(no_inline)]
pub use x25519_dalek::{
    PublicKey as CurvePublicKey, SharedSecret as CurveSharedSecret, StaticSecret as CurveSecretKey,
};

/// Ed25519/Curve25519 public key.
pub type EdPublicKey = [u8; 32];

/// Ed25519 signature.
type EdSignature = [u8; 64];

/// SHA1 output bytes.
pub type Sha1Output = [u8; 20];

/// SHA2/SHA256 output bytes.
pub type Sha256Output = [u8; 32];

/// SHA3 output bytes.
pub type Sha3Output = [u8; 32];

/// Symmetric cipher used in Tor (128-bit).
pub type Cipher128 = ctr::Ctr128BE<aes::Aes128>;

/// Symmetric cipher used in Tor (256-bit).
pub type Cipher256 = ctr::Ctr128BE<aes::Aes256>;

/// 128-bit symmetric cipher key.
pub type CipherKey128 = [u8; 16];

/// 256-bit symmetric cipher key.
pub type CipherKey256 = [u8; 32];

/// HKDF extract.
pub type HkdfExtract = hkdf::HkdfExtract<Sha256>;

/// Hkdf.
pub type Hkdf = hkdf::Hkdf<Sha256>;

/// Try to convert montgomery point to edwards point.
///
/// Returns [`None`] if point is invalid.
///
/// See also: [spec](https://spec.torproject.org/dir-spec/converting-to-ed25519.html).
#[must_use]
pub fn montgomery_to_edwards(point: MontgomeryPoint, sign: bool) -> Option<EdwardsPoint> {
    point.to_edwards(u8::from(sign))
}

/// Convert edwards point to montgomery point.
///
/// See also: [spec](https://spec.torproject.org/dir-spec/converting-to-ed25519.html).
#[must_use]
pub fn edwards_to_montgomery(point: EdwardsPoint) -> (MontgomeryPoint, bool) {
    // Not very efficient for checking sign of point but ehhhhh
    (point.to_montgomery(), point.compress().0[31] & 1 << 7 != 0)
}
