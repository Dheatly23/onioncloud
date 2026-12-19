//! Test keys used for consistency.
//!
//! **⚠️⚠️⚠️ DO NOT USE IN PRODUCTION! ⚠️⚠️⚠️**
//!
//! All functions are marked unsafe to reduce misuse.
//! While it's memory-safe, using unsafe made it very obvious in production code.
#![expect(clippy::missing_safety_doc)]

use hex_literal::hex;
use rsa::BoxedUint;
use zerocopy::transmute;

use crate::onion::OnionKeys;
#[cfg(feature = "cgo")]
use crate::onion::cgo::CgoKeys;
use crate::{EdSigningKey, EdVerifyingKey, RsaPrivateKey, RsaPublicKey};

/// Gets test Ed25519 keypair.
#[must_use]
pub unsafe fn test_ed25519_keypair() -> (EdSigningKey, EdVerifyingKey) {
    static PRIVATE_KEY: [u8; 32] =
        hex!("e110fea69bfc569b73a686759ca31b1a37cfbba7cebb19e37141420f4026342f");

    let sk = EdSigningKey::from_bytes(&PRIVATE_KEY);
    let pk = sk.verifying_key();
    (sk, pk)
}

/// Gets test RSA keypair.
#[must_use]
#[expect(clippy::many_single_char_names, clippy::missing_panics_doc)]
pub unsafe fn test_rsa_keypair() -> (RsaPrivateKey, RsaPublicKey) {
    static N: &[u8] = &hex!(
        "be65219406b9a46418a61edc6e114566c19ac6325adff6d63fedc771d73777c8c0668eb3a34654882ab6ff6303b480da0e3f579101417b961e74e3fca738a8e8c454d5fbd62661365937d655dbd2ff272472e321e1f3f32f7bcc43ee1c8f28b2275912ee67a48800abf843a80c8fc591f41c8adacdea880c8fff6c6d059c88b5"
    );
    static E: &[u8] = &hex!("010001");
    static D: &[u8] = &hex!(
        "19df9062974f5f01a33fdfedc09f643904924de0c5ecad948bf77a2504442b69028c6d54081a249ea47f5dd14ccd98bd09369e65bc2ff3e5809a0de965a8137be21a7417584563b24f438c36448ca553fe8cb7962043fa5a52f16f04f8636655aff2ecdd243c1bbc51fd133191413d96da21410f82265cb87020fb8067b693b9"
    );
    static P: &[u8] = &hex!(
        "ed09222174e694c121100a4dbc75a932d6225501537d9ee0a63b66b77fe22c43d7dcbb7c6cb5adedf0b735940c8ff9b7b2bc7910fa64112c3a9827f80e3a3ebb"
    );
    static Q: &[u8] = &hex!(
        "cda0b9434999991231f361bd3fe09661a775cdea855184b48d98a0520d2bf58ef4ceb34faf5b29a0473356ab2f1e02ecb7af6d93b1aaf1f01e671b06526b374f"
    );

    let n = BoxedUint::from_be_slice(N, 1024).unwrap();
    let e = BoxedUint::from_be_slice(E, 1024).unwrap();
    let d = BoxedUint::from_be_slice(D, 1024).unwrap();
    let p = BoxedUint::from_be_slice(P, 512).unwrap();
    let q = BoxedUint::from_be_slice(Q, 512).unwrap();

    let sk = RsaPrivateKey::from_components(n, e, d, vec![p, q]).unwrap();
    let pk = sk.to_public_key();
    (sk, pk)
}

/// Gets test keys for onion layer.
///
/// # Panics
///
/// Panics if n is larger than or equals to [`N_LAYERS`].
#[must_use]
pub unsafe fn test_onion_keys(n: usize) -> OnionKeys {
    transmute!(ONION_KEYS[n])
}

/// Gets test keys for onion layer.
///
/// # Panics
///
/// Panics if n is larger than or equals to [`N_LAYERS`].
#[cfg(feature = "cgo")]
#[must_use]
pub unsafe fn test_onion_keys_cgo(n: usize) -> CgoKeys {
    transmute!(CGO_ONION_KEYS[n])
}

static ONION_KEYS: &[[u8; 72]] = &[
    hex!(
        "116158dd96adaffce31973d371980a6c6bd50e664eeb8a0880ad07687d01f60e11d85c7e2ce4b820b99bd1f2a85b613d68beeb3d74eefa41e96177ed75b3ef22363605e273683516"
    ),
    hex!(
        "a979bec9b95e3ceea4017aa2e48b4042d0fcf4cd9ed6e27f68c8d99ba513e869828fc86d06dcc74367c9dded55d0fde81006f77a19d71b31642a49e3d0272f16d341abe55977fac7"
    ),
];

#[cfg(feature = "cgo")]
static CGO_ONION_KEYS: &[[u8; 160]] = &[
    hex!(
        "a3fa35508516bd4e8cf96b3d9f9ed6cca1b9a1036b11da1662ecda9d57670fdcf4be8079f2ca6f07bc2836d037c97e1c477098e5d4acced8bc5266a46fe2dde76bb814feb407b90e74b726437166f8a5b3e83c833fe0cac67dc5991f2aef4b173ada5a5b8cc06ce4328f1c3f7697b4bca188f40b827a4ffc06547985e3add6b2aba311a9939018a009246e0dde22343f96474eb796e8af636048a9df1296e5c4"
    ),
    hex!(
        "ea410ebccfb770cd40c04ca4df80bc8cd251de8a4b4e6294b57e559bbf4c645aaf1cf4f139ed3ea6377bf25cdd0cc0761893759202feee644e9b5e493ae3eca21b243ff02bfbe2fc547c0db359ec90200be7bdb87cef7c19ee631fcf1276815388f4724ff12bd80deee6c9292ee7b55df7192848bcc2f5425270ae66b1943e7a86584ee47f6fbf41a34e39d7b3beb029852888eb40228542f6054048d0a9d549"
    ),
];

pub const N_LAYERS: usize = ONION_KEYS.len();
