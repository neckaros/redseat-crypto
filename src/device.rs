//! The key pair of a device, for what a user's devices send each other through the cloud
//! without it reading them.
//!
//! X-Wing ([draft-connolly-cfrg-xwing-kem]): X25519 and ML-KEM-768 together. Reading what
//! is sent to a device takes breaking both, so what is recorded today stays unreadable to
//! a quantum computer, and a flaw found in ML-KEM or its code still leaves X25519.
//!
//! The private key stays in the device's secure storage ([`DeviceKey::secret_text`]);
//! the cloud gives the public one ([`DeviceKey::public_text`]) to the other devices.
//!
//! [draft-connolly-cfrg-xwing-kem]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use x_wing::{DecapsulationKey, Decapsulator, ENCAPSULATION_KEY_SIZE, KeyExport};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::key::{KEY_SIZE, key_from_slice};

/// Size in bytes of a device's public key.
pub const PUBLIC_KEY_SIZE: usize = ENCAPSULATION_KEY_SIZE;

/// Characters of the public key a `Debug` shows.
const SHOWN: usize = 16;

/// A device's X-Wing key pair. Cleared from memory when dropped; its `Debug` shows the
/// start of the public key only.
#[derive(Clone)]
pub struct DeviceKey(DecapsulationKey);

impl DeviceKey {
    /// A new key, from the operating system's random generator (or
    /// `crypto.getRandomValues` on wasm).
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; KEY_SIZE]);
        getrandom::fill(secret.as_mut_slice())?;
        Ok(DeviceKey(DecapsulationKey::from(*secret)))
    }

    /// The key [`Self::secret_text`] wrote.
    pub fn from_secret_text(text: &str) -> Result<Self> {
        // Decoded in a buffer cleared when it goes, also when the text turns out wrong.
        let mut secret = Zeroizing::new(Vec::new());
        URL_SAFE_NO_PAD.decode_vec(text, &mut secret)?;
        let secret = Zeroizing::new(key_from_slice(&secret)?);
        Ok(DeviceKey(DecapsulationKey::from(*secret)))
    }

    /// The private key (the seed both keys come from) in base64url, 43 characters: only for
    /// the device's own secure storage. Never log or send it. The text is the caller's: it
    /// isn't cleared.
    pub fn secret_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.as_bytes())
    }

    /// The public key: the ML-KEM-768 one, then the X25519 one.
    pub fn public(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0.encapsulation_key().to_bytes().into()
    }

    /// The public key in base64url, 1622 characters.
    pub fn public_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public())
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DeviceKey")
            .field(&&self.public_text()[..SHOWN])
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    /// The vectors of the draft (appendix C, the same in 06 and 11).
    #[test]
    fn gives_the_public_key_of_the_draft() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/vectors/xwing.json")).unwrap();
        assert_eq!(vectors.len(), 3);
        for vector in vectors {
            let text = URL_SAFE_NO_PAD.encode(hex::decode(vector["sk"].as_str().unwrap()).unwrap());
            let key = DeviceKey::from_secret_text(&text).unwrap();
            assert_eq!(hex::encode(key.public()), vector["pk"].as_str().unwrap());
        }
    }

    #[test]
    fn a_kept_key_is_read_back() {
        let key = DeviceKey::generate().unwrap();
        let again = DeviceKey::from_secret_text(&key.secret_text()).unwrap();
        assert_eq!(again.public(), key.public());
        assert_eq!(
            (key.secret_text().len(), key.public_text().len()),
            (43, 1622)
        );
        assert_ne!(DeviceKey::generate().unwrap().public(), key.public());
    }

    #[test]
    fn refuses_what_is_no_key() {
        for text in ["", "AAAA", "not base64!"] {
            assert!(DeviceKey::from_secret_text(text).is_err(), "{text}");
        }
        assert!(matches!(
            DeviceKey::from_secret_text("AAAA"),
            Err(Error::InvalidKeyLength(3))
        ));
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let key = DeviceKey::generate().unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.public_text()[..SHOWN]));
        assert!(!shown.contains(&key.secret_text()));
    }
}
