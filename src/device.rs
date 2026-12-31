//! The key pair of a device: X25519, for what a user's devices send each other through
//! the cloud without it reading them.
//!
//! The private key stays in the device's secure storage ([`DeviceKey::secret_text`]);
//! the cloud gives the public one ([`DeviceKey::public_text`]) to the other devices.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::key::{KEY_SIZE, key_from_slice};

/// A device's X25519 key pair. Cleared from memory when dropped; its `Debug` shows the
/// public key only.
#[derive(Clone)]
pub struct DeviceKey(StaticSecret);

impl DeviceKey {
    /// A new key, from the operating system's random generator (or
    /// `crypto.getRandomValues` on wasm).
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; KEY_SIZE]);
        getrandom::fill(secret.as_mut_slice())?;
        Ok(DeviceKey(StaticSecret::from(*secret)))
    }

    /// The key [`Self::secret_text`] wrote.
    pub fn from_secret_text(text: &str) -> Result<Self> {
        // Decoded in a buffer cleared when it goes, also when the text turns out wrong.
        let mut secret = Zeroizing::new(Vec::new());
        URL_SAFE_NO_PAD.decode_vec(text, &mut secret)?;
        let secret = Zeroizing::new(key_from_slice(&secret)?);
        Ok(DeviceKey(StaticSecret::from(*secret)))
    }

    /// The private key in base64url, 43 characters: only for the device's own secure
    /// storage. Never log or send it. The text is the caller's: it isn't cleared.
    pub fn secret_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.as_bytes())
    }

    /// The public key, 32 bytes.
    pub fn public(&self) -> [u8; KEY_SIZE] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// The public key in base64url, 43 characters.
    pub fn public_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public())
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DeviceKey")
            .field(&self.public_text())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    /// RFC 7748, section 6.1.
    #[test]
    fn gives_the_public_key_of_the_rfc() {
        for (secret, public) in [
            (
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            ),
            (
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ),
        ] {
            let text = URL_SAFE_NO_PAD.encode(hex::decode(secret).unwrap());
            let key = DeviceKey::from_secret_text(&text).unwrap();
            assert_eq!(hex::encode(key.public()), public);
        }
    }

    #[test]
    fn a_kept_key_is_read_back() {
        let key = DeviceKey::generate().unwrap();
        let again = DeviceKey::from_secret_text(&key.secret_text()).unwrap();
        assert_eq!(again.public(), key.public());
        assert_eq!((key.secret_text().len(), key.public_text().len()), (43, 43));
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
        assert!(shown.contains(&key.public_text()));
        assert!(!shown.contains(&key.secret_text()));
    }
}
