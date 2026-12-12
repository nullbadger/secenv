//! Seals a value with a passphrase. Argon2id derives the key, and
//! XChaCha20-Poly1305 encrypts and authenticates.

use {
    anyhow::Result,
    argon2::{Algorithm, Argon2, Block, Params, Version},
    chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        Key, XChaCha20Poly1305, XNonce,
    },
    rand::{rngs::OsRng, RngCore},
    zeroize::{Zeroize, Zeroizing},
};

const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MEMORY_KIB: u32 = 19 * 1024;
const ITERATIONS: u32 = 2;
const PARALLELISM: u32 = 1;
const AAD: &[u8] = b"secenv:argon2id-xchacha20-poly1305:v1";

/// A passphrase that seals and opens values. It is never empty.
pub(crate) struct Passphrase(Zeroizing<String>);

impl TryFrom<Zeroizing<String>> for Passphrase {
    type Error = anyhow::Error;

    fn try_from(passphrase: Zeroizing<String>) -> Result<Self> {
        if passphrase.is_empty() {
            anyhow::bail!("Argon2id passphrase must not be empty");
        }
        Ok(Self(passphrase))
    }
}

impl Passphrase {
    /// The payload is a version byte, a random salt, a random nonce, and the
    /// ciphertext with its tag.
    pub(crate) fn seal(&self, plaintext: &str) -> Result<Vec<u8>> {
        let mut salt = [0_u8; SALT_LEN];
        let mut nonce = [0_u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|error| anyhow::anyhow!("Failed to generate encryption salt: {}", error))?;
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|error| anyhow::anyhow!("Failed to generate encryption nonce: {}", error))?;

        let key = self.derive_key(&salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("Failed to encrypt value with Argon2id/XChaCha20-Poly1305"))?;

        let mut payload = Vec::with_capacity(1 + SALT_LEN + NONCE_LEN + ciphertext.len());
        payload.push(FORMAT_VERSION);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);
        Ok(payload)
    }

    pub(crate) fn open(&self, payload: &[u8]) -> Result<Zeroizing<String>> {
        let minimum_len = 1 + SALT_LEN + NONCE_LEN + TAG_LEN;
        if payload.len() < minimum_len {
            anyhow::bail!("Argon2id/XChaCha20-Poly1305 payload is truncated");
        }
        if payload[0] != FORMAT_VERSION {
            anyhow::bail!("Unsupported Argon2id/XChaCha20-Poly1305 payload version");
        }

        let (salt, rest) = payload[1..].split_at(SALT_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

        let key = self.derive_key(salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("Failed to decrypt Argon2id/XChaCha20-Poly1305 value"))?;

        match String::from_utf8(plaintext) {
            | Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
            | Err(error) => {
                let mut plaintext = error.into_bytes();
                plaintext.zeroize();
                anyhow::bail!("Decrypted Argon2id/XChaCha20-Poly1305 value is not valid UTF-8");
            },
        }
    }

    fn derive_key(&self, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let params = Params::new(MEMORY_KIB, ITERATIONS, PARALLELISM, Some(KEY_LEN))
            .map_err(|error| anyhow::anyhow!("Invalid Argon2id parameters: {}", error))?;
        let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        let result = argon2.hash_password_into_with_memory(self.0.as_bytes(), salt, &mut key[..], &mut memory);
        result.map_err(|error| anyhow::anyhow!("Failed to derive Argon2id key: {}", error))?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Passphrase {
        pub(crate) fn of(text: &str) -> Self {
            Self::try_from(Zeroizing::new(text.to_string())).expect("passphrase")
        }
    }

    #[test]
    fn round_trips_and_uses_random_salt_and_nonce() -> Result<()> {
        let passphrase = Passphrase::of("correct horse battery staple");
        let first = passphrase.seal("sealed value")?;
        let second = passphrase.seal("sealed value")?;

        assert_ne!(first, second);
        assert_eq!(passphrase.open(&first)?.as_str(), "sealed value");
        Ok(())
    }

    #[test]
    fn rejects_wrong_passphrase_tampering_and_invalid_format() -> Result<()> {
        let passphrase = Passphrase::of("correct password");
        let payload = passphrase.seal("sealed value")?;
        assert!(Passphrase::of("wrong password").open(&payload).is_err());

        let mut tampered = payload.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(passphrase.open(&tampered).is_err());
        assert!(passphrase.open(&[FORMAT_VERSION]).is_err());

        let mut unsupported = payload;
        unsupported[0] = FORMAT_VERSION + 1;
        assert!(passphrase.open(&unsupported).is_err());
        Ok(())
    }

    #[test]
    fn an_empty_passphrase_cannot_exist() {
        let error = Passphrase::try_from(Zeroizing::new(String::new())).err().unwrap();
        assert!(error.to_string().contains("empty"), "{error}");
    }
}
