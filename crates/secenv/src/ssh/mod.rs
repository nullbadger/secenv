//! Encrypts to an SSH public key and decrypts with the matching private key.
//!
//! The ciphertext is an [age](https://age-encryption.org) file with one
//! `ssh-ed25519` or `ssh-rsa` recipient. ECDSA and security-key algorithms
//! cannot encrypt. A passphrase-protected OpenSSH private key is prompted for
//! and reused until the keyring is dropped. The passphrase is not stored in
//! config. Encrypted PEM keys are not supported.

pub(crate) mod pkcs11;

use {
    crate::process::Host,
    age::secrecy::SecretString,
    anyhow::{Context, Result},
    ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey},
    std::{
        collections::HashMap,
        io::{Read, Write},
        sync::{Arc, Mutex},
    },
    zeroize::{Zeroize, Zeroizing},
};

/// An SSH key that is ready to use.
pub(crate) enum Key {
    /// A public key, which seals, or an OpenSSH private key, which seals and opens.
    Material(Zeroizing<String>),
    /// A key that stays on its PKCS#11 token.
    Token(pkcs11::Key),
}

/// Why a passphrase-protected private key was not unlocked.
enum UnlockError {
    /// The passphrase was wrong. It is no longer cached.
    Rejected,
    /// The person could not be asked, or gave no passphrase.
    NoPassphrase(anyhow::Error),
    /// The key cannot be read as an OpenSSH key at all.
    Unreadable(anyhow::Error),
}

impl From<UnlockError> for anyhow::Error {
    fn from(error: UnlockError) -> Self {
        match error {
            | UnlockError::Rejected => anyhow::anyhow!(Keyring::PASSPHRASE_REJECTED),
            | UnlockError::NoPassphrase(error) | UnlockError::Unreadable(error) => error,
        }
    }
}

/// Passphrases and token PINs that the person typed during this run, by key.
type Typed = Arc<Mutex<HashMap<String, Zeroizing<String>>>>;

/// Encrypts and decrypts with SSH keys, and remembers what the person typed to
/// unlock them.
#[derive(Default)]
pub(crate) struct Keyring {
    passphrases: Typed,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Keyring {
    const ENCRYPTED_PEM: &'static str = "Encrypted PEM private keys are not supported. Convert the key to OpenSSH \
                                         format with `ssh-keygen -p -o -f <key>`. The public key does not change, so \
                                         existing sealed values still open. The passphrase is prompted for and is \
                                         not stored in the config.";
    const PASSPHRASE_REJECTED: &'static str = "SSH key passphrase was rejected";

    pub(crate) fn encrypt(&self, key: &Key, plaintext: &str) -> Result<Vec<u8>> {
        match key {
            | Key::Material(material) => Self::encrypt_to(material, plaintext),
            | Key::Token(token) => {
                let recipient = pkcs11::Tokens::new(Arc::clone(&self.passphrases)).public_key_line(token)?;
                Self::encrypt_to(&recipient, plaintext)
            },
        }
    }

    pub(crate) fn decrypt(&mut self, key: &Key, ciphertext: &[u8]) -> Result<Zeroizing<String>> {
        match key {
            | Key::Material(material) => self.decrypt_material(material, ciphertext, true),
            | Key::Token(token) => pkcs11::Tokens::new(Arc::clone(&self.passphrases)).decrypt(token, ciphertext),
        }
    }

    /// Forget every passphrase and PIN.
    pub(crate) fn clear(&mut self) {
        self.passphrases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn encrypt_to(key_material: &str, plaintext: &str) -> Result<Vec<u8>> {
        let recipient_line = Self::public_key_line(key_material).context("Failed to read SSH public key")?;
        let recipient = Self::recipient_from_openssh(&recipient_line)?;
        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .context("Failed to initialize SSH encryptor")?;
        let mut ciphertext = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut ciphertext)
            .context("Failed to initialize SSH encryptor")?;
        writer
            .write_all(plaintext.as_bytes())
            .context("Failed to encrypt plaintext with SSH key")?;
        writer.finish().context("Failed to finalize SSH ciphertext")?;
        Ok(ciphertext)
    }

    fn decrypt_material(
        &mut self,
        key_material: &str,
        ciphertext: &[u8],
        allow_unlock: bool,
    ) -> Result<Zeroizing<String>> {
        if !Self::is_private_key(key_material) {
            anyhow::bail!("SSH decryption requires an OpenSSH private key");
        }

        let fingerprint = Self::key_fingerprint(key_material);
        let parsed = match age::ssh::Identity::from_buffer(std::io::Cursor::new(key_material.as_bytes()), None) {
            | Ok(parsed) => parsed,
            | Err(error) => {
                if Self::is_encrypted_pem(key_material) {
                    return self.unlock_then_decrypt(key_material, &fingerprint, ciphertext, allow_unlock, None);
                }
                return Err(error)
                    .context("Failed to parse SSH private key. Use an OpenSSH ssh-ed25519 or ssh-rsa key.");
            },
        };

        match parsed {
            | age::ssh::Identity::Unsupported(unsupported) => {
                self.decrypt_unsupported(key_material, unsupported, &fingerprint, ciphertext, allow_unlock)
            },
            | parsed => self.decrypt_with_age(key_material, parsed, &fingerprint, ciphertext, allow_unlock),
        }
    }

    fn decrypt_unsupported(
        &mut self,
        key_material: &str,
        unsupported: age::ssh::UnsupportedKey,
        fingerprint: &str,
        ciphertext: &[u8],
        allow_unlock: bool,
    ) -> Result<Zeroizing<String>> {
        match unsupported {
            | age::ssh::UnsupportedKey::EncryptedPem => {
                self.unlock_then_decrypt(key_material, fingerprint, ciphertext, allow_unlock, None)
            },
            | age::ssh::UnsupportedKey::EncryptedSsh(cipher) => self.unlock_then_decrypt(
                key_material,
                fingerprint,
                ciphertext,
                allow_unlock,
                Some(cipher.as_str()),
            ),
            | age::ssh::UnsupportedKey::Hardware(key_type) => {
                anyhow::bail!(
                    "SSH key type {key_type} is a FIDO security key. It can sign but cannot decrypt. Store an RSA key \
                     on the token and use secret.ssh.pkcs11, for example a YubiKey PIV key-management key."
                );
            },
            | age::ssh::UnsupportedKey::Type(key_type) => {
                anyhow::bail!("SSH key type {key_type} is not supported. Use ssh-ed25519 or ssh-rsa.");
            },
        }
    }

    fn unlock_then_decrypt(
        &mut self,
        key_material: &str,
        fingerprint: &str,
        ciphertext: &[u8],
        allow_unlock: bool,
        cipher: Option<&str>,
    ) -> Result<Zeroizing<String>> {
        if allow_unlock {
            match Self::unlock_openssh(&self.passphrases, key_material, fingerprint) {
                | Ok(unlocked) => return self.decrypt_material(unlocked.as_str(), ciphertext, false),
                | Err(error @ (UnlockError::Rejected | UnlockError::NoPassphrase(_))) => return Err(error.into()),
                // The message below says what to do with a key in this form.
                | Err(UnlockError::Unreadable(_)) => {},
            }
        }
        match cipher {
            | None => anyhow::bail!(Self::ENCRYPTED_PEM),
            | Some(cipher) => {
                anyhow::bail!(
                    "SSH private key cipher '{cipher}' is not supported. Convert the key with `ssh-keygen -p -o -f \
                     <key>` so it uses aes256-ctr. The passphrase is prompted for and is not stored in the config."
                )
            },
        }
    }

    fn decrypt_with_age(
        &mut self,
        key_material: &str,
        parsed: age::ssh::Identity,
        fingerprint: &str,
        ciphertext: &[u8],
        allow_unlock: bool,
    ) -> Result<Zeroizing<String>> {
        let encrypted = matches!(parsed, age::ssh::Identity::Encrypted(_));
        let prompt_error = Arc::new(Mutex::new(None));
        let callbacks = PromptCallbacks {
            passphrases: Arc::clone(&self.passphrases),
            fingerprint: fingerprint.to_string(),
            prompt_error: Arc::clone(&prompt_error),
        };
        let identity = parsed.with_callbacks(callbacks);
        // HOCON triple-quoted armor starts with a newline. Binary age files do not.
        let ciphertext = ciphertext.trim_ascii_start();
        let reader = age::armor::ArmoredReader::new(ciphertext);
        let decryptor = age::Decryptor::new(reader).context("Failed to parse SSH-encrypted data")?;
        let mut plaintext = Vec::new();
        {
            let mut reader = match decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)) {
                | Ok(reader) => reader,
                | Err(error) => {
                    return self.age_decrypt_error(
                        key_material,
                        fingerprint,
                        ciphertext,
                        encrypted && allow_unlock,
                        &prompt_error,
                        error,
                    );
                },
            };
            reader
                .read_to_end(&mut plaintext)
                .context("Failed to read decrypted SSH plaintext")?;
        }

        match String::from_utf8(plaintext) {
            | Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
            | Err(error) => {
                let mut plaintext = error.into_bytes();
                plaintext.zeroize();
                anyhow::bail!("Decrypted SSH value is not valid UTF-8");
            },
        }
    }

    fn age_decrypt_error(
        &mut self,
        key_material: &str,
        fingerprint: &str,
        ciphertext: &[u8],
        try_ssh_key: bool,
        prompt_error: &Mutex<Option<String>>,
        error: age::DecryptError,
    ) -> Result<Zeroizing<String>> {
        if let Some(message) = prompt_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            anyhow::bail!(message);
        }
        // age reports a bad passphrase and a cipher it parsed but cannot finish the
        // same way. OpenSSH keys use bcrypt, which ssh-key can finish when the
        // cached passphrase is right.
        if try_ssh_key && matches!(error, age::DecryptError::KeyDecryptionFailed) {
            return self.finish_with_ssh_key(key_material, fingerprint, ciphertext);
        }
        Err(error).context("Failed to decrypt SSH-encrypted data")
    }

    fn finish_with_ssh_key(
        &mut self,
        key_material: &str,
        fingerprint: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<String>> {
        match Self::unlock_openssh(&self.passphrases, key_material, fingerprint) {
            | Ok(unlocked) => self.decrypt_material(unlocked.as_str(), ciphertext, false),
            | Err(UnlockError::Rejected) => Err(UnlockError::Rejected.into()),
            | Err(UnlockError::NoPassphrase(_) | UnlockError::Unreadable(_)) => {
                Self::forget_passphrase(&self.passphrases, fingerprint);
                Err(UnlockError::Rejected.into())
            },
        }
    }

    fn is_private_key(material: &str) -> bool {
        material.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
            || material.contains("-----BEGIN PRIVATE KEY-----")
            || material.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || material.contains("-----BEGIN RSA PRIVATE KEY-----")
            || material.contains("-----BEGIN EC PRIVATE KEY-----")
    }

    fn is_encrypted_pem(material: &str) -> bool {
        material.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || (material.contains("Proc-Type: 4,ENCRYPTED")
                && (material.contains("-----BEGIN RSA PRIVATE KEY-----")
                    || material.contains("-----BEGIN EC PRIVATE KEY-----")
                    || material.contains("-----BEGIN PRIVATE KEY-----")))
    }

    fn key_fingerprint(material: &str) -> String {
        Self::public_key_line(material)
            .ok()
            .and_then(|line| PublicKey::from_openssh(&line).ok())
            .map(|key| key.fingerprint(HashAlg::Sha256).to_string())
            .unwrap_or_else(|| "private key".to_string())
    }

    fn passphrase_for(
        passphrases: &Mutex<HashMap<String, Zeroizing<String>>>,
        fingerprint: &str,
    ) -> Result<Zeroizing<String>> {
        let mut passphrases = passphrases.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(passphrase) = passphrases.get(fingerprint) {
            return Ok(passphrase.clone());
        }
        let passphrase = Host::ask_secret(&format!("Enter passphrase for SSH key {fingerprint}: "))
            .context("Failed to read SSH key passphrase. A terminal is required.")?;
        if passphrase.is_empty() {
            anyhow::bail!("SSH key passphrase must not be empty");
        }
        passphrases.insert(fingerprint.to_string(), passphrase.clone());
        Ok(passphrase)
    }

    fn forget_passphrase(passphrases: &Mutex<HashMap<String, Zeroizing<String>>>, fingerprint: &str) {
        passphrases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(fingerprint);
    }

    fn unlock_openssh(
        passphrases: &Mutex<HashMap<String, Zeroizing<String>>>,
        key_material: &str,
        fingerprint: &str,
    ) -> Result<Zeroizing<String>, UnlockError> {
        let encode = |key: &PrivateKey| {
            key.to_openssh(ssh_key::LineEnding::LF)
                .context("Failed to encode SSH private key")
                .map_err(UnlockError::Unreadable)
        };
        let key = PrivateKey::from_openssh(key_material.as_bytes())
            .context("Failed to parse OpenSSH private key")
            .map_err(UnlockError::Unreadable)?;
        if !key.is_encrypted() {
            return encode(&key);
        }
        let passphrase = Self::passphrase_for(passphrases, fingerprint).map_err(UnlockError::NoPassphrase)?;
        match key.decrypt(passphrase.as_bytes()) {
            | Ok(unlocked) => encode(&unlocked),
            | Err(_) => {
                Self::forget_passphrase(passphrases, fingerprint);
                Err(UnlockError::Rejected)
            },
        }
    }

    fn public_key_line(material: &str) -> Result<String> {
        if Self::is_private_key(material) {
            let key = PrivateKey::from_openssh(material.as_bytes()).context("Failed to parse SSH private key")?;
            return Self::openssh_public_line(key.public_key());
        }

        let mut selected = None;
        for line in material.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("sk-") {
                anyhow::bail!(
                    "FIDO security-key SSH keys can sign but cannot decrypt. Store an RSA key on the token and use \
                 secret.ssh.pkcs11, for example a YubiKey PIV key-management key."
                );
            }
            if (line.starts_with("ssh-") || line.starts_with("ecdsa-")) && selected.replace(line).is_some() {
                anyhow::bail!("SSH key material must contain exactly one key");
            }
        }
        let line = selected
            .context("SSH key material must be an ssh-ed25519 or ssh-rsa public key, or an OpenSSH private key")?;
        let public_key = PublicKey::from_openssh(line).context("Failed to parse SSH public key")?;
        Self::openssh_public_line(&public_key)
    }

    fn openssh_public_line(public_key: &PublicKey) -> Result<String> {
        match public_key.algorithm() {
            | Algorithm::Ed25519 | Algorithm::Rsa { .. } => {},
            | other => {
                anyhow::bail!("SSH key type {other} is not supported for encryption. Use ssh-ed25519 or ssh-rsa.")
            },
        }
        public_key.to_openssh().context("Failed to encode SSH public key")
    }

    #[allow(deprecated)]
    fn recipient_from_openssh(line: &str) -> Result<age::ssh::Recipient> {
        line.parse::<age::ssh::Recipient>()
            .map_err(|error| anyhow::anyhow!("Failed to use SSH public key as an encryption recipient: {error:?}"))
    }

    #[cfg(test)]
    pub(crate) fn generate_ed25519() -> (String, String) {
        let key = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).expect("ed25519 key");
        let public = key.public_key().to_openssh().expect("public key");
        let private = key
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("private key")
            .to_string();
        (public, private)
    }
}

#[derive(Clone)]
struct PromptCallbacks {
    passphrases: Typed,
    fingerprint: String,
    prompt_error: Arc<Mutex<Option<String>>>,
}

impl age::Callbacks for PromptCallbacks {
    fn display_message(&self, message: &str) {
        Host::report(format_args!("{message}"));
    }

    fn confirm(&self, _message: &str, _yes_string: &str, _no_string: Option<&str>) -> Option<bool> {
        Some(false)
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, _description: &str) -> Option<SecretString> {
        match Keyring::passphrase_for(&self.passphrases, &self.fingerprint) {
            | Ok(passphrase) => Some(SecretString::from(passphrase.to_string())),
            | Err(error) => {
                *self
                    .prompt_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error.to_string());
                None
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ed25519 key pair, in the forms a config can hold.
    struct Pair {
        public: Key,
        private: Key,
        fingerprint: String,
    }

    impl Pair {
        fn generate() -> Self {
            let (public, private) = Keyring::generate_ed25519();
            Self::of(public, private)
        }

        /// The private key is protected with `passphrase`.
        fn encrypted(passphrase: &str, cipher: Option<ssh_key::Cipher>) -> Self {
            let (public, private) = Keyring::generate_ed25519();
            let key = PrivateKey::from_openssh(private.as_bytes()).expect("parse");
            let encrypted = match cipher {
                | Some(cipher) => key
                    .encrypt_with_cipher(&mut rand::rngs::OsRng, cipher, passphrase)
                    .expect("encrypt key"),
                | None => key.encrypt(&mut rand::rngs::OsRng, passphrase).expect("encrypt key"),
            };
            let encoded = encrypted
                .to_openssh(ssh_key::LineEnding::LF)
                .expect("encode")
                .to_string();
            Self::of(public, encoded)
        }

        fn of(public: String, private: String) -> Self {
            Self {
                fingerprint: Keyring::key_fingerprint(&private),
                public: Key::Material(Zeroizing::new(public)),
                private: Key::Material(Zeroizing::new(private)),
            }
        }

        fn material(text: &str) -> Key {
            Key::Material(Zeroizing::new(text.to_string()))
        }

        /// What the person would have typed for this key.
        fn remember(&self, keyring: &Keyring, passphrase: &str) {
            keyring
                .passphrases
                .lock()
                .expect("passphrase cache")
                .insert(self.fingerprint.clone(), Zeroizing::new(passphrase.to_string()));
        }
    }

    #[test]
    fn round_trips_with_a_public_key_and_rejects_the_wrong_private_key() -> Result<()> {
        let pair = Pair::generate();
        let other = Pair::generate();
        let mut keyring = Keyring::default();

        let ciphertext = keyring.encrypt(&pair.public, "sealed value")?;
        assert!(!ciphertext
            .windows(b"sealed value".len())
            .any(|window| window == b"sealed value"));
        assert_eq!(keyring.decrypt(&pair.private, &ciphertext)?.as_str(), "sealed value");
        assert!(keyring.decrypt(&other.private, &ciphertext).is_err());
        assert!(keyring.decrypt(&pair.public, &ciphertext).is_err());

        let mut tampered = ciphertext;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(keyring.decrypt(&pair.private, &tampered).is_err());
        Ok(())
    }

    #[test]
    fn decrypts_armored_age_files_with_leading_whitespace() -> Result<()> {
        let pair = Pair::generate();
        let mut keyring = Keyring::default();
        let binary = keyring.encrypt(&pair.public, "armored value")?;
        let mut armored = age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)
            .context("armor writer")?;
        armored.write_all(&binary).context("write armor")?;
        let armored = armored.finish().context("finish armor")?;
        let mut padded = b"\n".to_vec();
        padded.extend_from_slice(&armored);

        assert_eq!(keyring.decrypt(&pair.private, &padded)?.as_str(), "armored value");
        Ok(())
    }

    #[test]
    fn seals_with_an_encrypted_private_key_without_prompting() {
        let pair = Pair::encrypted("test-passphrase", None);
        assert!(Keyring::default().encrypt(&pair.private, "sealed value").is_ok());
    }

    #[test]
    fn decrypts_a_passphrase_protected_key_from_the_cache() -> Result<()> {
        let passphrase = "test-passphrase";
        let pair = Pair::encrypted(passphrase, None);
        assert!(pair.fingerprint.starts_with("SHA256:"), "{}", pair.fingerprint);

        let mut keyring = Keyring::default();
        let ciphertext = keyring.encrypt(&pair.private, "sealed value")?;
        pair.remember(&keyring, passphrase);

        assert_eq!(keyring.decrypt(&pair.private, &ciphertext)?.as_str(), "sealed value");
        Ok(())
    }

    #[test]
    fn rejects_a_cached_wrong_passphrase_without_prompting() {
        let pair = Pair::encrypted("test-passphrase", None);
        let mut keyring = Keyring::default();
        let ciphertext = keyring.encrypt(&pair.private, "sealed value").expect("encrypt");
        pair.remember(&keyring, "wrong-passphrase");

        let error = keyring.decrypt(&pair.private, &ciphertext).unwrap_err();
        assert_eq!(error.to_string(), Keyring::PASSPHRASE_REJECTED);
    }

    #[test]
    fn decrypts_an_openssh_cipher_that_age_does_not_support() -> Result<()> {
        let passphrase = "test-passphrase";
        let pair = Pair::encrypted(passphrase, Some(ssh_key::Cipher::Aes128Cbc));
        let mut keyring = Keyring::default();
        let ciphertext = keyring.encrypt(&pair.private, "sealed value")?;
        pair.remember(&keyring, passphrase);

        assert_eq!(keyring.decrypt(&pair.private, &ciphertext)?.as_str(), "sealed value");
        Ok(())
    }

    /// Without a cached passphrase the person is asked. A wrong passphrase and a
    /// person who cannot be asked are different failures, and both are reported
    /// as what they are.
    #[test]
    fn an_unlock_failure_says_whether_the_passphrase_was_wrong_or_missing() {
        let pair = Pair::encrypted("test-passphrase", Some(ssh_key::Cipher::Aes128Cbc));
        let Key::Material(private) = &pair.private else {
            panic!("a generated key is key material");
        };
        let keyring = Keyring::default();

        let missing = Keyring::unlock_openssh(&keyring.passphrases, private, &pair.fingerprint);
        assert!(matches!(missing, Err(UnlockError::NoPassphrase(_))));

        pair.remember(&keyring, "wrong-passphrase");
        let rejected = Keyring::unlock_openssh(&keyring.passphrases, private, &pair.fingerprint);
        assert!(matches!(rejected, Err(UnlockError::Rejected)));
        assert!(
            keyring.passphrases.lock().unwrap().is_empty(),
            "a wrong passphrase stayed cached"
        );

        let unreadable = Keyring::unlock_openssh(&keyring.passphrases, "not a key", &pair.fingerprint);
        assert!(matches!(unreadable, Err(UnlockError::Unreadable(_))));
    }

    #[test]
    fn rejects_encrypted_pem_without_prompting() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: \
                   AES-128-CBC,00000000000000000000000000000000\n\nAQID\n-----END RSA PRIVATE KEY-----\n";
        let error = Keyring::default()
            .decrypt(&Pair::material(pem), b"not-ciphertext")
            .unwrap_err();
        assert!(error.to_string().contains("Encrypted PEM"), "{}", error);
        assert!(error.to_string().contains("not stored"));
    }

    #[test]
    fn encrypts_with_the_private_key_and_rejects_unsupported_algorithms() {
        let pair = Pair::generate();
        let mut keyring = Keyring::default();
        let from_private = keyring.encrypt(&pair.private, "sealed value").expect("encrypt");
        assert_eq!(
            keyring.decrypt(&pair.private, &from_private).expect("decrypt").as_str(),
            "sealed value"
        );
        assert!(keyring
            .encrypt(&Pair::material("ssh-dss AAAA comment"), "sealed value")
            .is_err());
        let Key::Material(public) = &pair.public else {
            panic!("a generated key is key material");
        };
        assert!(public.starts_with("ssh-ed25519 "));
    }

    #[test]
    fn rejects_ambiguous_or_unusable_public_keys() {
        let (first, second) = (Keyring::generate_ed25519().0, Keyring::generate_ed25519().0);
        let keyring = Keyring::default();
        let two_keys = format!("{}\n{}", first.trim(), second.trim());
        let error = keyring.encrypt(&Pair::material(&two_keys), "sealed value").unwrap_err();
        assert!(format!("{error:#}").contains("exactly one"), "{error:#}");
        let fido = keyring
            .encrypt(&Pair::material("sk-ssh-ed25519 AAAA secenv"), "sealed value")
            .unwrap_err();
        assert!(format!("{fido:#}").contains("cannot decrypt"), "{fido:#}");
        assert!(keyring
            .encrypt(&Pair::material("ecdsa-sha2-nistp256 AAAA secenv"), "sealed value")
            .is_err());
    }

    #[test]
    fn clears_a_cached_passphrase_and_rejects_encrypted_pkcs8_without_prompting() {
        let passphrase = "test-passphrase";
        let pair = Pair::encrypted(passphrase, None);
        let mut keyring = Keyring::default();
        let ciphertext = keyring.encrypt(&pair.private, "sealed value").expect("encrypt");
        pair.remember(&keyring, passphrase);
        keyring.clear();

        let error = keyring.decrypt(&pair.private, &ciphertext).unwrap_err();
        assert!(
            error.to_string().contains("terminal is required"),
            "clearing the cache must not reuse the passphrase or hang: {error}"
        );

        let pkcs8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAQID\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let error = keyring.decrypt(&Pair::material(pkcs8), b"not-ciphertext").unwrap_err();
        assert!(error.to_string().contains("Encrypted PEM"), "{error}");
    }
}
