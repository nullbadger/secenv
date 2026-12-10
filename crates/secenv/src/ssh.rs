//! Encrypts to an SSH public key and decrypts with the matching private key.
//!
//! The ciphertext is an [age](https://age-encryption.org) file with one
//! `ssh-ed25519` or `ssh-rsa` recipient. ECDSA and security-key algorithms
//! cannot encrypt. A passphrase-protected OpenSSH private key is prompted for
//! and reused until this manager is dropped. The passphrase is not stored in
//! config. Encrypted PEM keys are not supported.

use {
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

pub(crate) struct SshKeyManager {
    passphrases: Arc<Mutex<HashMap<String, Zeroizing<String>>>>,
}

impl Default for SshKeyManager {
    fn default() -> Self {
        Self {
            passphrases: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Drop for SshKeyManager {
    fn drop(&mut self) {
        self.clear_cache();
    }
}

impl SshKeyManager {
    pub(crate) fn encrypt_resolved(
        &self,
        secret: &crate::sealed::ResolvedSealedSecret,
        plaintext: &str,
    ) -> Result<Vec<u8>> {
        if let Some(spec) = secret.pkcs11() {
            let tokens = crate::pkcs11::Pkcs11Session::new(Arc::clone(&self.passphrases));
            let public_key = tokens.public_key_line(spec)?;
            return self.encrypt(&public_key, plaintext);
        }
        self.encrypt(secret.material(), plaintext)
    }

    pub(crate) fn decrypt_resolved(
        &mut self,
        secret: &crate::sealed::ResolvedSealedSecret,
        ciphertext: &[u8],
    ) -> Result<String> {
        if let Some(spec) = secret.pkcs11() {
            let tokens = crate::pkcs11::Pkcs11Session::new(Arc::clone(&self.passphrases));
            return tokens.decrypt(spec, ciphertext);
        }
        self.decrypt(secret.material(), ciphertext)
    }

    pub(crate) fn decrypt_allocation(
        &mut self,
        allocation: &crate::manifest::SecretAllocation,
        ciphertext: &[u8],
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &std::path::Path,
    ) -> Result<String> {
        if let crate::manifest::SecretAllocation::Pkcs11(spec) = allocation {
            spec.validate()?;
            let tokens = crate::pkcs11::Pkcs11Session::new(Arc::clone(&self.passphrases));
            return tokens.decrypt(spec, ciphertext);
        }
        let key_material = Zeroizing::new(allocation.resolve(sources, environment, base_dir)?);
        self.decrypt(key_material.as_str(), ciphertext)
    }

    pub(crate) fn encrypt(&self, key_material: &str, plaintext: &str) -> Result<Vec<u8>> {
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

    pub(crate) fn decrypt(&mut self, key_material: &str, ciphertext: &[u8]) -> Result<String> {
        self.decrypt_material(key_material, ciphertext, true)
    }

    fn decrypt_material(&mut self, key_material: &str, ciphertext: &[u8], allow_unlock: bool) -> Result<String> {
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
    ) -> Result<String> {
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
    ) -> Result<String> {
        if allow_unlock {
            match Self::unlock_openssh(&self.passphrases, key_material, fingerprint) {
                | Ok(unlocked) => return self.decrypt_material(unlocked.as_str(), ciphertext, false),
                | Err(error) if Self::surface_unlock_error(&error) => return Err(error),
                | Err(_) => {},
            }
        }
        match cipher {
            | None => anyhow::bail!("{ENCRYPTED_PEM_ERROR}"),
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
    ) -> Result<String> {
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
            | Ok(plaintext) => Ok(plaintext),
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
    ) -> Result<String> {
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

    fn finish_with_ssh_key(&mut self, key_material: &str, fingerprint: &str, ciphertext: &[u8]) -> Result<String> {
        match Self::unlock_openssh(&self.passphrases, key_material, fingerprint) {
            | Ok(unlocked) => self.decrypt_material(unlocked.as_str(), ciphertext, false),
            | Err(unlock_error) if unlock_error.to_string() == PASSPHRASE_REJECTED => Err(unlock_error),
            | Err(_) => {
                Self::forget_passphrase(&self.passphrases, fingerprint);
                anyhow::bail!("{PASSPHRASE_REJECTED}");
            },
        }
    }

    pub(crate) fn clear_cache(&mut self) {
        let mut passphrases = self
            .passphrases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        passphrases.clear();
    }
}

const PASSPHRASE_REJECTED: &str = "SSH key passphrase was rejected";
const ENCRYPTED_PEM_ERROR: &str = "Encrypted PEM private keys are not supported. Convert the key to OpenSSH format \
                                   with `ssh-keygen -p -o -f <key>`. The public key does not change, so existing \
                                   sealed values still open. The passphrase is prompted for and is not stored in the \
                                   config.";

impl SshKeyManager {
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
        let entered = rpassword::prompt_password(format!("Enter passphrase for SSH key {fingerprint}: "))
            .context("Failed to read SSH key passphrase. A terminal is required.")?;
        if entered.is_empty() {
            anyhow::bail!("SSH key passphrase must not be empty");
        }
        let passphrase = Zeroizing::new(entered);
        passphrases.insert(fingerprint.to_string(), passphrase.clone());
        Ok(passphrase)
    }

    fn surface_unlock_error(error: &anyhow::Error) -> bool {
        let message = error.to_string();
        message == PASSPHRASE_REJECTED
            || message.contains("terminal is required")
            || message.contains("must not be empty")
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
    ) -> Result<Zeroizing<String>> {
        let key = PrivateKey::from_openssh(key_material.as_bytes()).context("Failed to parse OpenSSH private key")?;
        if !key.is_encrypted() {
            return key
                .to_openssh(ssh_key::LineEnding::LF)
                .context("Failed to encode SSH private key");
        }
        let passphrase = Self::passphrase_for(passphrases, fingerprint)?;
        let unlocked = match key.decrypt(passphrase.as_bytes()) {
            | Ok(unlocked) => unlocked,
            | Err(_) => {
                Self::forget_passphrase(passphrases, fingerprint);
                anyhow::bail!("{PASSPHRASE_REJECTED}");
            },
        };
        unlocked
            .to_openssh(ssh_key::LineEnding::LF)
            .context("Failed to encode SSH private key")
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
    passphrases: Arc<Mutex<HashMap<String, Zeroizing<String>>>>,
    fingerprint: String,
    prompt_error: Arc<Mutex<Option<String>>>,
}

impl age::Callbacks for PromptCallbacks {
    fn display_message(&self, message: &str) {
        eprintln!("{message}");
    }

    fn confirm(&self, _message: &str, _yes_string: &str, _no_string: Option<&str>) -> Option<bool> {
        Some(false)
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, _description: &str) -> Option<SecretString> {
        match SshKeyManager::passphrase_for(&self.passphrases, &self.fingerprint) {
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

    #[test]
    fn round_trips_with_a_public_key_and_rejects_the_wrong_private_key() -> Result<()> {
        let (public_key, private_key) = SshKeyManager::generate_ed25519();
        let (_, other_private_key) = SshKeyManager::generate_ed25519();
        let mut manager = SshKeyManager::default();

        let ciphertext = manager.encrypt(&public_key, "sealed value")?;
        assert!(!ciphertext
            .windows(b"sealed value".len())
            .any(|window| window == b"sealed value"));
        assert_eq!(manager.decrypt(&private_key, &ciphertext)?, "sealed value");
        assert!(manager.decrypt(&other_private_key, &ciphertext).is_err());
        assert!(manager.decrypt(&public_key, &ciphertext).is_err());

        let mut tampered = ciphertext;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(manager.decrypt(&private_key, &tampered).is_err());
        Ok(())
    }

    #[test]
    fn decrypts_armored_age_files_with_leading_whitespace() -> Result<()> {
        let (public_key, private_key) = SshKeyManager::generate_ed25519();
        let manager = SshKeyManager::default();
        let binary = manager.encrypt(&public_key, "armored value")?;
        let mut armored = age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)
            .context("armor writer")?;
        armored.write_all(&binary).context("write armor")?;
        let armored = armored.finish().context("finish armor")?;
        let mut padded = b"\n".to_vec();
        padded.extend_from_slice(&armored);

        let mut manager = SshKeyManager::default();
        assert_eq!(manager.decrypt(&private_key, &padded)?, "armored value");
        Ok(())
    }

    #[test]
    fn seals_with_an_encrypted_private_key_without_prompting() {
        let (_, private_key) = SshKeyManager::generate_ed25519();
        let key = PrivateKey::from_openssh(private_key.as_bytes()).expect("parse");
        let encrypted = key
            .encrypt(&mut rand::rngs::OsRng, "test-passphrase")
            .expect("encrypt key");
        let encrypted_private = encrypted
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("encode")
            .to_string();
        let manager = SshKeyManager::default();
        assert!(manager.encrypt(&encrypted_private, "sealed value").is_ok());
    }

    #[test]
    fn decrypts_a_passphrase_protected_key_from_the_cache() -> Result<()> {
        let passphrase = "test-passphrase";
        let (_, encrypted_private) = encrypted_openssh(passphrase, None);
        let fingerprint = SshKeyManager::key_fingerprint(&encrypted_private);
        assert!(fingerprint.starts_with("SHA256:"), "{fingerprint}");

        let mut manager = SshKeyManager::default();
        let ciphertext = manager.encrypt(&encrypted_private, "sealed value")?;
        seed(&manager, &fingerprint, passphrase);

        assert_eq!(manager.decrypt(&encrypted_private, &ciphertext)?, "sealed value");
        Ok(())
    }

    #[test]
    fn rejects_a_cached_wrong_passphrase_without_prompting() {
        let (_, encrypted_private) = encrypted_openssh("test-passphrase", None);
        let mut manager = SshKeyManager::default();
        let ciphertext = manager.encrypt(&encrypted_private, "sealed value").expect("encrypt");
        seed(
            &manager,
            &SshKeyManager::key_fingerprint(&encrypted_private),
            "wrong-passphrase",
        );

        let error = manager.decrypt(&encrypted_private, &ciphertext).unwrap_err();
        assert_eq!(error.to_string(), PASSPHRASE_REJECTED);
    }

    #[test]
    fn decrypts_an_openssh_cipher_that_age_does_not_support() -> Result<()> {
        let passphrase = "test-passphrase";
        let (_, encrypted_private) = encrypted_openssh(passphrase, Some(ssh_key::Cipher::Aes128Cbc));
        let mut manager = SshKeyManager::default();
        let ciphertext = manager.encrypt(&encrypted_private, "sealed value")?;
        seed(
            &manager,
            &SshKeyManager::key_fingerprint(&encrypted_private),
            passphrase,
        );

        assert_eq!(manager.decrypt(&encrypted_private, &ciphertext)?, "sealed value");
        Ok(())
    }

    #[test]
    fn rejects_encrypted_pem_without_prompting() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: \
                   AES-128-CBC,00000000000000000000000000000000\n\nAQID\n-----END RSA PRIVATE KEY-----\n";
        let mut manager = SshKeyManager::default();
        let error = manager.decrypt(pem, b"not-ciphertext").unwrap_err();
        assert!(error.to_string().contains("Encrypted PEM"), "{}", error);
        assert!(error.to_string().contains("not stored"));
    }

    fn encrypted_openssh(passphrase: &str, cipher: Option<ssh_key::Cipher>) -> (String, String) {
        let (public_key, private_key) = SshKeyManager::generate_ed25519();
        let key = PrivateKey::from_openssh(private_key.as_bytes()).expect("parse");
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
        (public_key, encoded)
    }

    fn seed(manager: &SshKeyManager, fingerprint: &str, passphrase: &str) {
        manager
            .passphrases
            .lock()
            .expect("passphrase cache")
            .insert(fingerprint.to_string(), Zeroizing::new(passphrase.to_string()));
    }

    #[test]
    fn encrypts_with_the_private_key_and_rejects_unsupported_algorithms() {
        let (public_key, private_key) = SshKeyManager::generate_ed25519();
        let manager = SshKeyManager::default();
        let from_private = manager.encrypt(&private_key, "sealed value").expect("encrypt");
        let mut manager = SshKeyManager::default();
        assert_eq!(
            manager.decrypt(&private_key, &from_private).expect("decrypt"),
            "sealed value"
        );
        assert!(manager.encrypt("ssh-dss AAAA comment", "sealed value").is_err());
        assert!(public_key.starts_with("ssh-ed25519 "));
    }

    #[test]
    fn rejects_ambiguous_or_unusable_public_keys() {
        let (first_public, _) = SshKeyManager::generate_ed25519();
        let (second_public, _) = SshKeyManager::generate_ed25519();
        let manager = SshKeyManager::default();
        let two_keys = format!("{}\n{}", first_public.trim(), second_public.trim());
        let error = manager.encrypt(&two_keys, "sealed value").unwrap_err();
        assert!(format!("{error:#}").contains("exactly one"), "{error:#}");
        let fido = manager
            .encrypt("sk-ssh-ed25519 AAAA secenv", "sealed value")
            .unwrap_err();
        assert!(format!("{fido:#}").contains("cannot decrypt"), "{fido:#}");
        assert!(manager
            .encrypt("ecdsa-sha2-nistp256 AAAA secenv", "sealed value")
            .is_err());
    }

    #[test]
    fn clears_a_cached_passphrase_and_rejects_encrypted_pkcs8_without_prompting() {
        let passphrase = "test-passphrase";
        let (_, encrypted_private) = encrypted_openssh(passphrase, None);
        let mut manager = SshKeyManager::default();
        let ciphertext = manager.encrypt(&encrypted_private, "sealed value").expect("encrypt");
        seed(
            &manager,
            &SshKeyManager::key_fingerprint(&encrypted_private),
            passphrase,
        );
        manager.clear_cache();

        let error = manager.decrypt(&encrypted_private, &ciphertext).unwrap_err();
        assert!(
            error.to_string().contains("terminal is required"),
            "clearing the cache must not reuse the passphrase or hang: {error}"
        );

        let pkcs8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAQID\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let error = manager.decrypt(pkcs8, b"not-ciphertext").unwrap_err();
        assert!(error.to_string().contains("Encrypted PEM"), "{error}");
    }
}
