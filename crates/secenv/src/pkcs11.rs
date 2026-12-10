//! PKCS#11 tokens that hold an SSH encryption key, such as a YubiKey PIV key.
//!
//! FIDO resident keys (`sk-ssh-ed25519`, `sk-ecdsa-*`) can sign but cannot
//! decrypt. A token key used here must be an RSA key that can perform
//! RSA-OAEP. On a YubiKey that is the PIV key-management slot, whose PKCS#11
//! id is usually `03`. The PIN is prompted for and is never written to config.

use {
    crate::manifest::Pkcs11Key,
    age::DecryptError,
    age_core::format::{FileKey, Stanza},
    anyhow::{Context, Result},
    base64::Engine,
    cryptoki::{
        context::{CInitializeArgs, CInitializeFlags, Pkcs11},
        mechanism::{
            rsa::{PkcsMgfType, PkcsOaepParams, PkcsOaepSource},
            Mechanism, MechanismType,
        },
        object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
        session::{Session, UserType},
        types::AuthPin,
    },
    sha2::{Digest, Sha256},
    std::{
        collections::HashMap,
        io::Read,
        sync::{Arc, Mutex},
    },
    zeroize::{Zeroize, Zeroizing},
};

const SSH_RSA_OAEP_LABEL: &[u8] = b"age-encryption.org/v1/ssh-rsa";
const SSH_RSA_RECIPIENT_TAG: &str = "ssh-rsa";

pub(crate) struct Pkcs11Session {
    pins: Arc<Mutex<HashMap<String, Zeroizing<String>>>>,
}

impl Pkcs11Session {
    pub(crate) fn new(pins: Arc<Mutex<HashMap<String, Zeroizing<String>>>>) -> Self {
        Self { pins }
    }

    pub(crate) fn public_key_line(&self, spec: &Pkcs11Key) -> Result<String> {
        Ok(self.open(spec)?.public_line)
    }

    pub(crate) fn decrypt(&self, spec: &Pkcs11Key, ciphertext: &[u8]) -> Result<String> {
        let opened = self.open(spec)?;
        let identity = TokenIdentity {
            session: &opened.session,
            key: opened.private_key,
            tag: Self::ssh_tag(&opened.ssh_blob),
        };
        let ciphertext = ciphertext.trim_ascii_start();
        let reader = age::armor::ArmoredReader::new(ciphertext);
        let decryptor = age::Decryptor::new(reader).context("Failed to parse SSH-encrypted data")?;
        let mut plaintext = Vec::new();
        {
            let mut reader = decryptor
                .decrypt(std::iter::once(&identity as &dyn age::Identity))
                .context("Failed to decrypt SSH-encrypted data with the PKCS#11 token")?;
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

    fn open(&self, spec: &Pkcs11Key) -> Result<OpenedToken> {
        spec.validate()?;
        let pkcs11 = Pkcs11::new(spec.module.clone()).context("Failed to load PKCS#11 module")?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .context("Failed to initialize PKCS#11 module")?;
        let slot = Self::select_slot(&pkcs11, spec)?;
        let session = pkcs11
            .open_ro_session(slot)
            .context("Failed to open a PKCS#11 session")?;
        Self::login(&session, &pkcs11, slot, spec, &self.pins)?;
        let private_key = Self::find_private_key(&session, spec)?;
        let (modulus, exponent) = Self::rsa_components(&session, spec, private_key)?;
        let ssh_blob = Self::ssh_rsa_blob(&exponent, &modulus);
        let public_line = format!(
            "ssh-rsa {}",
            base64::engine::general_purpose::STANDARD.encode(&ssh_blob)
        );
        Ok(OpenedToken {
            session,
            private_key,
            ssh_blob,
            public_line,
        })
    }
}

struct OpenedToken {
    session: Session,
    private_key: ObjectHandle,
    ssh_blob: Vec<u8>,
    public_line: String,
}

pub(crate) struct TokenIdentity<'a> {
    session: &'a Session,
    key: ObjectHandle,
    tag: [u8; 4],
}

impl age::Identity for TokenIdentity<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != SSH_RSA_RECIPIENT_TAG {
            return None;
        }
        let tag = Pkcs11Session::decode_tag(stanza.args.first()?)?;
        if tag != self.tag {
            return None;
        }
        Some(Pkcs11Session::decrypt_file_key(self.session, self.key, &stanza.body))
    }
}

impl Pkcs11Session {
    fn decrypt_file_key(session: &Session, key: ObjectHandle, body: &[u8]) -> Result<FileKey, DecryptError> {
        let params = PkcsOaepParams::new(
            MechanismType::SHA256,
            PkcsMgfType::MGF1_SHA256,
            PkcsOaepSource::data_specified(SSH_RSA_OAEP_LABEL),
        );
        let mut plaintext = session
            .decrypt(&Mechanism::RsaPkcsOaep(params), key, body)
            .map_err(|_| DecryptError::DecryptionFailed)?;
        let file_key = FileKey::try_init_with_mut(|file_key| {
            if plaintext.len() == file_key.len() {
                file_key.copy_from_slice(&plaintext);
                Ok(())
            } else {
                Err(DecryptError::DecryptionFailed)
            }
        });
        plaintext.zeroize();
        file_key
    }

    fn select_slot(pkcs11: &Pkcs11, spec: &Pkcs11Key) -> Result<cryptoki::slot::Slot> {
        let slots = pkcs11.get_slots_with_token().context("Failed to list PKCS#11 tokens")?;
        if slots.is_empty() {
            anyhow::bail!("No PKCS#11 token is present. Insert the token and try again.");
        }
        if let Some(index) = spec.slot {
            let slot = slots.get(index as usize).with_context(|| {
                format!(
                    "PKCS#11 slot {} is not present. {} token(s) are available.",
                    index,
                    slots.len()
                )
            })?;
            if let Some(serial) = spec.serial.as_deref() {
                let info = pkcs11.get_token_info(*slot).context("Failed to read PKCS#11 token")?;
                if !Self::serial_matches(info.serial_number(), serial) {
                    anyhow::bail!("PKCS#11 slot {index} does not have serial '{serial}'");
                }
            }
            return Ok(*slot);
        }
        if let Some(serial) = spec.serial.as_deref() {
            for slot in slots {
                let info = pkcs11.get_token_info(slot).context("Failed to read PKCS#11 token")?;
                if Self::serial_matches(info.serial_number(), serial) {
                    return Ok(slot);
                }
            }
            anyhow::bail!("No PKCS#11 token with serial '{serial}' is present");
        }
        if slots.len() == 1 {
            return Ok(slots[0]);
        }
        anyhow::bail!(
            "More than one PKCS#11 token is present. Set pkcs11.slot or pkcs11.serial so the token is unambiguous."
        );
    }

    fn login(
        session: &Session,
        pkcs11: &Pkcs11,
        slot: cryptoki::slot::Slot,
        spec: &Pkcs11Key,
        pins: &Arc<Mutex<HashMap<String, Zeroizing<String>>>>,
    ) -> Result<()> {
        let info = pkcs11.get_token_info(slot).context("Failed to read PKCS#11 token")?;
        if info.protected_authentication_path() {
            session
                .login(UserType::User, None)
                .context("PKCS#11 token did not accept its protected PIN prompt")?;
            return Ok(());
        }

        let cache_key = Self::pin_cache_key(spec, info.serial_number());
        let mut pins = pins.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pin) = pins.get(&cache_key) {
            let auth = AuthPin::new(pin.to_string().into_boxed_str());
            return session
                .login(UserType::User, Some(&auth))
                .context("Cached PKCS#11 PIN was rejected. A wrong PIN counts against the token retry limit.");
        }

        let label = info.label().trim();
        let prompt = if label.is_empty() {
            "Enter PKCS#11 token PIN: ".to_string()
        } else {
            format!("Enter PIN for PKCS#11 token '{label}': ")
        };
        let pin = Zeroizing::new(
            rpassword::prompt_password(prompt).context("Failed to read PKCS#11 PIN. A terminal is required.")?,
        );
        if pin.is_empty() {
            anyhow::bail!("PKCS#11 PIN must not be empty");
        }
        let auth = AuthPin::new(pin.to_string().into_boxed_str());
        session.login(UserType::User, Some(&auth)).map_err(|error| {
            anyhow::anyhow!(
            "PKCS#11 login failed: {error}. The PIN was not saved. A wrong PIN counts against the token retry limit \
             and can lock the token."
        )
        })?;
        pins.insert(cache_key, pin);
        Ok(())
    }

    fn find_private_key(session: &Session, spec: &Pkcs11Key) -> Result<ObjectHandle> {
        let mut template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::RSA),
        ];
        if let Some(id) = spec.id.as_deref() {
            template.push(Attribute::Id(Self::parse_id(id)?));
        }
        if let Some(label) = spec.label.as_deref() {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        let handles = session
            .find_objects(&template)
            .context("Failed to search the PKCS#11 token for an RSA private key")?;
        let decrypting = handles
            .iter()
            .copied()
            .filter(|handle| Self::can_decrypt(session, *handle))
            .collect::<Vec<_>>();
        let selected = if !decrypting.is_empty() { decrypting } else { handles };
        match selected.as_slice() {
            | [handle] => Ok(*handle),
            | [] => {
                anyhow::bail!(
                "No RSA private key on the PKCS#11 token matches this id and label. FIDO keys such as sk-ssh-ed25519 \
                 cannot decrypt. On a YubiKey, generate an RSA key in the PIV key-management slot (id 03)."
            )
            },
            | _ => {
                anyhow::bail!(
                    "The PKCS#11 token has more than one RSA private key. Set pkcs11.id or pkcs11.label to select one."
                )
            },
        }
    }

    fn can_decrypt(session: &Session, handle: ObjectHandle) -> bool {
        session
            .get_attributes(handle, &[AttributeType::Decrypt])
            .ok()
            .and_then(|attributes| {
                attributes.into_iter().find_map(|attribute| match attribute {
                    | Attribute::Decrypt(value) => Some(value),
                    | _ => None,
                })
            })
            .unwrap_or(true)
    }

    fn rsa_components(session: &Session, spec: &Pkcs11Key, private_key: ObjectHandle) -> Result<(Vec<u8>, Vec<u8>)> {
        if let Some(components) = Self::read_components(session, private_key) {
            return Ok(components);
        }
        let mut template = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::RSA),
        ];
        if let Some(id) = spec.id.as_deref() {
            template.push(Attribute::Id(Self::parse_id(id)?));
        }
        if let Some(label) = spec.label.as_deref() {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        let handles = session
            .find_objects(&template)
            .context("Failed to search the PKCS#11 token for the RSA public key")?;
        for handle in handles {
            if let Some(components) = Self::read_components(session, handle) {
                return Ok(components);
            }
        }
        anyhow::bail!("PKCS#11 token did not provide the RSA modulus and public exponent");
    }

    fn read_components(session: &Session, handle: ObjectHandle) -> Option<(Vec<u8>, Vec<u8>)> {
        let attributes = session
            .get_attributes(handle, &[AttributeType::Modulus, AttributeType::PublicExponent])
            .ok()?;
        let mut modulus = None;
        let mut exponent = None;
        for attribute in attributes {
            match attribute {
                | Attribute::Modulus(value) => modulus = Some(value),
                | Attribute::PublicExponent(value) => exponent = Some(value),
                | _ => {},
            }
        }
        Some((modulus?, exponent?))
    }

    fn parse_id(id: &str) -> Result<Vec<u8>> {
        let hex = id.trim().trim_start_matches("0x").trim_start_matches("0X");
        if hex.is_empty() || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
            anyhow::bail!("PKCS#11 id '{id}' must be hex, such as 03 for a YubiKey PIV key-management key");
        }
        let hex = if hex.len() % 2 == 1 {
            format!("0{hex}")
        } else {
            hex.to_string()
        };
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).context("PKCS#11 id is not valid hex"))
            .collect()
    }

    fn serial_matches(token_serial: &str, expected: &str) -> bool {
        token_serial.trim().eq_ignore_ascii_case(expected.trim())
    }

    fn pin_cache_key(spec: &Pkcs11Key, serial: &str) -> String {
        format!(
            "pkcs11:{}:{}:{}:{}:{}",
            spec.module,
            spec.slot.map(|slot| slot.to_string()).unwrap_or_default(),
            serial.trim(),
            spec.id.as_deref().unwrap_or_default(),
            spec.label.as_deref().unwrap_or_default()
        )
    }

    pub(crate) fn ssh_rsa_blob(exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
        let mut blob = Self::ssh_string(b"ssh-rsa");
        blob.extend(Self::ssh_mpint(exponent));
        blob.extend(Self::ssh_mpint(modulus));
        blob
    }

    fn ssh_tag(blob: &[u8]) -> [u8; 4] {
        let digest = Sha256::digest(blob);
        let mut tag = [0; 4];
        tag.copy_from_slice(&digest[..4]);
        tag
    }

    fn decode_tag(argument: &str) -> Option<[u8; 4]> {
        let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(argument)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(argument))
            .ok()?;
        if decoded.len() != 4 {
            return None;
        }
        let mut tag = [0; 4];
        tag.copy_from_slice(&decoded);
        Some(tag)
    }

    fn ssh_string(data: &[u8]) -> Vec<u8> {
        let mut encoded = (data.len() as u32).to_be_bytes().to_vec();
        encoded.extend_from_slice(data);
        encoded
    }

    fn ssh_mpint(value: &[u8]) -> Vec<u8> {
        let mut stripped = value;
        while stripped.len() > 1 && stripped[0] == 0 {
            stripped = &stripped[1..];
        }
        if stripped.first().is_some_and(|byte| byte & 0x80 != 0) {
            let mut padded = vec![0];
            padded.extend_from_slice(stripped);
            return Self::ssh_string(&padded);
        }
        Self::ssh_string(stripped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_an_ssh_rsa_public_key() {
        let blob = Pkcs11Session::ssh_rsa_blob(&[0x01, 0x00, 0x01], &[0x80, 0x01]);
        let line = format!("ssh-rsa {}", base64::engine::general_purpose::STANDARD.encode(&blob));
        let key = ssh_key::PublicKey::from_openssh(&line).expect("public key");
        assert!(matches!(key.algorithm(), ssh_key::Algorithm::Rsa { .. }));
        assert_eq!(Pkcs11Session::ssh_tag(&blob).len(), 4);
    }

    #[test]
    fn parses_yubikey_style_key_ids() -> Result<()> {
        assert_eq!(Pkcs11Session::parse_id("03")?, vec![0x03]);
        assert_eq!(Pkcs11Session::parse_id("0x03")?, vec![0x03]);
        assert_eq!(Pkcs11Session::parse_id("3")?, vec![0x03]);
        assert!(Pkcs11Session::parse_id("zz").is_err());
        assert!(Pkcs11Session::parse_id("").is_err());
        assert!(Pkcs11Session::parse_id("0x").is_err());
        Ok(())
    }

    #[test]
    fn matches_token_serials_and_builds_a_stable_pin_cache_key() {
        assert!(Pkcs11Session::serial_matches("  AbC123  ", "abc123"));
        assert!(!Pkcs11Session::serial_matches("abc123", "abc124"));

        let spec = crate::manifest::Pkcs11Key {
            module: "/opt/homebrew/lib/libykcs11.dylib".to_string(),
            id: Some("03".to_string()),
            label: None,
            serial: Some("ignored-here".to_string()),
            slot: Some(1),
        };
        assert_eq!(
            Pkcs11Session::pin_cache_key(&spec, "  123456  "),
            "pkcs11:/opt/homebrew/lib/libykcs11.dylib:1:123456:03:"
        );
        spec.validate().expect("valid token spec");
        assert!(crate::manifest::Pkcs11Key {
            module: String::new(),
            id: None,
            label: None,
            serial: None,
            slot: None,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn decodes_only_four_byte_recipient_tags() {
        assert_eq!(Pkcs11Session::decode_tag("AQIDBA"), Some([1, 2, 3, 4]));
        assert_eq!(Pkcs11Session::decode_tag("AQIDBA=="), Some([1, 2, 3, 4]));
        assert_eq!(Pkcs11Session::decode_tag("AAAA"), None);
        assert_eq!(Pkcs11Session::decode_tag("!!!"), None);
    }
}
