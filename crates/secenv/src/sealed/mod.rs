//! Sealed values. A value is stored as the marker `ENC[<algorithm>,<base64>]`,
//! in a profile variable or inside a HOCON or JSON document.

mod document;

pub(crate) use self::document::{Document, Edit, Pointer};
use {
    crate::{
        auth::{change::Change, Session},
        password::{Envelope, Passphrase},
        ssh::{self, Keyring},
    },
    anyhow::{Context, Result},
    base64::{display::Base64Display, engine::general_purpose::STANDARD, Engine},
    std::fmt::{self, Write},
    zeroize::Zeroizing,
};

/// How a marker's payload is encrypted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    Ssh,
    Argon2id,
}

impl Algorithm {
    const ALL: [Self; 2] = [Self::Ssh, Self::Argon2id];

    /// The name inside a marker.
    pub(crate) fn name(self) -> &'static str {
        match self {
            | Self::Ssh => "SSH",
            | Self::Argon2id => "ARGON2ID.XCHACHA20.POLY1305",
        }
    }

    /// Read compatibility for the original envelopes over raw ciphertext.
    fn combined_name(self) -> &'static str {
        match self {
            | Self::Ssh => "SSH+PASSWORD.V1",
            | Self::Argon2id => "ARGON2ID.XCHACHA20.POLY1305+PASSWORD.V1",
        }
    }

    pub(crate) fn require(self, expected: Self) -> Result<()> {
        if self != expected {
            anyhow::bail!(
                "Sealed marker uses {}, but its secret is configured for {}",
                self.name(),
                expected.name()
            );
        }
        Ok(())
    }
}

/// The only marker that can go inside a password envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    algorithm: Algorithm,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl Entry {
    fn wrap(&self, password: &Passphrase) -> Result<Marker> {
        // Allocate once: the intermediate marker would otherwise leave copies
        // of the key-only ciphertext behind on reallocation.
        let encoded = base64::encoded_len(self.ciphertext.len(), true).context("Sealed value is too large")?;
        let mut text = Zeroizing::new(String::with_capacity(
            "ENC[,]".len() + self.algorithm.name().len() + encoded,
        ));
        write!(text, "{self}")?;
        Envelope::wrap(password, Marker::PASSWORD, text.as_bytes()).map(Marker::Password)
    }

    fn from_envelope(envelope: &Envelope, password: &Passphrase) -> Result<Self> {
        let bytes = envelope
            .open(password, Marker::PASSWORD)
            .context("Failed to authenticate sealed value with the profile password")?;
        let text = std::str::from_utf8(&bytes).context("Invalid inner marker encoding")?;
        // Parse exactly once. Neither plaintext nor a second password envelope
        // can satisfy the requirement for an independently encrypted entry.
        let Some(Marker::Entry(entry)) = Marker::parse(text)? else {
            anyhow::bail!("Password envelope must contain exactly one entry marker");
        };
        Ok(entry)
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ENC[{},{}]",
            self.algorithm.name(),
            Base64Display::new(&self.ciphertext, &STANDARD)
        )
    }
}

/// Only an unwrapped entry or a legacy combined label reveals the algorithm.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Marker {
    Entry(Entry),
    Password(Envelope),
    Combined { algorithm: Algorithm, envelope: Envelope },
}

impl Marker {
    const OPENING: &'static str = "ENC[";
    const PASSWORD: &'static str = "PASSWORD.V1";

    /// `None` for text that is not a marker.
    ///
    /// Text that starts like a marker and is not exactly one is an error. It would
    /// otherwise pass through as if it were plaintext, and the command would get
    /// ciphertext text where it expects a secret.
    pub(crate) fn parse(text: &str) -> Result<Option<Self>> {
        let looks_like_one = text
            .trim()
            .get(..Self::OPENING.len())
            .is_some_and(|opening| opening.eq_ignore_ascii_case(Self::OPENING));
        if !looks_like_one {
            return Ok(None);
        }
        let rest = text
            .strip_prefix(Self::OPENING)
            .filter(|_| text == text.trim())
            .context(
                "A sealed marker must be exactly ENC[<algorithm>,<base64>], with no space around it and in upper case",
            )?;
        let (label, encoded) = rest
            .split_once(',')
            .context("Expected ENC[SSH,<base64>] or another supported marker")?;
        let encoded = encoded
            .strip_suffix(']')
            .context("Sealed marker is missing closing ']'")?;
        if encoded.is_empty() {
            anyhow::bail!("Encrypted payload is empty");
        }
        let decode = || {
            STANDARD
                .decode(encoded)
                .context("Encrypted payload is not valid base64")
        };
        let marker = if label == Self::PASSWORD {
            Self::Password(Envelope::try_from(decode()?)?)
        } else if let Some(algorithm) = Algorithm::ALL.into_iter().find(|a| a.name() == label) {
            Self::Entry(Entry {
                algorithm,
                ciphertext: Zeroizing::new(decode()?),
            })
        } else if let Some(algorithm) = Algorithm::ALL.into_iter().find(|a| a.combined_name() == label) {
            Self::Combined {
                algorithm,
                envelope: Envelope::try_from(decode()?)?,
            }
        } else {
            anyhow::bail!("Expected ENC[SSH,<base64>] or another supported marker");
        };
        Ok(Some(marker))
    }

    pub(crate) fn visible_algorithm(&self) -> Option<Algorithm> {
        match self {
            | Self::Entry(entry) => Some(entry.algorithm),
            | Self::Combined { algorithm, .. } => Some(*algorithm),
            | Self::Password(_) => None,
        }
    }

    /// Authenticate only the outer layer. Changing it does not require the
    /// entry key, a provider call, or a copy of the application plaintext.
    fn entry(&self, password: Option<&Passphrase>) -> Result<std::borrow::Cow<'_, Entry>> {
        use std::borrow::Cow;
        match (self, password) {
            | (Self::Entry(entry), None) => Ok(Cow::Borrowed(entry)),
            | (Self::Password(envelope), Some(password)) => Entry::from_envelope(envelope, password).map(Cow::Owned),
            | (Self::Combined { algorithm, envelope }, Some(password)) => Ok(Cow::Owned(Entry {
                algorithm: *algorithm,
                ciphertext: envelope
                    .open(password, algorithm.combined_name())
                    .context("Failed to authenticate sealed value with the profile password")?,
            })),
            | (Self::Password(_) | Self::Combined { .. }, None) => {
                anyhow::bail!("Password-protected marker requires auth.password")
            },
            | (Self::Entry(_), Some(_)) => {
                anyhow::bail!("Marker lacks profile password protection. Migrate it with `secenv seal --wrap`")
            },
        }
    }

    pub(crate) fn reprotect(&self, change: &Change, algorithm: Algorithm) -> Result<Self> {
        // Explicit `set` can finish a migration from a verifier-only profile.
        // Ordinary unlock still refuses mixed protection, as does `unset`.
        if let (Self::Entry(entry), Some(password)) = (self, change.target()) {
            entry.algorithm.require(algorithm)?;
            return entry.wrap(password);
        }
        let entry = self.entry(change.current())?;
        entry.algorithm.require(algorithm)?;
        match change.target() {
            | Some(password) => entry.wrap(password),
            | None => Ok(Self::Entry(entry.into_owned())),
        }
    }
}

impl fmt::Display for Marker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (label, envelope) = match self {
            | Self::Entry(entry) => return entry.fmt(formatter),
            | Self::Password(envelope) => (Self::PASSWORD, envelope),
            | Self::Combined { algorithm, envelope } => (algorithm.combined_name(), envelope),
        };
        write!(
            formatter,
            "ENC[{label},{}]",
            Base64Display::new(envelope.bytes(), &STANDARD)
        )
    }
}

/// The key material that makes and opens markers of one algorithm.
pub(crate) enum Secret {
    Ssh(ssh::Key),
    Passphrase(Passphrase),
}

impl Secret {
    pub(crate) fn algorithm(&self) -> Algorithm {
        match self {
            | Self::Ssh(_) => Algorithm::Ssh,
            | Self::Passphrase(_) => Algorithm::Argon2id,
        }
    }

    pub(crate) fn seal(&self, plaintext: &str, session: &Session) -> Result<Marker> {
        if plaintext.len() > crate::manifest::MAX_SECRET_BYTES {
            anyhow::bail!("Plaintext exceeds the {} byte limit", crate::manifest::MAX_SECRET_BYTES);
        }
        let ciphertext = match self {
            | Self::Ssh(key) => session
                .keyring
                .encrypt(key, plaintext)
                .context("Failed to encrypt sealed value with SSH key")?,
            | Self::Passphrase(passphrase) => passphrase.seal(plaintext)?,
        };
        let entry = Entry {
            algorithm: self.algorithm(),
            ciphertext: Zeroizing::new(ciphertext),
        };
        match session.password() {
            | Some(password) => entry.wrap(password),
            | None => Ok(Marker::Entry(entry)),
        }
    }

    /// The profile and the marker must agree. Never retry a failed envelope as
    /// key-only ciphertext, or silently accept a legacy value in a protected profile.
    pub(crate) fn open(&self, marker: &Marker, session: &mut Session) -> Result<Zeroizing<String>> {
        let entry = marker.entry(session.password())?;
        self.decrypt(&entry, &mut session.keyring)
    }

    /// Explicit migration only. Authenticate the original with its own key
    /// before preserving its exact ciphertext and recipient set.
    pub(crate) fn wrap(&self, marker: &Marker, session: &mut Session) -> Result<Marker> {
        let Marker::Entry(entry) = marker else {
            anyhow::bail!("Marker already has profile password protection");
        };
        let (password, keyring) = session.wrapping_keys()?;
        drop(
            self.decrypt(entry, keyring)
                .context("Failed to verify original sealed value")?,
        );
        entry.wrap(password)
    }

    fn decrypt(&self, entry: &Entry, keyring: &mut Keyring) -> Result<Zeroizing<String>> {
        entry.algorithm.require(self.algorithm())?;
        match self {
            | Self::Ssh(key) => keyring.decrypt(key, &entry.ciphertext),
            | Self::Passphrase(passphrase) => passphrase.open(&entry.ciphertext),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Marker {
        /// A marker whose payload is `text` itself. Nothing can open it.
        pub(crate) fn fake(algorithm: Algorithm, text: &str) -> Self {
            Self::Entry(Entry {
                algorithm,
                ciphertext: Zeroizing::new(text.as_bytes().to_vec()),
            })
        }

        pub(crate) fn ciphertext(&self) -> &[u8] {
            match self {
                | Self::Entry(entry) => &entry.ciphertext,
                | Self::Password(envelope) | Self::Combined { envelope, .. } => envelope.bytes(),
            }
        }
    }

    impl Secret {
        pub(crate) fn passphrase(text: &str) -> Self {
            Self::Passphrase(Passphrase::of(text))
        }
    }

    impl Session {
        fn verified(password: &str) -> Result<Self> {
            use crate::auth::{Operation, PasswordVerifier, Requirements};
            let verifier = PasswordVerifier::generate(password)?;
            let requirements: Requirements =
                serde_json::from_value(serde_json::json!({"password": verifier.as_str()}))?;
            requirements.enforce("example", Operation::Unlock, Some(Zeroizing::new(password.to_owned())))
        }
    }

    /// Independent known-answer fixture: OpenSSL ARGON2ID and libsodium's
    /// crypto_aead_xchacha20poly1305_ietf_encrypt. Both layers deliberately
    /// use bytes 0..16 for the salt and 16..40 for the nonce.
    #[test]
    fn independently_encrypted_password_envelope_and_inner_value_are_compatible() -> Result<()> {
        let legacy = Marker::parse(concat!(
            "ENC[ARGON2ID.XCHACHA20.POLY1305,",
            "AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJieHvKflKvepZvnJ5iRwMJmDKPyF9OpnFhbYe88YJXe9aHU2]"
        ))?
        .unwrap();
        let combined = Marker::parse(concat!(
            "ENC[ARGON2ID.XCHACHA20.POLY1305+PASSWORD.V1,",
            "AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJifQpdAk0WS/0RqhZ4QC0AEHtIf8CQfWHMi/",
            "TT2VOc0gZpt0abAoVV303a65IdLXMq7XGLTVO4ZElnEte4vF/mhzcKazA9HZhYDmOKSNN5shdURJRvvkDUl5hHS3]"
        ))?
        .unwrap();
        let protected = Marker::parse(concat!(
            "ENC[PASSWORD.V1,",
            "AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJieU65J9kzL9mFObJ8onhE9B+tSlWibyJ47n",
            "GX2+EeEIVMUFCdBKFjWXuHhcznS8rkzylgp9W5FMXrdXzlp3VloyIAavlo6UgV7GH6YWle3QjgQH6EJbDkLt/Lci",
            "8KMjISgfpgppLzz4YXqVU1StMFwrGCQ3M8hISAJhQqo7BAPmchZb4XzJYNGM5cmHt2ZPoGDVEmdrYg==]"
        ))?
        .unwrap();
        let key = Secret::passphrase("inner-example");
        let mut session = Session::verified("profile-example")?;
        assert_eq!(
            key.open(&legacy, &mut Session::default())?.as_str(),
            "synthetic example\n"
        );
        assert_eq!(key.open(&combined, &mut session)?.as_str(), "synthetic example\n");
        assert!(key.open(&combined, &mut Session::default()).is_err());
        assert_eq!(key.open(&protected, &mut session)?.as_str(), "synthetic example\n");
        assert!(key.open(&legacy, &mut session).is_err());
        assert!(key.open(&protected, &mut Session::default()).is_err());
        assert!(Secret::passphrase("wrong").open(&protected, &mut session).is_err());
        assert!(key.open(&protected, &mut Session::verified("different")?).is_err());
        // Relabeling cannot turn an envelope into an ordinary passphrase payload,
        // even for a caller that knows the profile password.
        let stripped =
            Marker::parse(&protected.to_string().replace("PASSWORD.V1", Algorithm::Argon2id.name()))?.unwrap();
        assert!(Secret::passphrase("profile-example")
            .open(&stripped, &mut Session::default())
            .is_err());
        Ok(())
    }

    #[test]
    fn authenticated_envelope_requires_exactly_one_inner_entry_marker() -> Result<()> {
        let password = Passphrase::of("example");
        let nested = Marker::fake(Algorithm::Ssh, "payload");
        let Marker::Entry(entry) = nested else { unreachable!() };
        let protected = entry.wrap(&password)?.to_string();
        for invalid in [
            b"not a marker".as_slice(),
            b"\xff",
            b"ENC[SSH,]",
            b"ENC[SSH,YQ==]ENC[SSH,Yg==]",
            protected.as_bytes(),
        ] {
            let envelope = Envelope::wrap(&password, Marker::PASSWORD, invalid)?;
            assert!(Entry::from_envelope(&envelope, &password).is_err());
        }
        Ok(())
    }

    #[test]
    fn wrapping_preserves_the_inner_ciphertext_and_authenticates_every_part() -> Result<()> {
        let (public, private) = Keyring::generate_ed25519();
        let mut session = Session::verified("profile-password")?;
        let public = Secret::Ssh(ssh::Key::Material(Zeroizing::new(public)));
        let private = Secret::Ssh(ssh::Key::Material(Zeroizing::new(private)));
        let legacy = public.seal("secret", &Session::default())?;
        let combined = Envelope::wrap(session.password().unwrap(), "SSH+PASSWORD.V1", legacy.ciphertext())?;
        let old = Marker::parse(&format!("ENC[SSH+PASSWORD.V1,{}]", STANDARD.encode(combined.bytes())))?.unwrap();
        assert_eq!(private.open(&old, &mut session)?.as_str(), "secret");
        assert!(private.wrap(&old, &mut session).is_err());
        let wrapped = private.wrap(&legacy, &mut session)?;
        let second = private.wrap(&legacy, &mut session)?;
        assert_ne!(&wrapped.ciphertext()[1..17], &second.ciphertext()[1..17]);
        assert_ne!(&wrapped.ciphertext()[17..41], &second.ciphertext()[17..41]);
        let Marker::Password(envelope) = &wrapped else {
            panic!("expected envelope")
        };
        let inner = envelope.open(session.password().unwrap(), "PASSWORD.V1")?;
        assert_eq!(inner.as_slice(), legacy.to_string().as_bytes());
        assert_eq!(wrapped.visible_algorithm(), None);
        assert!(!wrapped
            .ciphertext()
            .windows(inner.len())
            .any(|part| part == inner.as_slice()));
        assert_eq!(private.open(&wrapped, &mut session)?.as_str(), "secret");
        let text = wrapped.to_string();
        assert!(Marker::parse(&text.replace(".V1", ".V2")).is_err());
        let mismatch = Secret::passphrase("any").open(&wrapped, &mut session).unwrap_err();
        assert!(mismatch
            .to_string()
            .contains("uses SSH, but its secret is configured for ARGON2ID"));
        let relabeled = Marker::parse(&text.replace("PASSWORD.V1", "SSH+PASSWORD.V1"))?.unwrap();
        let error = private.open(&relabeled, &mut session).unwrap_err();
        assert!(error.to_string().contains("authenticate sealed value"));
        let parse = |bytes: &[u8]| {
            Marker::parse(&format!(
                "ENC[PASSWORD.V1,{}]",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            ))
        };
        let mut unsupported = wrapped.ciphertext().to_vec();
        unsupported[0] += 1;
        assert!(parse(&unsupported).is_err());
        assert!(parse(&unsupported[..40]).is_err());
        for index in [1, 17, 41, wrapped.ciphertext().len() - 1] {
            let mut changed = wrapped.ciphertext().to_vec();
            changed[index] ^= 1;
            let error = private.open(&parse(&changed)?.unwrap(), &mut session).unwrap_err();
            assert!(error.to_string().contains("authenticate sealed value"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn a_marker_round_trips_through_its_text_form() -> Result<()> {
        for algorithm in Algorithm::ALL {
            let marker = Marker::fake(algorithm, "ciphertext");
            let text = marker.to_string();
            assert!(text.starts_with(&format!("ENC[{},", algorithm.name())), "{text}");
            assert_eq!(Marker::parse(&text)?, Some(marker));
        }
        assert_eq!(Marker::parse("ordinary value")?, None);
        assert_eq!(Marker::parse("")?, None);
        assert_eq!(Marker::parse("an ENC[SSH,AAAA] inside a sentence")?, None);
        Ok(())
    }

    #[test]
    fn a_malformed_marker_is_an_error() {
        for (text, expected) in [
            ("ENC[other,value]", "Expected ENC[SSH,<base64>]"),
            ("ENC[SSH,not-base64!]", "not valid base64"),
            ("ENC[SSH,]", "payload is empty"),
            ("ENC[SSH,AAAA", "missing closing"),
            ("ENC[SSHAAAA]", "Expected ENC[SSH,<base64>]"),
        ] {
            let error = Marker::parse(text).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{text}: {error:#}");
        }
    }

    /// Each of these was passed on as plaintext before: the command received the
    /// ciphertext text, and the unlock exited 0.
    #[test]
    fn text_that_only_looks_like_a_marker_is_an_error() {
        let marker = Marker::fake(Algorithm::Ssh, "ciphertext").to_string();
        for near_miss in [
            format!(" {marker}"),
            format!("{marker} "),
            format!("\t{marker}\n"),
            marker.to_lowercase(),
            marker.replacen("ENC[", "Enc[", 1),
        ] {
            let error = Marker::parse(&near_miss).unwrap_err();
            assert!(error.to_string().contains("exactly ENC["), "{near_miss:?}: {error}");
        }
    }

    #[test]
    fn a_secret_opens_only_markers_of_its_own_algorithm() -> Result<()> {
        let secret = Secret::passphrase("correct horse battery staple");
        let mut session = Session::default();
        let marker = secret.seal("profile-value", &session)?;
        assert_eq!(marker.visible_algorithm(), Some(Algorithm::Argon2id));
        assert_eq!(secret.open(&marker, &mut session)?.as_str(), "profile-value");
        assert!(Secret::passphrase("another passphrase")
            .open(&marker, &mut session)
            .is_err());

        let foreign = Marker::fake(Algorithm::Ssh, "ciphertext");
        let error = secret.open(&foreign, &mut session).unwrap_err();
        assert!(
            error.to_string().contains("configured for ARGON2ID.XCHACHA20.POLY1305"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn an_ssh_secret_round_trips_a_marker() -> Result<()> {
        let (public, private) = Keyring::generate_ed25519();
        let mut session = Session::default();
        let marker = Secret::Ssh(ssh::Key::Material(Zeroizing::new(public))).seal("profile-value", &session)?;
        assert_eq!(marker.visible_algorithm(), Some(Algorithm::Ssh));
        let opening = Secret::Ssh(ssh::Key::Material(Zeroizing::new(private)));
        assert_eq!(opening.open(&marker, &mut session)?.as_str(), "profile-value");
        Ok(())
    }
}
