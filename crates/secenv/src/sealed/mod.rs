//! Sealed values. A value is stored as the marker `ENC[<algorithm>,<base64>]`,
//! in a profile variable or inside a HOCON or JSON document.

mod document;

pub(crate) use self::document::{Document, Pointer};
use {
    crate::{
        password::Passphrase,
        ssh::{self, Keyring},
    },
    anyhow::{Context, Result},
    base64::Engine,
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
}

/// An encrypted value in its text form, `ENC[<algorithm>,<base64>]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Marker {
    algorithm: Algorithm,
    ciphertext: Vec<u8>,
}

impl Marker {
    const OPENING: &'static str = "ENC[";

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
        let (algorithm, encoded) = Algorithm::ALL
            .into_iter()
            .find_map(|algorithm| {
                let encoded = rest.strip_prefix(algorithm.name())?.strip_prefix(',')?;
                Some((algorithm, encoded))
            })
            .context("Expected ENC[SSH,<base64>] or ENC[ARGON2ID.XCHACHA20.POLY1305,<base64>] marker")?;
        let encoded = encoded
            .strip_suffix(']')
            .context("Sealed marker is missing closing ']'")?;
        if encoded.is_empty() {
            anyhow::bail!("Encrypted payload is empty");
        }
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("Encrypted payload is not valid base64")?;
        Ok(Some(Self { algorithm, ciphertext }))
    }

    pub(crate) fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl std::fmt::Display for Marker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}{},{}]",
            Self::OPENING,
            self.algorithm.name(),
            base64::engine::general_purpose::STANDARD.encode(&self.ciphertext)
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

    pub(crate) fn seal(&self, plaintext: &str, keyring: &Keyring) -> Result<Marker> {
        if plaintext.len() > crate::manifest::MAX_SECRET_BYTES {
            anyhow::bail!("Plaintext exceeds the {} byte limit", crate::manifest::MAX_SECRET_BYTES);
        }
        let ciphertext = match self {
            | Self::Ssh(key) => keyring
                .encrypt(key, plaintext)
                .context("Failed to encrypt sealed value with SSH key")?,
            | Self::Passphrase(passphrase) => passphrase.seal(plaintext)?,
        };
        Ok(Marker {
            algorithm: self.algorithm(),
            ciphertext,
        })
    }

    /// A marker of the other algorithm is refused before any key is used.
    pub(crate) fn open(&self, marker: &Marker, keyring: &mut Keyring) -> Result<Zeroizing<String>> {
        if marker.algorithm != self.algorithm() {
            anyhow::bail!(
                "Sealed marker uses {}, but its secret is configured for {}",
                marker.algorithm.name(),
                self.algorithm().name()
            );
        }
        match self {
            | Self::Ssh(key) => keyring.decrypt(key, &marker.ciphertext),
            | Self::Passphrase(passphrase) => passphrase.open(&marker.ciphertext),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Marker {
        /// A marker whose payload is `text` itself. Nothing can open it.
        pub(crate) fn fake(algorithm: Algorithm, text: &str) -> Self {
            Self {
                algorithm,
                ciphertext: text.as_bytes().to_vec(),
            }
        }

        pub(crate) fn ciphertext(&self) -> &[u8] {
            &self.ciphertext
        }
    }

    impl Secret {
        pub(crate) fn passphrase(text: &str) -> Self {
            Self::Passphrase(Passphrase::of(text))
        }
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
        let mut keyring = Keyring::default();
        let marker = secret.seal("profile-value", &keyring)?;
        assert_eq!(marker.algorithm(), Algorithm::Argon2id);
        assert_eq!(secret.open(&marker, &mut keyring)?.as_str(), "profile-value");
        assert!(Secret::passphrase("another passphrase")
            .open(&marker, &mut keyring)
            .is_err());

        let foreign = Marker::fake(Algorithm::Ssh, "ciphertext");
        let error = secret.open(&foreign, &mut keyring).unwrap_err();
        assert!(
            error.to_string().contains("configured for ARGON2ID.XCHACHA20.POLY1305"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn an_ssh_secret_round_trips_a_marker() -> Result<()> {
        let (public, private) = Keyring::generate_ed25519();
        let mut keyring = Keyring::default();
        let marker = Secret::Ssh(ssh::Key::Material(Zeroizing::new(public))).seal("profile-value", &keyring)?;
        assert_eq!(marker.algorithm(), Algorithm::Ssh);
        let opening = Secret::Ssh(ssh::Key::Material(Zeroizing::new(private)));
        assert_eq!(opening.open(&marker, &mut keyring)?.as_str(), "profile-value");
        Ok(())
    }
}
