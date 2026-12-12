//! A HOCON or JSON document whose strings can be sealed markers.

use {
    super::{Algorithm, Marker, Secret},
    crate::auth::{change::Change, Session},
    anyhow::{Context, Result},
    hocon::{Hocon, HoconLoader},
    serde_json::Value,
    zeroize::{Zeroize, Zeroizing},
};

/// An RFC 6901 JSON Pointer. `serde_json` looks up a pointer but also accepts
/// malformed escapes as literal keys. Check the syntax before selecting a key.
#[derive(Clone)]
pub(crate) struct Pointer(String);

impl std::str::FromStr for Pointer {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        if !text.is_empty() && !text.starts_with('/') {
            anyhow::bail!("A JSON Pointer must be empty or start with '/'");
        }
        if text.split('~').skip(1).any(|part| !part.starts_with(['0', '1'])) {
            anyhow::bail!("A JSON Pointer must escape '~' as '~0' and '/' in a key as '~1'");
        }
        Ok(Self(text.to_owned()))
    }
}

impl std::fmt::Display for Pointer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0.escape_default())
    }
}

/// A persistent change to one document string. Wrapping takes an existing
/// marker, whereas ordinary sealing refuses to encrypt a marker as plaintext.
pub(crate) enum Edit {
    Seal(Pointer),
    Wrap(Pointer),
}

/// A parsed document. Before it is sealed and after it is unsealed, its strings
/// are secrets, so they are wiped when it is dropped.
pub(crate) struct Document(Value);

impl Drop for Document {
    fn drop(&mut self) {
        Self::wipe(&mut self.0);
    }
}

impl Document {
    pub(crate) const MAX_BYTES: usize = 32 * 1024 * 1024;

    /// Change only quoted marker strings. Reparse and reverse the substitutions
    /// in memory to prove that the rest of the document still means the same thing.
    pub(crate) fn reprotect(text: &str, change: &Change, algorithm: Algorithm) -> Result<Zeroizing<String>> {
        let mut original = Self::parse(text)?;
        let literals = regex::Regex::new(r#"(?s)\x22{3}.*?\x22{3}|\x22(?:\\.|[^\x22\\])*\x22|//[^\n]*|#[^\n]*"#)?;
        let mut rewritten = Zeroizing::new(String::with_capacity(text.len()));
        let mut cursor = 0;
        // The protected side uniquely identifies each wrapping. Repeated inner
        // markers can have distinct outer salts, including when we remove them.
        let mut by_envelope = std::collections::HashMap::new();
        for token in literals.find_iter(text) {
            let literal = token.as_str();
            if !literal.starts_with('"') {
                continue;
            }
            let value = if let Some(triple) = literal.strip_prefix("\"\"\"").and_then(|s| s.strip_suffix("\"\"\"")) {
                Zeroizing::new(triple.to_owned())
            } else {
                Zeroizing::new(serde_json::from_str::<String>(literal).context("Unsupported quoted document string")?)
            };
            let Some(marker) = Marker::parse(&value)? else { continue };
            let replacement = marker.reprotect(change, algorithm)?.to_string();
            rewritten.push_str(&text[cursor..token.start()]);
            rewritten.push('"');
            rewritten.push_str(&replacement);
            rewritten.push('"');
            if rewritten.len() > Self::MAX_BYTES {
                anyhow::bail!("Updated sealed document exceeds the byte limit");
            }
            if change.target().is_some() {
                by_envelope.insert(replacement, value);
            } else {
                by_envelope.insert(value.to_string(), Zeroizing::new(replacement));
            }
            cursor = token.end();
        }
        rewritten.push_str(&text[cursor..]);
        let mut check = Self::parse(&rewritten)?;
        let protected = if change.target().is_some() {
            &mut check
        } else {
            &mut original
        };
        // A source being prepared for `seal --path` may not have any markers yet.
        let mut changed = 0;
        Self::open_markers(&mut protected.0, "$", &mut changed, &mut |marker| {
            by_envelope
                .get(&marker.to_string())
                .cloned()
                .context("Cannot update an indirect marker")
        })?;
        if check.0 != original.0 {
            anyhow::bail!("Password edit changes other document fields");
        }
        Ok(rewritten)
    }

    /// JSON is read as JSON. Anything else is read as HOCON, without access to the
    /// environment and without substitutions.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        Self::reject_substitutions(text)?;
        if let Ok(value) = serde_json::from_str(text) {
            return Ok(Self(value));
        }
        let parsed = Self::parse_hocon(text)
            .ok()
            .context("Failed to parse document as HOCON or JSON")?;
        Self::convert(parsed, "$")
    }

    /// Replace every marker by its plaintext. A document without a marker is an
    /// error: it was not sealed, or it is not the file the config means.
    pub(crate) fn unseal(&mut self, secret: &Secret, session: &mut Session) -> Result<()> {
        self.unseal_with(|marker| secret.open(marker, session))
    }

    fn unseal_with(&mut self, mut open: impl FnMut(&Marker) -> Result<Zeroizing<String>>) -> Result<()> {
        let mut opened = 0;
        Self::open_markers(&mut self.0, "$", &mut opened, &mut open)?;
        if opened == 0 {
            anyhow::bail!("Document contains no supported ENC[<algorithm>,<base64>] values");
        }
        Ok(())
    }

    fn string_at(&mut self, pointer: &Pointer) -> Result<&mut String> {
        let target = self
            .0
            .pointer_mut(&pointer.0)
            .with_context(|| format!("JSON Pointer '{}' does not select a value", pointer))?;
        let Value::String(text) = target else {
            anyhow::bail!("JSON Pointer '{}' must select a string value", pointer);
        };
        Ok(text)
    }

    pub(crate) fn edit(&mut self, edit: &Edit, secret: &Secret, session: &mut Session) -> Result<Marker> {
        match edit {
            | Edit::Seal(pointer) => self.seal_at(pointer, |plaintext| secret.seal(plaintext, session)),
            | Edit::Wrap(pointer) => {
                let text = self.string_at(pointer)?;
                let original = Marker::parse(text)?.context("--wrap requires an existing sealed marker")?;
                let marker = secret.wrap(&original, session)?;
                *text = marker.to_string();
                Ok(marker)
            },
        }
    }

    fn seal_at(&mut self, pointer: &Pointer, seal: impl FnOnce(&str) -> Result<Marker>) -> Result<Marker> {
        let plaintext = self.string_at(pointer)?;
        if Marker::parse(plaintext)
            .with_context(|| format!("JSON Pointer '{}' selects a malformed sealed value", pointer))?
            .is_some()
        {
            anyhow::bail!("JSON Pointer '{}' already contains a sealed value", pointer);
        }

        let marker = seal(plaintext)?;
        plaintext.zeroize();
        *plaintext = marker.to_string();
        Ok(marker)
    }

    /// The document as canonical JSON, which is also valid HOCON.
    pub(crate) fn render(&self) -> Result<Zeroizing<String>> {
        let mut rendered =
            Zeroizing::new(serde_json::to_string_pretty(&self.0).context("Failed to serialize document")?);
        rendered.push('\n');
        Ok(rendered)
    }

    /// A substitution can copy a decrypted value into another field, and it can
    /// alias the plaintext that is about to be sealed.
    fn reject_substitutions(text: &str) -> Result<()> {
        if text.contains("${") && serde_json::from_str::<Value>(text).is_err() {
            anyhow::bail!(
                "Sealed documents do not support HOCON substitutions. Duplicate the ENC[...] marker instead of using \
                 ${{...}}, which can copy a decrypted value into another field."
            );
        }
        Ok(())
    }

    fn parse_hocon(text: &str) -> std::result::Result<Hocon, hocon::Error> {
        let parse = |text| {
            HoconLoader::new()
                .no_system()
                .strict()
                .load_str(text)
                .and_then(|loader| loader.hocon())
        };

        match parse(text) {
            | Ok(value) => Ok(value),
            | Err(_) if !text.trim_start().starts_with(['{', '[']) => parse(&format!("{{\n{}\n}}", text)),
            | Err(error) => Err(error),
        }
    }

    /// Every level is a `Document`, so what was converted so far is wiped when a
    /// later value fails.
    fn convert(value: Hocon, path: &str) -> Result<Self> {
        match value {
            | Hocon::String(string) => Ok(Self(Value::String(string))),
            | Hocon::Array(values) => {
                let mut converted = Vec::with_capacity(values.len());
                for (index, value) in values.into_iter().enumerate() {
                    match Self::convert(value, &format!("{path}[{index}]")) {
                        | Ok(value) => converted.push(value.into_value()),
                        | Err(error) => {
                            drop(Self(Value::Array(converted)));
                            return Err(error);
                        },
                    }
                }
                Ok(Self(Value::Array(converted)))
            },
            | Hocon::Hash(values) => {
                let mut converted = serde_json::Map::with_capacity(values.len());
                for (key, value) in values {
                    match Self::convert(value, &Self::member(path, &key)) {
                        | Ok(value) => {
                            converted.insert(key, value.into_value());
                        },
                        | Err(error) => {
                            drop(Self(Value::Object(converted)));
                            return Err(error);
                        },
                    }
                }
                Ok(Self(Value::Object(converted)))
            },
            | Hocon::Integer(value) => Ok(Self(Value::Number(value.into()))),
            | Hocon::Real(value) => {
                let number = serde_json::Number::from_f64(value)
                    .with_context(|| format!("Non-finite number at {} cannot be represented as JSON", path))?;
                Ok(Self(Value::Number(number)))
            },
            | Hocon::Boolean(value) => Ok(Self(Value::Bool(value))),
            | Hocon::Null => Ok(Self(Value::Null)),
            | Hocon::BadValue(_) => anyhow::bail!("Invalid value at {path}"),
        }
    }

    fn into_value(mut self) -> Value {
        std::mem::replace(&mut self.0, Value::Null)
    }

    /// The path of an object member, for an error message. A key comes from the
    /// document, so a control character in it is escaped.
    fn member(path: &str, key: &str) -> String {
        format!("{path}.{}", key.escape_default())
    }

    fn open_markers(
        value: &mut Value,
        path: &str,
        opened: &mut usize,
        open: &mut impl FnMut(&Marker) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        match value {
            | Value::String(string) => {
                if let Some(marker) =
                    Marker::parse(string).with_context(|| format!("Invalid sealed value at {}", path))?
                {
                    let mut plaintext =
                        open(&marker).with_context(|| format!("Failed to decrypt sealed value at {}", path))?;
                    *string = std::mem::take(&mut *plaintext);
                    *opened += 1;
                }
            },
            | Value::Array(values) => {
                for (index, value) in values.iter_mut().enumerate() {
                    Self::open_markers(value, &format!("{path}[{index}]"), opened, open)?;
                }
            },
            | Value::Object(values) => {
                for (key, value) in values {
                    Self::open_markers(value, &Self::member(path, key), opened, open)?;
                }
            },
            | Value::Null | Value::Bool(_) | Value::Number(_) => {},
        }
        Ok(())
    }

    fn wipe(value: &mut Value) {
        match value {
            | Value::String(value) => value.zeroize(),
            | Value::Array(values) => values.iter_mut().for_each(Self::wipe),
            | Value::Object(values) => values.values_mut().for_each(Self::wipe),
            | Value::Null | Value::Bool(_) | Value::Number(_) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::sealed::Algorithm};

    impl Document {
        /// A stand-in for decryption: each marker becomes `decrypted:<its payload>`.
        pub(crate) fn unseal_by_echo(&mut self) -> Result<()> {
            self.unseal_with(|marker| {
                let payload = std::str::from_utf8(marker.ciphertext())?;
                Ok(Zeroizing::new(format!("decrypted:{payload}")))
            })
        }

        fn unsealed_by_echo(text: &str) -> Result<Zeroizing<String>> {
            let mut document = Self::parse(text)?;
            document.unseal_by_echo()?;
            document.render()
        }

        fn echoed(text: &str) -> Result<Value> {
            Ok(serde_json::from_str(&Self::unsealed_by_echo(text)?)?)
        }

        fn marker(payload: &str) -> String {
            Marker::fake(Algorithm::Ssh, payload).to_string()
        }
    }

    #[test]
    fn decrypts_marked_hocon_values() -> Result<()> {
        let document = format!(
            r#"
            database {{
              host = "localhost"
              password = "{}"
              replicas = [{{ password = "{}" }}]
              port = 5432
            }}
            "#,
            Document::marker("primary"),
            Document::marker("replica")
        );

        let value = Document::echoed(&document)?;
        assert_eq!(value["database"]["host"], "localhost");
        assert_eq!(value["database"]["password"], "decrypted:primary");
        assert_eq!(value["database"]["replicas"][0]["password"], "decrypted:replica");
        assert_eq!(value["database"]["port"], 5432);
        Ok(())
    }

    #[test]
    fn decrypts_marked_json_values() -> Result<()> {
        let document = serde_json::json!({
            "enabled": true,
            "token": Document::marker("json-token"),
            "untouched": "ordinary value",
        })
        .to_string();

        let value = Document::echoed(&document)?;
        assert_eq!(value["enabled"], true);
        assert_eq!(value["token"], "decrypted:json-token");
        assert_eq!(value["untouched"], "ordinary value");
        Ok(())
    }

    #[test]
    fn unseals_with_a_passphrase_and_refuses_a_secret_of_the_other_algorithm() -> Result<()> {
        let secret = Secret::passphrase("correct horse battery staple");
        let mut session = Session::default();
        let text = serde_json::json!({
            "token": secret.seal("password-encrypted", &session)?.to_string(),
        })
        .to_string();

        let mut document = Document::parse(&text)?;
        document.unseal(&secret, &mut session)?;
        let value: Value = serde_json::from_str(&document.render()?)?;
        assert_eq!(value["token"], "password-encrypted");

        let ssh = Secret::Ssh(crate::ssh::Key::Material(Zeroizing::new("not-an-ssh-key".to_string())));
        let mismatch = Document::parse(&text)?.unseal(&ssh, &mut session).unwrap_err();
        assert!(format!("{mismatch:#}").contains("configured for SSH"), "{mismatch:#}");
        Ok(())
    }

    #[test]
    fn rejects_missing_and_malformed_markers() {
        let no_marker = Document::unsealed_by_echo(r#"key = "ordinary value""#).unwrap_err();
        assert!(no_marker.to_string().contains("contains no supported"));

        let malformed = Document::unsealed_by_echo(r#"key = "ENC[other,value]""#).unwrap_err();
        assert!(format!("{:#}", malformed).contains("Expected ENC[SSH,<base64>]"));

        let invalid_base64 = Document::unsealed_by_echo(r#"key = "ENC[SSH,not-base64!]""#).unwrap_err();
        assert!(format!("{:#}", invalid_base64).contains("Encrypted payload is not valid base64"));

        let trailing_garbage =
            Document::unsealed_by_echo(&format!(r#"{{ key = "{}" }} !!!"#, Document::marker("secret"))).unwrap_err();
        assert!(format!("{:#}", trailing_garbage).contains("Failed to parse document"));
    }

    /// A marker with a space in front of it was passed on as plaintext, as long as
    /// the document held one real marker.
    #[test]
    fn a_near_marker_beside_a_real_one_is_an_error() {
        let text = serde_json::json!({
            "real": Document::marker("value-one"),
            "admin_password": format!(" {}", Document::marker("value-two")),
        })
        .to_string();
        let error = Document::unsealed_by_echo(&text).unwrap_err();
        assert!(format!("{error:#}").contains("$.admin_password"), "{error:#}");
    }

    #[test]
    fn does_not_expand_system_environment_substitutions() {
        let document = format!("secret = \"{}\"\nparent_path = ${{PATH}}", Document::marker("secret"));
        let error = Document::unsealed_by_echo(&document).unwrap_err();
        assert!(format!("{:#}", error).contains("HOCON substitutions"));
    }

    #[test]
    fn seals_a_string_selected_by_json_pointer() -> Result<()> {
        let existing = Document::marker("existing");
        let mut document = Document::parse(&format!(
            r#"
            database {{
              password = "plaintext"
              existing = "{existing}"
            }}
            "#
        ))?;

        let new_marker = document.seal_at(&"/database/password".parse()?, |plaintext| {
            assert_eq!(plaintext, "plaintext");
            Ok(Marker::fake(Algorithm::Ssh, "new-marker"))
        })?;
        let value: Value = serde_json::from_str(&document.render()?)?;
        assert_eq!(value["database"]["password"], new_marker.to_string());
        assert_eq!(value["database"]["existing"], existing);
        Ok(())
    }

    #[test]
    fn a_pointer_selects_the_root_or_an_escaped_key() -> Result<()> {
        for (text, pointer) in [(r#""text""#, ""), (r#"{"a/b":[{"~":"text"}]}"#, "/a~1b/0/~0")] {
            let mut document = Document::parse(text)?;
            document.seal_at(&pointer.parse()?, |plaintext| {
                assert_eq!(plaintext, "text");
                Ok(Marker::fake(Algorithm::Ssh, "new-marker"))
            })?;
            assert!(!document.render()?.contains("text"));
        }
        Ok(())
    }

    #[test]
    fn json_pointer_sealing_rejects_non_strings_and_sealed_values() -> Result<()> {
        let unused = |_: &str| -> Result<Marker> { Ok(Marker::fake(Algorithm::Ssh, "unused")) };
        let pointer = "/value".parse()?;

        let non_string = Document::parse(r#"value = 1"#)?.seal_at(&pointer, unused).unwrap_err();
        assert!(format!("{:#}", non_string).contains("must select a string"));

        let missing = Document::parse(r#"value = "x""#)?
            .seal_at(&"/other".parse()?, unused)
            .unwrap_err();
        assert!(format!("{:#}", missing).contains("does not select a value"));

        let already_sealed = Document::parse(&format!(r#"value = "{}""#, Document::marker("existing")))?
            .seal_at(&pointer, unused)
            .unwrap_err();
        assert!(format!("{:#}", already_sealed).contains("already contains a sealed value"));

        let substitution = Document::parse(
            r#"value = "plaintext"
               copy = ${value}"#,
        )
        .err()
        .context("a substitution was accepted")?;
        assert!(format!("{:#}", substitution).contains("HOCON substitutions"));

        // In JSON, `${` is two characters of a string.
        assert!(Document::parse(r#"{"value":"${literal}"}"#)?
            .seal_at(&pointer, unused)
            .is_ok());
        Ok(())
    }

    /// A key comes from the document. It must not be able to write to the terminal
    /// through an error message.
    #[test]
    fn a_control_character_in_a_key_is_escaped_in_an_error() {
        let text = "{\"x\\u001b[2K\": \"ENC[SSH,not-base64!]\"}";
        let error = Document::unsealed_by_echo(text).unwrap_err();
        let message = format!("{error:#}");
        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(message.contains("\\u{1b}"), "{message:?}");
    }
}
