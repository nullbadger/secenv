//! The environment of the command: the variables a profile adds, the host
//! variables a policy lets through, and the variables that are secret sources.

mod policy;
mod sources;

pub(crate) use self::{
    policy::{Pattern, Policy, Receiver},
    sources::{SourceName, Sources},
};
use {
    anyhow::{Context, Result},
    serde::Deserialize,
    std::collections::HashMap,
    zeroize::Zeroizing,
};

/// The name of a variable that secenv sets: a shell identifier.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(try_from = "String")]
pub(crate) struct Name(String);

impl Name {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Name {
    type Error = anyhow::Error;

    /// The rejected text is not repeated. In a line without `=` it is the value.
    fn try_from(name: String) -> Result<Self> {
        let mut characters = name.chars();
        let valid = matches!(characters.next(), Some(first) if first.is_ascii_alphabetic() || first == '_')
            && characters.all(|character| character.is_ascii_alphanumeric() || character == '_');
        if !valid {
            anyhow::bail!(
                "Invalid environment variable name: use letters, digits and '_', and do not start with a digit"
            );
        }
        Ok(Self(name))
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The variables a profile gives to the command. No value holds a null byte,
/// which neither a process environment nor a shell can carry.
#[derive(Default)]
pub(crate) struct Variables {
    values: HashMap<Name, Zeroizing<String>>,
}

impl Variables {
    /// The error names the variable and never its value.
    pub(crate) fn insert(&mut self, name: Name, value: Zeroizing<String>) -> Result<()> {
        if value.contains('\0') {
            anyhow::bail!("Environment value for '{name}' contains a null byte");
        }
        self.values.insert(name, value);
        Ok(())
    }

    /// Add every assignment of an env file.
    pub(crate) fn extend_from(&mut self, text: &str) -> Result<()> {
        if text.len() > crate::manifest::MAX_SECRET_BYTES {
            anyhow::bail!(
                "Environment source exceeds the {} byte limit",
                crate::manifest::MAX_SECRET_BYTES
            );
        }
        for (line_number, line) in text.lines().enumerate() {
            let added = Assignment::parse(line).and_then(|assignment| match assignment {
                | Some(assignment) => self.insert(assignment.name, assignment.value),
                | None => Ok(()),
            });
            added.with_context(|| format!("Malformed line {} in env source", line_number + 1))?;
        }
        Ok(())
    }

    /// An env file must not bring back a variable that is a secret source.
    pub(crate) fn remove_sources(&mut self, sources: &[SourceName]) {
        self.values
            .retain(|name, _| !sources.iter().any(|source| source.names(name.as_str())));
    }

    /// Set the environment of `command`: what `policy` lets through of the host
    /// environment, without any secret source, and then these variables.
    ///
    /// A variable that the profile itself defines is the only way for the name of
    /// a secret source to reach the command.
    pub(crate) fn apply<C: Receiver>(&self, command: &mut C, policy: &Policy, sources: &Sources) {
        policy.apply(command, std::env::vars_os(), sources);
        for (name, value) in &self.values {
            command.set_environment(name.as_str().as_ref(), value.as_str().as_ref());
        }
    }

    /// The `PATH` that the command gets: the one of the profile, or else the one
    /// of the host when `policy` lets it through. A program is looked up in it.
    pub(crate) fn search_path(&self, policy: &Policy) -> Option<std::ffi::OsString> {
        const PATH: &str = "PATH";
        let own = self.values.iter().find(|(name, _)| name.as_str() == PATH);
        match own {
            | Some((_, value)) => Some(value.as_str().into()),
            | None => std::env::var_os(PATH).filter(|_| policy.passes(PATH)),
        }
    }

    /// One `export` line per variable, for `eval`.
    pub(crate) fn exports(&self) -> impl Iterator<Item = Export<'_>> {
        self.values.iter().map(|(name, value)| Export {
            name,
            value: value.as_str(),
        })
    }
}

/// A variable as a shell statement. Name and value are single-quoted, so the
/// shell expands nothing in them.
pub(crate) struct Export<'a> {
    name: &'a Name,
    value: &'a str,
}

impl Export<'_> {
    /// Write `text` in single quotes, piece by piece. No second copy of a secret
    /// is made on the way.
    fn quote(text: &str, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("'")?;
        for (index, piece) in text.split('\'').enumerate() {
            if index > 0 {
                formatter.write_str("'\\''")?;
            }
            formatter.write_str(piece)?;
        }
        formatter.write_str("'")
    }
}

impl std::fmt::Display for Export<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("export ")?;
        Self::quote(self.name.as_str(), formatter)?;
        formatter.write_str("=")?;
        Self::quote(self.value, formatter)
    }
}

/// One `NAME=value` line of an env file.
struct Assignment {
    name: Name,
    value: Zeroizing<String>,
}

impl Assignment {
    /// `None` for a blank line or a comment.
    fn parse(line: &str) -> Result<Option<Self>> {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let line = Self::strip_export_prefix(line);
        let (name, raw_value) = line.split_once('=').context("missing '='")?;
        Ok(Some(Self {
            name: Name::try_from(name.to_string())?,
            value: Zeroizing::new(Self::unquote(raw_value)?),
        }))
    }

    fn strip_export_prefix(line: &str) -> &str {
        let Some(rest) = line.strip_prefix("export") else {
            return line;
        };
        if rest.starts_with(char::is_whitespace) {
            rest.trim_start()
        } else {
            line
        }
    }

    fn unquote(raw: &str) -> Result<String> {
        if let Some(rest) = raw.strip_prefix('\'') {
            let Some(value) = rest.strip_suffix('\'') else {
                anyhow::bail!("Unclosed single quote in environment value");
            };
            if value.contains('\'') {
                anyhow::bail!("Single-quoted environment value contains a quote");
            }
            return Ok(value.to_string());
        }
        if raw.starts_with('"') {
            return Self::unescape_double_quoted(raw);
        }
        Ok(raw.to_string())
    }

    fn unescape_double_quoted(raw: &str) -> Result<String> {
        let mut characters = raw.chars();
        if characters.next() != Some('"') {
            anyhow::bail!("Expected a double-quoted environment value");
        }
        let mut value = String::new();
        while let Some(character) = characters.next() {
            if character == '"' {
                if characters.next().is_some() {
                    anyhow::bail!("Trailing data after a double-quoted environment value");
                }
                return Ok(value);
            }
            if character != '\\' {
                value.push(character);
                continue;
            }
            match characters.next() {
                | Some('\\') => value.push('\\'),
                | Some('"') => value.push('"'),
                | Some('n') => value.push('\n'),
                | Some('t') => value.push('\t'),
                | Some(_) => anyhow::bail!("Unsupported escape in environment value"),
                | None => anyhow::bail!("Unclosed escape in environment value"),
            }
        }
        anyhow::bail!("Unclosed double quote in environment value")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Variables {
        fn get(&self, name: &str) -> Option<&str> {
            self.values
                .iter()
                .find(|(candidate, _)| candidate.as_str() == name)
                .map(|(_, value)| value.as_str())
        }

        pub(crate) fn set(&mut self, name: &str, value: &str) {
            let name = Name::try_from(name.to_string()).expect("variable name");
            self.insert(name, Zeroizing::new(value.to_string()))
                .expect("variable value");
        }
    }

    #[test]
    fn a_name_is_a_shell_identifier() {
        for valid in ["VALID_NAME", "_x", "a1"] {
            assert!(Name::try_from(valid.to_string()).is_ok(), "{valid}");
        }
        for invalid in ["", "1INVALID", "A-B", "A B", "A=B", "É"] {
            assert!(Name::try_from(invalid.to_string()).is_err(), "{invalid}");
        }
    }

    #[test]
    fn an_env_file_is_parsed_line_by_line() -> Result<()> {
        let mut variables = Variables::default();
        variables.extend_from("# comment\nexport QUOTED='already quoted'\nPLAIN=value\nSPACED= value\n")?;
        assert_eq!(variables.get("QUOTED"), Some("already quoted"));
        assert_eq!(variables.get("PLAIN"), Some("value"));
        assert_eq!(variables.get("SPACED"), Some(" value"));
        assert!(Variables::default()
            .extend_from("TOKEN=\"line1\nLD_PRELOAD=/tmp/evil.so\"")
            .is_err());

        let error = Variables::default().extend_from("MISSING").unwrap_err();
        assert!(format!("{error:#}").contains("missing '='"), "{error:#}");
        Ok(())
    }

    /// A URL in place of an assignment is taken for a name up to its first `=`.
    /// The error must not repeat it.
    #[test]
    fn a_malformed_line_is_reported_by_number_and_not_by_content() {
        let error = Variables::default()
            .extend_from("OK=1\npostgres://user:hunter2@db.internal/app?sslmode=require\n")
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("line 2"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn an_export_line_survives_the_shell() {
        let mut variables = Variables::default();
        variables.set("QUOTED", "it's $(id)");
        let lines: Vec<_> = variables.exports().map(|export| export.to_string()).collect();
        assert_eq!(lines, ["export 'QUOTED'='it'\\''s $(id)'"]);

        variables.set("QUOTED", "''");
        let lines: Vec<_> = variables.exports().map(|export| export.to_string()).collect();
        assert_eq!(lines, ["export 'QUOTED'=''\\'''\\'''"]);
    }

    /// A process environment ends a value at the first null byte, and a shell
    /// drops it. Such a value is refused before anything is rendered for it.
    #[test]
    fn a_value_with_a_null_byte_is_refused_by_name_only() {
        let mut variables = Variables::default();
        let name = Name::try_from("TOKEN".to_string()).unwrap();
        let error = variables
            .insert(name, Zeroizing::new("hunter2\0tail".to_string()))
            .unwrap_err();
        assert_eq!(error.to_string(), "Environment value for 'TOKEN' contains a null byte");
        assert_eq!(variables.get("TOKEN"), None);

        let error = variables.extend_from("OK=1\nTOKEN=\"hunter2\0tail\"\n").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("line 2") && message.contains("null byte"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }

    /// The host variable goes, the env-file value goes, and a value that the
    /// profile sets under the same name stays.
    #[cfg(unix)]
    #[test]
    fn only_a_variable_of_the_profile_can_carry_the_name_of_a_secret_source() -> Result<()> {
        let sources = Sources::from_pairs(&[("SECENV_TEST_SEALED_SECRET", "captured")]);
        let policy = Policy::default();
        let run = |variables: &Variables, script: &str| -> Result<bool> {
            let mut command = std::process::Command::new("/bin/sh");
            command
                .args(["-c", script])
                .env("SECENV_TEST_SEALED_SECRET", "inherited");
            variables.apply(&mut command, &policy, &sources);
            Ok(command.status()?.success())
        };

        let mut variables = Variables::default();
        variables.extend_from("SECENV_TEST_SEALED_SECRET=from-env-file\n")?;
        variables.remove_sources(sources.names());
        assert!(run(&variables, "[ -z \"${SECENV_TEST_SEALED_SECRET+x}\" ]")?);

        variables.set("SECENV_TEST_SEALED_SECRET", "explicit");
        assert!(run(&variables, "[ \"$SECENV_TEST_SEALED_SECRET\" = explicit ]")?);
        Ok(())
    }

    #[test]
    fn a_program_is_looked_up_in_the_path_of_the_profile_or_of_the_host() {
        let host = std::env::var_os("PATH");
        let mut variables = Variables::default();
        assert_eq!(variables.search_path(&Policy::default()), host);
        assert_eq!(variables.search_path(&Policy::Inherit), host);

        variables.set("PATH", "/profile/bin:/usr/bin");
        assert_eq!(
            variables.search_path(&Policy::default()),
            Some("/profile/bin:/usr/bin".into())
        );
    }

    #[test]
    fn a_secret_source_is_removed_from_the_profile_variables() -> Result<()> {
        let sources = Sources::from_pairs(&[("SECENV_TEST_SEALED_SECRET", "captured")]);
        let mut variables = Variables::default();
        variables.extend_from("SECENV_TEST_SEALED_SECRET=from-env-file\nKEPT=1\n")?;
        variables.remove_sources(sources.names());
        assert_eq!(variables.get("SECENV_TEST_SEALED_SECRET"), None);
        assert_eq!(variables.get("KEPT"), Some("1"));
        Ok(())
    }
}
