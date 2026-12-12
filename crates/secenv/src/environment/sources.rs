//! Variables that hold key material for secenv itself.
//!
//! They are read once and removed from this process, so neither the command nor
//! a provider CLI inherits them.

use {crate::process::Startup, anyhow::Result, serde::Deserialize, std::collections::HashMap, zeroize::Zeroizing};

/// The name of a variable that a config uses as a secret source.
///
/// It is never a variable that secenv itself depends on: a source is removed
/// from this process, and secenv would then lose its own state directory or
/// program search path.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[serde(try_from = "String")]
pub(crate) struct SourceName(String);

impl SourceName {
    const RESERVED: [&'static str; 3] = ["PATH", "HOME", "XDG_STATE_HOME"];

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Windows does not tell `Path` from `PATH`.
    pub(crate) fn names(&self, variable: &str) -> bool {
        if cfg!(windows) {
            self.0.eq_ignore_ascii_case(variable)
        } else {
            self.0 == variable
        }
    }
}

impl TryFrom<String> for SourceName {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self> {
        if name.is_empty() || name.contains('=') || name.contains('\0') {
            anyhow::bail!("Invalid environment variable name for secret source");
        }
        let name = Self(name);
        if let Some(reserved) = Self::RESERVED.into_iter().find(|reserved| name.names(reserved)) {
            anyhow::bail!("'{reserved}' cannot be a secret source: secenv needs it itself");
        }
        Ok(name)
    }
}

impl std::fmt::Display for SourceName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

enum Captured {
    Value(Zeroizing<String>),
    NotUnicode,
}

/// Secret-source values taken from the process environment, which no longer
/// holds them.
#[derive(Default)]
pub(crate) struct Sources {
    names: Vec<SourceName>,
    values: HashMap<SourceName, Captured>,
}

impl Sources {
    /// Copy the named variables, then remove them from this process.
    pub(crate) fn capture(names: impl IntoIterator<Item = SourceName>, _single_thread: &Startup) -> Self {
        let mut names: Vec<_> = names.into_iter().collect();
        names.sort_unstable();
        names.dedup();

        let mut values = HashMap::with_capacity(names.len());
        for name in &names {
            let captured = match std::env::var(name.as_str()) {
                | Ok(value) => Captured::Value(Zeroizing::new(value)),
                | Err(std::env::VarError::NotUnicode(_)) => Captured::NotUnicode,
                | Err(std::env::VarError::NotPresent) => continue,
            };
            values.insert(name.clone(), captured);
        }

        for name in &names {
            // SAFETY: `Startup` exists only on the main thread and only until the async
            // runtime is built. No other thread has been started, so nothing else can
            // read or write the environment.
            unsafe { std::env::remove_var(name.as_str()) };
        }

        Self { names, values }
    }

    pub(crate) fn names(&self) -> &[SourceName] {
        &self.names
    }

    /// The captured value. The error names the variable and never its content.
    pub(crate) fn get(&self, name: &SourceName) -> Result<Zeroizing<String>> {
        match self.values.get(name) {
            | Some(Captured::Value(value)) => Ok(value.clone()),
            | Some(Captured::NotUnicode) => anyhow::bail!("Environment variable '{name}' is not valid Unicode"),
            | None => anyhow::bail!("Environment variable '{name}' is not set"),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let named: Vec<_> = pairs
            .iter()
            .map(|(name, value)| (SourceName::try_from(name.to_string()).expect("source name"), *value))
            .collect();
        Self {
            names: named.iter().map(|(name, _)| name.clone()).collect(),
            values: named
                .into_iter()
                .map(|(name, value)| (name, Captured::Value(Zeroizing::new(value.to_string()))))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_name_is_never_a_variable_secenv_needs() {
        assert_eq!(
            SourceName::try_from("SECENV_SSH_KEY".to_string()).unwrap().as_str(),
            "SECENV_SSH_KEY"
        );
        for invalid in ["", "A=B", "A\0B"] {
            assert!(SourceName::try_from(invalid.to_string()).is_err(), "{invalid:?}");
        }
        for reserved in ["PATH", "HOME", "XDG_STATE_HOME"] {
            let error = SourceName::try_from(reserved.to_string()).unwrap_err();
            assert!(error.to_string().contains("secenv needs it itself"), "{error}");
        }
    }

    #[test]
    fn a_captured_value_is_returned_and_an_error_names_only_the_variable() {
        let sources = Sources::from_pairs(&[("SECENV_TEST_ONLY", "secret")]);
        let recorded = SourceName::try_from("SECENV_TEST_ONLY".to_string()).unwrap();
        assert_eq!(sources.get(&recorded).unwrap().as_str(), "secret");
        assert_eq!(sources.names(), [recorded]);

        let other = SourceName::try_from("OTHER".to_string()).unwrap();
        let missing = sources.get(&other).unwrap_err();
        assert_eq!(missing.to_string(), "Environment variable 'OTHER' is not set");

        let mut sources = Sources::default();
        sources.values.insert(other.clone(), Captured::NotUnicode);
        let invalid = sources.get(&other).unwrap_err();
        assert_eq!(invalid.to_string(), "Environment variable 'OTHER' is not valid Unicode");
    }
}
