//! How much of the host environment a command may see.
//!
//! The command and the cloud CLIs get the same policy. There is no
//! vendor-specific list of variables.

use {
    super::Sources,
    anyhow::{Context, Result},
    serde::Deserialize,
    std::ffi::{OsStr, OsString},
};

/// One `env.keep` entry. It matches a whole variable name.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Pattern(regex::Regex);

impl Pattern {
    fn matches(&self, name: &str) -> bool {
        self.0.is_match(name)
    }
}

impl TryFrom<String> for Pattern {
    type Error = anyhow::Error;

    fn try_from(pattern: String) -> Result<Self> {
        // The group keeps an alternation inside the anchors.
        regex::Regex::new(&format!("^(?:{pattern})$"))
            .map(Self)
            .ok()
            .context("Invalid regex pattern in env.keep")
    }
}

/// Either the whole host environment, or the built-in names and the configured
/// patterns. A config cannot ask for both.
#[derive(Clone, Debug)]
pub(crate) enum Policy {
    Inherit,
    Allowlist(Vec<Pattern>),
}

impl Default for Policy {
    fn default() -> Self {
        Self::Allowlist(Vec::new())
    }
}

impl Policy {
    const BUILTIN: [&'static str; 14] = [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TERM",
        "TMPDIR",
        "TMP",
        "TEMP",
        "USERPROFILE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
    ];

    /// Give `command` what this policy lets through of `host`. A secret source is
    /// never let through.
    pub(crate) fn apply<C>(&self, command: &mut C, host: impl Iterator<Item = (OsString, OsString)>, sources: &Sources)
    where
        C: Receiver,
    {
        if let Self::Allowlist(_) = self {
            command.clear_environment();
            // A name that is not valid Unicode matches nothing.
            for (key, value) in host.filter(|(key, _)| key.to_str().is_some_and(|name| self.passes(name))) {
                command.set_environment(&key, &value);
            }
        }
        for name in sources.names() {
            command.remove_environment(name.as_str());
        }
    }

    /// True when the host variable `name` reaches the command.
    pub(super) fn passes(&self, name: &str) -> bool {
        match self {
            | Self::Inherit => true,
            | Self::Allowlist(patterns) => {
                Self::is_builtin(name) || patterns.iter().any(|pattern| pattern.matches(name))
            },
        }
    }

    fn is_builtin(name: &str) -> bool {
        let same = |candidate: &&str| {
            if cfg!(windows) {
                name.eq_ignore_ascii_case(candidate)
            } else {
                name == *candidate
            }
        };
        Self::BUILTIN.iter().any(same) || name.starts_with("LC_")
    }
}

/// A command whose environment a policy can set.
pub(crate) trait Receiver {
    fn clear_environment(&mut self);
    fn set_environment(&mut self, key: &OsStr, value: &OsStr);
    fn remove_environment(&mut self, key: &str);
}

impl Receiver for std::process::Command {
    fn clear_environment(&mut self) {
        self.env_clear();
    }

    fn set_environment(&mut self, key: &OsStr, value: &OsStr) {
        self.env(key, value);
    }

    fn remove_environment(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl Receiver for tokio::process::Command {
    fn clear_environment(&mut self) {
        self.env_clear();
    }

    fn set_environment(&mut self, key: &OsStr, value: &OsStr) {
        self.env(key, value);
    }

    fn remove_environment(&mut self, key: &str) {
        self.env_remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Host;

    impl Host {
        fn variables(pairs: &[(&str, &str)]) -> impl Iterator<Item = (OsString, OsString)> {
            pairs
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value)))
                .collect::<Vec<_>>()
                .into_iter()
        }

        /// The names of `pairs` that an allowlist of `patterns` lets through.
        fn kept(patterns: &[&str], pairs: &[(&str, &str)]) -> Vec<String> {
            let patterns = patterns
                .iter()
                .map(|pattern| Pattern::try_from(pattern.to_string()).expect("pattern"))
                .collect();
            let mut received = Received::default();
            Policy::Allowlist(patterns).apply(&mut received, Self::variables(pairs), &Sources::default());
            assert!(received.cleared, "an allowlist starts from an empty environment");
            received.names
        }
    }

    /// What a policy did to the environment of a command.
    #[derive(Default)]
    struct Received {
        cleared: bool,
        names: Vec<String>,
    }

    impl Receiver for Received {
        fn clear_environment(&mut self) {
            self.cleared = true;
            self.names.clear();
        }

        fn set_environment(&mut self, key: &OsStr, _value: &OsStr) {
            self.names.push(key.to_string_lossy().into_owned());
        }

        fn remove_environment(&mut self, key: &str) {
            self.names.retain(|name| name != key);
        }
    }

    #[test]
    fn a_pattern_matches_the_whole_name_and_the_default_drops_injection_variables() {
        let names = Host::kept(
            &["PATH", "^LC_.*"],
            &[
                ("PATH", "/usr/bin"),
                ("PATH_SECRET", "nope"),
                ("MY_PATH", "nope"),
                ("LC_ALL", "C"),
                ("LD_PRELOAD", "/tmp/evil.so"),
                ("HOME", "/home/user"),
                ("GITHUB_TOKEN", "token"),
            ],
        );
        assert_eq!(names, ["PATH", "LC_ALL", "HOME"]);
    }

    /// Every branch of an alternation counts, not only the first that matches a
    /// prefix of the name.
    #[test]
    fn an_alternation_keeps_each_of_its_names() {
        let host = [("FOO", "1"), ("FOOBAR", "2"), ("FOOBARBAZ", "3")];
        assert_eq!(Host::kept(&["FOO|FOOBAR"], &host), ["FOO", "FOOBAR"]);
        assert_eq!(Host::kept(&["FOOBAR|FOO"], &host), ["FOO", "FOOBAR"]);
        assert_eq!(Host::kept(&["^AWS_"], &[("AWS_", "1"), ("AWS_PROFILE", "2")]), ["AWS_"]);
        assert_eq!(Host::kept(&["^AWS_.*$"], &[("AWS_PROFILE", "2")]), ["AWS_PROFILE"]);
    }

    #[test]
    fn an_invalid_pattern_is_refused_when_it_is_read() {
        let error = Pattern::try_from("[".to_string()).unwrap_err();
        assert!(error.to_string().contains("Invalid regex"), "{error}");
    }

    #[test]
    fn cloud_variables_are_not_special_cased() {
        let host = [
            ("HOME", "/home/user"),
            ("AWS_PROFILE", "dev"),
            ("CLOUDSDK_CORE_VERBOSITY", "debug"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("HTTPS_PROXY", "http://proxy"),
        ];
        assert_eq!(Host::kept(&[], &host), ["HOME"]);
        assert_eq!(
            Host::kept(&["^AWS_PROFILE$", "^HTTPS_PROXY$"], &host),
            ["HOME", "AWS_PROFILE", "HTTPS_PROXY"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn inherit_keeps_the_host_environment_and_a_source_is_removed_under_either_policy() {
        let sources = Sources::from_pairs(&[("SECENV_TEST_SEALED_SECRET", "secret")]);
        assert!(Policy::Inherit.passes("ANYTHING") && Policy::default().passes("PATH"));
        assert!(!Policy::default().passes("LD_PRELOAD"));
        for (policy, expect_other) in [(Policy::Inherit, "present"), (Policy::default(), "absent")] {
            let mut command = std::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    "[ -z \"${SECENV_TEST_SEALED_SECRET+x}\" ] && printf %s \"${SECENV_TEST_OTHER:+present}\"",
                ])
                .env("SECENV_TEST_SEALED_SECRET", "must-not-leak")
                .env("SECENV_TEST_OTHER", "1");
            policy.apply(&mut command, Host::variables(&[("PATH", "/usr/bin:/bin")]), &sources);
            let output = command.output().expect("failed to run test command");
            assert!(output.status.success(), "{policy:?}");
            let other = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                if other.is_empty() { "absent" } else { "present" },
                expect_other,
                "{policy:?}"
            );
        }
    }
}
