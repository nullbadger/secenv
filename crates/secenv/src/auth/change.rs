//! Authorize one transition of a profile's password protection.

use {
    super::{Operation, PasswordVerifier, Requirements},
    crate::password::Passphrase,
    anyhow::{Context, Result},
    std::io::{IsTerminal, Read},
    zeroize::Zeroizing,
};

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Set,
    Unset,
}

pub(crate) enum Input {
    Terminal,
    Stdin,
}

/// The verifier and encryption credential are always derived from the same input.
struct Replacement {
    verifier: PasswordVerifier,
    password: Passphrase,
}

/// Only `authorize` can produce a change, after all existing checks have passed.
pub(crate) struct Change(Transition);

enum Transition {
    Set {
        current: Option<Passphrase>,
        replacement: Replacement,
    },
    Unset {
        current: Passphrase,
    },
}

impl Change {
    pub(crate) fn authorize(requirements: &Requirements, profile: &str, action: Action, input: Input) -> Result<Self> {
        if matches!(action, Action::Unset) && requirements.password.is_none() {
            anyhow::bail!("Profile '{profile}' has no password to unset");
        }
        requirements.authenticate_system(profile, Operation::ChangePassword)?;
        let (old, new) = match input {
            | Input::Terminal => {
                let old = requirements
                    .password
                    .as_ref()
                    .map(|_| {
                        crate::process::Host::ask_secret(&format!("Enter current password for profile '{profile}': "))
                            .context("Cannot prompt for the current password; use --password-stdin without a terminal")
                    })
                    .transpose()?;
                (old, None)
            },
            | Input::Stdin => {
                let stdin = std::io::stdin();
                if stdin.is_terminal() {
                    anyhow::bail!("--password-stdin requires a pipe or a file");
                }
                let limit = 2 * (PasswordVerifier::MAX_PASSWORD_LEN + 2);
                let mut text = Zeroizing::new(String::with_capacity(limit + 1));
                stdin
                    .lock()
                    .take(limit as u64 + 1)
                    .read_to_string(&mut text)
                    .context("Failed to read password input")?;
                let mut lines = text.lines();
                let mut next = || {
                    lines
                        .next()
                        .map(|line| Zeroizing::new(line.to_owned()))
                        .context("Missing password line on stdin (current password if set, then new password for set)")
                };
                let old = requirements.password.is_some().then(&mut next).transpose()?;
                let new = matches!(action, Action::Set).then(next).transpose()?;
                if text.len() > limit || lines.next().is_some() {
                    anyhow::bail!("Unexpected extra password input");
                }
                (old, new)
            },
        };
        let current = requirements.authenticate_password(profile, old)?;
        match action {
            | Action::Set => {
                let password = match new {
                    | Some(password) => password,
                    | None => PasswordVerifier::prompt_new()?,
                };
                let replacement = Replacement {
                    verifier: PasswordVerifier::generate(&password)?,
                    password: Passphrase::try_from(password)?,
                };
                Ok(Self(Transition::Set { current, replacement }))
            },
            | Action::Unset => Ok(Self(Transition::Unset {
                current: current.context("Profile has no password to unset")?,
            })),
        }
    }

    pub(crate) fn current(&self) -> Option<&Passphrase> {
        match &self.0 {
            | Transition::Set { current, .. } => current.as_ref(),
            | Transition::Unset { current } => Some(current),
        }
    }

    pub(crate) fn target(&self) -> Option<&Passphrase> {
        match &self.0 {
            | Transition::Set { replacement, .. } => Some(&replacement.password),
            | Transition::Unset { .. } => None,
        }
    }

    pub(crate) fn verifier(&self) -> Option<&str> {
        match &self.0 {
            | Transition::Set { replacement, .. } => Some(replacement.verifier.as_str()),
            | Transition::Unset { .. } => None,
        }
    }
}
