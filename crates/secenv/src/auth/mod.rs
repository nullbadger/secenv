//! Optional gates that are evaluated before a profile is unlocked or sealed.
//!
//! `system` asks the operating system to authenticate the current user. On
//! macOS that is biometrics or the account password, which this process never
//! reads. On Linux it is the `sudo` PAM stack, and a password it asks for is
//! read from the terminal. `password` is a separate Argon2id verifier. The
//! password must be supplied for that invocation and is not stored.

mod system;

use {
    crate::process::Host,
    anyhow::{Context, Result},
    argon2::{
        password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier as _, SaltString},
        Argon2, ARGON2ID_IDENT,
    },
    serde::Deserialize,
    std::fmt,
    zeroize::Zeroizing,
};

/// What a gated profile is about to be used for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Operation {
    Unlock,
    Seal,
}

impl Operation {
    fn verb(self) -> &'static str {
        match self {
            | Self::Unlock => "unlock",
            | Self::Seal => "seal",
        }
    }
}

/// What a profile asks of the person before it is used. Either check may be set
/// alone. The default asks for nothing.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct Requirements {
    /// A fresh authentication of the current user by the operating system.
    #[serde(default)]
    system: bool,

    /// Argon2id verifier from `secenv auth password`.
    #[serde(default)]
    password: Option<PasswordVerifier>,
}

impl Requirements {
    /// System authentication runs before the profile password, so a cancelled
    /// system prompt does not ask for the profile secret. A supplied password is
    /// rejected when the profile has no verifier, rather than ignored.
    ///
    /// This has to run before the first await: the macOS dialog needs the process
    /// main thread.
    pub(crate) fn enforce(
        &self,
        profile: &str,
        operation: Operation,
        supplied_password: Option<Zeroizing<String>>,
    ) -> Result<()> {
        if supplied_password.is_some() && self.password.is_none() {
            anyhow::bail!("Profile '{profile}' does not require a password");
        }
        if self.system {
            system::Reason::new(operation.verb(), profile)
                .authenticate()
                .with_context(|| format!("Profile '{profile}' requires system authentication"))?;
        }
        if let Some(verifier) = &self.password {
            let password = match supplied_password {
                | Some(password) => password,
                | None => PasswordVerifier::prompt(&format!("Enter password for profile '{profile}': "))?,
            };
            verifier
                .verify(password.as_str())
                .with_context(|| format!("Profile '{profile}' rejected the supplied password"))?;
        }
        Ok(())
    }
}

/// Argon2id PHC verifier of a profile password. The password itself is never
/// stored. The cost parameters are inside the limits below, so checking a
/// password has a known upper bound.
#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct PasswordVerifier(String);

impl fmt::Debug for PasswordVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PasswordVerifier(<redacted>)")
    }
}

impl TryFrom<String> for PasswordVerifier {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        let verifier = Self(value);
        verifier.parse()?;
        Ok(verifier)
    }
}

impl PasswordVerifier {
    const ARGON2_VERSION: u32 = 19;
    const HASH_LEN: usize = 32;
    /// KiB of memory, passes, and lanes: the least that is accepted, and the most.
    const ITERATIONS: std::ops::RangeInclusive<u32> = 2..=64;
    const MAX_PASSWORD_LEN: usize = 4096;
    const MEMORY_KIB: std::ops::RangeInclusive<u32> = 19 * 1024..=1024 * 1024;
    const PARALLELISM: std::ops::RangeInclusive<u32> = 1..=16;

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn generate(password: &str) -> Result<Self> {
        Self::validate_plaintext(password)?;
        let salt = SaltString::generate(&mut OsRng);
        let encoded = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|error| anyhow::anyhow!("Failed to hash profile password: {error}"))?
            .to_string();
        Self::try_from(encoded)
    }

    /// Prompt twice on the terminal and print nothing. The caller writes the
    /// verifier.
    pub(crate) fn prompt_new() -> Result<Self> {
        let password = Self::prompt("Enter a new profile password: ")?;
        let confirmation = Self::prompt("Confirm profile password: ")?;
        if !Self::passwords_match(password.as_str(), confirmation.as_str()) {
            anyhow::bail!("Passwords do not match");
        }
        Self::generate(password.as_str())
    }

    pub(crate) fn verify(&self, password: &str) -> Result<()> {
        Self::validate_plaintext(password)?;
        let parsed = self.parse()?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_error| anyhow::anyhow!("Incorrect profile password"))?;
        Ok(())
    }

    fn parse(&self) -> Result<PasswordHash<'_>> {
        let parsed = PasswordHash::new(&self.0)
            .map_err(|_error| anyhow::anyhow!("Profile password verifier must be an Argon2id PHC string"))?;
        if parsed.algorithm != ARGON2ID_IDENT {
            anyhow::bail!("Profile password verifier must use Argon2id");
        }
        if parsed.version != Some(Self::ARGON2_VERSION) {
            anyhow::bail!("Profile password verifier must use Argon2id version 19");
        }
        if parsed.params.get("keyid").is_some() || parsed.params.get("data").is_some() {
            anyhow::bail!("Profile password verifier must not include keyid or data parameters");
        }
        let cost = |name, meaning| {
            parsed
                .params
                .get_decimal(name)
                .with_context(|| format!("Profile password verifier is missing its {meaning} parameter"))
        };
        let (memory, iterations, parallelism) =
            (cost("m", "memory")?, cost("t", "iteration")?, cost("p", "parallelism")?);
        if memory < *Self::MEMORY_KIB.start()
            || iterations < *Self::ITERATIONS.start()
            || parallelism < *Self::PARALLELISM.start()
        {
            anyhow::bail!(
                "Profile password verifier is too weak; require at least {} KiB, {} iterations, and {} lane",
                Self::MEMORY_KIB.start(),
                Self::ITERATIONS.start(),
                Self::PARALLELISM.start()
            );
        }
        if memory > *Self::MEMORY_KIB.end()
            || iterations > *Self::ITERATIONS.end()
            || parallelism > *Self::PARALLELISM.end()
        {
            anyhow::bail!(
                "Profile password verifier is too costly to check; allow at most {} KiB, {} iterations, and {} lanes",
                Self::MEMORY_KIB.end(),
                Self::ITERATIONS.end(),
                Self::PARALLELISM.end()
            );
        }
        let hash = parsed.hash.context("Profile password verifier is missing a hash")?;
        if hash.len() != Self::HASH_LEN {
            anyhow::bail!("Profile password verifier must be {} bytes", Self::HASH_LEN);
        }
        // A syntactically valid PHC string need not be a usable Argon2 verifier.
        argon2::Params::try_from(&parsed).map_err(|_| anyhow::anyhow!("Invalid Argon2id verifier parameters"))?;
        let salt = parsed.salt.context("Profile password verifier is missing a salt")?;
        let mut bytes = [0; argon2::password_hash::Salt::MAX_LENGTH];
        let decoded = salt
            .decode_b64(&mut bytes)
            .map_err(|_| anyhow::anyhow!("Invalid verifier salt"))?;
        if decoded.len() < argon2::MIN_SALT_LEN {
            anyhow::bail!("Profile password verifier salt is too short");
        }
        Ok(parsed)
    }

    fn prompt(prompt_text: &str) -> Result<Zeroizing<String>> {
        let password = Host::ask_secret(prompt_text)
            .context("Failed to read the profile password. Pass --password when no terminal is available")?;
        Self::validate_plaintext(password.as_str())?;
        Ok(password)
    }

    fn validate_plaintext(password: &str) -> Result<()> {
        if password.is_empty() {
            anyhow::bail!("Profile password must not be empty");
        }
        if password.len() > Self::MAX_PASSWORD_LEN {
            anyhow::bail!("Profile password must be at most {} bytes", Self::MAX_PASSWORD_LEN);
        }
        Ok(())
    }

    fn passwords_match(left: &str, right: &str) -> bool {
        let left = left.as_bytes();
        let right = right.as_bytes();
        let mut mismatch = left.len() ^ right.len();
        for (left_byte, right_byte) in left.iter().zip(right.iter()) {
            mismatch |= usize::from(left_byte ^ right_byte);
        }
        mismatch == 0
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        argon2::{Algorithm, Params, Version},
    };

    impl Requirements {
        pub(crate) fn asks_for_system(&self) -> bool {
            self.system
        }

        pub(crate) fn password(&self) -> Option<&PasswordVerifier> {
            self.password.as_ref()
        }
    }

    impl PasswordVerifier {
        /// A verifier of `password` with the given cost, whatever the limits say.
        fn with_cost(password: &str, memory_kib: u32, iterations: u32, lanes: u32) -> String {
            let params = Params::new(memory_kib, iterations, lanes, Some(Self::HASH_LEN)).unwrap();
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let salt = SaltString::generate(&mut OsRng);
            argon2.hash_password(password.as_bytes(), &salt).unwrap().to_string()
        }
    }

    #[test]
    fn verifier_accepts_the_password_that_created_it_and_rejects_others() -> Result<()> {
        let verifier = PasswordVerifier::generate("correct horse battery staple")?;
        assert!(verifier.as_str().starts_with("$argon2id$v=19$"));
        verifier.verify("correct horse battery staple")?;
        assert!(verifier.verify("wrong password").is_err());
        assert!(verifier.verify("").is_err());

        let again = PasswordVerifier::generate("correct horse battery staple")?;
        assert_ne!(verifier.as_str(), again.as_str());
        Ok(())
    }

    #[test]
    fn verifier_rejects_weak_or_malformed_encodings() {
        assert!(PasswordVerifier::try_from("not-a-verifier".to_string()).is_err());

        let weak = PasswordVerifier::with_cost("password", 8 * 1024, 1, 1);
        let error = PasswordVerifier::try_from(weak).unwrap_err();
        assert!(error.to_string().contains("too weak"), "{error}");
    }

    /// The cost of a check comes from the config. Without an upper limit, one
    /// line of it makes every unlock hang or run out of memory.
    #[test]
    fn verifier_rejects_a_cost_that_would_exhaust_the_machine() {
        // Built from a valid verifier: hashing with these costs is what must not happen.
        let valid = PasswordVerifier::generate("password").unwrap();
        for costly in [
            "m=4294967295,t=2,p=1",
            "m=19456,t=4294967295,p=1",
            "m=19456,t=2,p=536870912",
        ] {
            let encoded = valid.as_str().replacen("m=19456,t=2,p=1", costly, 1);
            assert_ne!(encoded, valid.as_str());
            let error = PasswordVerifier::try_from(encoded).unwrap_err();
            assert!(error.to_string().contains("too costly"), "{costly}: {error}");
        }
        let highest = valid.as_str().replacen("m=19456,t=2,p=1", "m=1048576,t=64,p=16", 1);
        assert!(PasswordVerifier::try_from(highest).is_ok());
    }

    #[test]
    fn a_verifier_must_be_usable_by_argon2_before_prompting() -> Result<()> {
        let valid = PasswordVerifier::generate("password")?;
        let encoded = valid.as_str();
        let salt = encoded.split('$').nth(4).unwrap();
        for invalid in [
            encoded.replace(salt, "YWJj"),
            encoded.replace(salt, "...."),
            encoded.replace("p=1$", "p=1,x=2$"),
        ] {
            assert!(PasswordVerifier::try_from(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn each_check_is_required_only_when_configured() -> Result<()> {
        let nothing = Requirements::default();
        nothing.enforce("default", Operation::Unlock, None)?;
        let error = nothing
            .enforce("default", Operation::Seal, Some(Zeroizing::new("secret".to_string())))
            .unwrap_err();
        assert!(error.to_string().contains("does not require a password"), "{error}");

        let gated = Requirements {
            system: false,
            password: Some(PasswordVerifier::generate("profile-secret")?),
        };
        gated.enforce(
            "production",
            Operation::Unlock,
            Some(Zeroizing::new("profile-secret".to_string())),
        )?;
        let rejected = gated
            .enforce("production", Operation::Seal, Some(Zeroizing::new("nope".to_string())))
            .unwrap_err();
        assert!(
            rejected.to_string().contains("rejected the supplied password"),
            "{rejected}"
        );

        // Nobody can be asked in a unit test, so a missing password fails closed.
        let missing = gated.enforce("production", Operation::Unlock, None).unwrap_err();
        assert!(missing.to_string().contains("Pass --password"), "{missing}");
        Ok(())
    }

    #[test]
    fn verifier_debug_and_plaintext_limits_do_not_leak_or_accept_weak_input() -> Result<()> {
        let verifier = PasswordVerifier::generate("correct horse")?;
        let rendered = format!("{verifier:?}");
        assert_eq!(rendered, "PasswordVerifier(<redacted>)");
        assert!(!rendered.contains("correct horse"));
        assert!(!rendered.contains("$argon2"));

        assert!(PasswordVerifier::generate("").is_err());
        assert!(PasswordVerifier::generate(&"x".repeat(PasswordVerifier::MAX_PASSWORD_LEN + 1)).is_err());
        assert!(!PasswordVerifier::passwords_match("short", "longer"));
        assert!(PasswordVerifier::passwords_match("same", "same"));

        let with_keyid = verifier.as_str().replacen("$m=", "$keyid=aa,m=", 1);
        assert!(PasswordVerifier::try_from(with_keyid)
            .unwrap_err()
            .to_string()
            .contains("keyid"));
        let wrong_algorithm = verifier.as_str().replacen("$argon2id$", "$argon2i$", 1);
        assert!(PasswordVerifier::try_from(wrong_algorithm)
            .unwrap_err()
            .to_string()
            .contains("Argon2id"));
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    #[test]
    fn system_requirement_fails_closed_without_a_platform_crate() {
        let required = Requirements {
            system: true,
            password: None,
        };
        let error = required.enforce("production", Operation::Unlock, None).unwrap_err();
        assert!(
            format!("{error:#}").contains("only available on macOS and Linux"),
            "{error:#}"
        );
    }
}
