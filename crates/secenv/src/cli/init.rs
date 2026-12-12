//! `secenv init`: write an example config.

use {
    super::Command,
    crate::manifest::Manifest,
    anyhow::{Context, Result},
    std::{io::Write, path::PathBuf},
};

/// One `secenv init`.
pub(crate) struct Init {
    path: PathBuf,
    /// Replace what is at the path.
    force: bool,
}

impl Init {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("init")
            .about("Initialize a new secenv configuration file.")
            .arg(
                clap::Arg::new("path")
                    .short('p')
                    .long("path")
                    .default_value("secenv.conf")
                    .value_parser(clap::value_parser!(PathBuf))
                    .help("Path for the new HOCON config file"),
            )
            .arg(
                clap::Arg::new("force")
                    .short('f')
                    .long("force")
                    .action(clap::ArgAction::SetTrue)
                    .help("Overwrite existing file"),
            )
    }

    pub(super) fn parse(matches: &mut clap::ArgMatches) -> Result<Self> {
        let path: PathBuf = matches.remove_one("path").context("Missing config path")?;
        Ok(Self {
            path: Command::absolute(path)?,
            force: matches.get_flag("force"),
        })
    }

    pub(super) fn run(self) -> Result<()> {
        self.create()?;
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        writeln!(stdout, "Created example configuration file: {}", self.path.display())?;
        writeln!(stdout, "Edit the file to add your own variables and SSH keys.")?;
        writeln!(
            stdout,
            "Note: Remove '_EXAMPLE' suffix from variable names before using them."
        )?;
        Ok(())
    }

    /// The file is new, and it is the owner's alone from the start. A file that
    /// is there, or appears in this moment, is never written into: with `force`
    /// it is taken away first, and a link at the path goes instead of its target.
    fn create(&self) -> Result<()> {
        if self.force {
            match std::fs::remove_file(&self.path) {
                | Ok(()) => {},
                | Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                | Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to replace config file: {}", self.path.display()));
                },
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&self.path) {
            | Ok(file) => file,
            | Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => anyhow::bail!(
                "Config file '{}' already exists. Use --force to overwrite.",
                self.path.display()
            ),
            | Err(error) => {
                return Err(error).with_context(|| format!("Failed to create config file: {}", self.path.display()));
            },
        };
        file.write_all(Manifest::example().as_bytes())
            .with_context(|| format!("Failed to write config file: {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Init {
        fn at(path: &std::path::Path, force: bool) -> Self {
            Self {
                path: path.to_path_buf(),
                force,
            }
        }
    }

    #[test]
    fn the_example_is_written_once_and_loads() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("secenv.conf");
        Init::at(&path, false).create()?;
        let written = std::fs::read_to_string(&path)?;
        assert_eq!(written, Manifest::example());
        Manifest::load(&path)?.select("default")?;

        std::fs::write(&path, "mine")?;
        let error = Init::at(&path, false).create().unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error}");
        assert_eq!(std::fs::read_to_string(&path)?, "mine");

        Init::at(&path, true).create()?;
        assert_eq!(std::fs::read_to_string(&path)?, written);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_the_owners_alone_and_a_link_is_replaced_not_followed() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("secenv.conf");
        Init::at(&path, false).create()?;
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);

        let target = directory.path().join("elsewhere.txt");
        std::fs::write(&target, "not a config")?;
        let link = directory.path().join("linked.conf");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(Init::at(&link, false).create().is_err());
        assert_eq!(std::fs::read_to_string(&target)?, "not a config");

        Init::at(&link, true).create()?;
        assert!(!std::fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&target)?, "not a config");
        Ok(())
    }

    #[test]
    fn the_path_defaults_to_the_working_directory() -> Result<()> {
        let mut matches = Init::definition().try_get_matches_from(["init"])?;
        let init = Init::parse(&mut matches)?;
        assert_eq!(init.path, std::env::current_dir()?.join("secenv.conf"));
        assert!(!init.force);

        let mut matches = Init::definition().try_get_matches_from(["init", "--path", "/tmp/x.conf", "--force"])?;
        let init = Init::parse(&mut matches)?;
        assert_eq!(init.path, PathBuf::from("/tmp/x.conf"));
        assert!(init.force);
        Ok(())
    }
}
