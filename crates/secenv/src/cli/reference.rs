//! `secenv man` and `secenv autocomplete`: reference files made from the
//! definition of the command line.

use {
    super::Command,
    anyhow::{Context, Result},
    clap_complete::Shell,
    clap_mangen::Man,
    std::{
        fs::File,
        io::Write,
        path::{Path, PathBuf},
    },
};

/// The form of the manual.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Format {
    Manpages,
    Markdown,
}

impl clap::ValueEnum for Format {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Manpages, Self::Markdown]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(match self {
            | Self::Manpages => "manpages",
            | Self::Markdown => "markdown",
        }))
    }
}

/// One `secenv man`: a page per command, in the directory `path`.
pub(crate) struct Manual {
    path: PathBuf,
    format: Format,
}

impl Manual {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("man")
            .about("Renders the manual.")
            .arg(Command::output_argument())
            .arg(
                clap::Arg::new("format")
                    .short('f')
                    .long("format")
                    .value_parser(clap::value_parser!(Format))
                    .required(true),
            )
    }

    pub(super) fn parse(matches: &mut clap::ArgMatches) -> Result<Self> {
        let path: PathBuf = matches.remove_one("out").context("Missing output directory")?;
        Ok(Self {
            path: Command::absolute(path)?,
            format: matches.remove_one("format").context("Missing manual format")?,
        })
    }

    pub(super) fn write(&self) -> Result<()> {
        std::fs::create_dir_all(&self.path)
            .with_context(|| format!("Failed to create directory: {}", self.path.display()))?;
        for (name, command) in Self::commands() {
            match self.format {
                | Format::Manpages => Self::write_manpage(&self.path.join(format!("{name}.1")), command)?,
                | Format::Markdown => Self::write_markdown(&self.path.join(format!("{name}.md")), &command)?,
            }
        }
        Ok(())
    }

    fn write_markdown(path: &Path, command: &clap::Command) -> Result<()> {
        let mut file =
            File::create(path).with_context(|| format!("Failed to create Markdown reference '{}'", path.display()))?;
        file.write_all(clap_markdown::help_markdown_command(command).as_bytes())
            .with_context(|| format!("Failed to write Markdown reference '{}'", path.display()))
    }

    fn write_manpage(path: &Path, command: clap::Command) -> Result<()> {
        let mut file = File::create(path).with_context(|| format!("Failed to create manpage '{}'", path.display()))?;
        Man::new(command)
            .render(&mut file)
            .with_context(|| format!("Failed to render manpage '{}'", path.display()))
    }

    /// Every public command with the name of its page: `secenv`,
    /// `secenv-unlock`, `secenv-auth-password`, and so on.
    fn commands() -> Vec<(String, clap::Command)> {
        let root = Command::public();
        let mut pending = vec![(root.get_name().to_string(), root)];
        let mut commands = Vec::new();
        while let Some((name, command)) = pending.pop() {
            let subcommands: Vec<_> = command.get_subcommands().cloned().collect();
            for subcommand in subcommands.into_iter().rev() {
                pending.push((format!("{}-{}", name, subcommand.get_name()), subcommand));
            }
            commands.push((name, command));
        }
        commands
    }
}

/// One `secenv autocomplete`: the completion script of `shell`, in the
/// directory `path`.
pub(crate) struct Completion {
    path: PathBuf,
    shell: Shell,
}

impl Completion {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("autocomplete")
            .about("Renders shell completion scripts.")
            .arg(Command::output_argument())
            .arg(
                clap::Arg::new("shell")
                    .short('s')
                    .long("shell")
                    .value_parser(clap::value_parser!(Shell))
                    .required(true),
            )
    }

    pub(super) fn parse(matches: &mut clap::ArgMatches) -> Result<Self> {
        let path: PathBuf = matches.remove_one("out").context("Missing output directory")?;
        Ok(Self {
            path: Command::absolute(path)?,
            shell: matches.remove_one("shell").context("Missing completion shell")?,
        })
    }

    pub(super) fn write(&self) -> Result<()> {
        std::fs::create_dir_all(&self.path)
            .with_context(|| format!("Failed to create directory: {}", self.path.display()))?;
        clap_complete::generate_to(self.shell, &mut Command::public(), env!("CARGO_PKG_NAME"), &self.path)
            .with_context(|| format!("Failed to generate completion in '{}'", self.path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::render::Guard};

    impl Manual {
        fn of(arguments: &[&str]) -> Result<Self> {
            let words = ["man"].into_iter().chain(arguments.iter().copied());
            Self::parse(&mut Self::definition().try_get_matches_from(words)?)
        }
    }

    impl Completion {
        fn of(arguments: &[&str]) -> Result<Self> {
            let words = ["autocomplete"].into_iter().chain(arguments.iter().copied());
            Self::parse(&mut Self::definition().try_get_matches_from(words)?)
        }
    }

    #[test]
    fn writes_markdown_manpages_and_shell_completions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let out = directory.path().join("reference");
        let out = out.to_str().context("the directory is not valid Unicode")?;
        Manual::of(&["--out", out, "--format", "markdown"])?.write()?;
        Manual::of(&["--out", out, "--format", "manpages"])?.write()?;
        Completion::of(&["--out", out, "--shell", "bash"])?.write()?;
        let reference = Path::new(out);

        let markdown = std::fs::read_to_string(reference.join("secenv-unlock.md"))?;
        assert!(markdown.contains("unlock"), "{markdown}");
        assert!(std::fs::metadata(reference.join("secenv-unlock.1"))?.len() > 0);
        assert!(reference.join("secenv-auth-password.md").exists());
        let completion = std::fs::read_to_string(reference.join("secenv.bash"))?;
        assert!(completion.contains("secenv"), "{completion}");

        // The command that secenv starts itself is not for users.
        let internal = Guard::SUBCOMMAND;
        assert!(!completion.contains(internal), "{completion}");
        assert!(!std::fs::read_to_string(reference.join("secenv.md"))?.contains(internal));
        assert!(!reference.join(format!("secenv-{internal}.md")).exists());
        assert!(!reference.join(format!("secenv-{internal}.1")).exists());
        Ok(())
    }

    #[test]
    fn a_format_and_a_shell_are_one_of_the_known_ones() {
        assert!(Manual::of(&["--out", "/x", "--format", "html"]).is_err());
        assert!(Manual::of(&["--out", "/x"]).is_err());
        assert!(Completion::of(&["--out", "/x", "--shell", "tcsh"]).is_err());
        for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
            assert!(Completion::of(&["--out", "/x", "--shell", shell]).is_ok(), "{shell}");
        }
    }
}
