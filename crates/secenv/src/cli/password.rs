//! `secenv auth password set|unset` edits a single profile and its sealed sources.

use {
    super::Command,
    crate::{
        auth::change::{Action, Input},
        process::Host,
        render::Project,
    },
    anyhow::{Context, Result},
    std::path::PathBuf,
};

pub(crate) struct Request {
    config: PathBuf,
    profile: String,
    action: Action,
    input: Input,
}

impl Request {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("password")
            .about("Update the profile password and all its sealed values in place.")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .arg(Command::config_argument().global(true))
            .arg(Command::profile_argument().global(true))
            .arg(
                clap::Arg::new("password_stdin")
                    .long("password-stdin")
                    .global(true)
                    .action(clap::ArgAction::SetTrue)
                    .help("Read one line per password from stdin: current if configured, then new for set"),
            )
            .subcommand(clap::Command::new("set").about("Add or rotate the password protecting sealed values"))
            .subcommand(clap::Command::new("unset").about("Remove the password layer, keeping entry encryption"))
    }

    pub(super) fn parse(mut matches: clap::ArgMatches) -> Result<Self> {
        let action = match matches.subcommand_name() {
            | Some("set") => Action::Set,
            | Some("unset") => Action::Unset,
            | _ => anyhow::bail!("Expected password set or unset"),
        };
        Ok(Self {
            config: Command::absolute(matches.remove_one("config").context("Missing config path")?)?,
            profile: matches.remove_one("profile").context("Missing profile name")?,
            action,
            input: if matches.get_flag("password_stdin") {
                Input::Stdin
            } else {
                Input::Terminal
            },
        })
    }

    pub(super) fn run(self) -> Result<()> {
        Project::change_password(&self.config, &self.profile, self.action, self.input)?;
        Host::report(format_args!("Updated profile password protection."));
        Ok(())
    }
}
