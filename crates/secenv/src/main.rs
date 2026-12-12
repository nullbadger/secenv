mod auth;
mod child;
mod cli;
mod environment;
mod manifest;
mod password;
mod process;
mod provider;
mod render;
mod sealed;
mod ssh;

fn main() -> std::process::ExitCode {
    cli::Command::main()
}
