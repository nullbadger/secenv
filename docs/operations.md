# Operating safely

Use secenv only when you trust the checkout, its inputs, the selected program and the account running it. **A clean working tree after exit does not prove that no secret was copied.** A commit, cached response, snapshot or agent transcript may already contain the value.

## Choose a delivery mode

| Need | Prefer | Exposure to account for |
|---|---|---|
| One command needs variables | `unlock -- <command>` with a reviewed absolute executable path | Child environment, descendants and their logs. The command can still start helpers using its own `PATH` |
| A tool requires a filename | A separate, ignored template output in a private, unsynced directory | Plaintext is present during use. Check backup, build context and workspace capture rules |
| A tool requires a tracked file at its original path | In-place rendering only after reviewing the tradeoff | Concurrent readers, Git staging, historical copies, rollback and crash recovery |
| Interactive exports | Only in a trusted shell, with tracing off and the unlock status checked | Values remain in the shell after secenv exits. Output can enter history, recording or CI logs |
| Plaintext may never touch persistent storage | Keep secret-bearing files off that volume. Decline the workflow if the consumer requires them there | No built-in diskless guarantee. Environment delivery still depends on the OS, helper and consumer |

## Before unlocking

1. Review the exact revision, config, named files, cloud references, module paths and recipient fingerprints. Review the command and its dependencies too. A valid config is executable policy.
2. Use dedicated, narrowly scoped credentials. Prefer a prompt for profile passwords and protected stdin for sealing. Avoid `--password` or a plaintext `VALUE` on shared systems.
3. Use a private, persistent state directory outside every checkout. Keep the same state root for runs on one project. Do not reuse output paths concurrently, even with `--force`. Reserve `.secenv-partial-*` names for the sweep.
4. Keep real credentials out of untrusted pull requests, test jobs and unattended agent sessions. A rule stored in the checkout is editable by the checkout's writers.

See [the command reference](README.md#cli-reference) and [assumptions to confirm](architecture/assumptions.md#what-to-verify-on-a-deployment).

## After interruption

1. Stop other jobs using the workspace. Treat generated files, in-place files, aliases and recovery records as sensitive. Do not commit, upload artifacts, retry with `--force` or run a new unlock to diagnose an unknown state.
2. Identify the original account, project mount and state root. Journals normally live under `$XDG_STATE_HOME/secenv` or `~/.local/state/secenv`. Restrict access to the workspace and state together. Do not paste journal contents into tickets or logs.
3. Check for moved directories, replacement files and edits since the interruption. Identify the trusted sealed revision and any newer work before allowing replay. Preserve necessary recovery information privately. A later project open can replay journals for **other projects** using the same state directory.
4. If the paths and state are trustworthy and unchanged, an eligible `unlock`, document `seal --for` or `auth password set|unset` attempts recovery after config and gate checks. It also performs the requested operation. There is no standalone `status` or `recover` command. If state is uncertain, reconcile privately with the owner instead of triggering automatic replay. For interrupted password changes, keep both passwords and check all sources against the config before committing or retrying.
5. Verify the expected sealed bytes, permissions and absence of generated files, renamed copies, unresolved journals and partials. A missing journal alone proves nothing. If a copy might have escaped, revoke or rotate affected credentials and check downstream consumers.

The [recovery diagram](architecture/flows.md#l2--crash-and-recovery) explains why a surviving guard and a later run have less information than live cleanup. The [nine observed recovery cases](assurance/history.md#recovery-cases) include the outcomes of changed paths and missing state.

## Earlier cloud CLI use

Older GCP requests could put returned values in SDK logs. The working tree asks `gcloud` to disable file logging on each request. This does not change old logs or backups. Check the effective SDK configuration directory, commonly `~/.config/gcloud/logs`, and any historical copies. Treat findings as credential exposure until scoped. Restrict access, rotate at the source and follow the applicable retention and disposal policy. Review AWS CLI response history separately.

Evidence: [provider log investigation](assurance/history.md#provider-log-investigation) and [X47](assurance/evidence.md#x47). See [release and incident response criteria](security/verification.md) for proposed managed deployments.
