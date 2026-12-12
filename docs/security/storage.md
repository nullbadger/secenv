# Storage and recovery

[Catalog](catalog.md) · [Actors and assets](../architecture/trust.md) · [Boundaries and interactions](../architecture/flows.md) · [Disposition register](treatment.md#33-risk-disposition-summary)

Impact uses confidentiality, integrity and availability (C/I/A), plus privacy where applicable. H, M and L stand for High, Medium and Low. Each record describes a possible path. The evidence distinguishes observations from assumptions.

<a id="t-004"></a>

## T-004 · Plaintext stays on persistent storage through paths that secenv does not control

**High** · Likelihood M · Impact c: H, i: L, a: L, privacy: M · STRIDE I · Domains K, H, P

**Actor:** [A-01](../architecture/trust.md#a-01) by mistake, [A-06](../architecture/trust.md#a-06), [A-07](../architecture/trust.md#a-07), [A-08](../architecture/trust.md#a-08), [A-12](../architecture/trust.md#a-12). Whoever reads the result later: repository readers, [A-04](../architecture/trust.md#a-04), [A-13](../architecture/trust.md#a-13)

**Flows:** [TU-006](../architecture/flows.md#tu-006), [TU-008](../architecture/flows.md#tu-008), [TU-013](../architecture/flows.md#tu-013)

**Assets:** [AS-01](../architecture/trust.md#as-01)

**Preconditions:** A profile renders files, or reads from a cloud store.

**Scenario (any one)**

1. A commit is made while an in-place file is decrypted: by the operator, a hook, the command, or an agent. The plaintext is in the history and is pushed.
2. A provider CLI stores what it fetched. gcloud's log is closed by [C-008](controls.md#c-008) for new calls. Logs from earlier versions are still on machines that ran them. `aws` keeps responses when `cli_history` is on.
3. Backup, sync, or indexing software copies a rendered file: a project in a synced folder, local snapshots, an editor's history.
4. The command copies the file or writes variables into its own logs, caches, or build artifacts. A container build with the project as its context is one case.

**Impact:** A secret is stored where secenv never cleans, often shared and for good. **Reach:** every secret of the profile. A pushed commit reaches every clone.

**Likelihood:** Rendering into the work tree is the design. Route 1 was reproduced. Route 3 depends on the machine.

- **Evidence:** [F4](../assurance/findings.md#f4) ([X10](../assurance/evidence.md#x10)), [F18](../assurance/findings.md#f18) (840 log files on one machine before the fix), [F7](../assurance/findings.md#f7)
- **Existing controls:** [C-008](controls.md#c-008), [C-013](controls.md#c-013). README: do not commit during an unlock.
- **Further work:** [M-023](treatment.md#m-023), [M-031](treatment.md#m-031)
- **Detection:** Proposed: a commit hook that refuses paths that a live journal names. Secret scanning on the repository host.
- **References:** CWE-312, CWE-532, CWE-538. ATT&CK T1552.001, T1005

<a id="t-005"></a>

## T-005 · Plaintext stays on disk after secenv dies in a way that recovery cannot handle

**High** · Likelihood M · Impact c: H, i: M, a: M · STRIDE I, D · Domains E, R

**Actor:** No attacker is needed to cause it: a crash, a kill of the process tree, a power loss, a container that is removed. [A-13](../architecture/trust.md#a-13), [A-04](../architecture/trust.md#a-04), and [A-12](../architecture/trust.md#a-12) profit later.

**Flows:** [TU-008](../architecture/flows.md#tu-008), [TU-009](../architecture/flows.md#tu-009), [TU-010](../architecture/flows.md#tu-010), [TU-011](../architecture/flows.md#tu-011)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-04](../architecture/trust.md#as-04)

**Preconditions:** Files are rendered.

**Scenario (any one)**

1. secenv and its guard are killed together: `killall -9`, a job runner that kills the tree, a logout, a power loss. The plaintext stays until the same user runs an `unlock` that gets past the config and the gate.
2. The state directory does not live as long as the project: a container is removed, a CI runner is recycled, host and container use different state directories. Nothing ever recovers.
3. The directory of a recorded path is not there at recovery: a volume that is not mounted, a project that was moved. secenv warns and deletes the journal. The plaintext stays, and the only other copy of a sealed original is gone.
4. The command renamed its rendered file, and secenv was killed. The guard goes by path. The renamed file keeps the secret.
5. Recovery cannot write: a read-only directory. The journal is kept, and the plaintext stays until someone repairs it.

**Impact:** A decrypted file lies in the project directory with nothing left that will remove it, and a later `--force` can adopt it as the user's own file. **Reach:** the files of one run

**Likelihood:** Killing a process tree is normal in CI and containers. Nine cases of [F24](../assurance/findings.md#f24) were run on 2026-12-11. One is closed (an unreadable journal no longer stops the others). Eight are open.

- **Evidence:** [F24](../assurance/findings.md#f24) ([X12](../assurance/evidence.md#x12), [X13](../assurance/evidence.md#x13), [X35](../assurance/evidence.md#x35) to [X38](../assurance/evidence.md#x38))
- **Existing controls:** [C-011](controls.md#c-011) to [C-015](controls.md#c-015). README: Limits.
- **Further work:** [M-024](treatment.md#m-024), [M-023](treatment.md#m-023), [M-034](treatment.md#m-034)
- **Detection:** The next run reports each path it cleaned up ([C-028](controls.md#c-028)). Proposed: a `status` command that exits non-zero while a journal exists, and a log of the guard.
- **References:** CWE-459, CWE-312. ATT&CK T1552.001

<a id="t-006"></a>

## T-006 · A planted journal makes the operator's next run overwrite or delete their own files

**Medium** · Likelihood L · Impact c: M, i: H, a: H · STRIDE T, E, D · Domains Z, E

**Actor:** [A-05](../architecture/trust.md#a-05) where it is confined but can write the state directory. [A-02](../architecture/trust.md#a-02) or [A-04](../architecture/trust.md#a-04) where the operator put the state directory in a place they can write

**Flows:** [TU-010](../architecture/flows.md#tu-010), [TU-024](../architecture/flows.md#tu-024), [E-11](../architecture/trust.md#e-11)

**Assets:** [AS-08](../architecture/trust.md#as-08), [AS-04](../architecture/trust.md#as-04)

**Preconditions:** The attacker can create a file in `$XDG_STATE_HOME/secenv`.

**Scenario**

1. An untrusted writer introduces recovery data that refers to an unrelated object.
2. A later run with broader rights accepts the entry without independently authenticating its origin or scope.
3. Recovery modifies or removes content outside the original writer's authority.

**Impact:** A write to the state directory becomes a write to any file of the operator, carried out by the operator. **Reach:** every file the operator can write

**Likelihood:** The directory is 0700 and owned by the operator ([C-012](controls.md#c-012)), so the attacker already runs as that user. It matters for sandboxes that allow writes under `~/.local/state`, and for a state directory that the operator moved into a project.

- **Evidence:** [L16](../assurance/findings.md#l16) ([X25](../assurance/evidence.md#x25), [X40](../assurance/evidence.md#x40)). Since 2026-12-12 a linked state directory is refused, an entry cannot set bits above the permissions, and a path must be absolute.
- **Existing controls:** [C-012](controls.md#c-012)
- **Further work:** [M-036](treatment.md#m-036)
- **Detection:** secenv prints each path that recovery changed. Nothing before the change.
- **References:** CWE-73, CWE-441. ATT&CK T1098.004, T1565.001

<a id="t-007"></a>

## T-007 · Recovery puts old content over newer work

**Medium** · Likelihood M · Impact c: L, i: M, a: M · STRIDE T · Domains E

**Actor:** none. A fault, then normal work

**Flows:** [TU-010](../architecture/flows.md#tu-010)

**Assets:** [AS-04](../architecture/trust.md#as-04), [AS-03](../architecture/trust.md#as-03)

**Preconditions:** A run was interrupted and nothing cleaned up. The user changed the file before the next unlock.

**Scenario**

1. An unlock is killed with its guard. The user restores the file with git, and a rotated secret arrives in a new commit.
2. The next unlock, in any project of that user, undoes the journal: the old sealed file replaces the new one.
3. The command runs with the old secret. A journal that is kept because one path failed applies its other entries again at every later run.

**Impact:** A rotation is silently undone on one machine, and later edits are removed. **Reach:** the files of one journal

**Likelihood:** Both cases were run ([X11](../assurance/evidence.md#x11), [X37](../assurance/evidence.md#x37)). The only message is "cleaned up after an interrupted run".

- **Evidence:** [F24](../assurance/findings.md#f24), "the wrong content is restored"
- **Existing controls:** [C-015](controls.md#c-015)
- **Further work:** [M-024](treatment.md#m-024)
- **Detection:** `git status` shows the file as modified.
- **References:** CWE-367, CWE-662

<a id="t-008"></a>

## T-008 · Runs that share a directory damage or expose each other's files

**Medium** · Likelihood L · Impact c: H, i: H, a: M · STRIDE T, I, D · Domains E, R

**Actor:** none. A process manager, a parallel build, a host and a container on one project

**Flows:** [TU-008](../architecture/flows.md#tu-008), [TU-009](../architecture/flows.md#tu-009)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-04](../architecture/trust.md#as-04)

**Preconditions:** runs that cannot see each other's journal, a volume that ignores case, or a file system without locks whose clock is off by more than five minutes.

**Scenario (any one)**

1. Two runs render one path with different state directories, the second with `--force`. It takes the first run's plaintext for the user's file, writes it into its journal, and restores it at the end. The plaintext stays.
2. Two outputs that differ only in case on a volume that ignores case, with `--force`: the same.
3. `seal --path` on a file that another run holds decrypted: the new value is lost when that run restores the file.

**Impact:** A secret left on disk and recorded in a journal, or a user's change lost. **Reach:** the files of the runs involved

**Likelihood:** The common case, two runs of one user with one state directory, was closed on 2026-12-12 and holds in runs on macOS and Linux ([C-016](controls.md#c-016)). The rest needs an unusual setup.

- **Evidence:** [F27](../assurance/findings.md#f27) (fixed), [F24](../assurance/findings.md#f24) sixth case, [L18](../assurance/findings.md#l18), [L31](../assurance/findings.md#l31)
- **Existing controls:** [C-011](controls.md#c-011), [C-016](controls.md#c-016)
- **Further work:** [M-034](treatment.md#m-034), [M-024](treatment.md#m-024)
- **Detection:** "is in use by another secenv run" when the journals are visible to each other.
- **References:** CWE-362, CWE-377

<a id="t-022"></a>

## T-022 · A link or a rename in the project directory turns a write or a cleanup against another file

**Medium** · Likelihood L · Impact c: L, i: H, a: M · STRIDE T, D · Domains N, E

**Actor:** [A-07](../architecture/trust.md#a-07), the command or a step inside it. [A-04](../architecture/trust.md#a-04) where the checkout is writable for a group

**Flows:** [TU-013](../architecture/flows.md#tu-013), [TU-008](../architecture/flows.md#tu-008)

**Assets:** [AS-04](../architecture/trust.md#as-04), [AS-08](../architecture/trust.md#as-08)

**Preconditions:** Write access to the project directory while the command runs.

**Scenario**

1. Replace the rendered path by a hard link to another file of the operator.
2. At cleanup secenv overwrites "what replaced the rendered file" with zeros. The other file loses its content under all its names.

**Variant:** rename a parent directory. Cleanup goes by path and misses the file, which continues as [T-005](#t-005).

**Impact:** A file that secenv never rendered is emptied. **Reach:** files the operator can write

**Likelihood:** The command is the operator's own choice. Symbolic links are not followed, a changed parent is refused, and identity is checked through open descriptors ([C-009](controls.md#c-009), [C-010](controls.md#c-010), [C-013](controls.md#c-013)).

- **Evidence:** [L31](../assurance/findings.md#l31) ([X41](../assurance/evidence.md#x41))
- **Existing controls:** [C-009](controls.md#c-009), [C-010](controls.md#c-010), [C-013](controls.md#c-013)
- **Further work:** [M-024](treatment.md#m-024)
- **Detection:** A warning names the path that was replaced.
- **References:** CWE-59, CWE-367

<a id="t-026"></a>

## T-026 · Plaintext that was "overwritten" is still on the medium

**Medium** · Likelihood L · Impact c: H, i: L, a: L · STRIDE I · Domains K, E

**Actor:** [A-13](../architecture/trust.md#a-13), [A-12](../architecture/trust.md#a-12)

**Flows:** [TU-008](../architecture/flows.md#tu-008)

**Assets:** [AS-01](../architecture/trust.md#as-01)

**Preconditions:** A file system that writes new blocks instead of overwriting, an SSD, or snapshots. The attacker has the medium or a snapshot.

**Scenario**

1. secenv renders a secret into a file.
2. Cleanup writes zeros and unlinks. The old blocks stay until they are reused, and a snapshot keeps the whole file.
3. The attacker reads the raw device or mounts the snapshot.

**Variant:** `seal --path` replaces the document by rename and does not overwrite the old one at all.

**Impact:** A rendered secret can be recovered long after the command. **Reach:** every secret that was ever rendered on that medium

**Likelihood:** It needs the medium. Full-disk encryption lowers it further.

- **Evidence:** [L20](../assurance/findings.md#l20) ([X26](../assurance/evidence.md#x26)). Assumption 9.
- **Existing controls:** [C-013](controls.md#c-013)
- **Further work:** [M-023](treatment.md#m-023), [M-035](treatment.md#m-035)
- **Detection:** none
- **References:** CWE-212, CWE-226. ATT&CK T1006
