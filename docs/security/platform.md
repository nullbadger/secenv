# Operations and supply chain

[Catalog](catalog.md) · [Actors and assets](../architecture/trust.md) · [Boundaries and interactions](../architecture/flows.md) · [Disposition register](treatment.md#33-risk-disposition-summary)

Impact uses confidentiality, integrity and availability (C/I/A), plus privacy where applicable. H, M and L stand for High, Medium and Low. Each record describes a possible path. The evidence distinguishes observations from assumptions.

<a id="t-013"></a>

## T-013 · A stop signal does not reach the command, or the caller goes on after an interrupt

**Medium** · Likelihood M · Impact c: L, i: M, a: M · STRIDE D, T · Domains E

**Actor:** [A-01](../architecture/trust.md#a-01) at the keyboard, a supervisor

**Flows:** [TU-014](../architecture/flows.md#tu-014)

**Assets:** [AS-07](../architecture/trust.md#as-07), [AS-01](../architecture/trust.md#as-01)

**Preconditions:** secenv has a terminal. The command leaves the process group, or the signal comes from `kill`.

**Scenario (any one)**

1. Ctrl-C with a command that left the group (`timeout`, `setsid`): secenv takes the signal for delivered. Nothing stops, and the files stay rendered.
2. `kill -INT` to secenv alone is taken for typed and ignored.
3. A signal to the whole job arrives at the command twice.
4. After an interrupt secenv exits with status 130. A calling script continues with its next step, for example a production deployment.

**Impact:** An operator who interrupts believes that everything stopped, and it did not. **Reach:** one run and the script around it

**Likelihood:** All four were run ([X17](../assurance/evidence.md#x17), [X18](../assurance/evidence.md#x18), [X39](../assurance/evidence.md#x39)). Without a terminal the rule is exact ([C-018](controls.md#c-018)).

- **Evidence:** [F22](../assurance/findings.md#f22), [F23](../assurance/findings.md#f23), [L30](../assurance/findings.md#l30)
- **Existing controls:** [C-018](controls.md#c-018)
- **Further work:** [M-025](treatment.md#m-025)
- **Detection:** none
- **References:** CWE-364, CWE-696

<a id="t-016"></a>

## T-016 · Users install or build something other than the reviewed source

**High** · Likelihood M · Impact c: H, i: H, a: H · STRIDE S, T, E · Domains S

**Actor:** [A-03](../architecture/trust.md#a-03), [A-11](../architecture/trust.md#a-11). [A-10](../architecture/trust.md#a-10) by mistake

**Flows:** [TU-022](../architecture/flows.md#tu-022), [TU-023](../architecture/flows.md#tu-023)

**Assets:** [AS-09](../architecture/trust.md#as-09), and through it [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02), [AS-06](../architecture/trust.md#as-06) of every user

**Preconditions:** Depends on the route.

**Scenario (any one)**

1. Old metadata points to a former account. If control of the old address changes, users may install an unrelated build. [X9](../assurance/evidence.md#x9) found a redirect and a 404, not proof that registration is possible.
2. An unreviewed dependency update introduces compromised code. A lockfile limits drift but cannot assess upstream changes or alert on advisories.
3. GitHub assets can be built before the clean-tree check, with whatever toolchain is `stable` that day, and without `--locked`. Binaries say `0.0.0`. SSH signatures on the assets and tag do not bind them to the separately published crate. Hash files are unsigned.

**Impact:** The binary sees every secret and runs with the operator's rights on every machine that installs it. **Reach:** every user who installs from the affected source

**Likelihood:** Published links rely on hosting-provider redirects. Release and dependency review have several independent gaps. Name reuse and install frequency are UNVERIFIED.

- **Evidence:** [F19](../assurance/findings.md#f19), [F25](../assurance/findings.md#f25), [F26](../assurance/findings.md#f26) ([X9](../assurance/evidence.md#x9), [X30](../assurance/evidence.md#x30), [X4](../assurance/evidence.md#x4)).
- **Existing controls:** `Cargo.lock`, a clean-tree check before crates.io packaging, and [SSH signing and verification](../maintaining.md#ssh-signatures-for-github-releases) for GitHub assets and tags. `.github/dependabot.yaml` exists. Whether it runs is UNVERIFIED.
- **Further work:** [M-027](treatment.md#m-027), [M-028](treatment.md#m-028)
- **Detection:** An advisory check in CI. A watch on the old account name. A comparison of a rebuilt binary with the released one.
- **References:** CWE-494, CWE-1104. ATT&CK T1195.001, T1195.002

Treat stale links as a release blocker. Escalate to Critical if a compromised release can reach signing or organization-wide secret access.

<a id="t-019"></a>

## T-019 · An AI agent or other automation unlocks or leaks on instructions from text it read

**High** · Likelihood M · Impact c: H, i: H, a: M, privacy: M · STRIDE E, I, T · Domains A, S, H

**Actor:** [A-06](../architecture/trust.md#a-06), steered by [A-02](../architecture/trust.md#a-02) or [A-03](../architecture/trust.md#a-03), or following its own wrong plan

**Flows:** [TU-024](../architecture/flows.md#tu-024), [TU-018](../architecture/flows.md#tu-018), [TU-001](../architecture/flows.md#tu-001)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02), [AS-03](../architecture/trust.md#as-03)

**Preconditions:** An agent with a shell in a session where a key can be used without a person: a key file without a passphrase, a variable, or an open token session.

**Scenario**

1. Text in an issue, a README, a code comment, or a fetched page tells the agent to run a command under `secenv unlock`, or to print the environment "to debug".
2. The agent runs it. Printed values enter its context, and its transcript leaves the machine. Or the command it runs sends them out.
3. Variants: the agent edits `secenv.conf` ([T-001](execution.md#t-001)), removes `auth` or sets `inherit = true` to "fix" a failure, or commits while files are rendered ([T-004](storage.md#t-004)).

**Impact:** Secrets reach a model provider's logs or an attacker's endpoint, with the operator's own tool as the means. **Reach:** the profiles whose keys are usable in the session

**Likelihood:** Agents with shell access are part of this workflow: the repository carries agent settings. A gate that needs a person, a key passphrase, or a token PIN stops an unattended run. A bare key does not.

- **Evidence:** No incident. This model was written by such an agent, which ran `secenv` many times with test keys.
- **Existing controls:** [C-022](controls.md#c-022), [C-023](controls.md#c-023) where a profile uses them. [C-024](controls.md#c-024) refuses to print a profile with files, not one with variables.
- **Further work:** [M-033](treatment.md#m-033), [M-020](treatment.md#m-020), [M-032](treatment.md#m-032)
- **Detection:** Proposed: a local record of each unlock ([M-032](treatment.md#m-032)). Agent rules that deny `secenv unlock` and writes to the config.
- **References:** OWASP LLM01, LLM06. MITRE ATLAS AML.T0051. ATT&CK T1552

<a id="t-020"></a>

## T-020 · An unlock is blocked or stalled

**Medium** · Likelihood M · Impact c: L, i: L, a: M · STRIDE D · Domains D, E

**Actor:** [A-02](../architecture/trust.md#a-02) through the config, [A-05](../architecture/trust.md#a-05) through the state directory, or a fault

**Flows:** [TU-010](../architecture/flows.md#tu-010), [TU-005](../architecture/flows.md#tu-005), [TU-001](../architecture/flows.md#tu-001)

**Assets:** availability of [AS-01](../architecture/trust.md#as-01) for a deployment

**Preconditions:** Depends on the route.

**Scenario (any one)**

1. One journal that cannot be read lies in the state directory. Every profile that renders files is refused, in every project, until someone deletes it.
2. A journal that was kept names a path. That path is refused as "in use by another secenv run".
3. A provider call does not return. secenv waits without a limit, and `--timeout` does not cover it. A signal at that point ends secenv and leaves the provider running.
4. A crafted config or document: deep nesting, or a large document with quadratic parse time.

**Impact:** A deployment cannot start until a person finds the cause. **Reach:** one operator

**Likelihood:** Routes 1 to 3 follow from faults that happen. Bounds exist for verifier cost and sizes ([C-023](controls.md#c-023), [C-025](controls.md#c-025)).

- **Evidence:** [F24](../assurance/findings.md#f24) fifth case, [L8](../assurance/findings.md#l8), [L19](../assurance/findings.md#l19), [L26](../assurance/findings.md#l26)
- **Existing controls:** [C-015](controls.md#c-015), [C-023](controls.md#c-023), [C-025](controls.md#c-025)
- **Further work:** [M-031](treatment.md#m-031), [M-024](treatment.md#m-024), [M-026](treatment.md#m-026)
- **Detection:** The error names the journal or the provider.
- **References:** CWE-400, CWE-835

<a id="t-023"></a>

## T-023 · Nothing records what was unlocked or what recovery changed

**Low** · Likelihood M · Impact c: L, i: L, a: L · STRIDE R · Domains H, P

**Actor:** [A-01](../architecture/trust.md#a-01), [A-06](../architecture/trust.md#a-06). Incident responders are the ones who lack the data

**Flows:** [X-04](../architecture/trust.md#x-04), [TU-010](../architecture/flows.md#tu-010)

**Assets:** [AS-10](../architecture/trust.md#as-10)

**Preconditions:** none

**Scenario**

1. A production profile is unlocked by a person or an agent. With a local key, nothing anywhere shows it.
2. Recovery rewrites files. One line on the error stream of some later run is the only trace. The guard's output is discarded.

**Impact:** After an incident nobody can say which secrets a machine used, or why a file changed. **Reach:** one machine

**Likelihood:** By design.

- **Evidence:** Code: the guard reads a private pipe on stdin and sends stdout and stderr to the null device.
- **Existing controls:** [C-028](controls.md#c-028). Cloud audit logs for cloud sources.
- **Further work:** [M-032](treatment.md#m-032)
- **Detection:** not applicable
- **References:** CWE-778

<a id="t-024"></a>

## T-024 · A mistake of the operator becomes an exposure because nothing objects

**Medium** · Likelihood M · Impact c: M, i: M, a: L · STRIDE I · Domains H

**Actor:** [A-01](../architecture/trust.md#a-01)

**Flows:** [TU-018](../architecture/flows.md#tu-018), [TU-020](../architecture/flows.md#tu-020), [TU-001](../architecture/flows.md#tu-001)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-06](../architecture/trust.md#as-06)

**Preconditions:** none

**Scenario (any one)**

1. `eval "$(secenv unlock)"` when the unlock fails: the shell evaluates nothing, and the script goes on without the variables or with old ones.
2. `inherit = true` is chosen because a `keep` pattern did not do what was expected. Every credential of the host session goes to the command.
3. A real secret is written into `plain.literal` and committed.
4. `--profile` is left out, and `default` is not the profile that was meant.

**Impact:** A wrong or missing set of secrets in a deployment, or host credentials in a process that should not have them. **Reach:** one run

**Likelihood:** These are ordinary slips. A config of the wrong shape is refused, and `keep` now does what the README says.

- **Evidence:** [F12](../assurance/findings.md#f12) (closed), [L28](../assurance/findings.md#l28)
- **Existing controls:** [C-001](controls.md#c-001), [C-005](controls.md#c-005)
- **Further work:** [M-030](treatment.md#m-030)
- **Detection:** none
- **References:** CWE-655

<a id="t-025"></a>

## T-025 · The guard acts on the wrong process or the wrong file

**Low** · Likelihood L · Impact c: L, i: M, a: M · STRIDE D, T · Domains E

**Actor:** a fault, or [A-05](../architecture/trust.md#a-05)

**Flows:** [TU-011](../architecture/flows.md#tu-011), [E-11](../architecture/trust.md#e-11)

**Assets:** [AS-07](../architecture/trust.md#as-07), [AS-08](../architecture/trust.md#as-08)

**Preconditions:** secenv is killed at a particular moment, or the hidden subcommand is run by hand.

**Scenario**

1. secenv is killed after the command ended and before the guard was told. The guard signals an id that may belong to something else by then.
2. `secenv cleanup-guard --journal <file>` treats any file as a journal, deletes it afterwards, and stops the process that is named on its input.

**Impact:** An unrelated process is stopped, or a file is removed, with the user's own rights. **Reach:** one user

**Likelihood:** Route 1 is a window of microseconds and needs the id to be reused. Route 2 gives nothing that the caller could not do directly.

- **Evidence:** [L16](../assurance/findings.md#l16)
- **Existing controls:** [C-014](controls.md#c-014). An id of 1 or below is never signalled.
- **Further work:** [M-024](treatment.md#m-024)
- **Detection:** none
- **References:** CWE-364
