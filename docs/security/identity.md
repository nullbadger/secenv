# Identity, keys and disclosure

[Catalog](catalog.md) · [Actors and assets](../architecture/trust.md) · [Boundaries and interactions](../architecture/flows.md) · [Disposition register](treatment.md#33-risk-disposition-summary)

Impact uses confidentiality, integrity and availability (C/I/A), plus privacy where applicable. H, M and L stand for High, Medium and Low. Each record describes a possible path. The evidence distinguishes observations from assumptions.

<a id="t-009"></a>

## T-009 · Another user of the host reads a secret or a key while secenv runs

**Medium** · Likelihood L · Impact c: H, i: M, a: L · STRIDE I · Domains T, K

**Actor:** [A-04](../architecture/trust.md#a-04)

**Flows:** [TU-020](../architecture/flows.md#tu-020), [TU-003](../architecture/flows.md#tu-003), [TB-6](../architecture/trust.md#tb-6)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02)

**Preconditions:** A second account on the machine.

**Scenario (any one)**

1. Read the process list: `--password <password>` and a plaintext `VALUE` are arguments.
2. Read a file with a weak mode that secenv uses or that a tool wrote: a key file, an env file, gcloud logs from earlier versions (mode 0644).
3. Change a writable input file that supplies execution settings (then [T-001](execution.md#t-001)).

**Impact:** A profile password, a sealed plaintext, or key material is read by another account. **Reach:** one operator

**Likelihood:** Shared hosts are not the usual place for this tool. Prompts exist as the alternative to arguments. Files that secenv writes are 0600.

- **Evidence:** [L21](../assurance/findings.md#l21), [F18](../assurance/findings.md#f18) for the log mode. The owner of the config is not checked ([X29](../assurance/evidence.md#x29)).
- **Existing controls:** [C-002](controls.md#c-002), [C-009](controls.md#c-009), [C-010](controls.md#c-010), [C-022](controls.md#c-022)
- **Further work:** [M-038](treatment.md#m-038), [M-030](treatment.md#m-030)
- **Detection:** none
- **References:** CWE-214, CWE-732. ATT&CK T1552.001, T1057

<a id="t-012"></a>

## T-012 · A secret reaches a log through an error message or through output

**Medium** · Likelihood L · Impact c: H, i: L, a: L, privacy: M · STRIDE I · Domains K, P

**Actor:** none. Readers of terminals, CI logs, crash reports, and agent transcripts profit

**Flows:** [TU-018](../architecture/flows.md#tu-018), [TU-019](../architecture/flows.md#tu-019), [TU-020](../architecture/flows.md#tu-020)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02)

**Preconditions:** An error on a path that carries secret text, or output that is captured.

**Scenario (any one)**

1. A provider CLI fails. secenv prints the first 1,024 bytes of its error text. A CLI in a debug mode can put request or response content there.
2. The parser panics on an escape before a multi-byte character. The panic text holds the string that was parsed.
3. `unlock` without a command prints the values. A CI log or a terminal recording keeps them.
4. `seal VALUE` and `--password` stay in the shell history.

**Impact:** One value at a time, in a place with wider readership than the secret. **Reach:** the affected value

**Likelihood:** Config errors no longer repeat values ([C-004](controls.md#c-004)). The remaining routes need a failing provider in a verbose mode, a rare parser input, or a choice by the operator.

- **Evidence:** [F13](../assurance/findings.md#f13). The config and env-file cases are closed. The provider excerpt and the parser panic are open.
- **Existing controls:** [C-004](controls.md#c-004), [C-021](controls.md#c-021), [C-024](controls.md#c-024)
- **Further work:** [M-030](treatment.md#m-030)
- **Detection:** Secret scanning of CI logs, outside secenv.
- **References:** CWE-209, CWE-532

<a id="t-014"></a>

## T-014 · Local checks are bypassed or a profile password is guessed

**Medium** · Likelihood H · Impact c: L, i: L, a: L · STRIDE S, E · Domains I, H

**Actor:** [A-02](../architecture/trust.md#a-02), [A-05](../architecture/trust.md#a-05), [A-13](../architecture/trust.md#a-13), and anyone who holds the key

**Flows:** [TU-015](../architecture/flows.md#tu-015), [TU-016](../architecture/flows.md#tu-016), [TU-001](../architecture/flows.md#tu-001)

**Assets:** [AS-02](../architecture/trust.md#as-02)

**Preconditions:** Depends on the route.

**Scenario (any one)**

1. Remove `auth` from the config. This can skip local checks for other sources or weaken a future seal. It cannot open a password-wrapped marker.
2. Use the entry key on a key-only version of the secret in history. Migration does not revoke earlier copies.
3. Guess a weak profile password offline against either the verifier or an envelope. A holder of the entry key can then open protected markers. Password reuse can collapse both requirements into a single guess.
4. On Linux, satisfy `auth.system` with the account password from any terminal. It is the `sudo` PAM stack, not a presence check.

**Impact:** Bypassing the local check alone does not expose wrapped plaintext. A compromise of both required secrets exposes the values described in [T-015](#t-015). **Reach:** one profile or others reusing the same credentials

**Likelihood:** The rating covers the easy local bypass on key-only sources. Guessing a strong independent password is a separate, less likely path. Deployment password strength is unknown.

- **Evidence:** [F16](../assurance/findings.md#f16), [L25](../assurance/findings.md#l25), [X53](../assurance/evidence.md#x53)
- **Existing controls:** [C-023](controls.md#c-023), [C-019](controls.md#c-019). [ADR 0009](../decisions/0009-password.md) requires both secrets on protected markers.
- **Further work:** [M-039](treatment.md#m-039)
- **Detection:** none
- **References:** CWE-602

<a id="t-015"></a>

## T-015 · Leaked credentials expose current and historical values

**Medium** · Likelihood L · Impact c: H, i: L, a: L · STRIDE I · Domains K, H

**Actor:** [A-14](../architecture/trust.md#a-14), [A-13](../architecture/trust.md#a-13), [A-03](../architecture/trust.md#a-03)

**Flows:** [TU-002](../architecture/flows.md#tu-002), [TU-003](../architecture/flows.md#tu-003)

**Assets:** [AS-02](../architecture/trust.md#as-02), [AS-01](../architecture/trust.md#as-01)

**Preconditions:** A copy of a private key or a passphrase from a shared team key, a CI variable or a backup. Wrapped ciphertext also requires the profile password or a previously saved copy of the inner ciphertext.

**Scenario**

1. Obtain the key.
2. Clone the repository. Its history holds every value that was sealed to that key.
3. Decrypt offline. Changing the key later does not help for values that were not rotated at their source.

**Variant:** keep the ciphertext and break the public-key scheme later. The SSH recipient type is not post-quantum.

**Impact:** A credential remains exposed if any historical copy opens with the leaked material. **Reach:** profiles and revisions that share those credentials

**Likelihood:** It needs a key copy. One recipient per value pushes teams towards a shared key. [Password rotation](../decisions/0011-password-updates.md) changes outer encryption only. Previous credentials can still open historical copies, including old config and source bytes in an interrupted password update's journal.

- **Evidence:** [F15](../assurance/findings.md#f15), [L29](../assurance/findings.md#l29)
- **Existing controls:** [C-019](controls.md#c-019). An entry can have its own key.
- **Further work:** [M-029](treatment.md#m-029)
- **Detection:** none in secenv. Cloud audit logs for keys kept in a cloud store.
- **References:** CWE-320, CWE-326. ATT&CK T1552.004

<a id="t-021"></a>

## T-021 · A secret stays readable in memory longer than it is needed

**Low** · Likelihood L · Impact c: M, i: L, a: L · STRIDE I · Domains K

**Actor:** [A-05](../architecture/trust.md#a-05), root, [A-13](../architecture/trust.md#a-13) through swap

**Flows:** [TB-12](../architecture/trust.md#tb-12)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02)

**Preconditions:** The rights to read the memory or the environment block of secenv.

**Scenario**

1. A secret-source variable is removed from the C environment. The bytes that the kernel shows for the process stay.
2. A typed passphrase and a PIN are kept until the command has ended. Decrypted values stay in memory for the same time.
3. Pages can go to swap or a hibernation image.

**Impact:** Whoever can read this can usually read the key file as well. **Reach:** one run

**Likelihood:** The attacker needs the rights of the same user or root.

- **Evidence:** [F17](../assurance/findings.md#f17), [L25](../assurance/findings.md#l25)
- **Existing controls:** [C-021](controls.md#c-021)
- **Further work:** [M-037](treatment.md#m-037)
- **Detection:** none
- **References:** CWE-316, CWE-226

<a id="t-027"></a>

## T-027 · Material of one profile, or of the host session, reaches the command of another

**Medium** · Likelihood M · Impact c: M, i: M, a: L · STRIDE I, E · Domains Z, K

**Actor:** [A-01](../architecture/trust.md#a-01) by mistake, [A-02](../architecture/trust.md#a-02) through the config

**Flows:** [TU-012](../architecture/flows.md#tu-012), [TU-002](../architecture/flows.md#tu-002)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-06](../architecture/trust.md#as-06)

**Preconditions:** Several profiles in one config.

**Scenario (any one)**

1. `inherit = true` in a low-trust profile passes cloud credentials, tokens, and the SSH agent socket of the session to its command.
2. Development and production share the same key and protection policy, including any profile password. A production marker copied into the development profile is decrypted there (with [T-002](execution.md#t-002)).
3. An explicit profile variable reads key material from a file or store and exposes it to a command. Reusing a source name alone does not restore the captured host value.

**Impact:** A command of a low-trust profile holds credentials that were meant for another. **Reach:** one operator

**Likelihood:** Shared keys are the easy setup. The source variables of other profiles no longer reach a command ([C-006](controls.md#c-006)).

- **Evidence:** [F12](../assurance/findings.md#f12) (closed for source variables)
- **Existing controls:** [C-005](controls.md#c-005), [C-006](controls.md#c-006)
- **Further work:** [M-022](treatment.md#m-022), [M-029](treatment.md#m-029)
- **Detection:** none
- **References:** CWE-668
