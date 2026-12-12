# Execution and input integrity

[Catalog](catalog.md) · [Actors and assets](../architecture/trust.md) · [Boundaries and interactions](../architecture/flows.md) · [Disposition register](treatment.md#33-risk-disposition-summary)

Impact uses confidentiality, integrity and availability (C/I/A), plus privacy where applicable. H, M and L stand for High, Medium and Low. Each record describes a possible path. The evidence distinguishes observations from assumptions.

<a id="t-001"></a>

## T-001 · A repository contributor makes the operator's own command run their program with the decrypted secrets

**High** · Likelihood M · Impact c: H, i: H, a: M · STRIDE T, E, I · Domains Z, S, N

**Actor:** [A-02](../architecture/trust.md#a-02), [A-03](../architecture/trust.md#a-03)

**Flows:** [TU-001](../architecture/flows.md#tu-001), [TU-003](../architecture/flows.md#tu-003), [TU-008](../architecture/flows.md#tu-008), [TU-012](../architecture/flows.md#tu-012)

**Assets:** [AS-01](../architecture/trust.md#as-01), [AS-06](../architecture/trust.md#as-06), [AS-07](../architecture/trust.md#as-07)

**Preconditions:** Write access to a branch that the operator unlocks. The operator runs their usual `secenv unlock -- <command>`.

**Scenario (any one of 1 to 4, then 5)**

1. A profile or imported environment can change the executable selected by a bare command name.
2. A trusted executable may load additional code based on the environment it receives.
3. Rendered files can change tool configuration during the command, even if cleanup succeeds.
4. A configured native module runs inside secenv ([T-017](#t-017)).
5. The selected code runs with the operator's rights and may see the resolved secrets.

**Impact:** Every secret of the profile, plus code execution as the operator with their cloud identity and SSH agent. **Reach:** one operator per unlock. Every operator and CI job that unlocks the branch.

**Likelihood:** The change is one line of configuration and passes every check of [C-001](controls.md#c-001), [C-002](controls.md#c-002), [C-009](controls.md#c-009). Nothing asks the operator about a changed config. It needs repository write access and one unlock by a victim. It is High where CI unlocks branches that others can change (assumption 3, UNVERIFIED).

- **Evidence:** [F11](../assurance/findings.md#f11). [X6](../assurance/evidence.md#x6), [X7](../assurance/evidence.md#x7) and [X8](../assurance/evidence.md#x8) covered the four mechanisms on the earlier revision. [X8](../assurance/evidence.md#x8) used a relative path, now refused by [C-027](controls.md#c-027). Absolute module paths remain unauthenticated. Initial lookup is in `child.rs`.
- **Existing controls:** [C-001](controls.md#c-001), [C-002](controls.md#c-002), [C-009](controls.md#c-009), [C-027](controls.md#c-027). None stops the path.
- **Further work:** [M-020](treatment.md#m-020), [M-021](treatment.md#m-021), [M-038](treatment.md#m-038)
- **Detection:** None today. Proposed with [M-020](treatment.md#m-020): a notice that names what changed since the last approval. Review rules for `secenv.conf` in the repository host.
- **References:** CWE-426, CWE-829, CWE-94. ATT&CK T1574.007, T1574.006, T1552.001

<a id="t-002"></a>

## T-002 · A repository contributor replaces, forges, or moves a sealed value

**High** · Likelihood M · Impact c: H, i: H, a: M · STRIDE S, T · Domains K, Z

**Actor:** [A-02](../architecture/trust.md#a-02), [A-03](../architecture/trust.md#a-03)

**Flows:** [TU-002](../architecture/flows.md#tu-002), [TU-021](../architecture/flows.md#tu-021)

**Assets:** [AS-03](../architecture/trust.md#as-03), [AS-01](../architecture/trust.md#as-01), and the systems that the command talks to

**Preconditions:** Write access to the repository. To create a fresh SSH marker under unchanged policy, the contributor needs the recipient public key and any configured profile password. A replay needs neither.

**Scenario**

1. A contributor supplies a changed encrypted endpoint. Public-key encryption alone does not authenticate the sender.
2. Neither the field nor the revision is authenticated. Previously valid ciphertext can also be moved or replayed under the same key and password policy. A writer can also revert the policy and ciphertext together.
3. Decryption succeeds and the application uses an unintended endpoint.

**Impact:** The command works with values that the attacker chose. Data and further credentials go to the attacker's endpoint. **Reach:** every deployment that unlocks the profile

**Likelihood:** Same access as [T-001](#t-001). A changed marker is an opaque base64 string in a diff. Passphrase mode needs the passphrase to forge, but still allows moving and replaying markers.

- **Evidence:** [F10](../assurance/findings.md#f10) (run on 2026-12-11, [X14](../assurance/evidence.md#x14)). The near-marker case of [F10](../assurance/findings.md#f10) is closed by [C-020](controls.md#c-020).
- **Existing controls:** [C-019](controls.md#c-019), [C-020](controls.md#c-020)
- **Further work:** [M-022](treatment.md#m-022), [M-020](treatment.md#m-020)
- **Detection:** None today. Proposed: `seal` prints the fingerprint of the recipient. An approval step lists markers that changed.
- **References:** CWE-345, CWE-294. ATT&CK T1565.001

<a id="t-003"></a>

## T-003 · A contributor swaps the recipient, so the next secret is sealed to their key

**Medium** · Likelihood L · Impact c: H, i: M, a: L · STRIDE S, I · Domains K, H

**Actor:** [A-02](../architecture/trust.md#a-02)

**Flows:** [TU-001](../architecture/flows.md#tu-001), [TU-021](../architecture/flows.md#tu-021)

**Assets:** [AS-02](../architecture/trust.md#as-02), [AS-01](../architecture/trust.md#as-01)

**Preconditions:** Write access to the key source that an entry names: a literal public key, a key file in the repository, or a cloud secret.

**Scenario**

1. Replace the public key of an entry by the attacker's.
2. An operator seals a new or rotated secret. `seal` prints the marker and nothing about the recipient.
3. The marker is pushed. The attacker can open key-only ciphertext. For a wrapped marker, the attacker also needs the profile password. If the writer can change configuration, they can remove password protection before the next seal.

**Impact:** The team loses access. Disclosure depends on whether the attacker has all the required credentials. **Reach:** values sealed after the swap

**Likelihood:** The swap is visible in a diff and breaks the next unlock. It needs a seal to happen before anyone notices.

- **Evidence:** [F10](../assurance/findings.md#f10), second point (reviewer, run)
- **Existing controls:** none
- **Further work:** [M-022](treatment.md#m-022), [M-020](treatment.md#m-020)
- **Detection:** A failed unlock after a seal. Proposed: fingerprint on `seal`.
- **References:** CWE-345. ATT&CK T1565.001

<a id="t-010"></a>

## T-010 · A planted helper program takes the cloud identity or the fetched secrets

**Medium** · Likelihood L · Impact c: H, i: M, a: L · STRIDE S, E, I · Domains S, N

**Actor:** [A-05](../architecture/trust.md#a-05), [A-04](../architecture/trust.md#a-04), or [A-02](../architecture/trust.md#a-02) if the operator's host PATH already includes the checkout. A profile PATH alone does not select the provider.

**Flows:** [TU-005](../architecture/flows.md#tu-005), [TU-012](../architecture/flows.md#tu-012)

**Assets:** [AS-06](../architecture/trust.md#as-06), [AS-01](../architecture/trust.md#as-01)

**Preconditions:** The attacker can put a file into a directory that is earlier on the operator's `PATH` than the real CLI and that is not world-writable: a per-user or per-project tool directory.

**Scenario**

1. Install a program named `gcloud` or `aws` there. It calls the real one and keeps a copy.
2. secenv resolves the provider through its own `PATH`. It refuses only a place that everybody can write.
3. Each fetched value, and whatever cloud variables the policy lets through, reach the attacker.

**Impact:** Every cloud-sourced value of every unlock, without a change to the repository. **Reach:** one operator

**Likelihood:** It needs write access as the same user, or a `PATH` with a directory that others control.

- **Evidence:** [C-007](controls.md#c-007) holds for world-writable places (tests, end-to-end script). Nothing covers a directory of the same user.
- **Existing controls:** [C-007](controls.md#c-007)
- **Further work:** [M-038](treatment.md#m-038), [M-021](treatment.md#m-021)
- **Detection:** none
- **References:** CWE-426, CWE-427. ATT&CK T1574.007

<a id="t-011"></a>

## T-011 · The parser changes or drops a value, and nobody is told

**Medium** · Likelihood L · Impact c: H, i: H, a: L · STRIDE T, I, D · Domains N, D, S

**Actor:** none. The author of a config. [A-02](../architecture/trust.md#a-02), who can make a harmful line look harmless

**Flows:** [TU-001](../architecture/flows.md#tu-001), [TU-002](../architecture/flows.md#tu-002)

**Assets:** [AS-03](../architecture/trust.md#as-03), [AS-01](../architecture/trust.md#as-01), [AS-02](../architecture/trust.md#as-02)

**Preconditions:** A value without quotes, a substitution inside a concatenation, or a crafted document.

**Scenario (any one)**

1. `host = 10.10.0.5` without quotes reaches the command as `10.1.0.5`. The command connects to another host with real credentials.
2. A passphrase written as `"team-"${SECENV_PASS}` loses the substituted part. The value is sealed with `team-` alone.
3. A carriage return ends a comment. A line that review tools show as a comment is active.
4. Nesting of some thousand levels aborts secenv. A document of 158 KB takes 18 seconds, and signals wait.

**Impact:** Credentials go to a host that the file does not name, or a key is far weaker than its author believes. **Reach:** one profile

**Likelihood:** Quoted values are safe, and the README examples quote. The parser hands secenv a string in case 1, so the typed boundary cannot see the change (probe of 2026-12-12).

- **Evidence:** [F20](../assurance/findings.md#f20), [F21](../assurance/findings.md#f21), [L19](../assurance/findings.md#l19) ([X15](../assurance/evidence.md#x15), [X16](../assurance/evidence.md#x16), [X24](../assurance/evidence.md#x24))
- **Existing controls:** [C-001](controls.md#c-001) refuses a number or boolean where a string is needed. [C-003](controls.md#c-003). [C-020](controls.md#c-020) refuses substitutions in sealed documents.
- **Further work:** [M-026](treatment.md#m-026)
- **Detection:** none. Proposed: a `check` command that prints the effective config without values.
- **References:** CWE-436, CWE-20, CWE-674

<a id="t-017"></a>

## T-017 · Native code that the config selects runs inside secenv

**Medium** · Likelihood L · Impact c: H, i: H, a: M · STRIDE E, I, T · Domains S, K

**Actor:** [A-02](../architecture/trust.md#a-02) through the config. [A-05](../architecture/trust.md#a-05) by replacing the library file

**Flows:** [TU-017](../architecture/flows.md#tu-017), [TU-001](../architecture/flows.md#tu-001)

**Assets:** [AS-02](../architecture/trust.md#as-02), [AS-01](../architecture/trust.md#as-01)

**Preconditions:** A profile that the operator unlocks or seals names a PKCS#11 module.

**Scenario**

1. Set `secret.ssh.pkcs11.module` to the absolute path of a library inside the checkout.
2. On `unlock` or `seal`, secenv loads it. Its initialiser runs in the secenv process before any command.
3. It reads the PIN, keys, and values in memory, and acts with the operator's rights.

**Impact:** Full control of the secenv process. **Reach:** one operator

**Likelihood:** The access of [T-001](#t-001), and an absolute path that stands out in a diff.

- **Evidence:** [F11](../assurance/findings.md#f11), route 4 ([X8](../assurance/evidence.md#x8)). A relative path is refused since 2026-12-12 ([C-027](controls.md#c-027)).
- **Existing controls:** [C-027](controls.md#c-027)
- **Further work:** [M-020](treatment.md#m-020), [M-021](treatment.md#m-021), [M-038](treatment.md#m-038)
- **Detection:** none
- **References:** CWE-114, CWE-427. ATT&CK T1574

<a id="t-018"></a>

## T-018 · Whoever can write a cloud secret controls what the operator's command receives

**Medium** · Likelihood L · Impact c: H, i: H, a: M · STRIDE T, E · Domains C, Z

**Actor:** [A-09](../architecture/trust.md#a-09)

**Flows:** [TU-006](../architecture/flows.md#tu-006), [TU-007](../architecture/flows.md#tu-007)

**Assets:** [AS-07](../architecture/trust.md#as-07), [AS-01](../architecture/trust.md#as-01), [AS-06](../architecture/trust.md#as-06)

**Preconditions:** A profile reads an env file, a value, or a key from a cloud store. The attacker can write that secret.

**Scenario**

1. Add `PATH=...` or `LD_PRELOAD=...` to an env file in the store, or change a connection string.
2. Every machine that unlocks the profile applies it. The route continues as [T-001](#t-001) or [T-002](#t-002).

**Variant:** a config names any secret that the operator's identity may read and renders it. The operator's cloud rights are wider than the profile needs.

**Impact:** Cloud write access to one secret becomes code execution on developer machines. **Reach:** every machine that unlocks the profile

**Likelihood:** It needs cloud write access. That set of people can be wider than the repository's writers.

- **Evidence:** [F11](../assurance/findings.md#f11), last paragraph
- **Existing controls:** [C-006](controls.md#c-006), [C-007](controls.md#c-007). An env file is parsed line by line with checked names.
- **Further work:** [M-021](treatment.md#m-021), [M-020](treatment.md#m-020)
- **Detection:** The cloud provider's audit log for new secret versions. This is the operator's to watch.
- **References:** CWE-441. ATT&CK T1078.004, T1565.001
