# Data flows and recovery

## 1.8 Architecture overview

The same binary runs the foreground session and the recovery guard. Provider CLIs and the selected command are separate processes. A PKCS#11 library runs inside the foreground process. That difference determines which secrets each component can see.

## 1.9 Data flow diagrams

Each diagram uses `→` for a transfer, `[ ]` for a process, `( )` for a store and `TB` for a [trust boundary](trust.md). Local transfers use the operator’s OS authority unless noted. The numbered interactions below link these diagrams to the [STRIDE review](../security/analysis.md).

### L0 · Context

```text
operator / CI / agent → arguments, session environment → [secenv]
   (checkout, TB-1) → profile, markers, source paths → [secenv]
   [secenv] ↔ [provider CLI, TB-3] ↔ IAM + TLS ↔ (secret store, TB-9)
   [secenv] ↔ [native module, TB-8] ↔ token
   [secenv] → environment and files → [command, TB-2] → exit status
   [secenv] → exports / sealed marker / status → caller
```

### L1 · Processes and stores

```text
(config) → [manifest] → [profile gate] ↔ person / OS prompt (TB-7)
                              ↓
(key sources) → [resolve variables and keys] → [decrypt documents]
                         ↓                              ↓
                  [environment]                   [render plan]
                         ↓                         ↙         ↘
                  [child launch]     (journal, TB-5)     (files, TB-4)
                         ↓                   ↑                ↑
                  [command, TB-2]      [guard, TB-5] → recovery by path
                         ↓                                    ↑
                     exit status → [live undo by descriptor] ──┘
```

Only the resolved data flows are parallel in this view. The command starts **after** successful rendering. The guard receives a pipe with a process or group identifier and the journal path, not the parent’s open output handles.

### L2 · Unlock with a command

```text
TB-1   [load all profiles] → [capture all source variables] → [select]
TB-7   [validate request] → [enforce gates] → [start runtime]
TB-5   [open project] → [sweep partials] → [attempt stale recovery]
TB-3   [plan paths] → [imports] → [explicit variables] → [file keys]
TB-4   [listen for stops] → [decrypt all documents] → [render in order]
TB-2   [spawn] → [tell guard target] → [wait] → [clear target]
TB-5   [undo in reverse] → [finish journal] → [release guard] → status
```

For each write, `Restorer` records the undo first. The first write creates a locked journal and starts the guard. A create requires an absent path. A restore carries the original bytes and permission bits. Earlier stages can change old files through recovery even if the new command never starts.

### L2 · Crash and recovery

```text
[parent disappears] → pipe EOF → [guard, TB-5] → stop last known target
                                      ↓
[later eligible run] ────────→ [claim unheld journal]
                                      ↓
                            [undo entries last first] → (project, TB-4)
                               ↙                 ↘
                      reported error            no reported error
                       keep journal              discard journal
```

**A missing directory is not counted as a failed undo.** This can lose the only copy of a sealed original. A retained journal can repeat already successful actions. See [F24](../assurance/findings.md#f24) and the [operator response](../operations.md#after-interruption).

### L2 · Seal and rewrite

```text
TB-1   (profile) → [gate] → [select configured source and recipient]
TB-7   stdin or VALUE ───────────┐
TB-1   (source) → JSON Pointer ──┴→ [encrypt string with entry key] ────┐
TB-1   --wrap → (existing marker) → [verify and keep entry marker] ─────┤
                              [encrypt entire marker if password set] ←┘
                                                      ↓
                               (JSON source, TB-4) ← marker → stdout
                                  only with --path
```

A template is named by its output but `--path` changes its source. Path sealing persists the edit. It does not use the temporary rendering undo protocol. An earlier descriptor can still refer to the old plaintext inode.

### L2 · Provider call

```text
host PATH + profile policy → [resolve provider and build argv, TB-3]
                                    ↓ restricted PATH, closed stdin
                             [CLI] ↔ IAM + TLS ↔ (store, TB-9)
                                    ↓
               success → [decode and check]     failure → stderr excerpt
```

The accepted stdout size is checked after collection. Helper time and peak memory remain unbounded. The cloud identity belongs to the CLI session. Its home directory can retain logs and caches.

### L2 · Profile authorization

```text
[profile, TB-1] → [check supplied password is applicable]
                  → [system authentication if enabled, TB-7]
                  → [verify profile password if configured, TB-7]
                  → [session: SSH keyring + verified password if set]
                  → [resolve keys]
sealed marker     → [check protection] → [open envelope if present]
                  → [require one entry marker with the expected algorithm]
                  → [decrypt with entry key] → plaintext
```

All requested checks must pass. A failed system check stops before a password prompt. The system check stays local. The password itself protects the envelope. The PHC verifier is never an encryption key. Unlock drops the session before launching a command or printing exports. See [ADR 0009](../decisions/0009-password.md).

### L2 · Password update

```text
config + profile → [OS check if required] → [verify current password if set]
  terminal or explicit stdin → [set: new password and verifier / unset: remove]
  (config, files, template sources) → [transform outer layers in memory]
      → [validate edits] → [journal original before each replacement]
      → [publish sealed sources, then config] → [commit or undo]
```

These edits preserve entry encryption. The journal can hold older key-only copies and literal config values. See [ADR 0011](../decisions/0011-password-updates.md).

### L2 · Print mode and unattended use

```text
untrusted instructions → [agent, TB-11] → caller authority → [secenv]
    profile with files → [reject print request]
    variables only     → [gates] → [resolve] → quoted exports → stdout
                                                       ↓
                                             (session log, TB-2)
```

Quoting protects shell syntax. The caller can still retain the values. A profile with no outputs can still trigger stale recovery during project open.

### L2 · Distribution

```text
TB-10 (working tree) + (locked dependencies) → [build and test]
                            ↓                    ↓
                       [archive HEAD]      binaries + signatures
                            ↓                    ↓
                       (registry)           (release host)
                            └──→ [operator installs a build] ←──┘
```

The build and archive paths can diverge. A signature checks the bytes that were signed. The reviewer must still establish the intended key, revision, version and tests. See [the release gate](../security/verification.md#44-release-gates-tied-to-criticalhigh).

## 1.10 Interaction tuples

| ID | Tuple | Boundary | Assets |
|----|-------|----------|--------|
| <a id="tu-001"></a>TU-001 | Repository `--[config text, no authn]-->` secenv | [TB-1](trust.md#tb-1) | [AS-03](trust.md#as-03), [AS-07](trust.md#as-07), [AS-01](trust.md#as-01) |
| <a id="tu-002"></a>TU-002 | Repository `--[sealed document, markers]-->` secenv | [TB-1](trust.md#tb-1) | [AS-01](trust.md#as-01), [AS-03](trust.md#as-03) |
| <a id="tu-003"></a>TU-003 | File that the config names `--[key, env file, content]-->` secenv | [TB-1](trust.md#tb-1), [TB-6](trust.md#tb-6) | [AS-02](trust.md#as-02), [AS-07](trust.md#as-07) |
| <a id="tu-004"></a>TU-004 | Host environment `--[variables]-->` secenv | [TB-6](trust.md#tb-6), [TB-12](trust.md#tb-12) | [AS-02](trust.md#as-02), [AS-07](trust.md#as-07) |
| <a id="tu-005"></a>TU-005 | secenv `--[arguments, allowed environment, restricted PATH]-->` provider CLI | [TB-3](trust.md#tb-3) | [AS-06](trust.md#as-06) |
| <a id="tu-006"></a>TU-006 | Provider CLI `--[payload on stdout, error text on stderr]-->` secenv | [TB-3](trust.md#tb-3) | [AS-01](trust.md#as-01), [AS-02](trust.md#as-02) |
| <a id="tu-007"></a>TU-007 | Provider CLI `--[TLS, cloud identity]-->` cloud store | [TB-9](trust.md#tb-9) | [AS-06](trust.md#as-06) |
| <a id="tu-008"></a>TU-008 | secenv `--[plaintext, atomic write, 0600]-->` project directory | [TB-4](trust.md#tb-4) | [AS-01](trust.md#as-01), [AS-04](trust.md#as-04) |
| <a id="tu-009"></a>TU-009 | secenv `--[entry before each write]-->` journal | [TB-5](trust.md#tb-5) | [AS-05](trust.md#as-05) |
| <a id="tu-010"></a>TU-010 | Journal of an earlier run `--[paths and contents, no authn beyond the directory]-->` secenv or guard | [TB-5](trust.md#tb-5), [TB-11](trust.md#tb-11) | [AS-04](trust.md#as-04), [AS-08](trust.md#as-08) |
| <a id="tu-011"></a>TU-011 | secenv `--[pipe: command to stop]-->` guard | [TB-5](trust.md#tb-5) | [AS-07](trust.md#as-07) |
| <a id="tu-012"></a>TU-012 | secenv `--[environment, argv, signals]-->` command | [TB-2](trust.md#tb-2) | [AS-01](trust.md#as-01), [AS-07](trust.md#as-07) |
| <a id="tu-013"></a>TU-013 | Command `--[rename, replace, copy, commit]-->` project directory | [TB-2](trust.md#tb-2), [TB-4](trust.md#tb-4) | [AS-01](trust.md#as-01) |
| <a id="tu-014"></a>TU-014 | Terminal or supervisor `--[signals]-->` secenv and command | [TB-2](trust.md#tb-2) | [AS-07](trust.md#as-07) |
| <a id="tu-015"></a>TU-015 | Person `--[passphrase, PIN, password at /dev/tty]-->` secenv. For password updates, an explicit non-terminal input can supply the passwords | [TB-7](trust.md#tb-7), [TB-6](trust.md#tb-6) | [AS-02](trust.md#as-02) |
| <a id="tu-016"></a>TU-016 | secenv `--[reason text]-->` OS authentication `--[yes or no]-->` secenv | [TB-7](trust.md#tb-7) | [AS-02](trust.md#as-02) |
| <a id="tu-017"></a>TU-017 | secenv `--[PIN, ciphertext]-->` PKCS#11 module `--[file key]-->` secenv | [TB-8](trust.md#tb-8) | [AS-02](trust.md#as-02) |
| <a id="tu-018"></a>TU-018 | secenv `--[export lines, markers]-->` stdout `-->` shell, pipe, CI log | [TB-2](trust.md#tb-2) | [AS-01](trust.md#as-01) |
| <a id="tu-019"></a>TU-019 | secenv `--[errors, warnings]-->` stderr `-->` terminal, CI log | [TB-2](trust.md#tb-2) | [AS-01](trust.md#as-01), [AS-02](trust.md#as-02) |
| <a id="tu-020"></a>TU-020 | argv `--[--password, VALUE]-->` secenv, visible in process listings and shell history | [TB-6](trust.md#tb-6) | [AS-02](trust.md#as-02), [AS-01](trust.md#as-01) |
| <a id="tu-021"></a>TU-021 | Plaintext `--[seal]-->` marker `-->` repository. Password changes rewrite the verifier and outer protection in the repository | [TB-1](trust.md#tb-1) | [AS-01](trust.md#as-01), [AS-03](trust.md#as-03) |
| <a id="tu-022"></a>TU-022 | Release process `--[binary, crate]-->` user | [TB-10](trust.md#tb-10) | [AS-09](trust.md#as-09) |
| <a id="tu-023"></a>TU-023 | Registry `--[339 packages]-->` build | [TB-10](trust.md#tb-10) | [AS-09](trust.md#as-09) |
| <a id="tu-024"></a>TU-024 | Confined tool or agent `--[edits]-->` checkout or state directory `-->` later secenv run | [TB-11](trust.md#tb-11) | [AS-07](trust.md#as-07), [AS-08](trust.md#as-08) |
