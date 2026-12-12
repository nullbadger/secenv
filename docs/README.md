# secenv

secenv gives a command the variables and files defined by a profile. It can decrypt values locally or fetch them through a cloud CLI. After the command exits, secenv tries to remove generated files and restore replaced ones.

**Trust the checkout as you would a build script.** Review config changes, key sources, the command, and any referenced files before unlocking. A profile can change `PATH`, load native code, or write configuration that other tools use. Keep production keys out of untrusted branch builds and unattended agent sessions.

## Handbook

| I want to… | Start here |
|---|---|
| Run a command | [Quick start](#quick-start) · [Configuration](#configuration-reference-jsonhocon) · [CLI reference](#cli-reference) |
| Handle a failed cleanup or old provider logs | [Operating safely](operations.md) |
| Understand the design | [Execution model](architecture/runtime.md) · [Data flows](architecture/flows.md) · [Decisions](decisions/index.md) |
| Assess a deployment | [Threat model](THREAT_MODEL.md) · [Assumptions](architecture/assumptions.md) · [Current practice](architecture/practice.md) |
| Check a security claim | [Finding register](assurance/findings.md) · [Evidence](assurance/evidence.md) · [Release gates](security/verification.md) |

From the repository root, run `mdbook serve docs --open` to read the complete handbook locally. See [Maintaining this handbook](maintaining.md) for build and review instructions.

## Features

- 🔐 **SSH-key encryption**: Encrypt to an `ssh-ed25519` or `ssh-rsa` public key and decrypt with the matching OpenSSH private key. Key material can come from a file, literal, environment variable, GCP Secret Manager, or AWS Secrets Manager
- ☁️ **Cloud secret managers**: Fetch SSH keys or passphrases at runtime via `gcloud` or the AWS CLI
- 🗂️ **Profiles**: Organize variables by profile (dev, staging, prod, …)
- 🪪 **Profile protection**: Add password encryption to sealed values and optionally require OS authentication before unlock and seal
- 📄 **Temporary files**: Create temporary files with plain or encrypted content that are automatically cleaned up after command execution
- **Sealed HOCON/JSON**: Decrypt marked scalar values in place or render them from templates for the command lifetime
- 🧪 **Docs & tooling**: Built-in manual and shell completion generators

## Installation

### From source

```bash
git clone https://github.com/nullbadger/secenv
cd secenv
cargo build --locked --release
```

The binary will be at `target/release/secenv`.

## Quick start

### 1) Create `secenv.conf` (JSON or HOCON)

```hocon
version = "0.0.0"  # Must be semver and compatible with the CLI version

profiles.default {
  # Optional: decrypt marked values in HOCON/JSON files while the command runs.
  # Every file has its own SSH key or Argon2id passphrase from a configured source.
  sealed {
    # Replace these files in place, then restore their exact encrypted bytes.
    files {
      "./application.conf" {
        secret.ssh.gcp.secret = "projects/123456789/secrets/application-ssh-key"
      }
    }

    # Or render a temporary output from an encrypted template.
    # Map keys are output paths; source is the encrypted template path.
    templates {
      "./runtime-config.json" {
        source = "./runtime-config.json.sealed"
        secret.argon2id.xchacha20.poly1305.gcp.secret = "projects/123456789/secrets/runtime-passphrase"
      }
    }
  }

  # Optional: Define temporary files that will be created before command execution
  # and automatically cleaned up afterwards
  files {
    # Plain file example
    # "./config.json" {
    #   plain.literal = "{\"key\": \"value\"}"
    # }

    # Secure file with SSH-encrypted content (an age file)
    # "./credentials.key" {
    #   secure {
    #     secret.ssh.file = "/path/to/id_ed25519"
    #     value.base64 = "<base64 of the binary age file>"
    #   }
    # }
  }

  env {
    # The child, gcloud, and aws start from a small allowlist (PATH, HOME, USER,
    # LOGNAME, LANG, LC_*, TERM, TMPDIR, and the Windows equivalents). There is
    # no separate cloud-variable list. Secret-source variables are never inherited.
    # inherit = true  # opt in to the full host environment
    # keep adds names to the allowlist. Each pattern is a regular expression
    # that has to match the whole name, so "AWS_" keeps a variable of exactly
    # that name and "AWS_.*" keeps every variable that starts with it.
    # keep = ["AWS_.*", "SSH_AUTH_SOCK"]
    # With inherit = true, keep must be empty or absent.

    vars {
      # Plain inline values
      APP_NAME.plain.literal = "myapp"
      # DB_HOST.plain.base64 = "bG9jYWxob3N0"  # "localhost"

      # Secure SSH-decrypted value. The ciphertext is an age file encrypted to
      # the SSH public key. A private key can also seal, because its public half
      # is used for encryption.
      SECRET_TOKEN.secure {
        secret.ssh.file = "/path/to/id_ed25519"
        value.literal = """
        -----BEGIN AGE ENCRYPTED FILE-----
        ...
        -----END AGE ENCRYPTED FILE-----
        """
        # or: value.base64 = "<base64 of the binary age file>"
      }

      # The same private key can be loaded from GCP Secret Manager.
      # secret.ssh.gcp.secret must be a fully qualified resource:
      #   projects/<project>/secrets/<name>[/versions/<version>]
      # version defaults to "latest" if omitted.
      SERVICE_TOKEN.secure {
        secret.ssh.gcp.secret = "projects/123456789/secrets/ssh-private-key"
        # secret.ssh.gcp.version = "latest"  # optional
        value.literal = """
        -----BEGIN AGE ENCRYPTED FILE-----
        ...
        -----END AGE ENCRYPTED FILE-----
        """
      }

      # Sealed marker using the same algorithms and key sources as sealed files.
      # The value is empty until `secenv seal --env-var DATABASE_PASSWORD` has
      # printed the marker to paste here.
      DATABASE_PASSWORD.sealed {
        secret.argon2id.xchacha20.poly1305.gcp.secret = "projects/123456789/secrets/database-passphrase"
        value = ""
      }
    }
  }
}
```

Notes:
- The config file can be in JSON or HOCON format (HOCON is a superset of JSON).
- `secenv` checks the whole config when it loads it: every profile, not only the selected one. It refuses a key that it does not know, an entry with two kinds of content, a profile key such as `env` at the top level, and a value that cannot be what its place needs: a marker, base64, a variable name, a regular expression, a cloud resource. The error names the path of the entry, for example `profiles.default.env.vars.TOKEN`. It never repeats the value, which may be a secret that is in the wrong place.
- Other top-level keys are yours. Use them for helper sections that `${...}` substitutions refer to. A substitution refers to the file only. The process environment and other files are not read.
- Examples shorten markers and age files with `...` or `<...>`. Supply real ciphertext before unlocking. Markers and base64 are checked at load time. Raw age files are checked on use. Use `value = ""` for a sealed variable that is not sealed yet.
- Quote strings, particularly numbers, IP addresses and versions. The HOCON parser can silently change unquoted text. Avoid concatenating substitutions: an unresolved substitution in a concatenation can disappear.
- Write a key that needs quotes, such as a path, as a block of its own: `"./file" { plain.literal = "text" }`. The parser does not accept a quoted key as part of a dotted path, an empty object with a space in it (`{ }`), or single-quoted strings.
- Relative paths start at the config file's directory. Every output path, relative or absolute, must stay inside that directory. This also applies to in-place documents and template sources. Key files, env files and other content inputs can be outside it.
- Use `secenv init` to generate a JSON example file, or write your own in HOCON format.
- The config cannot be newer than the CLI, and major versions must match. A debug build with version `0.0.0` skips this compatibility check.
- SSH keys for ordinary secure variables and temporary files support `literal`, `file`, `env`, `gcp`, `aws`, and `pkcs11` sources under `secret.ssh`. A PKCS#11 key stays on the token; the PIN is prompted for.
- Sealed-file and inline profile-value SSH keys and Argon2id passphrases support the same `literal`, `file`, `env`, `gcp`, and `aws` source forms under the selected algorithm.

### Example: seal and unlock with an SSH key

Use a key that is only for secenv. A login key works, but a dedicated key keeps sealing separate from host login.

```bash
ssh-keygen -t ed25519 -f ./secenv_ed25519 -C "secenv"
```

`./secenv_ed25519.pub` can seal. `./secenv_ed25519` can seal and unlock. Do not commit the private key.

`ssh-keygen` asks for a passphrase. Leave it empty for an unprotected key. A passphrase-protected OpenSSH private key can still seal, because the public half is in the clear. Unlock asks for the passphrase and reuses it for the rest of the process:

```text
Enter passphrase for SSH key SHA256:...:
```

The passphrase is not stored in the config, an environment variable, or the sealed value. It is discarded when secenv exits. A public key still cannot unlock.

Passphrase-protected OpenSSH private keys are supported, including the `aes256-ctr` and bcrypt keys that current `ssh-keygen` writes. Other OpenSSH ciphers are decrypted directly. An older encrypted PEM key is not. That is `-----BEGIN RSA PRIVATE KEY-----` with `Proc-Type: 4,ENCRYPTED`, or `-----BEGIN ENCRYPTED PRIVATE KEY-----`. Rewrite it without changing the public key, so existing sealed values still open:

```bash
ssh-keygen -p -o -f ./secenv_ed25519
```

Enter the current passphrase, then the same passphrase again, or a new one.

```hocon
version = "0.0.0"

profiles.local.env.vars.DATABASE_PASSWORD.sealed {
  # Private key, so the same entry can seal and unlock.
  secret.ssh.file = "./secenv_ed25519"
  value = ""
}
```

Seal the plaintext and paste the printed marker into `value`. Piping avoids putting the secret in shell history:

```bash
printf %s 'database-password' \
  | secenv seal --profile local --env-var DATABASE_PASSWORD
```

`seal` prints one line. It is base64 of an age file encrypted to that key, for example:

```text
ENC[SSH,YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNzaC1lZDI1NTE5IENsejJ1QSBuNHBYOFdHSFhMakFFb0pXVGtkdXhuM2tEbytYN216MWRYNG5lTndvYW1NCkxlRkxNcjdOdVRuTHQ2K3JLb05YbjJLT2dpS1dMSkFNTldKeHhNUlVNNVkKLS0tIGRnZzBBa2NnSTlYMzBuT3YrM3VMcVpXV2N4ZVd4bG91S28yK1BKTm00QmsKOlCEqur+4ph+N6M1phu0IDQ1gYRVCen3H8NH+EpoNgZI0ZUo0AkHMsC5Fi4VclrcNg==]
```

That sample decrypts only with the key that created it. Generate your own. After the marker is in the config:

```bash
secenv unlock --profile local
```

```text
export 'DATABASE_PASSWORD'='database-password'
```

A public key is enough when another person seals and you unlock. This line is only an example of the format:

```hocon
profiles.local.env.vars.DATABASE_PASSWORD.sealed {
  secret.ssh.literal.literal = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHZGD0+ZL/RTWy+YO8KT3VjnW00at8LIqqi/J/quoQV3 secenv example"
  value = "ENC[SSH,...]"
}
```

Unlock still needs the matching private key. Point `secret.ssh.file` at it, or pass the key text without writing it into the config:

```bash
SECENV_SSH_KEY="$(cat ./secenv_ed25519)" secenv unlock --profile local
```

```hocon
profiles.local.env.vars.DATABASE_PASSWORD.sealed {
  secret.ssh.env = "SECENV_SSH_KEY"
  value = "ENC[SSH,...]"
}
```

`SECENV_SSH_KEY` is removed from the command secenv runs, unless the profile sets that name again in `env.vars`.

The same marker works inside a HOCON or JSON document. This file starts with plaintext:

```hocon
database {
  host = "localhost"
  password = "plaintext"
}
```

Configure it, seal the password, then run a command that reads the decrypted file:

```hocon
profiles.local.sealed.files {
  "./application.conf" {
    secret.ssh.file = "./secenv_ed25519"
  }
}
```

```bash
secenv seal --profile local --for ./application.conf --path /database/password
secenv unlock --profile local -- cat ./application.conf
```

`seal --path` rewrites that string to an `ENC[SSH,...]` marker, prints the marker, and saves the document as canonical JSON. `unlock` decrypts the file only while the command runs, then restores the ciphertext.

For a `secure` value, store the age file itself instead of a marker. Armor from `age -a` can be pasted as a literal. A leading newline, as in a HOCON `"""` block, is ignored. Base64 of the binary age file is the other form:

```bash
printf %s 'service-token' | age -a -R ./secenv_ed25519.pub > service-token.age
```

```hocon
profiles.local.env.vars.SERVICE_TOKEN.secure {
  secret.ssh.file = "./secenv_ed25519"
  value.literal = """
-----BEGIN AGE ENCRYPTED FILE-----
...
-----END AGE ENCRYPTED FILE-----
"""
  # value.base64 = "<base64 of the binary age file>"
}
```

`age -d -i ./secenv_ed25519` decrypts the same file. Only `ssh-ed25519` and `ssh-rsa` can encrypt. ECDSA and `sk-` keys are rejected.

### Example: YubiKey or another PKCS#11 token

FIDO keys such as `sk-ssh-ed25519` can sign an SSH login, but the token will not decrypt. Encryption needs an RSA key that stays on the token. On a YubiKey that is a PIV key in the key-management slot. `ykcs11` usually exposes that slot as id `03`. Find the id with `pkcs11-tool --module <library> -O` if the token uses another one.

The PIN is typed at the prompt. It is not stored in the config, and a wrong PIN counts against the token's retry limit.

```hocon
profiles.production.env.vars.DATABASE_PASSWORD.sealed {
  secret.ssh.pkcs11 {
    # macOS Homebrew. Linux is often /usr/lib/libykcs11.so or the vendor module.
    module = "/opt/homebrew/lib/libykcs11.dylib"
    id = "03"
    # serial = "12345678"  # set this when more than one token is plugged in
  }
  value = ""
}
```

Seal while the token is inserted. secenv asks for the PIN, reads the public key from the token, and prints an `ENC[SSH,...]` marker. The private key never leaves the token.

```bash
printf %s 'database-password' \
  | secenv seal --profile production --env-var DATABASE_PASSWORD
secenv unlock --profile production
```

The same `secret.ssh.pkcs11` block works for a `secure` value or a sealed file. Other HSMs use their own PKCS#11 module path and key id.

### 2) Unlock variables and manage temporary files

```bash
# Print export lines only for profiles without files. The quick start above needs a command.
secenv unlock

# Use a specific profile and config path
secenv unlock --config /path/to/secenv.conf --profile production

# In a script, check the unlock before evaluating the exports. Disable shell tracing.
exports=$(secenv unlock --profile production) || exit $?
eval "$exports" || exit $?
unset exports
```

To run a command with the variables set:

```bash
# Execute a command (temporary files defined in the profile will be created and cleaned up)
secenv unlock --profile production -- make deploy

# Stop a long-running command after five minutes, then clean up plaintext files
secenv unlock --profile production --timeout 300 -- make deploy

# Overwrite existing files if they already exist
secenv unlock --profile production --force -- make deploy
```

Output format when printing:
```text
export 'APP_NAME'='myapp'
export 'SECRET_TOKEN'='...'
```

Name and value are single-quoted, so a POSIX shell that evaluates the lines expands nothing in them. A profile that renders files is not printed: pass a command instead.

**Note**: When executing a command, files defined in `profiles.<profile>.files` are created before the command runs and deleted afterward. With `--force`, a pre-existing file is restored instead of deleted.

## Profile authentication

**`secenv auth password set` adds password encryption to existing and future sealed values.** Unlocking those markers requires both the profile password and the original SSH private key, PKCS#11 token or Argon2id passphrase.

```bash
# Add a password or change the existing one.
secenv auth password set --profile production

# Remove the password layer and keep the original entry encryption.
secenv auth password unset --profile production
```

Both commands edit `secenv.conf`, the profile's in-place sealed documents and its template **sources**. Use `--config` to select another config. The default profile is `default`. When a password is set, enter the current one first. `set` then asks for the new password twice. There is no verifier to copy and paste.

`auth.system` adds a local check. When both settings are present, secenv checks the system first, then the profile password, before resolving secret sources.

```hocon
profiles.production.auth {
  # Fresh operating-system prompt for the current user.
  # macOS: Touch ID when this process can use it, or that user's password.
  #        Enter Password remains available when Touch ID is shown. secenv never
  #        reads this password, and a previous biometric unlock is not reused.
  # Linux: the sudo PAM stack. Fingerprint if that stack is configured for it,
  #        otherwise the current user's password from the terminal, not stdin.
  system = true

  # Written by `secenv auth password set`.
  password = "$argon2id$v=19$m=19456,t=2,p=1$..."
}
```

For `unlock` or `seal`, enter the profile password at the prompt or supply `--password`. The prompt reads the terminal, so it still works when `seal` is reading plaintext from stdin. `--password` can appear in shell history and process listings; prefer the prompt for interactive use.

```bash
secenv unlock --profile production
printf %s 'example' | secenv seal --profile production --env-var DATABASE_PASSWORD
```

`auth.system` asks the OS to authenticate the current account. This does not prove that a person is physically present. The password prompt reads the terminal, not piped input.

On macOS, secenv requests `DeviceOwnerAuthentication` in a local graphical session. The OS chooses the available methods, which can include Touch ID or the account password. The behavior with Apple Watch has not been tested.

On Linux, glibc builds load the system PAM library and ask the `sudo` stack. A fingerprint is offered only when that stack includes one. Otherwise the current user's password is read from the terminal. This needs `/dev/tty` and `libpam`. It does not open a login session. Musl builds do not include this check.

On any other platform, or when the platform cannot show its prompt, the command fails.

The extra encryption covers `sealed` variables and markers in `sealed.files` and `sealed.templates`. `plain` values, raw `secure` age files, direct cloud responses, imports and unmarked fields keep their own storage formats. For those sources the password is a local check only, as is `auth.system` for all sources.

Use a strong, unique profile password, distinct from the entry passphrase or key unlock password. Both the verifier and the encrypted envelope allow offline password guesses. Keep recovery material outside the checkout. Losing either required secret can make the data unrecoverable.

### Migrating existing markers

Run `secenv auth password set` once for the profile. It wraps each key-only marker and rewraps existing password envelopes under the new password. It handles nested objects and arrays, keeps empty variable placeholders, and leaves unmarked values alone. It does not use the entry key or decrypt the application secret. This also works with a public SSH key alone. Check that the original markers unlock before migrating; the password command cannot verify the inner keys.

Keep a trusted copy of the original encrypted files and use an idle checkout. Give each profile its own sealed sources. Use literal password and marker fields: the editor refuses ambiguous edits or changes that would affect another profile through a substitution. It validates the batch before writing, updates the config last and uses the [recovery journal](#cleanup-and-interrupted-runs) for rollback. The journal can contain the previous config and encrypted documents. Keep the same private state directory and review the resulting diff before committing the files together.

If you add a single key-only marker to a password-protected profile, `unlock` refuses that marker. To upgrade it separately using the original decryption key, use `seal --wrap`. Paste the printed variable marker into `value`. For a document, `--path` updates the source directly. Use the output name for a template.

```bash
secenv seal --profile production --wrap --env-var DATABASE_PASSWORD
secenv seal --profile production --wrap --for ./application.conf --path /database/password
secenv seal --profile production --wrap --for ./generated/credentials.json --path /service/token
```

**History and rotation:** Changing the password rewraps existing ciphertext. Historical copies retain their old protection. Rotate the upstream secret if earlier copies could be exposed. Editing or deleting `auth.password` by hand cannot remove encryption. See [password updates](decisions/0011-password-updates.md).

## Temporary files

The temporary files feature allows you to create files with sensitive content that are automatically managed by `secenv`. This is useful for:

- **Credential files**: Create temporary credential files (e.g., `.kubeconfig`, `.aws/credentials`, service account keys) that are needed by commands but should not persist on disk
- **Configuration files**: Generate temporary config files with decrypted secrets
- **SSH keys**: Provide temporary SSH keys for deployment scripts
- **Certificate files**: Supply temporary SSL/TLS certificates and keys

### How it works

1. **Definition**: Files are defined in the `profiles.<profile>.files` section of the config
2. **Content types**: Files can contain plain text or SSH-encrypted `secure` content; inline `sealed` markers are reserved for profile environment variables
3. **Creation**: Before the command runs, all files are created with their decrypted content. Printing exports does not create files
4. **Directory creation**: Parent directories are automatically created if they don't exist
5. **Conflict handling**: If a file already exists, the operation fails unless `--force` is used
6. **Cleanup**: secenv removes created files and restores pre-existing ones. If the parent is killed, the guard attempts recovery. See [Cleanup and interrupted runs](#cleanup-and-interrupted-runs) for the limits.
7. **Error handling**: A cleanup failure is reported as a command failure. The cleanup is then tried again by the guard process and by the next run

### Example use case

```hocon
profiles.production {
  files {
    # Temporary kubeconfig for kubectl commands
    "./kubeconfig" {
      secure {
        secret.ssh.gcp.secret = "projects/myproject/secrets/ssh-key"
        value.base64 = "<base64-encoded-age-file>"
      }
    }

    # Temporary service account key
    "./service-account.json" {
      secure {
        secret.ssh.file = "/path/to/id_ed25519"
        value.base64 = "<base64-encoded-age-file>"
      }
    }
  }
  
  env.vars {
    KUBECONFIG.plain.literal = "./kubeconfig"
    GOOGLE_APPLICATION_CREDENTIALS.plain.literal = "./service-account.json"
  }
}
```

Then run:
```bash
secenv unlock --profile production -- kubectl get pods
# The kubeconfig and service account files are created, kubectl runs, then files are deleted
```

## Sealed values

The `ENC[...]` marker format works both inside managed HOCON/JSON documents and directly in `profiles.<profile>.env.vars`.

With `auth.password` set, `seal` encrypts a complete entry marker inside a password marker. Only the outer marker appears in the file. For example, `unlock` opens an SSH value in two steps:

```text
ENC[PASSWORD.V1,<base64-envelope>]       stored in the file
  ↓ profile password
ENC[SSH,<base64-age-file>]               in memory
  ↓ SSH private key or token
plaintext
```

For a passphrase entry the inner marker is `ENC[ARGON2ID.XCHACHA20.POLY1305,…]`. A visible inner marker would let an entry-key holder skip the password, so it never appears alongside the outer ciphertext. Earlier combined `+PASSWORD.V1` markers still open with both credentials. See [the nested format](decisions/0010-nested-markers.md).

The examples below show the key-only markers used without `auth.password`.

### Inline profile environment values

Use `sealed` for profile variables that should store only ciphertext in `secenv.conf`:

```hocon
profiles.production.env.vars {
  API_TOKEN.sealed {
    secret.ssh.gcp.secret = "projects/myproject/secrets/profile-ssh-key"
    value = "ENC[SSH,<base64-encoded age file>]"
  }

  DATABASE_PASSWORD.sealed {
    secret.argon2id.xchacha20.poly1305.aws.secret = "my-app/profile-passphrase"
    value = "ENC[ARGON2ID.XCHACHA20.POLY1305,<base64-versioned-payload>]"
  }
}
```

During `unlock`, each complete marker is decrypted and the plaintext becomes the variable's value. Config loading checks the marker format and any visible entry algorithm. A nested entry's algorithm is checked after the password opens the envelope, before entry decryption. Leave `value` empty until the value is sealed. `KEY.secure` values hold a raw age file encrypted to an SSH key; use `KEY.sealed` for the shared marker format and Argon2id support.

Generate a marker for a configured profile variable and write it to stdout:

```bash
printf %s 'database-password' \
  | secenv seal --profile production --env-var DATABASE_PASSWORD
```

Paste the emitted marker into the variable's `value` field. Secenv does not rewrite `secenv.conf`, because round-tripping HOCON would discard comments, formatting, helper sections, and substitutions.

### Sealed HOCON and JSON documents

Profiles can decrypt individual string values inside existing HOCON or JSON documents. Each file or template selects SSH or Argon2id/XChaCha20-Poly1305 and loads its own key material from a literal, file, environment variable, GCP Secret Manager, or AWS Secrets Manager. All documents are decrypted before any plaintext document is written. Anyone with the SSH public key can create a key-only ciphertext. The password layer authenticates the algorithm and payload. Neither format binds a marker to a field, profile, author or revision. Check the recipient independently before sealing.

Key-only SSH markers contain a base64-encoded [age](https://age-encryption.org) file encrypted to one `ssh-ed25519` or `ssh-rsa` public key. The decoded file decrypts with `age -d -i <private key>`. A password-wrapped payload cannot be passed directly to `age`. ECDSA and `sk-` security keys cannot encrypt.

```hocon
database {
  host = "localhost"
  password = "ENC[SSH,<base64-encoded age file>]"
}
```

Password-based values use a versioned Argon2id/XChaCha20-Poly1305 payload:

```hocon
database.password = "ENC[ARGON2ID.XCHACHA20.POLY1305,<base64-versioned-payload>]"
```

The same marker works in JSON:

```json
{
  "database": {
    "host": "localhost",
    "password": "ENC[SSH,<base64-encoded age file>]"
  }
}
```

Configure in-place files and templates on each profile:

```hocon
profiles.production.sealed {
  # Decrypted atomically in place before the command and restored afterward.
  files {
    "./application.conf" {
      secret.ssh.gcp.secret = "projects/myproject/secrets/application-ssh-key"
      # secret.ssh.gcp.version = "latest"  # optional
    }
    "./settings.json" {
      secret.argon2id.xchacha20.poly1305.aws.secret = "my-app/settings-passphrase"
      # secret.argon2id.xchacha20.poly1305.aws.version = "AWSCURRENT"  # optional
      # secret.argon2id.xchacha20.poly1305.aws.region = "us-east-1"    # optional
    }
  }

  # Each map key is a temporary output path.
  templates {
    "./generated/runtime.conf" {
      source = "./templates/runtime.conf.sealed"
      secret.ssh.env = "SECENV_RUNTIME_SSH_KEY"
    }
    "./generated/credentials.json" {
      source = "./templates/credentials.json.sealed"
      secret.argon2id.xchacha20.poly1305.env = "SECENV_CREDENTIALS_PASSPHRASE"
    }
  }
}
```

### Generating sealed values

`secenv seal` selects a configured in-place path, template output path, or profile environment variable and uses that entry's configured algorithm. SSH entries encrypt to the public half of the configured key. Argon2id/XChaCha20-Poly1305 entries derive an encryption key from the configured passphrase.

For an `env` source, the configured value is the environment variable name, not the secret itself. SSH sealing accepts a public key or a private key; unlocking requires the matching OpenSSH private key. A private key can serve both operations. Password values and multiline SSH key material are read verbatim without trimming. Missing or non-Unicode variables are rejected before plaintext files are written. A passphrase-protected OpenSSH private key is prompted for once per process. Do not put that passphrase in the config.

All sealed algorithms use the same source forms:

```hocon
# Inline UTF-8 or base64-encoded key material/password
secret.ssh.literal.literal = "ssh-ed25519 AAAA... comment"
secret.argon2id.xchacha20.poly1305.literal.base64 = "<base64 password>"

# File contents or a named environment variable
secret.ssh.file = "/path/to/id_ed25519"
secret.argon2id.xchacha20.poly1305.env = "SECENV_SEALED_PASSWORD"

# Cloud secret managers
secret.ssh.gcp.secret = "projects/myproject/secrets/ssh-key"
secret.argon2id.xchacha20.poly1305.aws.secret = "my-app/passphrase"
```

Source forms return their exact string value and can be used with either algorithm. An SSH public key line can only seal. An OpenSSH private key can seal and unlock.

Pass plaintext directly and write only the sealed marker to stdout:

```bash
secenv seal \
  --profile production \
  --for ./application.conf \
  'database-password'
```

Direct values can be visible in shell history and process listings. For sensitive values, pipe plaintext on stdin instead:

```bash
printf %s 'database-password' \
  | secenv seal --profile production --for ./application.conf
```

Read a string from a HOCON/JSON document and atomically replace it with the sealed marker:

```bash
secenv seal \
  --profile production \
  --for ./application.conf \
  --path /database/password
```

For templates, `--for` names the configured output path and the command updates its `source` document:

```bash
secenv seal \
  --profile production \
  --for ./generated/credentials.json \
  --path /service/token
```

Path mode uses RFC 6901 JSON Pointers, including `/database/password`, `/key.with.dots`, and `/items/0`. Escape `~` as `~0` and `/` inside a key as `~1`; an empty pointer selects the document root. Select a plaintext string for normal sealing or an existing key-only marker for `--wrap`. Path mode writes the updated document as canonical JSON, so HOCON comments and formatting are not preserved.

Path sealing rejects HOCON substitutions because they can alias the plaintext selected for encryption. For example:

```hocon
password = "plaintext"
password_copy = ${password}
```

HOCON resolves `password_copy` to `"plaintext"` before secenv traverses the document. Sealing only `/password` would otherwise replace that node while canonical output persisted `password_copy` in plaintext. A substitution can also copy an authenticated marker into a field the application treats as a URL, a command, or a log line. Secenv therefore rejects HOCON substitutions in sealed documents for both `seal` and `unlock`. Duplicate the `ENC[...]` marker instead of using `${...}`. A JSON string that happens to contain those characters is still accepted. System-environment substitutions such as `${HOME}` remain disabled.

Behavior and constraints:

- A marker must occupy the complete string value. Decrypted values are emitted as strings. A string that only looks like a marker is an error and is not passed on as plaintext: one with a space before or after it, or with `enc[` in lower case.
- A marker's algorithm must match its file or profile variable's configured secret type; mixed algorithms within one file are rejected.
- `argon2id.xchacha20.poly1305` uses Argon2id with 19 MiB memory, 2 iterations, and 1 lane to derive a 256-bit key. Its versioned payload contains a random 16-byte salt, random 24-byte nonce, and authenticated XChaCha20-Poly1305 ciphertext. Use a high-entropy passphrase.
- Environment variables used as any secret source are removed from provider helper processes and child commands run by `secenv unlock`. This holds for the source variables of every profile in the config, not only of the selected one. Provider helpers use the same environment policy as the child. Defining the same name explicitly in `profiles.<profile>.env.vars` reintroduces it only for the final child. The original value remains in secenv's parent process environment. `PATH`, `HOME`, and `XDG_STATE_HOME` cannot be secret sources, because `secenv` needs them itself.
- JSON is tried first, then HOCON. Output is pretty-printed JSON. Unmarked values are reserialized from the parsed tree. Formatting, unquoted text and the precision of very large numbers can change. Review the diff after `seal --path`.
- In-place source bytes, formatting, comments, and basic file permissions are restored after execution. Atomic replacement creates a new inode, so original ownership, hard-link identity, ACLs, extended attributes, and timestamps are not guaranteed to be preserved.
- In-place files and template sources must already exist and must be regular files inside the current project directory. Symbolic links, hard-linked files on Unix, and paths outside the project are rejected.
- Decrypted files use mode `0600` on Unix.
- Template outputs are removed after execution. With `--force`, a pre-existing output is restored instead of deleted.
- A template source may be configured for only one output because each output owns an independent key.
- Live cleanup overwrites the plaintext inode before unlinking it. This is not secure erasure of physical media or snapshots. Reserve `.secenv-partial-*` for secenv: the sweep treats unlocked regular files with this prefix as leftovers. See [Cleanup and interrupted runs](#cleanup-and-interrupted-runs).
- While an in-place file is unlocked, the work tree holds its plaintext. Do not commit during that time. The commit would keep the secret in the repository history, and `secenv` cannot undo that.
- Do not rename the parent directories of configured files while `secenv unlock` is active. Cleanup goes by path.
- Selecting a document with no valid marker is an error, as are malformed markers and failed decryptions.

## Cleanup and interrupted runs

This section applies to every file that `unlock` renders: temporary files, template outputs, and sealed files that are decrypted in place.

Before `secenv` exits, it undoes each of these files. A file that `secenv` created is overwritten with zeros and removed. A file that it replaced gets its original contents back.

### Signals and timeout

Cleanup runs after the command exits, whatever its exit status. It also runs after a startup failure, a timeout, and SIGINT, SIGTERM, SIGHUP, or SIGQUIT.

- On the first forwarded signal, `secenv` sends the same signal to the command. On a timeout it sends SIGTERM. It then waits for the command to exit. The timeout starts with the command; it does not cover providers or prompts.
- If the command still runs 5 seconds later, `secenv` kills it. A second signal kills it at once.
- `secenv` cleans up when the command is gone, and exits with 124 after a timeout or with 128 plus the signal number otherwise (130, 143, 129, 131).
- If the command itself is ended by a signal, `secenv` exits with 128 plus that signal number.

### The terminal

With a controlling terminal, the command starts in the process group of `secenv` and can read the terminal.

- In the foreground, `secenv` assumes the command already received SIGINT and SIGQUIT. A signal sent only to `secenv` can be ignored. Ctrl-C can miss a command that changed process groups. Other signals sent to the whole group can be delivered twice.
- Ctrl-Z stops `secenv` and the command together, and `fg` continues both. The files stay rendered while the job is stopped.
- A timeout targets the command, not its descendants. Check the exit status in scripts. Returning 130 is different from the wrapper itself dying of SIGINT.

Without a controlling terminal, as in CI or under a service manager, the command leads its own process group. `secenv` signals the whole group and, if necessary, kills it.

### A command that replaces a rendered file

Some tools save a file by writing a new one and renaming it over the old one. The path then holds a file that `secenv` did not write. `secenv` keeps the file it rendered open, so at cleanup it can:

1. overwrite the file it rendered, wherever the command moved it,
2. remove what is now at the configured path, or put the original back there, and
3. print a warning that names the path.

A copy that the command made under another name is not known to `secenv` and stays.

### When secenv is killed

A process cannot handle SIGKILL, a crash, or a power loss. For these cases `secenv` writes a crash journal before it renders the first file.

- Journals are in `$XDG_STATE_HOME/secenv`, or in `~/.local/state/secenv` when `XDG_STATE_HOME` is not an absolute path. This must be a real directory that belongs to you. `secenv` sets it to mode `0700`. Keep it outside checkouts, persistent and private: a journal can cause writes to any path your account can change.
- A journal holds paths and the previous contents of replaced files. Treat it as sensitive. `--force` can capture existing plaintext, including another run's output if state directories differ or two names alias one file.
- While files are rendered, a second `secenv` process, the guard, waits in the background. When `secenv` dies, the guard stops the command with SIGTERM, kills it after 5 seconds if necessary, and undoes the journal.
- If the guard is gone too, recovery is attempted when a later `unlock` or document `seal --for` opens a project using the same state directory. The config must load and the profile gate must pass first. One unreadable journal no longer blocks recovery of the rest, but can still prevent new renders.
- A profile that renders files is refused when `secenv` finds no state directory. A profile without files needs none.
- Runs using the same state directory check other journals for claimed paths, even with `--force`. This check is not an atomic reservation. Use distinct paths and a local file system with working locks. Do not seal a document while it is unlocked.
- A journal entry names an absolute path, and restores the permission bits of a file only. It cannot set a setuid, setgid, or sticky bit.

### Limits

- After a power loss, the plaintext stays on disk until that user runs `secenv unlock` again. The same is true when `secenv` and its guard are killed together, for example by `killall -9 secenv`, by a job runner that kills the whole process tree, or by a logout that ends the session.
- Recovery needs the journal. In a container, the state directory is usually inside the container while the project is on a mount. If such a container is destroyed after a kill, the journal is lost and the file stays. Set `XDG_STATE_HOME` to storage that lives as long as the project does.
- Recovery goes by path. It cannot scrub renamed files after a kill. An inaccessible or moved directory can cause a journal to be discarded even though the plaintext remains. Guard warnings are not visible. If you changed a file after an interruption, recovery can overwrite it with the recorded original. Check affected files before resuming work.
- After a kill, a directory that `secenv` created for an output can stay behind, empty.
- A commit that is made while an in-place file is unlocked keeps the plaintext in the repository history.
- Software that copies files while the command runs, such as backup, sync, snapshot, and indexing tools, is outside the control of `secenv`.
- Crash recovery exists on Unix only. On other platforms a profile that renders files is refused.

## Configuration reference (JSON/HOCON)

### Top-level

This is an outline of the keys, not a file that loads.

```text
version = "<semver>"
profiles = { 
  <name> = { 
    sealed = {                     # optional inline HOCON/JSON decryption
      files = {                    # optional in-place files
        <path> = {
          secret = { ssh|argon2id.xchacha20.poly1305 = { literal|file|env|gcp|aws = ... } }
          # ssh may also use pkcs11 = { module, id, label, serial, slot }
        }
      },
      templates = {                # optional temporary outputs
        <output> = {
          source = <source>,
          secret = { ssh|argon2id.xchacha20.poly1305 = { literal|file|env|gcp|aws = ... } }
          # ssh may also use pkcs11 = { module, id, label, serial, slot }
        }
      }
    },
    auth = {                       # optional; either field may be used alone
      system = true              # current user's biometrics or password
      password = "<argon2id verifier>"
    }
    files = { ... }              # optional
    env = { 
      inherit = false            # optional; true keeps the full host environment
      keep = [<regex>],          # optional; each pattern must match the whole name.
                                 # Not together with inherit = true
      vars = { ... }             # optional
      from = [ { file|gcs|aws = ... } ]   # optional; env files, applied in order
    } 
  } 
}
```

### Profiles and temporary files

```hocon
profiles.<profile>.files {
  # Define temporary files that will be created before command execution
  # and automatically cleaned up afterwards
  
  # Plain file content. A path is a quoted key with a block of its own.
  "./path/to/file" {
    plain.literal = "file content"
    # or plain.base64 = "<base64-encoded content>"
  }

  # Secure file content (SSH-decrypted age file)
  "./path/to/secure.key" {
    secure {
      # Use any of the same SSH secret sources as environment variables
      secret.ssh.file = "/path/to/id_ed25519"
      # or secret.ssh.literal, secret.ssh.env, secret.ssh.gcp, or secret.ssh.aws

      value.literal = "-----BEGIN AGE ENCRYPTED FILE-----..."
      # or value.base64 = "<base64-encoded age file>"
    }
  }
}
```

Every output path stays inside the directory of the config. An entry has exactly one kind of content: `plain`, `secure`, `file`, `gcs`, or `aws`.

### Profiles and environment

```hocon
profiles.<profile>.env.keep = ["AWS_PROFILE", "KUBE.*"]  # optional; not together with inherit = true
profiles.<profile>.env.vars {                          # optional
  # Plain values (inline only)
  KEY.plain.literal = "value"
  KEY.plain.base64  = "<base64-encoded string>"

  # Secure values (SSH-decrypted age file)
  KEY.secure {
    # One of the following SSH key sources:
    # Inline (EncodedValue): choose one encoding
    # secret.ssh.literal.literal = """
    # -----BEGIN OPENSSH PRIVATE KEY-----
    # ...
    # -----END OPENSSH PRIVATE KEY-----
    # """
    # or
    # secret.ssh.literal.base64 = "<base64-encoded OpenSSH private key>"
    # OR
    # secret.ssh.file = "/path/to/id_ed25519"
    # OR
    # secret.ssh.env = "SECENV_SSH_KEY"
    # OR
    # secret.ssh.gcp.secret = "projects/<project>/secrets/<name>"
    # secret.ssh.gcp.version = "latest"  # optional
    # OR
    # secret.ssh.aws.secret = "<secret-name-or-arn>"
    # secret.ssh.aws.version = "AWSCURRENT"  # optional
    # secret.ssh.aws.region = "us-east-1"    # optional

    # Encrypted value to decrypt (age armor, or base64 of an age file)
    value.literal = "-----BEGIN AGE ENCRYPTED FILE-----..."
    # or
    # value.base64 = "<base64-encoded age file>"
  }

  # Shared sealed-marker format: SSH or Argon2id, with any supported secret source
  DATABASE_PASSWORD.sealed {
    secret.argon2id.xchacha20.poly1305.gcp.secret = "projects/<project>/secrets/<passphrase>"
    value = "ENC[ARGON2ID.XCHACHA20.POLY1305,<base64-versioned-payload>]"
  }
}
```

### Providers

- **plain**: Inline string value via `literal` or `base64`
- **secure**: Decrypts an age file using a provided SSH private key (`secret.ssh.*`)
- **sealed**: Decrypts a complete SSH or Argon2id `ENC[...]` marker using any supported secret source

Important:
- Direct profile values can be loaded from `file`, `gcs`, or `aws`; inline plain values use `literal` or `base64`.
- A variable has exactly one of `plain`, `secure`, `sealed`, `file`, `gcs`, or `aws`. Its name is a shell identifier, and its value cannot hold a null byte.
- A string is written in quotes. A number or a boolean is not turned into text.
- A `gcs` or `aws` reference cannot be empty, start with `-`, or hold a control character, so the provider CLI cannot take it for an option. A PKCS#11 `module` is an absolute path.
- SSH encryption supports `ssh-ed25519` and `ssh-rsa` only. A public key can seal; unlocking requires the matching OpenSSH private key.

## CLI reference

Commands:

### unlock
Unlock values, create temporary files, and optionally execute a command with the variables set.

```bash
secenv unlock [OPTIONS] [--] [COMMAND...]

Options:
  -c, --config <path>     Path to config (default: secenv.conf)
  -p, --profile <name>    Profile name (default: default)
  -f, --force             Overwrite existing files defined in the manifest; requires COMMAND
      --timeout <seconds> Maximum subcommand runtime; requires COMMAND
      --password <password> Profile password required by auth.password
```

Behavior:
- Without `COMMAND`, prints POSIX `export 'KEY'='VALUE'` lines to stdout.
- With `COMMAND`, executes it with variables set and temporary files created. Files are automatically cleaned up after the command completes.
- With `--timeout`, sends the command SIGTERM after the given number of seconds, kills it if it still runs 5 seconds later, cleans up plaintext files, and exits 124 when cleanup succeeds.
- For a forwarded stop signal, `secenv` waits up to five seconds before killing the command. After successful cleanup it normally returns 128 plus the signal number. With a controlling terminal, SIGINT and SIGQUIT may be treated as already delivered. See [The terminal](#the-terminal).
- By default the child, `gcloud`, and `aws` environments are cleared and only a small allowlist is kept (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TMPDIR`, plus Windows equivalents). `env.inherit = true` keeps the full host environment. `env.keep` adds regular expressions that must match an entire variable name. A profile sets one of the two, not both. Default cloud credential files under the home directory are still available. Other names, such as `AWS_PROFILE` or `HTTPS_PROXY`, need `env.keep` or `env.inherit`.
- Printing exports does not render temporary or sealed files. Pass a command when the profile defines those files.
- Environment variables configured as secret sources, in any profile of the config, are removed from provider helpers and the child environment unless explicitly reintroduced through `env.vars` for the final child.
- `COMMAND` is found as a shell finds it: in the `PATH` that the command itself gets, which is the profile's `PATH` variable when it sets one. A script without a `#!` line runs in `/bin/sh`.
- Temporary files defined in `profiles.<profile>.files` are created before command execution:
  - Parent directories are automatically created if they don't exist
  - If a file already exists, the command fails unless `--force` is specified
  - Files support both plain and secure (SSH-encrypted) content
  - Created files are removed; pre-existing files overwritten with `--force` are restored
- On successful cleanup `secenv` restores in-place files and removes or restores template outputs. An interruption or failed restore can leave plaintext behind. See [Limits](#limits).

### seal
Encrypt a value using the configured SSH key or Argon2id passphrase, plus the profile password when configured.

```bash
secenv seal --for <configured-path> [VALUE] [OPTIONS]
secenv seal --for <configured-path> --path <json-pointer> [OPTIONS]
secenv seal --env-var <name> [VALUE] [OPTIONS]
secenv seal --wrap --env-var <name> [OPTIONS]
secenv seal --wrap --for <configured-path> --path <json-pointer> [OPTIONS]

Options:
  -c, --config <path>     Path to config (default: secenv.conf)
  -p, --profile <name>    Profile name (default: default)
      --for <path>        Configured in-place path or template output path
      --env-var <name>    Profile environment variable configured with sealed content
      --path <json-pointer> RFC 6901 pointer to one string in the configured source document
      --wrap              Add profile password encryption to an existing key-only marker
      --password <password> Profile password required by auth.password
```

Exactly one of `--for` or `--env-var` is required. Without `--path` or `--wrap`, plaintext comes from positional `VALUE`, or exactly from piped stdin when `VALUE` is omitted, and the marker is written to stdout. Direct values may be exposed through shell history and process listings. With `--path`, `VALUE` is rejected, the selected source document is updated, and the resulting marker is also written to stdout. `--path` is valid only with `--for`; `--env-var` never rewrites the manifest. For `--wrap`, see [migration](#migrating-existing-markers).

### auth password
Add, rotate or remove password protection on a profile and rewrite the affected files.

```bash
secenv auth password set   [-c <config>] [-p <profile>] [--password-stdin]
secenv auth password unset [-c <config>] [-p <profile>] [--password-stdin]
```

By default secenv prompts on the terminal without echo. For automation, `--password-stdin` reads UTF-8 lines from a pipe or file, ending at EOF. Supply the current password if configured, followed by the new password once for `set`. First-time `set` and `unset` each take one line. Rotation takes two lines. Missing, extra or empty passwords fail. This option does not bypass `auth.system`. See [profile authentication](#profile-authentication).

### man
Render the manual pages or markdown help.

```bash
secenv man --out <directory> --format <manpages|markdown>
```

### autocomplete
Generate shell completion scripts.

```bash
secenv autocomplete --out <directory> --shell <bash|zsh|fish|elvish|powershell>
```

### init
Initialize a new config file.

```bash
secenv init [--path <path>] [--force]
```

Notes:
- Creates an example file at `--path` (default: `secenv.conf`) in JSON format. The file is new and readable by you alone. An existing file is kept unless `--force` is given, which removes what is at the path first: a symbolic link there is replaced and not followed.
- The config file can be in JSON or HOCON format (HOCON is a superset of JSON, so both work).
- Review and adapt the generated file to add your `version`, `profiles`, and `vars` as shown in the examples.

## GCP requirements

- Install and authenticate `gcloud` (`gcloud auth login` or service account with suitable permissions). `gcloud` and `aws` use the profile environment policy. A non-default config variable must be passed with `env.keep` or `env.inherit`.
- Ensure the identity has access to the relevant secrets (e.g., Secret Manager Secret Accessor).
- Accepted secret identifier format: `projects/<project>/secrets/<name>` (optional `/versions/<version>`; defaults to `latest`). A version in the resource name and a `version` key beside it must agree.
- `secenv` runs `gcloud` with `CLOUDSDK_CORE_DISABLE_FILE_LOGGING=1`. Older SDK logs can hold secret values. See [Earlier cloud CLI use](operations.md#earlier-cloud-cli-use) for historical exposure and rotation guidance.

## Troubleshooting

- `Profile '<name>' not found`: Verify `profiles.<name>` exists in the config.
- `Invalid config file: <path>` with "The file is not valid HOCON or JSON": Check the syntax. A quoted key cannot be part of a dotted path: write `"./file" { ... }`.
- `Invalid config file: <path>` with a path such as `profiles.<name>.env.vars.<KEY>`: Check the named entry. "Unknown field" and "unknown variant" often indicate typos. "Expected exactly one of ..." means the entry must select one kind of content.
- "`<key>` has no effect at the top level": `auth`, `env`, `files`, and `sealed` belong to a profile: `profiles.<name>.<key>`.
- "`inherit = true` passes every host variable, so `keep` has nothing to add": Remove one of the two keys.
- `File '<path>' already exists`: Check for a live run or an interrupted cleanup first. Only use `--force` for a known pre-existing file that you want to restore afterward.
- `'<path>' is in use by another secenv run, or is waiting for that run's cleanup`: Wait for the other run. If none exists, follow [After interruption](operations.md#after-interruption).
- "Cannot render secret files, because a run that is killed could not be cleaned up": `secenv` found no place for its crash journal. Set `HOME` or `XDG_STATE_HOME` to an absolute path.
- `cleaned up '<path>' after an interrupted run`: Check that the restored content is the intended revision. Recovery can overwrite later changes.
- `Crash journal '<file>' is unreadable`: Rendering may be blocked. Protect the journal and reconcile the original files before deciding what to discard. See [After interruption](operations.md#after-interruption).
- GCP access errors: Check `gcloud` authentication, project, permissions, and secret name.
- SSH decryption errors: Ensure the private key is an OpenSSH `ssh-ed25519` or `ssh-rsa` key and corresponds to the age file. A passphrase-protected key prompts once; the passphrase is not stored in the config. Encrypted PEM keys are not supported. Convert one with `ssh-keygen -p -o -f <key>`.
- Sealed value errors: Ensure each marker uses `ENC[SSH,<base64>]` or `ENC[ARGON2ID.XCHACHA20.POLY1305,<base64>]` and matches its file or profile-variable configuration.
- System authentication errors: `auth.system` requires an interactive prompt for the current user. It cannot be skipped with a piped password. On macOS, enter that user's password in the system dialog when Touch ID is unavailable. On Linux, the `sudo` PAM stack must be installed and `/dev/tty` must be available.
- Profile password errors: Use `secenv auth password set` to enable or rotate a password. Use `unset` with the current password to remove it. If the verifier was edited by hand, recover its original value and password before retrying.
- File cleanup errors: Live cleanup failures cause a nonzero exit. Check the actual outputs and journal. A later recovery attempt can miss moved files or discard entries with inaccessible parent directories.

## Testing

```sh
cargo test --locked
```

## Contributing

### Development

```bash
git clone https://github.com/nullbadger/secenv
cd secenv
cargo build
cargo test
```

## License

MIT. See the `LICENSE` file in the repository root.

## Related projects

- [sops](https://github.com/mozilla/sops)
- [age](https://github.com/FiloSottile/age)
- [pass](https://www.passwordstore.org/)
