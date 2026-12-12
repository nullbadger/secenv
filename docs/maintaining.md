# Maintaining this handbook

## Preview and build

Use [mdBook](https://rust-lang.github.io/mdBook/guide/installation.html) 0.5.x. The book uses the standard HTML renderer, local styles and text diagrams. From the repository root:

```sh
mdbook build docs
mdbook serve docs --open
```

The book lives in `docs/`. `docs/book.toml` configures mdBook and `docs/SUMMARY.md` defines navigation. The static output starts at `target/book/index.html`. Use relative `.md` links in source so the same chapters work in a repository browser and in the rendered book. List new chapters in the summary. The build rejects missing chapters. Keep private material and working files out of the book source tree.

`docs/README.md` is also the Cargo package readme. Keep complete examples self-contained; the manifest suite loads the HOCON examples that begin with a version. After changing examples, run:

```sh
cargo test --locked the_complete_examples_of_the_readme_load
```

## Publish to crates.io only

Commit the reviewed changes first. `release:cratesio` builds and tests locally, then packages the crate from a clean `HEAD`. It sets the version in a temporary copy of the workspace manifest. Choose an unpublished version. For example:

```sh
neomake plan -n release:cratesio -aversion=0.4.0 -adry=true | neomake execute --no-tui
```

After the dry run succeeds, authenticate with `cargo login` if needed and publish:

```sh
neomake plan -n release:cratesio -aversion=0.4.0 -adry=false | neomake execute --no-tui
```

This target uses Cargo registry authentication. It skips GitHub assets, SSH signing, tags and pushes. Select the exact node rather than all `release:` nodes.

## SSH signatures for GitHub releases

`release:github` uses Git's SSH signing configuration: `gpg.format=ssh`, `user.signingkey` (a key file, or a public key with its private key available through the agent), and `gpg.ssh.program` (defaults to `ssh-keygen`). Asset verification uses `user.email` as the principal and `gpg.ssh.allowedSignersFile` as the trust list. If the list restricts namespaces, allow `secenv-release` for assets and `git` for tags. A GitHub dry run still signs and verifies assets.

Verify a downloaded asset using an independently trusted allowed-signers file and the expected maintainer identity:

```sh
ssh-keygen -Y verify -f "$ALLOWED_SIGNERS" -I "$MAINTAINER_EMAIL" \
  -n secenv-release -s "$ASSET.sig" < "$ASSET"
```

## One home for each fact

| Change | Update |
|---|---|
| Public behavior or operational response | [User guide](README.md) and [operator guidance](operations.md) |
| Components, inputs or trust | [Execution model](architecture/runtime.md), [boundaries](architecture/trust.md), [flows](architecture/flows.md) and [assumptions](architecture/assumptions.md) |
| Choice with lasting tradeoffs | [Decision register](decisions/index.md). Give each ADR a status, context, decision, alternatives, consequences, evidence and review trigger |
| Risk or change to a control | [Threat model](THREAT_MODEL.md), the related catalog record, control, mitigation and verification case |
| Defect or correction | [Finding register](assurance/findings.md) for current status. Append the dated result to the [evidence ledger](assurance/evidence.md) |
| Approval, scope change or new evidence | [Review log](security/roadmap.md) and disposition owner. Record the reviewed revision, added, changed and retired IDs |

## Identifiers and evidence

Keep existing identifiers and anchors stable. New entries take the next unused number in their own series. Link directly to the defining row or heading. An `F` or `L` is an implementation observation. A `T-` is a threat that can survive several fixes. `C-` describes current controls; `M-` and `REQ-` describe work and acceptance criteria. `TEST-` identifies a verification scenario. The older `E`, `V` and `X` series identify dated evidence. `E-` and `X-` with a hyphen are model entry and exit points.

Use **Run** with platform, revision and observable result; **Code** with the implementing module; **Unverified** where the deployment or external service is unknown. Never put raw credentials, provider responses or journals into the book. Use synthetic values and aggregate results. Historical observations keep their dates even after a fix.

After building, check the affected links, including fragments in tables, and follow one finding through its evidence, threat, mitigation and test. An updated chapter is not a new test result or an approval.
