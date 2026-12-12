# ADR 0006 · Use installed cloud CLIs as separate processes

**Implemented · 2026-12-12 · `provider::gcp`, `provider::aws`**

## Context

Operators already configure cloud identity through local tooling. secenv needs text values, key material and environment files without introducing a second login or credential store.

## Decision

Use the existing CLI identity. Validate each operand, construct an argument vector, close stdin and apply the [shared environment policy](0002-environment.md). Decode GCP payloads as base64 and AWS values as JSON strings. Request that `gcloud` disable file logging on every invocation. Finish source resolution before writing new plaintext files.

## Alternatives and consequences

An embedded SDK could provide explicit deadlines and streaming controls but would add a second identity integration and dependency lifecycle. A subprocess retains vendor behavior: ambient IAM, response history, logs, plugins and cached credentials. Captured output is checked after collection. The command timeout does not limit the fetch. A permitted executable path does not establish provenance.

**Revisit:** verify effective settings using a dedicated synthetic SDK environment when versions or output formats change. The [historical log counts](../assurance/history.md#provider-log-investigation) and [X47](../assurance/evidence.md#x47) demonstrate different things. See [T-004](../security/storage.md#t-004), [T-018](../security/execution.md#t-018), [T-020](../security/platform.md#t-020) and [REQ-031](../security/requirements.md#req-031).
