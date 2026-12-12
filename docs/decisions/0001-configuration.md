# ADR 0001 · Convert configuration into validated domain types

**Implemented · 2026-12-12 · `manifest`, `cli`, `environment`**

## Context

Earlier readers could silently ignore a misspelled field or select the first of two content kinds. An error on the wrong shape could repeat the secret itself. These failures sometimes affected profiles other than the one the operator intended to run ([F12](../assurance/findings.md#f12), [F13](../assurance/findings.md#f13), [L17](../assurance/findings.md#l17)).

## Decision

Parse once into a HOCON tree with system substitutions disabled. Deserialize each profile into closed alternatives. Keep helper keys at the root, reject misplaced profile keys, compile whole-name patterns and validate marker shape, provider operands, paths and key selectors. Use field paths and expected types for validation errors. Resolve live resources only after selecting the profile and passing its gate.

## Alternatives and consequences

Validating only the selected profile would allow broken unused profiles to coexist. It would also hide invalid source declarations from the cross-profile environment policy. A JSON-only format would narrow the grammar but break existing helper sections and substitutions. The current reader retains HOCON compatibility at the cost of transformations that precede schema validation.

**Revisit:** require a bounded parser and golden compatibility corpus before broadening the grammar. [X51](../assurance/evidence.md#x51) demonstrates why a type check alone cannot preserve the author's text. See [T-011](../security/execution.md#t-011), [REQ-001](../security/requirements.md#req-001) and [REQ-026](../security/requirements.md#req-026).
