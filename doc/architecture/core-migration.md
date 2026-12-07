# Common-core migration policy

See [two-implementations.md](two-implementations.md) for why the Swift
engine in `refineid-apple` is a deliberate second reference
implementation and the Windows duplication is not, and
[refinement-types.md](refinement-types.md) for trust-by-construction
type rules.

This repository receives reviewed, independently buildable, scrubbed
slices with minimal per-crate dependencies — never a raw dump of private
history.

## Numeric policy

- Anonymous domain numbers and hand-typed hexadecimal arrays are
  forbidden everywhere in the core, tests included. Assemble wire
  buffers and expected fixtures from named protocol constants; use ASCII
  byte strings for synthetic test payloads.
- Raw wire values belong only in:
  - the initializer or discriminant of a named protocol constant; or
  - a single named constant holding an opaque, externally specified
    block (known-answer vector, registered AID, DER OID) with a primary
    source citation.
- The AST-based `xtask` (`check-magic-numbers`) checks literals, byte
  escapes, radix spellings, patterns, attributes, comments, macro token
  streams, and non-Rust files. Anonymous constants do not count as
  names. Only reviewed macros/derives are allowed (`zeroize` derive is
  an explicit dependency trust boundary). Source indirection via
  symlinks, `include!`, `#[path]`, or alternate Cargo target extensions
  is prohibited. Executable doctests are disabled; use compile-fail
  consumer fixtures for negative API contracts. There is no aggregate
  baseline; `POLICY_EXEMPT_SUBTREES` in `xtask` is the sole temporary
  exception, and only the owner may add entries to it.

## Quarantined until redesigned

Never admit unrestricted raw APDU constructors, `Clone` on command
buffers, silent byte-slice copies, credential bytes in generic command
types, automatic credential retry paths, or a legacy PIN cache.
Credential commands must never enter generic tracing before redaction.

## Admission checklist

Every admitted slice must pass:

- copyright and contribution provenance review
  ([public provenance](../governance/public-provenance.md));
- public-information and secret scanning;
- domain-type and ownership review against
  [refinement-types.md](refinement-types.md);
- zero anonymous numeric literals (`xtask check-magic-numbers`);
- `cargo fmt --check`, `cargo test`, `cargo clippy --all-targets`, and
  `cargo doc --no-deps` with warnings denied;
- focused adversarial tests for parser and state-machine boundaries; and
- observed real-hardware validation before any card-mutating or
  retry-consuming path is described as working.
