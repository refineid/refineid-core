# Refinement types

Type discipline for the core. See [core-migration.md](core-migration.md)
for the numeric policy; where the two disagree, `core-migration.md`
wins.

## Core rules

- **A type is a predicate.** Encode invariants via private fields and a
  single fallible smart constructor. A wrapper whose constructor cannot
  fail asserts nothing and is ceremony (reviewed as a defect).
- **Validate once at the border, trust after.** Boundary data enters as
  an `Unvalidated*` type; the constructor checks every spec invariant
  once and consumes/destroys the raw input. Downstream code never
  re-validates — fix incomplete validation in the constructor.
- **Every byte is meaning, transit, or citation:**
  - *Meaning:* domain type with typed, predicate-checked fields.
  - *Transit:* short-lived raw bytes moving between I/O and one
    constructor or serializer; never stored in a domain type.
  - *Citation:* single named constant for an opaque externally specified
    block (KAT, AID, OID) with source citation.
- **Nothing raw beside the typed.** Domain types never retain their
  parsed input bytes; re-serialize from typed meaning when wire bytes
  are needed and pin with round-trip tests.
- **Deconstruct to the depth of meaning.** Split everything the spec
  constrains or software consults (e.g., RSA modulus/exponent). Leave
  opaque values that only pass through (e.g., card signatures) in an
  algorithm-typed, length-checked container. Internal parser machinery
  may walk raw bytes but must emit reconstructed meaning.
- **Static vs. dynamic.** Lift spec-fixed values into types (sized
  arrays, algorithm markers, consumed-once typestates). Keep
  runtime-chosen values (e.g., card-reported counters or modulus width)
  as validated fields.
- **No ducks at the border.** Border and domain functions take nominal
  unvalidated or refined types — never generic byte-likeness bounds
  (`AsRef<[u8]>`, `Into<Vec<u8>>`). Nominal port traits (e.g., card
  transport) are fine.
- **Secrets are custody, not data.** Private fields, zeroize on drop, no
  `Clone`/`Copy`/serialization/raw `Debug`, no raw accessors, at-most-once
  wire consumption (held PIN1 destructive checkout and PIN2 batch
  custody follow [credential-custody.md](../security/credential-custody.md)).
- **The checker is a floor.** Passing Clippy/xtask never proves a design
  sound. Never quiet a check with a wrapper or attribute; re-derive the
  design or raise the policy tension openly.

## Review checklist

Ask of every public type and function at design and review:

1. Where do these bytes originate, and where is that border's single
   constructor?
2. Which spec sentence states each predicate — checked once, nowhere
   else?
3. Does any field or accessor expose raw bytes outside meaning, transit,
   or citation?
4. Does the type drop its parsed input and re-serialize from meaning?
5. Can a caller construct or mutate it without the constructor?
6. For secrets: no `Clone`/`Copy`/raw `Debug`/serialization/raw
   accessor, zeroized on drop, consumed at most once?
7. Is any wrapper pure ceremony (infallible constructor / empty
   predicate)?
8. Are spec-fixed values lifted to types, and runtime values kept as
   validated fields?
9. Does any border/domain signature accept generic byte-likeness instead
   of a nominal type?
10. Does the name state origin (`ChipSerial`, `PrintedSerial`) rather
    than stacked adjectives or misleading consumer terms? Renames carry
    across all sharing repos in the same round.

Optional reading:
[case-study-refinement-types-vec-insert.md](case-study-refinement-types-vec-insert.md).
