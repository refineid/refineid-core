# refineid-core

Protocol core for national electronic identity cards.

## Hard stops (zero exceptions)

- **Worktrees only:** never edit the main checkout or put worktrees
  under `/tmp`; use `../wt/refineid-core-<topic>` ([agent-worktrees.md](doc/process/agent-worktrees.md)).
- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP; hosts use `CKF_PROTECTED_AUTHENTICATION_PATH`).
  Personal card CAN lives only in the platform secure store
  ([credential-custody.md](doc/security/credential-custody.md)).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, non-digit bytes, or offsets anywhere (`diag!`,
  tracing, errors, or debug harnesses).
- **Public repo:** never put credentials, PIN/PUK/CAN data, personal
  data, persistent device IDs, private workspace paths, or private repo
  names in commits, PRs, issues, logs, screenshots, or fixtures.
- **No gate bypass:** enable hooks once (`scripts/install-hooks.sh`);
  never `--no-verify` or weaken checks.

## Engineering

- For code, protocol, or design changes, read
  [core-migration.md](doc/architecture/core-migration.md),
  [refinement-types.md](doc/architecture/refinement-types.md),
  [credential-custody.md](doc/security/credential-custody.md),
  [certificate-custody.md](doc/security/certificate-custody.md), and
  [two-implementations.md](doc/architecture/two-implementations.md) first.
- Design before code (`refinement-types.md` checklist) and size STPA to
  the change ([stpa.md](doc/stpa.md), [stpa-rapp.md](doc/security/stpa-rapp.md)).
- **No backwards compatibility:** delete replaced code/APIs/formats and
  update all callers in the same change.
- **Specs & evidence:** `doc/protocols/` states current state only; only
  the owner issues/amends UTC stamps (RAPP stamp updates merge here
  first, then `refineid-apple`). Cite primary specs; never claim
  card-mutating behavior works without real-hardware observation. Source
  comments describe present behavior only.
- **Postmortems:** read [blameless-postmortems.md](doc/process/blameless-postmortems.md)
  before protocol/card/shared-state design; add entries for unexpected
  real-hardware failures with a lesson.

## Floor and workflow

- **Floor (warnings denied):** `cargo fmt --check`, `cargo build`,
  `cargo test`, `cargo clippy --all-targets`, `cargo doc --no-deps`,
  `cargo run -q -p xtask -- check-magic-numbers` (no anonymous numeric
  literals or hand-typed hex arrays except `POLICY_EXEMPT_SUBTREES`).
  Safe Rust only; `rust-toolchain.toml` stays `stable`; justify new deps.
- **Lanes:** allowlisted prose-only changes run doc checks; keep
  `doc/process/working-method.md` byte-identical across the 5 active
  repos. Raise red nightly lanes ([verification-lanes.md](doc/process/verification-lanes.md))
  with the owner.
- **Roles, issues, review & integration:** follow [working-method.md](doc/process/working-method.md).
  Only the front agent writes to the issue tracker (judgment call, not a
  reflex; search open issues first; discuss ambiguous findings with the
  owner or file clear out-of-scope defects directly). Independent review
  uses a distinct training organization via
  [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md).
  Imperative commits, no attribution trailers, `Copyright YEAR Petri Koistinen`
  on new files, push over HTTPS. Front agent runs
  `./scripts/agent-housekeeping.sh --clean` before/after write tasks,
  opens PRs, and squash-merges once hooks, required review, and
  real-hardware acceptance (for card-mutating or retry-consuming
  changes) pass.
