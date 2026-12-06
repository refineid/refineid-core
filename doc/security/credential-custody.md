# Credential custody

Contract for all code handling PIN1, PIN2, PUK, activation PIN, or CAN.
See also [security-and-usability-balance.md](security-and-usability-balance.md).

The custody rules below are settled product decisions (not open to
re-litigation in reviews). Non-negotiable: **no PIN is ever written to
any store that survives the process, a device restart, card removal, or
RAPP identity removal.** (An OS-reaped process component such as macOS
CryptoTokenKit extension memory is process memory, not storage.)

## Retry floor (never spend the last try)

RefineID never spends a credential's last try, regardless of card
profile (FINEID 5-try or Estonian eID 3-try). Before any command that
can spend a PIN1, PIN2, PUK, or activation-code try (`VERIFY`,
`CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`, org-card PUK `VERIFY`,
or PACE with PIN/PUK), `refineid-auth` (`check_retry_floor_with_scheme`)
probes the card's tries left without spending one:

- **Refused:** 1 try left (the last attempt — for PIN1, PIN2, PUK, and
  activation code alike), or any unreadable count (missing counter,
  count above the card profile's retry limit — 5 on FINEID, 3 on
  Estonian eID — or PUK reported verified with no remaining count). Send
  nothing; report credential and tries left only (RAPP returns
  `retry_floor`, RAPP v26.11.8 §10.2).
- **Sent:** 2 or more tries left (within the profile's limit); PIN1/PIN2
  verified in current security context; or 0 tries left / blocked (the
  card answers without spending a try, preserving card-allowed
  recovery).
- **PUK recovery:** allowed at any PIN1/PIN2 counter (0, blocked, 1, or
  higher) and gated solely by the PUK's own counter — only the last PUK
  try (or an unreadable PUK counter) is refused. Over PACE, `MSE:Set AT`
  supplies the initial counter and each refusal lowers the channel's
  tracked count ([PACE](../reference/pace.md)).

## PIN2: per signature or batch

Per FINEID S4-1 v4.2 §§4.1, 8.1.7, PIN2 is entered manually for each
qualified signature or once for a batch the holder sees whole (RAPP
v26.11.8 §9.3), carried only through that batch, and destroyed at its
end. Never held between operations. Reconstructed as `Pin2`, consumed at
most once, and zeroized on every path (on org cards, PACE with PIN2
unlocks one qualified signature without a separate `VERIFY`).

## PIN1: held in memory while card is present

Explicit product convenience exception to FINEID S4-1 v4.2 §§4.1, 8.1.7
(disclosed as a profile deviation in release docs; never applies to PIN2
or qualified signing):

- Held in process memory only, from first card-confirmed `VERIFY`
  success until an invalidation event (no idle timer, never persisted;
  RAPP v26.11.8 §11 item 2).
- Re-presented per operation unless a fresh card probe reports PIN1
  already verified in session (FINEID S1 v4.2 §3.5). Never assume
  verification state.
- Holding is permitted **only** when the PIN1 counter is at the card
  profile's full retry limit (5 on FINEID, 3 on Estonian eID) or
  reported verified in session (`pin1_status_permits_reusable_cache`).
  An entry entered below full may be held only *after* card-confirmed
  success resets the counter to its full limit. Bound to full card token
  ID and PIN1 auth role only (no PIN management or PIN2).
- **Destructive checkout:** atomically remove from held state -> run one
  operation -> restore only on card-confirmed success, or after a
  transport/NFC glitch once a subsequent retry-counter probe confirms
  the card did not decrement it. Dropped in-flight checkouts destroy the
  value.

## Locked phone serves nothing

A locked RAPP phone performs no credential operations (no held PIN1, no
prompts, no signing). Locking does not invalidate held PIN1 or pairing;
the lock screen shows the requesting computer/action and sends
`waiting_for_unlock` (RAPP v26.11.8 §8.2 item 3). Unlocking resumes the
request. Commands already on the wire finish normally. A phone with no
lock screen configured is not policed.

## Mandatory invalidation

Destroy held PIN1 immediately on:
- card removal, token-ID mismatch, or PC/SC insertion/removal count
  change;
- wrong, blocked, or malformed PIN response, or decremented retry count;
- process exit, device restart, user clear, or forgotten RAPP identity
  (computer holds only a logged-in flag, never PIN1);
- any probe reporting anything other than the card profile's full retry
  limit or PIN1 verified.

Negative memory of card-rejected candidates may keep only a keyed,
constant-time-comparable fingerprint bound to full card ID and PIN role
in process memory (never persisted or reversible).

## Card Access Number (CAN) custody

Citizen-card CAN (6 digits, ICAO Doc 9303 Part 5 §3.2.3) is a secret
against contactless radio-range attackers:
- Never display back a stored CAN, log it (digits or length), or send it
  over any network/report/export. UI entry fields hide it by default
  (with a reveal control while typing); CLI is echo-off.
- `Can` is non-clonable, zeroizing, redacted, with no raw accessor.
- May be stored across sessions **only** in OS secure credential storage
  (Keychain, DPAPI, Android Keystore, desktop Secret Service) — never
  plain files, prefs, or env vars. Storage happens upstream of the
  border; reads re-enter through `UnvalidatedCan` / `Can::reconstruct`.
- Org-card PACE uses PIN1/PIN2 (4–12 digits) as a PIN role type, never
  `Can`, and is never stored.

## Representation and transport (release gates)

- Private fields, zeroize on drop; no `Clone`, `Copy`, serialization, or
  raw `Debug` on PIN/CAN types.
- Errors report shape/state only, never rejected bytes or lengths.
- Credential APDUs are separate zeroizing types consumed by a
  non-replaying transport API; APDU tracing redacts before hex
  formatting.
- UI uses OS secure text fields; CLI reads echo-off from a terminal,
  never argv or env.
