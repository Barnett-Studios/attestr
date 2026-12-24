# Changelog

All notable changes to `attestr` are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is
[SemVer](https://semver.org/), read under cargo's 0.x rule where the **minor** is the
breaking position (`0.6` and `0.7` are incompatible ranges).

This file starts at 0.7.0. Earlier releases are in the git history.

## [0.7.1] — 2026-12-24

### Added

- `attestr --version` (and `-V`) prints `attestr <version>` and exits `0`.

## [0.7.0] — 2026-12-23

No public Rust signature changes. This release is breaking because some `attestr verify`
requests are now refused and the same inputs can yield different verdicts: a check that had
nothing to examine no longer reports a pass. [`CONTRACT.md`](CONTRACT.md) has the full rules.

### Upgrading

- **`attestr verify` callers:** send a JSON object with only `trace`, `changed_files`,
  `blast_radius` and `docs_currency` (an object with `surface_paths` and `doc_paths`). The keys
  inside `blast_radius` and the `trace` events are not checked.
- **Code that reads verdicts:** expect `Skipped` ("could not check") in places that reported
  `Kept` or `Broken`, and do not count it as either.
- **`token_metric` and `timing`:** through `verify_standing_promise` they are now always
  `Skipped`. Call `verify` with a populated `VerifyContext` for a verdict.
- **Patterns run over a diff:** `^` and `$` anchor to the ends of a stretch of one hunk. Start
  the pattern with `(?m)` to anchor to lines.

### Changed

A request that 0.6.2 answered with `status: "ok"` now gets `status: "error"` and exit 1 when it
carries an unrecognised key, at the top level or inside `docs_currency` (the key is named), or
sends a JSON array for the request or for `docs_currency`.

Verdicts:

| Case | 0.6.2 | 0.7.0 |
|---|---|---|
| Some or all `forbidden_patterns` do not compile, no other hit | `Kept`, or `Skipped` claiming none were configured | `Skipped`, naming the entries |
| A compiled pattern hits beside an uncompilable one | `Broken` | `Broken`, also naming the entry |
| `docs_currency` with no `surface_paths` | `Kept` | `Skipped` |
| Commented-out block added in a diff | `Kept` | `Broken` |
| `token_metric` / `timing` with no measurement (zero or less) | `Kept` | `Skipped` |
| Diff with no `+++` header (`test_assertion_patterns`) | `Kept` | `Skipped` |
| `test_assertion_patterns`: diff adds no line to a test file | `Kept` | `Skipped` |
| `grep` / `consecutive_comments` over a diff that is empty or only removes lines | `Kept`, or `Broken` for a removed match | `Skipped` |
| `grep_absent` over a diff that is empty or only removes lines | `Broken`, or `Kept` for a removed match | `Skipped` |
| `file_check` over a diff that is empty or only removes lines | `Broken`, or `Kept` for a removed test file | `Skipped` |
| `grep_absent`: pattern only in a removed line | `Kept` | `Broken` |
| `grep`: match only on a removed or unchanged line | `Broken` | `Kept` |
| `consecutive_comments`: a run of `///` or `//!` lines | `Broken` | `Kept` |

How `grep`, `grep_absent` and `consecutive_comments` read `output` when it equals `ctx.diff`:

- No match crosses a hunk or a file.
- The leading `+`, `-` or space of each line and the file and hunk header lines are not part of
  the searched text. A pattern that spells out the marker, such as `\+\s*dbg!`, no longer
  matches: drop the `\+`.
- `grep_absent` searches the added and unchanged lines of each hunk. `Broken` means the pattern
  is not visible in the change, not that the file lacks it.
- `grep` counts a match only where it touches an added line.
- `consecutive_comments` counts added lines only.

`output_contains`, `file_check`, `output_structure` and `output_length` still read the whole
diff text.

### Added

- Each release archive comes with a keyless cosign signature bundle
  (`<archive>.sigstore.json`), and each release with a `SHA256SUMS` over all archives.

### Security

- Released binaries and images are built with `serde_json` 1.0.157 (clears RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659) and `baseplate` 0.4.2, which brings `rmcp` 3.x
  (clears RUSTSEC-2026-0457 and RUSTSEC-2026-0462) and drops `serde_yaml`/`unsafe-libyaml`.
  Library consumers resolve their own lockfile and need `cargo update` to pick these up.
