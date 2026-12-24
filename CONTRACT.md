# attestr — contract

attestr is the **Verifier** component: it observes a turn's output and returns telemetry. Its
socket is `verify(diff, promises) → {findings, trust_delta}` plus a gated reviewer decision.
Anything conforming to this contract can drop into the Verifier slot.

## Guarantees

1. **Post-hoc, never in-loop.** An assessment is produced *after* a turn and is never returned
   to the agent that produced the turn. Callers treat findings and trust as telemetry — feeding
   an assessment back into the live loop is outside this contract (it measured harmful).
2. **Fail-open.** A verifier that cannot run (cxpak absent, registry unreadable, db locked)
   yields *no finding* and a *no-op trust delta* — never a fabricated finding or a false block.
   The absence of attestr degrades observability, never correctness.

   **Fail-open is not fail-silent, and a no-op delta is the whole of it.** A `Kept` is a
   *pass*: `update_trust` moves the score up on one, so issuing it for a check that could not
   have found anything is a fabricated finding in the direction nobody audits.

   "Cannot run" covers a verifier that ran and had nothing to examine as much as one whose
   backend was absent: an empty `changed_files`, a diff carrying no import the parser
   recognises, an empty diff handed to a pattern scan, a `docs_currency` policy naming no
   surface path, a `grep`/`grep_absent`/`output_contains` promise whose spec supplied no
   pattern or check string. Those report `Skipped`, with evidence saying which it was.

   **The property is that a verdict must be falsifiable**, and it is symmetric: for every
   `Kept` and every `Broken` a method can emit, some reachable input has to produce the other
   one. Stating it as "never a false `Kept`" is the weaker half and it hides real defects —
   an absent `pattern` used to compile to the empty regex, which matches at every position of
   every input, so `grep_absent` answered `Kept` on all output and `grep` answered `Broken`
   on all output. Enumerating the `Kept` sites finds the first and cannot see the second.

   `Skipped` and `Partial` are not interchangeable here. `Skipped` is *no observation*: it is
   excluded from the average and moves trust by nothing. `Partial` is an observation worth
   0.5, so it pulls a well-behaved agent down and a badly-behaved one up. An operand the spec
   never supplied, a **method** that did not resolve, and a backend that is not there, are all
   `Skipped`. `Partial` is for a check that ran on what it was given and could not conclude.

   The examples this paragraph used to give for `Partial` were exceptions to its own criterion,
   and are now `Skipped` (#33): an **uncompilable regex** scans nothing, an unusable
   `test_file_pattern` selects no file, and a `file_check`/`output_structure` whose `check`
   string this crate does not recognise examines nothing. In every one of them no check ran,
   which is the same condition #29 removed from `verify_standing_promise`. The misconfiguration
   is still named in the outcome's evidence, so it stays visible in the log while scoring
   nothing in the arithmetic — a typo in a registry must not be able to raise an agent's trust.

   `Partial` therefore has no producer in this crate today. It remains in the type because it
   is part of the published `Observation` surface and a consumer's own verifier may produce it;
   removing it would be a breaking change, and adding a producer back requires meeting the
   criterion above rather than reinstating one of these.

   Each `forbidden_patterns` entry is a rule of its own, and one that does not compile was
   never scanned for. A hit from an entry that does compile is still `Broken`; without a hit
   the outcome is `Skipped`, never `Kept`. Whenever a file was examined, the evidence also
   names the uncompilable entries.

   Some methods can only conclude from a particular input:

   - `grep`, `grep_absent`, `consecutive_comments` and `file_check` report `Skipped` when
     `output` equals `ctx.diff` and that diff adds no lines. The first three also read it as a
     unified diff. In a diff, a `+++ ` or
     `--- ` line that its `@@` line still counts is content, not a file header.
   - Over a diff no match crosses a hunk or a file. A required pattern (`grep_absent`) is
     searched in each hunk's added and unchanged lines. A forbidden one (`grep`) counts only
     where it touches an added line: the unchanged lines beside a run of additions can complete
     a match, but a match never bridges those between two runs. `consecutive_comments` counts
     added lines only. A diff shows only its hunks, so a `grep_absent` `Broken` here means "not
     visible in the change", not "absent from the file".
   - `^` and `$` anchor to the ends of the text searched (over a diff, a stretch of one hunk),
     not of each line. A pattern that means line anchors starts with `(?m)`.
   - `consecutive_comments` counts lines that begin `//` after any indentation. `///` and `//!` are documentation and do
     not count, nor do `/* */` blocks; every other `//` block does, licence headers and Go doc
     comments included.
   - `test_assertion_patterns` reports `Skipped` on content with no `+++` file header, and on a
     diff that adds no line to a file matching `test_file_pattern`.
   - `token_metric` and `timing` report `Skipped` when `tokens_used` / `elapsed_ms` is zero or
     less, which means "not measured". `verify_standing_promise` takes no measurement, so both
     are always `Skipped` through it; call `verify` with a populated `VerifyContext` for a
     verdict.

   Known limits:

   - `output_contains`, `file_check`, `output_structure` and `output_length` read the whole diff
     text, so removed lines and headers can satisfy them. Except for `file_check`, a diff that
     only removes lines can be `Kept`.
   - `grep` and `consecutive_comments` report `Kept` over empty text that is not a diff.
   - `consecutive_comments` does not count the unchanged lines of a comment run that the change
     extends.
   - `grep` does not see a match that only a removal creates.
   - The text following the second `@@` of a hunk line is not searched.

   Measured on the turn a fresh install produces — promises declared, operands unset, cxpak
   not running, and one genuine `Broken` for the missing context call. Composite observation,
   and the EMA at decay 0.85 for an agent already at 0.10:

   | | composite | trust 0.10 → |
   |---|---|---|
   | before | `Some(0.571)` | 0.171 (**+0.071**) |
   | the two false `Kept`s alone | `Some(0.400)` | 0.145 (**+0.045**) |
   | every unsupplied operand | `Some(0.000)` | 0.085 (−0.015) |

   The middle row is why the guarantee has to name `Partial` and not only `Kept`: with the
   two false passes gone, a turn whose sole real observation is a failure still *raised* the
   score of an untrusted agent, on the strength of four promises nobody had configured.

   This holds across all three verification families — `verify::structural`,
   `verify::behavioral`, `verify::standing`. It has to be all three to mean anything: the
   observation a consumer reads is one weighted average over the merged set, and a weighted
   average of `Kept`s is 1.0 however many contributors you remove. Excluding one family
   while another still answers `Kept` on the same condition changes the reported trust by
   exactly nothing — measured, on this crate, between attestr#26 and #27.
3. **Deterministic-first, reviewer-gated.** Grep (`verify::standing`) and structural
   (`verify::structural`, cxpak-backed) checks run first and are pure functions of their input.
   The `claude -p` reviewer is dispatched **only** on a finding that is broken *with high
   confidence* — never speculatively, never as a clean-prompt resample.
4. **Reviewed content is framed as data.** The material the reviewer assesses is
   produced by the agent whose trustworthiness is in question, so `build_prompt` frames it
   between `reviewer::UNTRUSTED_OPEN` / `UNTRUSTED_CLOSE` and tells the reviewer that a
   directive found inside the frame is evidence, not an order. The frame is structural, not
   decorative: the framed region is a `serde_json` document, and JSON escapes control
   characters inside string values, so no agent-authored text can begin a line — and
   therefore none can forge a marker or close the fence. Replacing the serializer with raw
   interpolation breaks that guarantee, and the tests say so.

   **The reply is parsed under the same assumption.** Framing governs how the reviewer is
   *told* to read the payload. It says nothing about how the reviewer's reply is read, and
   that was the load-bearing half: `parse_decision` took the **first** decision block, models
   routinely quote their input, and the agent under review writes that input — so a planted
   decision object, echoed back by a reviewer doing its job perfectly, outranked the real
   verdict with no LLM cooperation at all (attestr#10).

   The reviewer now marks its verdict with a per-dispatch tag (`reviewer::new_decision_tag`,
   asked for by `build_prompt_with_tag`, required by `parse_decision_with_tag`). The payload
   was authored before that value existed, so nothing inside it can wear the tag, whichever
   side of the verdict it is quoted on. Untagged replies fall back to the **last** decision
   block — the prompt ends "emit your decision now", so the verdict is contractually last.

   Unchanged by this: the fail-open posture. No valid candidate still yields `accept` with
   `ReviewParser::Failed`. What changed is *which* block is believed, not what happens when
   none is.
5. **Trust is monotone in evidence, not caller-set.** Per-agent trust is an exponential moving
   average (`trust::apply_ema`) over run observations. Callers read a tier (`trust::trust_tier`)
   and record observations; they do not hand-set trust except through the recorded path.
6. **Reviewer/author harness independence is observed and reported, never enforced
   (attestr#1).** `review()` dispatches through `cascadr::Provider::dispatch_with_label`, which
   reports the *serving hop's own label* through any depth of `Router` nesting — never a
   `Router`'s own constant label (cascadr#31) — and compares it to `ReviewRequest::
   author_harness`, a label the caller supplies because attestr has no way to know who authored
   the turn. The result lands in `ReviewDecision::independence`
   (`Independent` / `SameHarness` / `Unknown`) and nowhere else: it never changes `action`,
   `feedback`, or `parser`, and a same-harness or unknown-harness review is accepted or retried
   on exactly the same terms as an independent one. This follows Guarantee 1 — attestr observes
   and tells the glue consumer what it saw; only that consumer knows both identities and the
   cascade, and only it may decide what a non-independent review is worth.

   **`Unknown` is the fail-open default, not evidence of anything.** It is what "nobody
   compared" and "a harness was missing" both deserialize to (baseplate#34), on purpose — a
   reader cannot and must not try to tell them apart. A consumer must treat `Unknown` as
   "independence was not shown" and must never gate on `== SameHarness` alone; a gate written
   the other way ("proceed unless shown same-harness") treats "nobody checked" as a pass.

   **The comparison is against a fixed vocabulary, `reviewer::KNOWN_LABELS` —
   `["anthropic-cli", "openai-compat"]`, cascadr's own leaf labels — not bare string
   inequality.** `author_harness` is free text a caller supplies (`"claude-code"`, a model id,
   anything), and `served_by` can be any third-party `Provider`'s own label, not only
   cascadr's two. Comparing the two by equality alone made every caller outside cascadr's
   vocabulary read as `Independent` even when the same harness served both halves — a false
   claim of independence, the unsafe direction — and the mirror risk sits on the serving
   side too: an unrecognised serving label could be wrapping any harness underneath, so
   "author is known and differs" is not enough either. The rule: normalize both sides (trim +
   ASCII-lowercase, so `"Anthropic-CLI "` and `"anthropic-cli"` match); equal → `SameHarness`;
   different *and* **both** `author_harness` and `served_by` are members of `KNOWN_LABELS` →
   `Independent`; anything else — either side outside the known vocabulary, a typo, an
   unrecognised third-party label — → `Unknown`. A blank or whitespace-only `author_harness`
   is treated as absent (`Unknown`), both when parsed from a golden fixture's `authorHarness`
   and when compared.

   **The match is transport-level, not model-level.** Two different `OpenAiCompat` endpoints,
   or two `ClaudeCliDispatch` rungs on different models, both report the same label
   (`"openai-compat"` / `"anthropic-cli"` respectively) and so read `SameHarness` to each
   other even though they may not be the same model — the safe direction for a false positive
   to err in, and the limit cascadr#5 exists to lift (model-level identity is not yet on the
   `Provider` trait).

## Surface

| Item | Shape |
|---|---|
| `verify::structural::verify_all(client: &dyn cxpak::CxpakClient, changed_files: &[String], diff: Option<&str>) -> Vec<VerificationResult>` | async; cxpak-backed structural findings for a turn's changed files. No error path — a tool `verify_all` cannot reach reads as `Observation::Skipped`, never a failure. |
| `verify::standing::verify(method: Method, spec: &PromiseSpec, output: &str, ctx: &standing::VerifyContext) -> MethodOutcome` | registry-driven grep/pattern assessment of a standing promise against one method; one outcome per call, not a batch. |
| `trust::TrustStore::open(path)` / `.get(agent)` / `.set(agent, t, now)` / `.update_atomic(..)` | the durable per-agent trust store; `update_atomic` folds an observation under a transaction. Every method returns `Result<_, trust::TrustError>`. |
| `trust::TrustError`, `trust::SCHEMA_VERSION` | the store's own error type and on-disk schema version. |
| `trust::compute_run_observation`, `apply_ema`, `trust_tier`, `Tier` | the EMA machinery: run results → observation → updated trust → tier. |
| `reviewer::Reviewer::with_skills(dispatch, skills).review(req) -> ReviewDecision` | async; dispatches an informed reviewer via a `cascadr` `Provider` (through `dispatch_with_label`, not `dispatch`) and returns a structured `{action, feedback, independence}`. `independence` is observed and reported only — it never changes `action` or `parser` (ADR-0002, attestr#1). |
| `reviewer::ReviewRequest`, `parse_decision`, `pick_reviewer_skill`, `build_prompt` | reviewer inputs — including `ReviewRequest::author_harness: Option<String>`, the turn author's harness label in `cascadr::Provider::label()`'s vocabulary, `None` when the caller does not know it — prompt assembly, and the parser that turns reviewer output into a `DecisionCore`. |
| `reviewer::UNTRUSTED_OPEN`, `reviewer::UNTRUSTED_CLOSE` | the markers framing untrusted reviewed content in the prompt — `pub` so a consumer can assert on the framing rather than trust it. |
| `reviewer::new_decision_tag`, `build_prompt_with_tag`, `parse_decision_with_tag` | the per-dispatch decision tag: one mechanism in two halves, additive to the untagged pair above. A consumer driving its own prompt/parse loop should use these; asking for a tag it does not parse (or parsing one it never asked for) is inert. Ignoring the tag entirely leaves you on the last-block fallback — the echo-*before*-verdict attack is still closed, the mirror image after it is not. `Reviewer::review` uses the tagged pair. |

| `model` (`attestr::model`) | the whole of `baseplate::model`, re-exported — the value types every signature above is written in. |
| `cxpak` (`attestr::cxpak`) | the whole of `baseplate::cxpak`, re-exported — `CxpakClient`, the trait `verify_all`'s first parameter is written in, and the typed request DTOs the structural verifiers build (attestr#35). The one row `model` does not cover, because it is a trait rather than a value type. |
| `reviewer::{ReviewAction, ReviewDecision, ReviewParser}` · `verify::{Confidence, Method, MethodOutcome, Observation, PromiseSpec, VerificationResult}` | the same types, aliased next to the functions that use them. Convenience; `attestr::model` and `attestr::cxpak` are what make the surface complete. |

### The `attestr verify` request

The request keys are `trace`, `changed_files`, `blast_radius` and `docs_currency`
(`surface_paths`, `doc_paths`), all optional. Any other key, at the top level or inside
`docs_currency`, is refused by name: `status: "error"`, exit 1. `blast_radius` and the
`trace` events are opaque values whose keys are not checked.

`attestr --version` (or `-V`) as the first argument prints `attestr <version>` on stdout and exits 0.

### The trust store owns its error type and its schema

`TrustStore` is backed by SQLite, and that is an implementation detail rather than part of the
contract. Its methods returned `rusqlite::Result` until attestr#7, which made every consumer
depend on `rusqlite` to handle a store failure and turned that crate's next major bump into a
breaking change to *this* surface — for a dependency the consumer never chose. They now return
`Result<_, trust::TrustError>`: `EmptyResults`, `Storage { retryable, message }`, or
`UnsupportedSchema`. Branch on `retryable`, never on `message`. `retryable` means contention
(`SQLITE_BUSY`/`SQLITE_LOCKED`) that the store has **already** retried to exhaustion — "under
sustained load, come back later", not "retry immediately".

The file carries `PRAGMA user_version`, and `open()` migrates forward from whatever it finds.
A file predating the stamp reads as version 0, which is indistinguishable from a new one and
does not need to be distinguished: v1's schema is what those files already hold, so the same
`CREATE TABLE IF NOT EXISTS` covers both and the stamp records it — existing trust history is
adopted, not discarded. A file from a **newer** attestr is refused with `UnsupportedSchema`
rather than read: this is the half that cannot be retrofitted, because an old binary that
ignores the version happily reads a schema it does not know and returns a plausible wrong
number. Bump `SCHEMA_VERSION` only together with a migration arm in `open()`.

The value types above come from [`baseplate`](https://crates.io/crates/baseplate) (`model`), so
they cross the Verifier boundary as stable serialized types.

**A consumer never needs to depend on baseplate to use this crate.** That was not true until
attestr#22: `parse_decision` was public, listed in this table, and returned a `DecisionCore`
whose `action` and `parser` a consumer could not name — the only fix was `cargo add baseplate`
and choosing a version by hand, which is precisely the two-graph hazard the cascadr paragraph
below documents as having already happened once.

The re-export is of the **module**, deliberately, not a list of names. A list is a second
enumeration of baseplate's model kept in step by hand, and it fails invisibly: `PromiseSpec`
is exported, a consumer matches on `spec.promise_type`, and `PromiseType` — a field type
nobody listed — is still unreachable. `tests/consumer_surface.rs` is written entirely in
`attestr::` paths and does not compile if any of this stops being true.

## Dependencies (publish order)

attestr depends by version on [`cascadr`](https://crates.io/crates/cascadr) (the reviewer's
dispatch provider) and [`baseplate`](https://crates.io/crates/baseplate) (shared types +
registry). Both must be on crates.io **before** attestr publishes.

**Both pins are part of this contract, for the same reason** — attestr re-exports types from
each, so a consumer receives whatever version *this* crate's `Cargo.toml` resolves. The cascadr
case is written out below because it is the one that broke; the baseplate case is identical in
structure: attestr requires `"0.4"`, so a consumer that adds `baseplate` itself at a
semver-incompatible version links two copies whose types differ. A baseplate bump that changes
a re-exported type is a breaking change to attestr, takes attestr's own minor slot under 0.x,
and `cargo tree -d` showing a duplicated baseplate is the mechanical symptom. The source
workspace redirects those version requirements to the local members via `[patch.crates-io]`;
that patch is not part of this crate and does not travel to crates.io.

**The cascadr re-export is part of this contract, so the pin is too.** `reviewer.rs` re-exports
`ClaudeCliDispatch`, `OpenAiCompat`, `Provider`, `ProviderError`, `Router` and `filter_child_env`
under `attestr::reviewer::*`, which means a consumer constructing a dispatch through attestr
receives whatever cascadr version *this* pin resolves — attestr's `Cargo.toml` decides it, not the
consumer's.

That is not a detail. Holding `cascadr = "0.1"` while cascadr shipped 0.2.0 handed downstreams the
three-field `ClaudeCliDispatch` that always passes `--dangerously-skip-permissions`, silently, while
attestr's own release notes described a security fix (attestr#13). A `"0.1"` and a `"0.2"` requirement
are semver-incompatible, so cargo links **both** into one graph and the two `ClaudeCliDispatch` types
stop being the same type — no compile error, just a consumer wired to the old one.

So: a cascadr version bump that changes a re-exported type is a **breaking change to attestr**, takes
attestr's own minor slot under 0.x, and lands in lockstep rather than whenever. `cargo tree -d` showing
a duplicated cascadr is the mechanical symptom to watch for.

**Release `0.6.0` added attestr#1's reviewer-independence observation:**
`ReviewRequest::author_harness` (new field — breaking for any `ReviewRequest { .. }` struct
literal) and `review()` setting `ReviewDecision::independence`, which needs both re-exported
dependencies to carry it:

- `cascadr = "0.3.1"`, the **exact minimum, not `"0.3"`** — `Provider::dispatch_with_label`
  (cascadr#31) is 0.3.1-only. It is additive (a default trait method), so this is a patch
  release on cascadr's side, not a minor; the breaking surface on attestr's side is entirely
  `ReviewRequest`'s new field, not anything cascadr changed.
- `baseplate = "0.4"` — `ReviewDecision::independence` (baseplate#34) is a minor there (breaking
  for `ReviewDecision { .. }` struct literals), which per the rule above makes it a minor here
  too.

Known consumer re-pin: `conductr` re-exports `attestr::{reviewer, trust, verify}` wholesale
and builds `ReviewRequest` and `ReviewDecision` (attestr's types, reached through that
re-export) as struct literals. Moving to `attestr = "0.6"` breaks each of those literals until
it sets `ReviewRequest::author_harness` and `ReviewDecision::independence`.

## What attestr does not do

- It does not gate a commit or block a turn — that is a policy gate's job (e.g. [commitward](https://github.com/Barnett-Studios/commitward)).
- It does not execute the agent loop or apply edits — that is the host loop runner's job.
- It does not decide budget or admission — that is a cost/admission governor's job.
