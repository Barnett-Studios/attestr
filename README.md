# attestr

[![CI](https://github.com/Barnett-Studios/attestr/actions/workflows/ci.yml/badge.svg)](https://github.com/Barnett-Studios/attestr/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/attestr)](https://crates.io/crates/attestr)
[![docs.rs](https://img.shields.io/docsrs/attestr)](https://docs.rs/attestr)
[![ghcr.io](https://img.shields.io/badge/ghcr.io-attestr-blue?logo=docker)](https://github.com/Barnett-Studios/attestr/pkgs/container/attestr)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Integrity plane · Active** — under development; the surface still moves.
See the [component map](https://github.com/Barnett-Studios) for how this fits the rest.

**Promise-Theory verification for an agentic coding loop: check what an agent did in a turn
against what it promised to do.**

attestr is the **observer**. An agent voluntarily declares promises; attestr assesses the
turn's actual output *independently and after the fact* — grep-and-structural checks first,
then, when a finding is broken with high confidence, a `claude -p` reviewer that returns a
structured `{action, feedback}` decision. Per-agent trust is a moving average over these
assessments. The agent never sees its own assessment: this is **telemetry, not a control
signal injected into the live loop**. Feeding an assessment back mid-turn is held to degrade
outcomes — a **design position, not a measured result**: once per-turn telemetry drives control
flow, the measurement changes the behaviour it measures, and the observer's own mistakes change
what the agent does next.

> Part of the Barnett Studios agentic-harness toolkit → cxpak · commitward · abproof · cascadr ·
> cordon · slicr · corpus · **attestr** · baseplate

## What it looks like

A turn changed `src/foo.rs`. `trace` is the record of its tool calls: empty in the first request
(nothing was read), absent in the second (nothing was captured). The example needs `jq` and the attestr
command-line tool ([how to get it](#attestr-verify--the-behavioral-pillar-as-a-one-shot-container)).

```console
$ fields='.body.findings[] | "\(.result)  \(.confidence)  \(.promise_id): \(.evidence)"'
$ echo '{"trace":[],"changed_files":["src/foo.rs"]}' | attestr verify | jq -r "$fields"
broken  high  read-before-write: 1 file(s) modified, 0 reads in trace: src/foo.rs
skipped  low  exploration-breadth: cxpak_blast_radius unavailable
broken  low  context-acquisition: No cxpak_auto_context/cxpak_overview/cxpak_context call detected
$ echo '{"changed_files":["src/foo.rs"]}' | attestr verify | jq -r "$fields"
skipped  low  read-before-write: trace not supplied — file-level read coverage of 1 modified file(s) could not be checked
skipped  low  exploration-breadth: trace not supplied
skipped  low  context-acquisition: trace not supplied
```

`Broken` is a promise the evidence contradicts; `Skipped` means there was no evidence to judge.
`cxpak` is the toolkit's code-context server.

## The three parts

| Module | Responsibility |
|---|---|
| `verify` | Assess a turn's diff against declared promises. `structural` (cxpak-backed) and `standing` (registry-driven grep) checks produce findings; `behavioral` covers per-turn promise blocks. |
| `trust` | The per-agent trust store (SQLite): each assessment nudges an exponential moving average; callers read a trust tier, they don't write it. |
| `reviewer` | On a high-confidence broken finding, dispatch an informed reviewer via a [`cascadr`](https://crates.io/crates/cascadr) provider and return a structured `{action, feedback, independence}` decision rather than a clean-prompt resample. `independence` records whether the reviewer's harness differed from the turn author's (`ReviewRequest::author_harness`, caller-supplied) — observed and reported only, never used to refuse or alter the decision. Handing the next attempt a specific signal is a different mechanism from resampling the same prompt — a **design hypothesis**; its advantage over resampling is **unmeasured**. |

## Use

```toml
[dependencies]
attestr = "0.7"
```

```rust
use attestr::{cxpak::RecordedCxpakClient, trust, verify};
use std::collections::HashMap;
use std::path::Path;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let changed_files = vec!["src/foo.rs".to_string()];

// Structural (cxpak-backed) assessment of a turn's changed files → findings. Needs a live
// `CxpakClient`; `RecordedCxpakClient` stands in here for a connected one.
let client = RecordedCxpakClient::new(HashMap::new());
let findings = verify::structural::verify_all(&client, &changed_files, None).await;

// Fold the run's results into the per-agent trust EMA, then read a tier.
let store = trust::TrustStore::open(Path::new("trust.db"))?;
let tier = trust::trust_tier(store.get("agent-1")?.unwrap_or(0.5));
# let _ = (findings, tier);
# Ok(())
# }
```

## `attestr verify` — the behavioral pillar as a one-shot container

Any harness — not just a Rust one — can run attestr's **behavioral** verifiers without linking
the crate, via a self-contained CLI shipped as a container image. It reads a JSON request on
stdin and writes a `{schema_version, status, body}` response envelope on
stdout. It touches no network and no filesystem, so it runs fully sandboxed:

```console
$ echo '{"trace":[],"changed_files":["src/foo.rs"]}' \
    | docker run --rm -i --network none ghcr.io/barnett-studios/attestr verify
{"schema_version":"1","status":"ok","body":{"findings":[{"promise_id":"read-before-write",...}]}}
```

The request is `{trace, changed_files, blast_radius?, docs_currency?}` (every field optional; the
verifiers fail open on absent inputs). `trace` specifically distinguishes **absent** from
**present and empty**: omitting the key (or `"trace": null`) reports `Skipped` on every
trace-reading verifier — an operand the request never carried is not evidence of a violation —
while `"trace": []` is a caller's real statement that a trace was captured and nothing was in
it, and is scored exactly as before (a genuine coverage gap on `read-before-write` is still
`Broken` at `Confidence::High`, the reviewer-dispatch trigger). The envelope is
`{schema_version, status, body}` — a consumer treats any `status != "ok"` as an infrastructure
failure and falls back to its in-process path rather than trusting the result. Bad input,
including an unrecognised request key, is a hard error (`status: "error"`, non-zero exit),
never a silent clean pass.

**In scope for the container: the behavioral pillar only.** The *structural* pillar is
cxpak-backed (needs a live client) and the *standing-promise* pillar needs the host's resolved
registry — both stay in-process. A harness wanting the full three-pillar verify links the crate
(above); this image gives any harness the behavioral pillar via one `docker run`.

The same binary is on the [Homebrew tap](https://github.com/Barnett-Studios/homebrew-tap)
(`brew install barnett-studios/tap/attestr`) and attached to each GitHub Release. Building it
from source needs the `cli` feature: `cargo build --release --features cli`. `attestr --version`
(or `-V`) prints `attestr <version>` and exits 0.

## Constitution

attestr honours the toolkit's invariants: **fail-open** (a verifier that can't run yields no
finding, never a false block), **no live-loop feedback** (assessment is post-hoc telemetry),
and **deterministic-first** (grep + structural checks gate the expensive reviewer, which runs
only on high-confidence broken findings).

## Publishing / building

attestr depends on two sibling components — [`cascadr`](https://crates.io/crates/cascadr) and
[`baseplate`](https://crates.io/crates/baseplate) — resolved by version. They must be published
to crates.io **before** attestr (that is the family's publish order). In the source workspace
they resolve to the local members via a `[patch.crates-io]` redirect.

## Verify a download

Releases after v0.6.2 carry, for each archive, a keyless [cosign](https://github.com/sigstore/cosign)
signature bundle (`<archive>.sigstore.json`), and one `SHA256SUMS` over all archives. v0.6.2 and
earlier have neither.

With cosign 3, download an archive and its bundle from the release page, then:

```sh
cosign verify-blob attestr-x86_64-unknown-linux-gnu.tar.gz \
  --bundle attestr-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Barnett-Studios/attestr/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`Verified OK` means this repository's release workflow signed exactly that file on a `v*` tag. The
bundle carries the transparency-log proof, but cosign still fetches Sigstore's trust root. To verify
without a network, run `cosign initialize` once while online, then add
`--trusted-root ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`.

`SHA256SUMS` on its own detects a corrupted download, not a replaced one.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
Unless you explicitly state otherwise, any contribution you intentionally submit for
inclusion in the work shall be dual-licensed as above, without any additional terms.

---

Built by [Barnett Studios](https://barnett-studios.com/) — part of the agentic-harness
toolkit: [cxpak](https://github.com/Barnett-Studios/cxpak) ·
[commitward](https://github.com/Barnett-Studios/commitward) ·
[cascadr](https://github.com/Barnett-Studios/cascadr) ·
[abproof](https://github.com/Barnett-Studios/abproof) ·
[cordon](https://github.com/Barnett-Studios/cordon) ·
[slicr](https://github.com/Barnett-Studios/slicr) · **attestr**.
