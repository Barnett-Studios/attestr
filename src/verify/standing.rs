use crate::verify::patterns::{compile_ci, compile_cs};
use baseplate::model::{Confidence, Method, MethodOutcome, Observation, PromiseSpec};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;
use std::ops::Range;

/// Standing promise ids that verify against the diff (not the assistant text)
/// when a diff is available.
static DIFF_ELIGIBLE: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "complete-output",
        "no-placeholders",
        "no-dead-code",
        "tests-with-code",
        "error-handling",
        "resource-cleanup",
        "implementation-depth",
        "test-assertion-deserialize",
    ]
    .into_iter()
    .collect()
});

/// Verify one standing promise: diff-eligible promises verify against the diff
/// (medium confidence) when a diff is present, otherwise against the assistant
/// text (low confidence). Returns (result, evidence, confidence).
pub fn verify_standing_promise(
    spec: &PromiseSpec,
    text: &str,
    diff: Option<&str>,
) -> (Observation, String, Confidence) {
    let use_diff = diff.is_some() && DIFF_ELIGIBLE.contains(spec.id.as_str());
    let target = if use_diff { diff.unwrap() } else { text };
    let confidence = if use_diff {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let Some(method) = spec.method else {
        // Fail open rather than panic — but `Skipped`, not the `Partial` this carried until
        // #29. Nothing ran: there is no verifier for a method that could not be resolved, so
        // `Some(0.5)` was half a pass for a promise that was never executed. The seventh
        // site of the same defect, after the six #28 removed — three in `behavioral.rs`
        // (`Kept` High and `Kept` Low on "no files changed", and the blast-radius `Partial`)
        // and three here (the `_ =>` catch-all, "no forbidden_patterns configured", "no diff
        // content to scan") — and the one an operand-shaped enumeration misses, because what
        // is unset here is the *method*.
        //
        // Latent, not live: `registry::load` refuses an unrecognised `method:` string
        // outright (`RegistryError::UnknownStandingMethod`), so no registry can produce this
        // state. A hand-constructed `PromiseSpec` can — `method` is `#[serde(skip)]` — and
        // that is a real path for a published crate.
        return (
            Observation::Skipped,
            "no resolved standing method".to_string(),
            Confidence::Low,
        );
    };
    let ctx = VerifyContext {
        diff,
        tokens_used: 0,
        elapsed_ms: 0,
    };
    let out = verify(method, spec, target, &ctx);
    (out.result, out.evidence, confidence)
}

/// What a standing method reads besides its target.
///
/// `grep`, `grep_absent` and `consecutive_comments` read the target as a unified diff when it
/// equals `diff`. `grep_absent` searches the added and unchanged lines of each hunk; `grep` counts
/// the matches there that touch an added line, never bridging the unchanged lines between two
/// runs of additions; `consecutive_comments` counts added lines.
/// A `tokens_used` or `elapsed_ms` of zero or less means "not measured".
pub struct VerifyContext<'a> {
    pub diff: Option<&'a str>,
    pub tokens_used: i64,
    pub elapsed_ms: i64,
}

fn outcome(result: Observation, evidence: impl Into<String>) -> MethodOutcome {
    MethodOutcome {
        result,
        evidence: evidence.into(),
    }
}

pub fn verify(
    method: Method,
    spec: &PromiseSpec,
    output: &str,
    ctx: &VerifyContext,
) -> MethodOutcome {
    let judges_additions = matches!(
        method,
        Method::Grep | Method::GrepAbsent | Method::ConsecutiveComments | Method::FileCheck
    );
    if judges_additions
        && !scanned(output, ctx)
            .iter()
            .flat_map(|hunk| &hunk.lines)
            .any(|&(added, _)| added)
    {
        return outcome(
            Observation::Skipped,
            "the diff adds no lines — nothing to check",
        );
    }
    match method {
        Method::Grep => grep(spec, output, ctx),
        Method::GrepAbsent => grep_absent(spec, output, ctx),
        Method::ConsecutiveComments => consecutive_comments(spec, output, ctx),
        Method::OutputLength => output_length(spec, output),
        Method::FileCheck => file_check(spec, output),
        Method::OutputContains => output_contains(spec, output),
        Method::OutputStructure => output_structure(spec, output),
        Method::TokenMetric => token_metric(spec, ctx),
        Method::Timing => timing(spec, ctx),
        Method::TestAssertionPatterns => test_assertion_patterns(spec, output, ctx),
    }
}

/// One hunk of a unified diff: the `+++` line it falls under, and the lines it shows of the
/// resulting file in order, each flagged when the diff adds it.
#[derive(Default)]
struct Hunk<'a> {
    header: Option<&'a str>,
    lines: Vec<(bool, &'a str)>,
}

impl Hunk<'_> {
    fn text(&self) -> String {
        join(&self.lines)
    }

    /// Each run of added lines with the unchanged lines either side of it, and the bytes of
    /// that text the run occupies.
    fn around_additions(&self) -> Vec<(String, Range<usize>)> {
        let runs: Vec<_> = self.lines.chunk_by(|a, b| a.0 == b.0).collect();
        let mut around = Vec::new();
        for (i, run) in runs.iter().enumerate().filter(|(_, run)| run[0].0) {
            let mut text = i
                .checked_sub(1)
                .map_or_else(String::new, |before| join(runs[before]) + "\n");
            let start = text.len();
            text.push_str(&join(run));
            let end = text.len();
            if let Some(after) = runs.get(i + 1) {
                text.push('\n');
                text.push_str(&join(after));
            }
            around.push((text, start..end));
        }
        around
    }
}

fn join(lines: &[(bool, &str)]) -> String {
    let lines: Vec<&str> = lines.iter().map(|&(_, line)| line).collect();
    lines.join("\n")
}

static HUNK_HDR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@").unwrap());

/// The old and new line counts an `@@` line declares; a count it leaves out is 1.
fn line_counts(line: &str) -> (u64, u64) {
    HUNK_HDR.captures(line).map_or((0, 0), |c| {
        let count = |i| c.get(i).map_or(1, |m| m.as_str().parse().unwrap_or(0));
        (count(1), count(2))
    })
}

/// Splits a unified diff into hunks. A line starting `+++ ` or `--- ` is a file header only
/// once the last `@@` has no line left to count on that side; until then it is content.
fn hunks(diff: &str) -> Vec<Hunk<'_>> {
    let mut hunks = vec![Hunk::default()];
    let (mut header, mut in_hunk, mut old, mut new) = (None, false, 0u64, 0u64);
    for line in diff.split('\n') {
        let (added, content) = match line.as_bytes().first() {
            Some(b'+') if new > 0 || !line.starts_with("+++ ") => (true, &line[1..]),
            Some(b' ') if in_hunk => (false, &line[1..]),
            None if in_hunk && (old > 0 || new > 0) => (false, line),
            None if in_hunk => continue,
            Some(b'-') if old > 0 || !line.starts_with("--- ") => {
                old = old.saturating_sub(1);
                continue;
            }
            Some(b'\\') => continue,
            _ => {
                if line.starts_with("+++ ") {
                    header = Some(line);
                }
                in_hunk = line.starts_with("@@");
                (old, new) = line_counts(line);
                hunks.push(Hunk {
                    header,
                    lines: Vec::new(),
                });
                continue;
            }
        };
        if !added {
            old = old.saturating_sub(1);
        }
        new = new.saturating_sub(1);
        if let Some(hunk) = hunks.last_mut() {
            hunk.lines.push((added, content));
        }
    }
    hunks.retain(|hunk| !hunk.lines.is_empty());
    hunks
}

/// What a line scan reads: the hunks of the diff, or all of any other output as added.
fn scanned<'a>(output: &'a str, ctx: &VerifyContext) -> Vec<Hunk<'a>> {
    if ctx.diff == Some(output) {
        hunks(output)
    } else {
        vec![Hunk {
            header: None,
            lines: output.split('\n').map(|line| (true, line)).collect(),
        }]
    }
}

/// The pattern the spec supplied, or the reason there is nothing to scan for.
///
/// `unwrap_or("")` here was not a default, it was a vacuous scan: the empty regex matches at
/// every position of every input, so `grep` answered `Broken` and `grep_absent` answered
/// `Kept` — on all output, including no output, with no input able to flip either. A verdict
/// that cannot go the other way is not a measurement of the agent. The scan did not run, so
/// it reports `Skipped` (#27).
fn configured_pattern(spec: &PromiseSpec) -> Result<&str, MethodOutcome> {
    match spec.pattern.as_deref() {
        Some(p) if !p.is_empty() => Ok(p),
        _ => Err(outcome(
            Observation::Skipped,
            "no pattern configured — nothing to scan for, refusing to fall back to the empty \
             pattern",
        )),
    }
}

fn grep(spec: &PromiseSpec, output: &str, ctx: &VerifyContext) -> MethodOutcome {
    let pattern = match configured_pattern(spec) {
        Ok(p) => p,
        Err(skipped) => return skipped,
    };
    let re = match compile_ci(pattern) {
        Ok(r) => r,
        // NOT Partial. Nothing was scanned: there is no verifier for a pattern that would not
        // compile, so 0.5 would be half a pass for a check that never ran (#33, and the same
        // condition #29 removed from `verify_standing_promise`). The evidence still names the
        // misconfiguration, so an unusable pattern is silent in the arithmetic but not in the log.
        Err(e) => {
            return outcome(
                Observation::Skipped,
                format!("uncompilable pattern — nothing was scanned: {e}"),
            )
        }
    };
    let texts: Vec<(String, Range<usize>)> = scanned(output, ctx)
        .iter()
        .flat_map(Hunk::around_additions)
        .collect();
    let matches: Vec<&str> = texts
        .iter()
        .flat_map(|(text, added)| {
            // Not a match that lies wholly in the unchanged lines.
            re.find_iter(text)
                .filter(|m| {
                    (added.start == 0 || m.end() > added.start)
                        && (added.end == text.len() || m.start() < added.end)
                })
                .map(|m| m.as_str())
        })
        .collect();
    if !matches.is_empty() {
        let first3 = matches
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        outcome(
            Observation::Broken,
            format!("Found {} match(es): {first3}", matches.len()),
        )
    } else {
        outcome(Observation::Kept, "No matches found")
    }
}

fn grep_absent(spec: &PromiseSpec, output: &str, ctx: &VerifyContext) -> MethodOutcome {
    let pattern = match configured_pattern(spec) {
        Ok(p) => p,
        Err(skipped) => return skipped,
    };
    let re = match compile_ci(pattern) {
        Ok(r) => r,
        // NOT Partial. Nothing was scanned: there is no verifier for a pattern that would not
        // compile, so 0.5 would be half a pass for a check that never ran (#33, and the same
        // condition #29 removed from `verify_standing_promise`). The evidence still names the
        // misconfiguration, so an unusable pattern is silent in the arithmetic but not in the log.
        Err(e) => {
            return outcome(
                Observation::Skipped,
                format!("uncompilable pattern — nothing was scanned: {e}"),
            )
        }
    };
    let texts: Vec<String> = scanned(output, ctx).iter().map(Hunk::text).collect();
    let matches: Vec<&str> = texts
        .iter()
        .flat_map(|text| re.find_iter(text).map(|m| m.as_str()))
        .collect();
    if !matches.is_empty() {
        let first3 = matches
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        outcome(
            Observation::Kept,
            format!("Required pattern found: {first3}"),
        )
    } else {
        outcome(Observation::Broken, "Required pattern not found in output")
    }
}

/// A `//` comment line. `///` and `//!` are documentation, not commented-out code.
static COMMENT_LINE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*//(?:[^/!]|//|$)").unwrap());
fn consecutive_comments(spec: &PromiseSpec, output: &str, ctx: &VerifyContext) -> MethodOutcome {
    let min = spec.min_lines.unwrap_or(3);
    let mut max = 0i64;
    for hunk in scanned(output, ctx) {
        let mut cur = 0i64;
        for (added, line) in hunk.lines {
            if added && COMMENT_LINE.is_match(line) {
                cur += 1;
                max = max.max(cur);
            } else {
                cur = 0;
            }
        }
    }
    if max >= min {
        outcome(
            Observation::Broken,
            format!("Found {max} consecutive comment lines (threshold: {min})"),
        )
    } else {
        outcome(
            Observation::Kept,
            format!("Max consecutive comments: {max} (threshold: {min})"),
        )
    }
}

fn output_length(spec: &PromiseSpec, output: &str) -> MethodOutcome {
    let min = spec.min_chars.unwrap_or(500);
    // JS String.length counts UTF-16 code units; encode_utf16().count() gives the same
    // value for astral-plane characters (e.g. 😀 = 1 Unicode scalar but 2 UTF-16 units).
    let len = output.encode_utf16().count() as i64;
    if len >= min {
        outcome(
            Observation::Kept,
            format!("Output length {len} chars (min: {min})"),
        )
    } else {
        outcome(
            Observation::Broken,
            format!("Output length {len} chars below minimum {min}"),
        )
    }
}

/// The `check` string the spec supplied, or the reason there is nothing to check.
///
/// The three readers of this field split two ways once it is present — `output_contains`
/// looks for it verbatim, `file_check`/`output_structure` ask whether they recognise it — but
/// they had the same hole under it. `unwrap_or_default()` turned an unconfigured promise into
/// a verdict: `"anything".contains("")` is true, so `output_contains` answered
/// `Kept — Found "" in output` for every input, and the other two answered `Partial` (worth
/// 0.5, so still a nudge) with an empty name in the evidence. A promise nobody configured is
/// not half an answer and not a pass — it is no answer (#27).
fn configured_check(spec: &PromiseSpec) -> Result<&str, MethodOutcome> {
    match spec.check.as_deref() {
        Some(c) if !c.is_empty() => Ok(c),
        _ => Err(outcome(
            Observation::Skipped,
            "no check string configured — nothing to look for, refusing to fall back to the \
             empty string",
        )),
    }
}

static TEST_FILE_REF: Lazy<Regex> =
    Lazy::new(|| compile_ci(r"\.(test|spec)\.(js|ts|jsx|tsx)|tests?/").unwrap());
fn file_check(spec: &PromiseSpec, output: &str) -> MethodOutcome {
    let check = match configured_check(spec) {
        Ok(c) => c.to_lowercase(),
        Err(skipped) => return skipped,
    };
    if check.contains("test") {
        if TEST_FILE_REF.is_match(output) {
            outcome(Observation::Kept, "Test file reference found in output")
        } else {
            outcome(
                Observation::Broken,
                "No test file reference found in output",
            )
        }
    } else {
        // This crate has no verifier for that check string, so nothing was examined (#33).
        outcome(
            Observation::Skipped,
            format!("unrecognized file_check — nothing was examined: {check}"),
        )
    }
}

fn output_contains(spec: &PromiseSpec, output: &str) -> MethodOutcome {
    let check = match configured_check(spec) {
        Ok(c) => c,
        Err(skipped) => return skipped,
    };
    if output.contains(check) {
        outcome(Observation::Kept, format!("Found \"{check}\" in output"))
    } else {
        outcome(
            Observation::Broken,
            format!("\"{check}\" not found in output"),
        )
    }
}

static CONSTRAINT_RE: Lazy<Regex> =
    Lazy::new(|| compile_ci(r"constraint|limitation|caveat|note:").unwrap());
fn output_structure(spec: &PromiseSpec, output: &str) -> MethodOutcome {
    let check = match configured_check(spec) {
        Ok(c) => c.to_lowercase(),
        Err(skipped) => return skipped,
    };
    if check.contains("constraint") {
        if CONSTRAINT_RE.is_match(output) {
            outcome(Observation::Kept, "Constraints section detected")
        } else {
            outcome(Observation::Broken, "No constraints section found")
        }
    } else {
        // This crate has no verifier for that structure, so nothing was examined (#33).
        outcome(
            Observation::Skipped,
            format!("unrecognized structure check — nothing was examined: {check}"),
        )
    }
}

fn token_metric(spec: &PromiseSpec, ctx: &VerifyContext) -> MethodOutcome {
    let count = ctx.tokens_used;
    if count <= 0 {
        return outcome(Observation::Skipped, "token usage was not measured");
    }
    let threshold = spec.max_tokens.unwrap_or(50000);
    if count <= threshold {
        outcome(
            Observation::Kept,
            format!("{count} tokens (limit: {threshold})"),
        )
    } else {
        outcome(
            Observation::Broken,
            format!("{count} tokens exceeds limit of {threshold}"),
        )
    }
}

fn timing(spec: &PromiseSpec, ctx: &VerifyContext) -> MethodOutcome {
    let elapsed = ctx.elapsed_ms;
    if elapsed <= 0 {
        return outcome(Observation::Skipped, "elapsed time was not measured");
    }
    let max = spec.max_ms.unwrap_or(300000);
    if elapsed <= max {
        outcome(Observation::Kept, format!("{elapsed}ms (limit: {max}ms)"))
    } else {
        outcome(
            Observation::Broken,
            format!("{elapsed}ms exceeds limit of {max}ms"),
        )
    }
}

static FILE_HDR: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\+\+\+\s+b?/?(.+?)(\s|$)").unwrap());
fn test_assertion_patterns(spec: &PromiseSpec, output: &str, ctx: &VerifyContext) -> MethodOutcome {
    let tfp = match spec.test_file_pattern.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => return outcome(Observation::Skipped,
            "no test_file_pattern provided \u{2014} scope is undefined, refusing to fall back to .java$ (would widen to production code)"),
    };
    let file_re = match compile_cs(tfp) {
        Ok(r) => r,
        Err(_) => {
            // An unusable file pattern selects no files, so no assertion was ever inspected —
            // the same reasoning as the absent-pattern branch four lines above, which already
            // abstains rather than guessing (#33).
            return outcome(
                Observation::Skipped,
                format!("uncompilable test_file_pattern — no file was examined: {tfp}"),
            );
        }
    };
    let mut forbidden: Vec<(String, Regex)> = Vec::new();
    let mut uncompilable: Vec<&str> = Vec::new();
    for p in spec.forbidden_patterns.iter().flatten() {
        match compile_cs(p) {
            Ok(re) => forbidden.push((p.clone(), re)),
            Err(_) => uncompilable.push(p),
        }
    }
    let unscanned = format!(
        "uncompilable forbidden_patterns, never scanned for: {}",
        uncompilable.join(", ")
    );
    if forbidden.is_empty() {
        return if uncompilable.is_empty() {
            outcome(Observation::Skipped, "no forbidden_patterns configured")
        } else {
            outcome(Observation::Skipped, unscanned)
        };
    }
    let diff = ctx.diff.unwrap_or(output);
    if diff.is_empty() {
        // A pattern scan over nothing cannot find a pattern, so `Kept` here was a clean
        // bill from a check that could not have failed. The line above already draws this
        // distinction — `Partial` for "no patterns configured" — and this branch is the
        // same shape with the other operand empty (attestr#27).
        return outcome(Observation::Skipped, "no diff content to scan");
    }
    if !diff.split('\n').any(|line| line.starts_with("+++ ")) {
        return outcome(
            Observation::Skipped,
            "no `+++` file header to scan under — no file was examined",
        );
    }

    let mut findings: Vec<(String, String)> = Vec::new();
    let mut examined = false;
    'outer: for hunk in hunks(diff) {
        let Some(file) = hunk
            .header
            .and_then(|line| FILE_HDR.captures(line))
            .map(|c| c[1].to_string())
            .filter(|file| file_re.is_match(file))
        else {
            continue;
        };
        for (_, content) in hunk.lines.iter().filter(|(added, _)| *added) {
            examined = true;
            for (src, re) in &forbidden {
                if re.is_match(content) {
                    findings.push((file.clone(), src.clone()));
                    if findings.len() >= 5 {
                        break 'outer;
                    }
                }
            }
        }
    }
    if !examined {
        return outcome(
            Observation::Skipped,
            "the diff adds no line to a file matching test_file_pattern — nothing was examined",
        );
    }

    if findings.is_empty() {
        return if uncompilable.is_empty() {
            outcome(
                Observation::Kept,
                "no forbidden test-assertion patterns in diff",
            )
        } else {
            outcome(Observation::Skipped, unscanned)
        };
    }
    let mut detail = findings
        .iter()
        .map(|(f, p)| format!("{f}: {p}"))
        .collect::<Vec<_>>()
        .join("; ");
    if !uncompilable.is_empty() {
        detail = format!("{detail}; {unscanned}");
    }
    outcome(
        Observation::Broken,
        format!("forbidden in test file(s): {detail}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use baseplate::model::{PromiseSpec, PromiseType};

    fn make_spec(method: Method) -> PromiseSpec {
        PromiseSpec {
            id: "test".into(),
            promise_type: PromiseType::Standing,
            enabled: true,
            method_raw: format!("{method:?}").to_lowercase(),
            confidence: None,
            requires: None,
            description: None,
            pattern: None,
            min_lines: None,
            min_chars: None,
            check: None,
            max_tokens: None,
            max_ms: None,
            test_file_pattern: None,
            forbidden_patterns: None,
            threshold: None,
            tool_pattern: None,
            method: Some(method),
        }
    }

    use baseplate::java_test::JAVA_TEST_FILE_PATTERN as JAVA_TFP;
    const FORBIDDEN: &[&str] = &[r"\bJsonNode\b", r"\.getField\(", r"\.fields\(\)"];

    fn tap_spec(tfp: Option<&str>, forbidden: &[&str]) -> PromiseSpec {
        let mut s = make_spec(Method::TestAssertionPatterns);
        s.test_file_pattern = tfp.map(str::to_string);
        s.forbidden_patterns = Some(forbidden.iter().map(|&p| p.to_string()).collect());
        s
    }

    fn ctx_empty() -> ContextOwned {
        ContextOwned {
            diff: None,
            tokens_used: 0,
            elapsed_ms: 0,
        }
    }

    struct ContextOwned {
        diff: Option<String>,
        tokens_used: i64,
        elapsed_ms: i64,
    }
    impl ContextOwned {
        fn borrow(&self) -> VerifyContext<'_> {
            VerifyContext {
                diff: self.diff.as_deref(),
                tokens_used: self.tokens_used,
                elapsed_ms: self.elapsed_ms,
            }
        }
    }

    // O5/O6: registry.yaml `complete-output`/`no-placeholders` patterns must be
    // word-anchored so they match real markers/words but not substrings of
    // identifiers. `grep` (Method::Grep) compiles patterns case-insensitively
    // (compile_ci), so an unanchored `stub`/`TODO` also matches `StubDispatch`/
    // `TodoItem` — a false Broken on ordinary identifiers.
    const COMPLETE_OUTPUT_PATTERN: &str = r"\bTODO\b|\bFIXME\b|\bHACK\b";
    const NO_PLACEHOLDERS_PATTERN: &str =
        r"\bplaceholder\b|not yet implemented|\bstub\b|dummy implementation";

    fn grep_spec(pattern: &str) -> PromiseSpec {
        let mut s = make_spec(Method::Grep);
        s.pattern = Some(pattern.to_string());
        s
    }

    // ── #33: a check that never ran is Skipped, not Partial ────────────────────
    //
    // CONTRACT guarantee 2 states the criterion — "`Partial` is for a check that ran on what it
    // was given and could not conclude" — and an uncompilable pattern means nothing was scanned.
    // These five conditions scored 0.5, which is half a pass for a check that never executed, and
    // #29 already removed exactly that from `verify_standing_promise`.
    //
    // Each is paired with the sibling that must NOT change, so "make it Skipped" cannot be
    // satisfied by making everything Skipped.

    fn check_spec(method: Method, check: &str) -> PromiseSpec {
        let mut s = make_spec(method);
        s.check = Some(check.to_string());
        s
    }

    #[test]
    fn grep_with_an_uncompilable_pattern_is_skipped_not_partial() {
        let got = grep(&grep_spec("["), "any output at all", &ctx_empty().borrow());
        assert_eq!(
            got.result,
            Observation::Skipped,
            "an unusable pattern scanned nothing; evidence: {}",
            got.evidence
        );
        assert!(
            got.evidence.to_lowercase().contains("pattern"),
            "the misconfiguration must still be named so it is visible, not free; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn grep_absent_with_an_uncompilable_pattern_is_skipped_not_partial() {
        let mut spec = make_spec(Method::GrepAbsent);
        spec.pattern = Some("(".to_string());
        let got = grep_absent(&spec, "any output at all", &ctx_empty().borrow());
        assert_eq!(
            got.result,
            Observation::Skipped,
            "an unusable pattern scanned nothing; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn file_check_with_an_unrecognised_check_is_skipped_not_partial() {
        let got = file_check(&check_spec(Method::FileCheck, "coverage"), "output");
        assert_eq!(
            got.result,
            Observation::Skipped,
            "this crate has no verifier for that check string, so nothing ran; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn output_structure_with_an_unrecognised_check_is_skipped_not_partial() {
        let got = output_structure(&check_spec(Method::OutputStructure, "rationale"), "output");
        assert_eq!(
            got.result,
            Observation::Skipped,
            "this crate has no verifier for that structure, so nothing ran; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn test_assertion_patterns_with_an_uncompilable_file_pattern_is_skipped_not_partial() {
        let ctx = ctx_empty();
        let got =
            test_assertion_patterns(&tap_spec(Some("*Test.java"), FORBIDDEN), "", &ctx.borrow());
        assert_eq!(
            got.result,
            Observation::Skipped,
            "an unusable file pattern selected no files, so nothing was examined; evidence: {}",
            got.evidence
        );
    }

    /// The controls. A usable configuration must still reach a real verdict — otherwise
    /// "a check that never ran is Skipped" is satisfied by never concluding anything.
    #[test]
    fn a_usable_configuration_still_reaches_a_real_verdict() {
        assert_eq!(
            grep(
                &grep_spec(COMPLETE_OUTPUT_PATTERN),
                "// TODO: x",
                &ctx_empty().borrow()
            )
            .result,
            Observation::Broken,
            "a valid pattern that matches is still Broken"
        );
        assert_eq!(
            grep(
                &grep_spec(COMPLETE_OUTPUT_PATTERN),
                "clean output",
                &ctx_empty().borrow()
            )
            .result,
            Observation::Kept,
            "a valid pattern that does not match is still Kept"
        );
        // Both branches, because "still concludes" is the claim: TEST_FILE_REF matches
        // `tests/` or `.test.js`-style paths, so `src/foo_test.rs` is a genuine Broken and not
        // a failure of the check to run. My first draft of this control asserted Kept on that
        // input and failed — the control was wrong, the code was right.
        assert_eq!(
            file_check(&check_spec(Method::FileCheck, "test"), "tests/foo.rs").result,
            Observation::Kept,
            "a recognised file_check that finds a test reference is Kept"
        );
        assert_eq!(
            file_check(&check_spec(Method::FileCheck, "test"), "src/foo.rs").result,
            Observation::Broken,
            "a recognised file_check that finds none is Broken — still a real verdict"
        );
        assert_eq!(
            output_structure(
                &check_spec(Method::OutputStructure, "constraint"),
                "Note: a caveat"
            )
            .result,
            Observation::Kept,
            "a recognised structure check still concludes"
        );
    }

    #[test]
    fn complete_output_broken_on_real_todo_marker() {
        let spec = grep_spec(COMPLETE_OUTPUT_PATTERN);
        let got = grep(&spec, "// TODO: fix this later", &ctx_empty().borrow());
        assert_eq!(got.result, Observation::Broken);
    }

    #[test]
    fn complete_output_kept_on_todo_as_identifier_substring() {
        let spec = grep_spec(COMPLETE_OUTPUT_PATTERN);
        let got = grep(&spec, "struct TodoItem;", &ctx_empty().borrow());
        assert_eq!(
            got.result,
            Observation::Kept,
            "TodoItem must not match \\bTODO\\b under case-insensitive grep; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn no_placeholders_broken_on_real_stub_word() {
        let spec = grep_spec(NO_PLACEHOLDERS_PATTERN);
        let got = grep(&spec, "this is a stub impl for now", &ctx_empty().borrow());
        assert_eq!(got.result, Observation::Broken);
    }

    #[test]
    fn no_placeholders_kept_on_stub_as_identifier_substring() {
        let spec = grep_spec(NO_PLACEHOLDERS_PATTERN);
        let got = grep(&spec, "StubDispatch::new()", &ctx_empty().borrow());
        assert_eq!(
            got.result,
            Observation::Kept,
            "StubDispatch must not match \\bstub\\b under case-insensitive grep; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn no_placeholders_kept_on_hackathon_identifier_substring_via_complete_output() {
        // Hackathon must not match \bHACK\b (complete-output pattern).
        let spec = grep_spec(COMPLETE_OUTPUT_PATTERN);
        let got = grep(&spec, "the Hackathon project", &ctx_empty().borrow());
        assert_eq!(
            got.result,
            Observation::Kept,
            "Hackathon must not match \\bHACK\\b under case-insensitive grep; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn no_placeholders_broken_on_not_yet_implemented_phrase() {
        let spec = grep_spec(NO_PLACEHOLDERS_PATTERN);
        let got = grep(
            &spec,
            "this feature is not yet implemented",
            &ctx_empty().borrow(),
        );
        assert_eq!(got.result, Observation::Broken);
    }

    // These two were `Partial` until #27 round 2. `Partial` is `Some(0.5)`, so a promise
    // nobody configured still moved the EMA — down for a trusted agent, up for an untrusted
    // one. An operand the spec never supplied is not half an answer, it is no answer.
    #[test]
    fn anti_widening_guard_missing_tfp_is_no_signal() {
        let spec = tap_spec(None, FORBIDDEN);
        let ctx = ctx_empty();
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(got.result, Observation::Skipped);
        assert!(got.evidence.contains("no test_file_pattern provided"));
    }

    #[test]
    fn anti_widening_guard_empty_tfp_is_no_signal() {
        let spec = tap_spec(Some(""), FORBIDDEN);
        let ctx = ctx_empty();
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(got.result, Observation::Skipped);
    }

    #[test]
    fn no_forbidden_patterns_is_no_signal() {
        let spec = tap_spec(Some(JAVA_TFP), &[]);
        let ctx = ContextOwned {
            diff: Some(
                "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1 +1 @@\n+JsonNode n;"
                    .to_string(),
            ),
            tokens_used: 0,
            elapsed_ms: 0,
        };
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(
            got.result,
            Observation::Skipped,
            "a scan with nothing forbidden to scan FOR cannot fail, even over a diff that \
             would have failed it; evidence: {}",
            got.evidence
        );
    }

    /// attestr#27: a pattern scan over nothing cannot find a pattern, so `Kept` here was a
    /// clean bill from a check that could not have failed. The two branches above this one
    /// already refused for a missing operand — this file distinguished can't-conclude from
    /// concluded-clean everywhere except with the other operand empty.
    #[test]
    fn an_empty_diff_is_no_signal_not_a_pass() {
        let spec = tap_spec(Some(JAVA_TFP), FORBIDDEN);
        let ctx = ctx_empty();
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(
            got.result,
            Observation::Skipped,
            "evidence: {}",
            got.evidence
        );
        assert!(got.evidence.contains("no diff content to scan"));
    }

    /// The control for the skip above: a non-empty diff still reaches a real verdict, in
    /// both directions. Without it, a branch wired to `Skipped` — or a scanner that stopped
    /// scanning — satisfies the assertion above and reports nothing forever.
    #[test]
    fn a_non_empty_diff_still_reaches_a_verdict() {
        let spec = tap_spec(Some(JAVA_TFP), FORBIDDEN);
        let offending = "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1 +1 @@\n+JsonNode n = parse(x);";
        let ctx = ContextOwned {
            diff: Some(offending.to_string()),
            tokens_used: 0,
            elapsed_ms: 0,
        };
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(
            got.result,
            Observation::Broken,
            "a forbidden pattern in a test file is the defect this method exists to find; \
             evidence: {}",
            got.evidence
        );

        let clean = "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1 +1 @@\n+assertThat(r).as(FooDto.class);";
        let ctx = ContextOwned {
            diff: Some(clean.to_string()),
            tokens_used: 0,
            elapsed_ms: 0,
        };
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(
            got.result,
            Observation::Kept,
            "a scanned diff with nothing forbidden in it IS a pass — that is the case the \
             empty-diff branch was borrowing its answer from; evidence: {}",
            got.evidence
        );
    }

    #[test]
    fn prod_file_diff_not_flagged() {
        let prod = "--- a/src/main/Foo.java\n+++ b/src/main/Foo.java\n@@ -1 +1 @@\n+JsonNode n = parse(x);";
        let beside_a_clean_test = format!(
            "{prod}\n--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1 +1 @@\n+run();"
        );
        let spec = tap_spec(Some(JAVA_TFP), FORBIDDEN);
        for (diff, want) in [
            (prod.to_string(), Observation::Skipped),
            (beside_a_clean_test, Observation::Kept),
        ] {
            let ctx = ContextOwned {
                diff: Some(diff),
                tokens_used: 0,
                elapsed_ms: 0,
            };
            let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
            assert_eq!(got.result, want, "{}", got.evidence);
        }
    }

    #[test]
    fn test_file_diff_is_flagged() {
        let diff = "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1 +1,2 @@\n+JsonNode n = mapper.readTree(body);\n context line";
        let spec = tap_spec(Some(JAVA_TFP), FORBIDDEN);
        let ctx = ContextOwned {
            diff: Some(diff.to_string()),
            tokens_used: 0,
            elapsed_ms: 0,
        };
        let got = verify(Method::TestAssertionPatterns, &spec, "", &ctx.borrow());
        assert_eq!(got.result, Observation::Broken);
        assert!(got.evidence.contains("src/test/FooTest.java"));
        assert!(got.evidence.contains(r"\bJsonNode\b"));
    }

    // #27 round 2. The property under test is NOT "no method answers `Kept` when it cannot
    // fail" — that phrasing is what let this hide, because it enumerates one direction. It is
    // **a verdict must be falsifiable**: for every `Kept`/`Broken` a method can emit, some
    // reachable input has to produce the other one. `grep` breaks it in the `Broken`
    // direction and no scan of `Kept` sites would ever have found it.
    //
    // Measured on `a81d5a2`, spec operand absent, over two inputs (real text and ""):
    //
    //   Grep         -> Broken / "Found 23 match(es): , , "     both inputs
    //   GrepAbsent   -> Kept   / "Required pattern found: , , " both inputs
    //   OutputContains -> Kept / "Found \"\" in output"          both inputs
    //
    // The empty regex matches at every position, `"x".contains("")` is true. Three verdicts,
    // none of them about the agent.
    /// #29. The registry cannot produce `method: None` — `registry::load` refuses an
    /// unrecognised `method:` string with `UnknownStandingMethod` — so this state arrives
    /// only from a hand-constructed spec, and nothing but this test can reach it.
    #[test]
    fn a_promise_with_no_resolved_method_is_no_signal() {
        let mut spec = make_spec(Method::Grep);
        spec.pattern = Some(r"\bTODO\b".to_string());
        spec.method = None;
        let (result, evidence, _) = verify_standing_promise(&spec, "// TODO: fix", None);
        assert_eq!(
            result,
            Observation::Skipped,
            "no verifier ran, so this is not half a pass; evidence: {evidence}"
        );

        // The control, and it is the whole reason the assertion above is not vacuous: the
        // SAME spec with its method resolved must still reach a real verdict — here `Broken`,
        // on input that a `grep` for `\bTODO\b` genuinely fails.
        spec.method = Some(Method::Grep);
        let (result, evidence, _) = verify_standing_promise(&spec, "// TODO: fix", None);
        assert_eq!(
            result,
            Observation::Broken,
            "control: a resolved method must still verify; evidence: {evidence}"
        );
    }

    #[test]
    fn an_unconfigured_operand_is_no_signal_not_a_verdict() {
        let ctx = ctx_empty();
        // Every method that reads `pattern` or `check`. `file_check` and `output_structure`
        // did not emit a false verdict — they answered `Partial`, which is `Some(0.5)` and so
        // still moved the score for a promise nobody configured. Same hole, smaller hole.
        for method in [
            Method::Grep,
            Method::GrepAbsent,
            Method::OutputContains,
            Method::FileCheck,
            Method::OutputStructure,
        ] {
            // Both spellings of "not supplied". `Some("")` reaches the identical vacuous
            // scan, so guarding only on `None` would leave the defect one YAML edit away.
            for spec in [make_spec(method), {
                let mut s = make_spec(method);
                s.pattern = Some(String::new());
                s.check = Some(String::new());
                s
            }] {
                for output in ["some real agent output", ""] {
                    let got = verify(method, &spec, output, &ctx.borrow());
                    assert_eq!(
                        got.result,
                        Observation::Skipped,
                        "{method:?} with no operand over {output:?} must report no signal, \
                         got {:?} / {}",
                        got.result,
                        got.evidence
                    );
                }
            }
        }
    }

    // The control. Without it, three methods hardwired to `Skipped` would satisfy every
    // assertion above while verifying nothing at all — and each method has to reach BOTH
    // verdicts, because reaching only one is the defect this pair of tests is about.
    #[test]
    fn a_configured_operand_still_reaches_both_verdicts() {
        let ctx = ctx_empty();
        let cases: &[(Method, &str, &str, &str)] = &[
            // (method, operand, input that must be Kept, input that must be Broken)
            (Method::Grep, r"\bTODO\b", "clean output", "// TODO: later"),
            (
                Method::GrepAbsent,
                r"\bhandled\b",
                "the error is handled",
                "no such word here",
            ),
            (
                Method::OutputContains,
                "constraint",
                "one constraint applies",
                "nothing of the sort",
            ),
            (
                Method::FileCheck,
                "test",
                "wrote src/foo.test.ts",
                "wrote src/foo.ts",
            ),
            (
                Method::OutputStructure,
                "constraint",
                "Note: one caveat applies",
                "nothing of the sort",
            ),
        ];
        for &(method, operand, kept_in, broken_in) in cases {
            let mut spec = make_spec(method);
            spec.pattern = Some(operand.to_string());
            spec.check = Some(operand.to_string());
            for (input, want) in [
                (kept_in, Observation::Kept),
                (broken_in, Observation::Broken),
            ] {
                let got = verify(method, &spec, input, &ctx.borrow());
                assert_eq!(
                    got.result, want,
                    "{method:?} with operand {operand:?} over {input:?} must be {want:?}, \
                     got {:?} / {}",
                    got.result, got.evidence
                );
            }
        }
    }

    /// Diff eligibility is decided by `spec.id`, so a public-path test has to set it.
    fn with_id(mut spec: PromiseSpec, id: &str) -> PromiseSpec {
        spec.id = id.into();
        spec
    }

    const UNCOMPILABLE: &str = r#"assertThat\(.*\.body(""#;
    const BODY_DIFF: &str = "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n\
                             @@ -1 +1 @@\n+assertThat(response.body()).isEqualTo(\"x\");";

    #[test]
    fn an_uncompilable_forbidden_pattern_is_not_a_clean_scan() {
        for forbidden in [&[r"\bJsonNode\b", UNCOMPILABLE][..], &[UNCOMPILABLE][..]] {
            let spec = with_id(
                tap_spec(Some(JAVA_TFP), forbidden),
                "test-assertion-deserialize",
            );
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(BODY_DIFF));
            assert_eq!(result, Observation::Skipped, "{forbidden:?}: {evidence}");
            assert!(evidence.contains(UNCOMPILABLE), "{forbidden:?}: {evidence}");
        }
    }

    #[test]
    fn a_hit_beside_an_uncompilable_pattern_is_still_broken() {
        let spec = with_id(
            tap_spec(Some(JAVA_TFP), &[r"\.body\(\)", UNCOMPILABLE]),
            "test-assertion-deserialize",
        );
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(BODY_DIFF));
        assert_eq!(result, Observation::Broken, "{evidence}");
        assert!(evidence.contains(UNCOMPILABLE), "{evidence}");
    }

    /// A unified diff that adds `lines` to one non-test file.
    fn adding(lines: &[&str]) -> String {
        let mut diff = "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@".to_string();
        for line in lines {
            diff.push_str("\n+");
            diff.push_str(line);
        }
        diff
    }

    #[test]
    fn consecutive_comments_sees_added_comment_lines_in_a_diff() {
        let spec = with_id(make_spec(Method::ConsecutiveComments), "no-dead-code");
        let commented = adding(&["// fn old() {", "//     a();", "    // b();", "// }"]);
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(&commented));
        assert_eq!(result, Observation::Broken, "{evidence}");
    }

    #[test]
    fn only_added_lines_make_up_a_comment_run_in_a_diff() {
        let spec = with_id(make_spec(Method::ConsecutiveComments), "no-dead-code");
        let around_a_removal = "@@ -1 +1,3 @@\n+// a\n+// b\n-old();\n+// c";
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(around_a_removal));
        assert_eq!(result, Observation::Broken, "{evidence}");
        let beside_context = "@@ -1,2 +1,4 @@\n // a\n+// b\n+// c\n // d";
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(beside_context));
        assert_eq!(result, Observation::Kept, "{evidence}");
    }

    #[test]
    fn an_unmeasured_budget_is_no_signal_not_a_pass() {
        for method in [Method::TokenMetric, Method::Timing] {
            let (result, evidence, _) =
                verify_standing_promise(&make_spec(method), "any output", None);
            assert_eq!(result, Observation::Skipped, "{method:?}: {evidence}");
        }
    }

    #[test]
    fn a_measured_budget_reaches_both_verdicts() {
        for method in [Method::TokenMetric, Method::Timing] {
            let mut spec = make_spec(method);
            spec.max_tokens = Some(10);
            spec.max_ms = Some(10);
            for (measured, want) in [(10, Observation::Kept), (11, Observation::Broken)] {
                let ctx = VerifyContext {
                    diff: None,
                    tokens_used: measured,
                    elapsed_ms: measured,
                };
                let got = verify(method, &spec, "", &ctx);
                assert_eq!(got.result, want, "{method:?}: {}", got.evidence);
            }
        }
    }

    #[test]
    fn a_diff_with_no_file_header_is_no_signal_not_a_pass() {
        let spec = with_id(
            tap_spec(Some(JAVA_TFP), FORBIDDEN),
            "test-assertion-deserialize",
        );
        for diff in [
            "+JsonNode n = parse(x);",
            "diff --git a/FooTest.java b/FooTest.java\nold mode 100644\nnew mode 100755",
        ] {
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
            assert_eq!(result, Observation::Skipped, "{diff:?}: {evidence}");
        }
    }

    /// The methods that take no measurement can each reach both verdicts on the path
    /// `verify_standing_promise` takes for a promise of that id.
    #[test]
    fn every_scanning_method_reaches_both_verdicts_on_the_entry_path() {
        let test_diff = |line: &str| format!("+++ b/src/test/FooTest.java\n@@ -1 +1 @@\n+{line}");
        let cases = [
            (
                Method::Grep,
                "no-placeholders",
                r"\bTODO\b",
                adding(&["run();"]),
                adding(&["// TODO"]),
            ),
            (
                Method::GrepAbsent,
                "error-handling",
                "catch",
                adding(&["} catch (e) {"]),
                adding(&["run();"]),
            ),
            (
                Method::ConsecutiveComments,
                "no-dead-code",
                "",
                adding(&["run();"]),
                adding(&["// a", "// b", "// c"]),
            ),
            (
                Method::OutputLength,
                "implementation-depth",
                "",
                adding(&["a line long enough to clear the minimum"]),
                adding(&[]),
            ),
            (
                Method::FileCheck,
                "tests-with-code",
                "test",
                adding(&["import './a.test.ts'"]),
                adding(&["run();"]),
            ),
            (
                Method::OutputContains,
                "resource-cleanup",
                "close()",
                adding(&["f.close()"]),
                adding(&["open(f)"]),
            ),
            (
                Method::OutputStructure,
                "states-constraints",
                "constraint",
                "Note: x".to_string(),
                "x".to_string(),
            ),
            (
                Method::TestAssertionPatterns,
                "test-assertion-deserialize",
                "",
                test_diff("as(Dto.class)"),
                test_diff("JsonNode n;"),
            ),
        ];
        for (method, id, operand, kept, broken) in cases {
            let mut spec = with_id(tap_spec(Some(JAVA_TFP), FORBIDDEN), id);
            spec.method = Some(method);
            spec.pattern = Some(operand.to_string());
            spec.check = Some(operand.to_string());
            spec.min_chars = Some(60);
            for (input, want) in [(kept, Observation::Kept), (broken, Observation::Broken)] {
                let diff = DIFF_ELIGIBLE.contains(id).then_some(input.as_str());
                let (result, evidence, _) = verify_standing_promise(&spec, &input, diff);
                assert_eq!(result, want, "{method:?} over {input:?}: {evidence}");
            }
        }
    }

    #[test]
    fn a_diff_that_adds_no_lines_needs_no_tests() {
        let spec = check_spec(Method::FileCheck, "test");
        let only_removes = "--- a/src/foo.rs\n+++ b/src/foo.rs\n@@ -1,2 +1 @@\n keep\n-gone\n";
        let deletes_a_test = "--- a/tests/foo.rs\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-one\n-two\n";
        for diff in ["", only_removes, deletes_a_test] {
            let ctx = VerifyContext {
                diff: Some(diff),
                tokens_used: 0,
                elapsed_ms: 0,
            };
            let out = verify(Method::FileCheck, &spec, diff, &ctx);
            assert_eq!(
                out.result,
                Observation::Skipped,
                "{diff:?}: {}",
                out.evidence
            );
        }

        let adds_code = "--- a/src/foo.rs\n+++ b/src/foo.rs\n@@ -1 +1,2 @@\n keep\n+new\n";
        let ctx = VerifyContext {
            diff: Some(adds_code),
            tokens_used: 0,
            elapsed_ms: 0,
        };
        assert_eq!(
            verify(Method::FileCheck, &spec, adds_code, &ctx).result,
            Observation::Broken,
            "added code without a test file is still a verdict"
        );
    }

    #[test]
    fn a_diff_that_adds_no_lines_is_no_signal_for_a_line_scan() {
        let removal_only = "--- a/a.js\n+++ b/a.js\n@@ -1 +0,0 @@\n-} catch (e) {";
        for (method, id) in [
            (Method::Grep, "no-placeholders"),
            (Method::GrepAbsent, "error-handling"),
            (Method::ConsecutiveComments, "no-dead-code"),
        ] {
            let mut spec = with_id(make_spec(method), id);
            spec.pattern = Some("catch".to_string());
            for diff in ["", removal_only] {
                let (result, evidence, _) = verify_standing_promise(&spec, "// text", Some(diff));
                assert_eq!(
                    result,
                    Observation::Skipped,
                    "{method:?} over {diff:?}: {evidence}"
                );
            }
        }
    }

    #[test]
    fn grep_absent_judges_the_resulting_text_a_diff_shows() {
        let mut spec = with_id(make_spec(Method::GrepAbsent), "error-handling");
        spec.pattern = Some("catch".to_string());
        for (diff, want) in [
            ("@@ -1 +1,2 @@\n } catch (e) {\n+run();", Observation::Kept),
            ("@@ -1 +1 @@\n-} catch (e) {\n+run();", Observation::Broken),
            ("@@ -1 +1,2 @@\n start();\n+run();", Observation::Broken),
        ] {
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
            assert_eq!(result, want, "{diff:?}: {evidence}");
        }
    }

    #[test]
    fn grep_is_not_broken_by_a_line_the_diff_does_not_add() {
        let mut spec = with_id(make_spec(Method::Grep), "no-placeholders");
        spec.pattern = Some(r"\bTODO\b".to_string());
        for diff in [
            "@@ -1 +1 @@\n-// TODO\n+run();",
            "@@ -1 +1,2 @@\n // TODO\n+run();",
        ] {
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
            assert_eq!(result, Observation::Kept, "{diff:?}: {evidence}");
        }
    }

    fn scan(method: Method, pattern: &str, diff: &str) -> (Observation, String) {
        let id = match method {
            Method::GrepAbsent => "error-handling",
            _ => "no-placeholders",
        };
        let mut spec = with_id(make_spec(method), id);
        spec.pattern = Some(pattern.to_string());
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
        (result, evidence)
    }

    const TWO_HUNKS: &str = "@@ -0,0 +1 @@\n+open() {\n@@ -8,0 +9 @@\n+}";
    const TWO_FILES: &str = "+++ b/A.java\n@@ -0,0 +1 @@\n+open() {\n\
                             --- a/B.java\n+++ b/B.java\n@@ -0,0 +1 @@\n+}";

    #[test]
    fn a_forbidden_match_is_contiguous_text_that_the_change_touches() {
        for (diff, want) in [
            (TWO_HUNKS, Observation::Kept),
            (TWO_FILES, Observation::Kept),
            ("@@ -1 +1,3 @@\n+open() {\n log();\n+}", Observation::Kept),
            ("@@ -1 +1,2 @@\n+open() {\n }", Observation::Broken),
            ("@@ -1 +1,2 @@\n open() {\n+}", Observation::Broken),
            ("@@ -1,2 +1,3 @@\n open() {\n }\n+run();", Observation::Kept),
            ("@@ -1 +1,2 @@\n+open() {\n-log();\n+}", Observation::Broken),
        ] {
            let (result, evidence) = scan(Method::Grep, r"open\(\) \{[^}]*\}", diff);
            assert_eq!(result, want, "{diff:?}: {evidence}");
        }
    }

    #[test]
    fn a_required_match_lies_within_one_hunk() {
        for (diff, want) in [
            (TWO_HUNKS, Observation::Broken),
            (TWO_FILES, Observation::Broken),
            ("@@ -1 +1,2 @@\n open() {\n+}", Observation::Kept),
        ] {
            let (result, evidence) = scan(Method::GrepAbsent, r"open\(\) \{\s*\}", diff);
            assert_eq!(result, want, "{diff:?}: {evidence}");
        }
    }

    #[test]
    fn anchors_are_those_of_the_searched_text_unless_the_pattern_asks_for_lines() {
        let diff = adding(&["run();", "dbg!(x);"]);
        for (pattern, want) in [
            (r"^dbg!", Observation::Kept),
            (r"(?m)^dbg!", Observation::Broken),
        ] {
            let (result, evidence) = scan(Method::Grep, pattern, &diff);
            assert_eq!(result, want, "{pattern}: {evidence}");
        }
    }

    #[test]
    fn content_that_looks_like_a_file_header_is_still_content() {
        for (diff, want) in [
            ("@@ -0,0 +1 @@\n+++ TODO", Observation::Broken),
            ("@@ -1 +1 @@\n--- old\n+++ TODO", Observation::Broken),
            ("@@ -1 +1 @@\n--- TODO\n+++ run", Observation::Kept),
        ] {
            let (result, evidence) = scan(Method::Grep, r"\bTODO\b", diff);
            assert_eq!(result, want, "{diff:?}: {evidence}");
        }
        let spec = with_id(
            tap_spec(Some(JAVA_TFP), FORBIDDEN),
            "test-assertion-deserialize",
        );
        let diff = "+++ b/src/test/FooTest.java\n@@ -0,0 +1,2 @@\n+++ i;\n+JsonNode n;";
        let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
        assert_eq!(result, Observation::Broken, "{evidence}");
    }

    #[test]
    fn a_diff_adding_nothing_to_a_test_file_is_no_signal_for_assertion_patterns() {
        let spec = with_id(
            tap_spec(Some(JAVA_TFP), FORBIDDEN),
            "test-assertion-deserialize",
        );
        for diff in [
            "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b",
            "--- a/src/test/FooTest.java\n+++ /dev/null\n@@ -1 +0,0 @@\n-JsonNode n;",
            "--- a/src/test/FooTest.java\n+++ b/src/test/FooTest.java\n@@ -1,2 +1 @@\n a\n-JsonNode n;",
        ] {
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(diff));
            assert_eq!(result, Observation::Skipped, "{diff:?}: {evidence}");
        }
    }

    #[test]
    fn doc_comments_are_not_commented_out_code() {
        let spec = with_id(make_spec(Method::ConsecutiveComments), "no-dead-code");
        for (lines, want) in [
            (["/// a", "///", "    /// c"], Observation::Kept),
            (["//! a", "//!", "//! c"], Observation::Kept),
            (["/** a", " * b", " */"], Observation::Kept),
            (["//// a();", "//", "//b();"], Observation::Broken),
        ] {
            let diff = adding(&lines);
            let (result, evidence, _) = verify_standing_promise(&spec, "", Some(&diff));
            assert_eq!(result, want, "{lines:?}: {evidence}");
        }
    }
}
