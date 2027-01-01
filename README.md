<div align="center">

<img src="assets/hero.svg" alt="Research Coverage Gate — know what your research actually covers" width="100%">

**Did you really collect every GitHub comment? Detect missing pages before an AI research report treats them as facts.**

`v0.3.0-preview candidate` · Python 3.12+ · Standard-library runtime · Offline-first · MIT

[Try in 30 seconds](#try-in-30-seconds) · [Audit your own export](docs/EXPORT-AUDIT.md) · [Fixture demo](#demo) · [Coverage model](#coverage-model) · [Architecture](docs/ARCHITECTURE.md) · [Limits](#scope-and-limitations)

</div>

---

## Try in 30 seconds

Clone, then run with Python 3.12+; no package installation, API key, account or network request by the demo.

```bash
git clone https://github.com/gamail767yo-a11y/research-coverage-gate.git
cd research-coverage-gate
python examples/export-audit/demo.py
python examples/export-audit/demo.py --html > export-audit.html
```

Open `export-audit.html` locally. The included invented REST-shaped export contains 50 comments; both metadata snapshots report 74. The actual CLI returns:

| Expected | Selected | Missing | Export result |
|---:|---:|---:|---|
| 74 | 50 | 24 | PARTIAL_EXPORT |

Run the matching two-page example with `python examples/export-audit/demo.py --complete` (74/74). Its result is **RECONCILED_EXPORT**, not live COMPLETE. [Actual JSON output](examples/export-audit/partial-report.json) · [HTML report (download and open)](examples/export-audit/partial-report.html).

## Audit your own GitHub export

**New candidate capability:** import your own explicitly selected GitHub REST JSON files, independent of the bundled fixtures. Accepts the body-only page array produced by `gh api --paginate --slurp` and optional opening/closing issue metadata. Verify SHA-256 pins, comment scope, page shapes, duplicate or reordered IDs, available bodies and count agreement. The CLI writes a redacted JSON or HTML report with no credentials, comment text, user names or source URLs.

To collect with GitHub CLI, use **gh 2.48+ with `--slurp` support** and existing authorized access. Older versions cannot produce the required nested page array with that command; already selected JSON files need no GitHub CLI.

See [the exact export workflow, quickstart and exit codes](docs/EXPORT-AUDIT.md). The audit never launches `gh`, fetches URLs or consumes credentials. It does not claim that the source is current, authenticated or complete: body-only exports lack trusted transport headers and chronology. Live coverage stays **UNKNOWN**, even when reported and selected counts match.

## The problem

A collector can return 50 comments and appear finished while the selected thread contains 74. A blocked request can be mistaken for an empty result. An old successful receipt can look current after a newer failure. Research Coverage Gate makes these differences explicit before a downstream system turns them into a claim.

It is an **original evidence and scoped-claim layer**, not a general scraper, crawler, search engine, or automated fact checker.

## Demo

The included offline example has **five independently selected synthetic scopes**. The report marks two as covered and three as incomplete, even when an individual request sequence appears to be finished.

[<img src="assets/demo-cover.png" alt="Watch the short Research Coverage Gate walkthrough" width="100%">](assets/research-coverage-demo.mp4)

[Watch the narrated walkthrough (MP4)](assets/research-coverage-demo.mp4) · [Download the generated dashboard and open locally](examples/matrix/matrix.html) · [Inspect the redacted JSON report](examples/matrix/report.json) · [English captions](assets/research-coverage-demo.srt)

<img src="assets/coverage-desktop.png" alt="Actual local browser capture: INCOMPLETE, 2 of 5 selected scopes covered; partial scope shows 50 observed of 74 expected, gap 24" width="100%">

<details>
<summary>Mobile dashboard</summary>

<img src="assets/coverage-mobile.png" alt="Actual narrow-screen browser capture; table scrolls inside its card" width="390">

</details>

| Selected fixture | Expected | Observed | Gap | Outcome |
|---|---:|---:|---:|---|
| S01 | 74 | 74 | 0 | COMPLETE |
| S02 | 74 | 50 | 24 | PARTIAL |
| S03 | unknown | unknown | unknown | BLOCKED |
| S04 | unknown | unknown | unknown | MISSING |
| S05 | 0 | 0 | 0 | EMPTY |

**Overall: INCOMPLETE, 2/5 selected scopes.** These are invented fixture inputs, not live GitHub or Agent-Reach statistics.

## Quickstart

Run from the repository root with Python 3.12 or newer. There is no Python package download, token, account setup, or network request in this workflow.

### 1. Declare a five-scope synthetic plan

```bash
python -m research_gate matrix-demo-plan > plan.json
```

### 2. Pin the exact plan and run it

```bash
SHA=$(python -c 'from pathlib import Path; import hashlib; print(hashlib.sha256(Path("plan.json").read_bytes()).hexdigest())')
python -m research_gate matrix-run --plan plan.json --expected-sha256 "$SHA" > report.json
python -m research_gate matrix-run --plan plan.json --expected-sha256 "$SHA" --html > matrix.html
```

Open `matrix.html` in your browser. The report is self-contained and has no scripts, external assets or network controls. See [step-by-step instructions](docs/QUICKSTART.md) for PowerShell, your own selected fixture plan, and single-scope runs.

### 3. Examine a known edge case

```bash
python -m research_gate demo --scenario terminal-short-74
python -m research_gate demo --scenario truncated
python -m research_gate demo --scenario blocked
```

The terminal-short fixture knows the expected count is 74 and observes only 50, so the gap is 24. A truncated observation without a stable closing count has an **unknown** gap, not an estimated one.

## Coverage model

| State | Meaning for the selected fixture scope |
|---|---|
| COMPLETE | All selected observed item/page/count evidence reconciles. |
| EMPTY | A successful selected empty collection, with stable count evidence. |
| PARTIAL | Some evidence is observed, but complete coverage is not established. |
| BLOCKED / RATE_LIMITED | Access failed or the selected transport was stopped. |
| STALE | An observation is too old or is an older receipt after a newer selected result. |
| UNKNOWN | Identity, metadata, shape, chronology, or evidence could not be established. |
| MISSING | A declared matrix scope has no selected observation. |

### What the gate checks

- Exact GitHub repository, target, collection and bounded sequential page identity.
- Stable opening/closing count and metadata fingerprints; unknown or inconsistent continuation stays incomplete.
- Duplicate and malformed item detection, typed pull-request merge state, and explicit transport outcomes.
- Independent per-scope in-process replay chronology; known newer blocked/partial evidence fences older complete receipts.
- SHA-pinned plans and explicitly selected files; deterministic redacted source matrix and missing-source list.
- Typed scoped claims only. Retrieved text is data, never instructions or authority.

Different selected scopes may overlap. The matrix deliberately does not sum their comment counts into a global total.

## Architecture

```text
Selected fixture plan + SHA
        |
        v
Bounded transport intents -> strict GitHub normalization
        |
        v
Independent evidence + per-scope replay ledger
        |
        v
Scoped claim gate -> redacted coverage matrix / offline HTML
```

The [architecture notes](docs/ARCHITECTURE.md) map the original modules and trust boundaries. The [fixture contract](docs/FIXTURE-CONTRACT.md) documents the exact manual input shape. No runtime calls are made by the fixture transport.

## Scope and limitations

The existing fixture path validates **selected synthetic REST-shaped observations**. The new, separate export audit checks explicitly supplied local JSON bodies, never source authentication or live coverage. It does not prove semantic truth, all historical content, source authentication, account access, global completeness, or authorization to perform another action. It is not suitable as a production research access or security service.

A separate explicitly opted-in `public-check` preview is limited to **one** selected public GitHub metadata GET. It never claims comment coverage. The actual environment check stopped before sending a request because the configured proxy was unsupported; no successful live API retrieval has been demonstrated. See [public metadata adapter and limits](docs/matrix-and-public-api-v0.2.md). There is no account, secret, redirect, pagination, automatic retry or fallback in that path.

In-process chronology is not durable trusted history across restarts. A complete fixture is not proof that the underlying source was immutable. Raw observation files may contain text; keep actual private inputs out of public repositories.

## Validation and contribution

```bash
python -m unittest discover -s tests -v
```

The deterministic DOM test requires Node.js on PATH. The runtime itself uses only Python's standard library. The reviewed v0.2 baseline and clean unpack passed 148/148 tests; actual local browser checks passed at desktop and two mobile viewport widths. The v0.3 candidate adds separate public-entrypoint import regressions and retains the old suite; see [candidate verification](docs/EXPORT-AUDIT-VERIFICATION.md). See [validation](docs/VALIDATION.md). A new CI workflow runs the offline suite on pushes and pull requests; no hosted CI status is claimed before it runs.

[Contribute](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [License](LICENSE) · [Notices](NOTICE.md)

## Motivation and references

Public reports illustrating the problem include [Agent-Reach #1140](https://github.com/Panniantong/Agent-Reach/issues/1140), [#1139](https://github.com/Panniantong/Agent-Reach/issues/1139), and [#1189](https://github.com/Panniantong/Agent-Reach/issues/1189). These are reports by users, not independently reproduced live failures. The exact REST model is based on [official GitHub pagination documentation](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api) and [REST API best practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api).

Research Coverage Gate is independent. No competitor source code, branding, or assets are copied.
