# Changelog

## [0.3.0-preview candidate] — 2027-01-01

- Add `audit-export`: bounded, explicitly SHA-pinned GitHub issue/PR conversation comment JSON exports, including standard paginated slurp arrays.
- Cross-check scoped identity, unique ascending IDs, body availability and before/after metadata count agreement. Distinguish partial, count conflict, unstable metadata and unknown inputs from reconciled local exports.
- Add a static no-script redacted HTML output, deterministic invented partial/matching examples, and opt-in CI reconciliation exit code.
- Existing fixture-only coverage semantics are unchanged. Body-only import does not claim actual live coverage; read-only public metadata preview remains separate.

## [0.2.0-preview] — 2026-12-31

- Add exact SHA-pinned multi-source research plans, deterministic coverage matrix, missing-source list, and standalone HTML export.
- Re-evaluate independent selected scopes at one declared fixture time, fence stale/replayed and unrecognized observations, preserve unknown counts.
- Validate impossible page/count/state combinations before rendering a matrix.
- Add a separate explicit, bounded public GitHub metadata GET preview. Actual environment check stopped before any request; no live comment coverage.
- Preserve previous offline fixture/claim/session entrypoints and add regression coverage.

Verification: 148/148 local tests, independent review, clean extraction, and actual local matrix browser QA at desktop/mobile viewport widths.

## [0.1.0-preview]

Initial original bounded offline fixture prototype: exact GitHub-shaped scope and pagination evidence, typed merge distinction, scoped claim withholding, synthetic transport budgets, and redacted local dashboard.
