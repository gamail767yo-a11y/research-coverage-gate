# Research Coverage Gate — offline evidence report

A strict, read-only consumer of the selected-scope policy projection
`research-coverage.public-report.v1`. This is not a fetcher, a live crawler,
a source authenticator, a semantic fact checker, or an authorization system.

## Run
```sh
python -m research_gate.dashboard --report path/to/redacted-fixture.json --output fresh-report.html
```
Output must be a new path. The document embeds its validated, redacted data,
trusted CSS and a hash-authorized local script. No network requests, source
text, external links, cookies, credentials, sessions, or active controls are
embedded. The navigation and filters only change local presentation.

## Evidence treatment
- A report contains at most one explicitly bound selected source. The dashboard
  does not combine unrelated sources into a fabricated aggregate.
- COMPLETE, EMPTY, PARTIAL, BLOCKED, RATE_LIMITED, STALE and UNKNOWN remain
  separate. COMPLETE is recorded selected-scope coverage, not truth, review of
  all comments, absence of complaints, or a guarantee of present-day coverage.
- Collection scope is explicit: issue-comments belongs to one issue or one pull
  request (not pull review comments); pull-detail belongs only to one pull
  request. Observed pages/items are capped at 20/1,000 and expected count at
  1,000,000. The fixed fixture issue-comments page size (50) is checked for
  count/page consistency; COMPLETE/EMPTY page counts must be consistent, and
  PARTIAL observations cannot exceed the observed page capacity. This check
  does not derive expected or missing page totals for display. Pull-detail has at most one item and one page and cannot be EMPTY.
- NULL counts display as Unknown, never 0. EMPTY requires explicitly recorded
  zero expected/observed items. A partial observation may exceed the expected
  count; no completion or count clamping is inferred.
- Expected and missing page totals are unknown in the current projection.
  Observed page count is shown only as supplied by the verified policy. A
  fixed `unfetched_continuation` detail explains the missing continuation
  without inventing the number of unfetched pages.
- Fixed claim kinds and reason codes are validated. Only bounded recorded
  observation/complete/empty/explicit pull-detail claims can be shown as
  supported; raw claim values and semantic/global conclusions are not displayed.
  Support does not prove claim truth or grant permission for another request.
- Human-readable source labels come solely from the issue-comments and
  pull-detail collection/target-kind enums. Raw URLs, repo names, comment text, source IDs,
  raw error messages and extra fields are rejected. Policy aliases are
  re-aliased using a per-view domain-separated HMAC key; the key does not leave
  the renderer. This is presentation privacy, not authentication of the
  input projection.
- At narrow widths the document reflows, every navigation/filter/back button
  has a minimum 44 × 44 CSS px size, and mobile row selection moves keyboard
  focus to detail; back returns it to the source row or active filter.

## Standalone checks
```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p test_dashboard.py
```
Tests include actual JavaScript execution in a deterministic DOM contract
harness for every status, strict alias/count and reason-detail validation,
false-claim rejection, no-overwrite CLI, CSP and mobile-target styles. These
are **not** browser-render or real internet coverage tests. Synthetic example
reports are not evidence of actual source retrieval.
