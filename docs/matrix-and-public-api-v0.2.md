# Research Coverage Gate 0.2 — selected-source research plan

This revision extends the original verified v0.1 offline fixture prototype.
Public staging preserves the reviewed runtime and tests. The included
example outputs are original synthetic fixture reproductions.

## What changed

A deterministic plan binds up to eight explicit unique GitHub issue-comment
or pull-detail scopes and at most sixteen selected synthetic observations
(eight per scope). An independent in-process replay ledger for each scope
fences a stale/replayed receipt. The matrix evaluates all scopes at one
selected plan evaluation time; a source's declared evaluation chronology
cannot roll backward. The age limit is at most five minutes and no larger
than the selected fixture's own age limit. No durable or global latest-state
authority is created.

The report projects only ordinal source slots (S01, S02...), collection,
coverage state, known expected/observed/gap counts, pages, selected/processed
receipt counts and a bounded next-step code. The input plan is private and
contains exact source scopes. The report does not emit repo/issue IDs,
filenames, claim values, source bodies or private receipt digests. A SHA-256
pin verifies the exact plan file bytes; a separate canonical SHA seals the
plan structure. Neither proves a source's authenticity.

Overall COMPLETE means every independently declared **synthetic** scope has
COMPLETE or EMPTY coverage, at the chosen evaluation time. All other
situations are INCOMPLETE; an unselected observation is MISSING, never
interpreted as no comments. The missing-source list includes every incomplete
scope. Different scopes can overlap, so comment counts are intentionally
not summed. Semantic truth, global completeness, source authentication,
live readiness and action authorization remain false.

## Run the matrix

Python 3.12+, standard library, no installation.

```sh
python -m research_gate matrix-demo-plan > plan.json
sha256sum plan.json  # or shasum -a 256, use exact stdout file bytes
python -m research_gate matrix-run --plan plan.json --expected-sha256 <digest>
python -m research_gate matrix-run --plan plan.json --expected-sha256 <digest> --html > matrix.html
```

Open the generated standalone HTML locally. It is a static table, no script,
network, external assets or input form. The demo is invented data, not actual
Agent-Reach statistics. Five selected scopes: complete 74/74, partial 50/74,
blocked, missing, empty 0/0.

Create an explicit plan with two independently specified scopes, or add
more `--scope` arguments:

```sh
python -m research_gate matrix-plan \
  --scope fixture-labs/sample issue 17 issue-comments \
  --scope fixture-other/demo issue 8 issue-comments \
  --observation 1 builtin complete-74 - \
  --observation 2 builtin terminal-short-74 - \
  --evaluation-ms 1798675204000 > plan.json
```

The first observation argument is a 1-based source slot. Built-ins are
restricted to the `fixture-*` owner namespace so invented data is not
attached to a real project name. A manually authored fixture uses
`--observation 1 manual selected.json <exact-sha256>`. The existing
`sample` command creates a synthetic v0.1-format input. Put manual JSON in
the **same directory as the plan**. Only bounded basename-only .json paths
are accepted, no symlink/absolute/path traversal; each file must match its
SHA, selected exact scope, schema, bounds and declared observation clock.
Multiple explicit observations in CLI order for the same slot use that
slot's ledger. Old v0.1 fixtures are never given a new fabricated fetching
timestamp. The matrix re-evaluates against the common as-of time.

Without a receipt the source is MISSING. Invalid/mismatched input or
chronology produces UNKNOWN for that selected source and does not fall back
to an earlier COMPLETE. A newly received valid blocked/partial receipt
fences a previously complete receipt, and replay of the older receipt
remains stale. An unrecognized selected receipt also fences equal/older completion at the matrix layer, until a strictly newer valid complete observation. A missing closing count is unknown, not an estimated gap.
The aggregate manual-file read cap is 32 MiB in addition to individual
file, body and fixture transport limits. No automatic missing-source fetch,
retry, account fallback or source discovery.

## Separate explicit public metadata GET (preview)

```sh
python -m research_gate public-check --repository OWNER/REPO \
  --target-kind issue --number N --confirm-public-get
```

An explicit selector and opt-in flag are required. This is deliberately
**one** official public GitHub REST metadata GET to
`https://api.github.com/repos/{owner}/{repo}/issues/{number}` (or the exact
pull metadata route). No token, account, cookie, write, redirect, next-page
request, DNS override, arbitrary origin, browser/connector fallback or retry.
The existing configured runtime proxy route is honored if supported and
credential-free; unsupported or credential-bearing proxy configurations are
not modified, bypassed, or printed. TLS uses the standard verification
context. The socket timeout is 3 seconds, with a separate 8-second
collection-window check and 256 KiB response cap; these are best-effort
library timing bounds, not a guaranteed OS-level DNS deadline.

The adapter checks status, response URL, header uniqueness, identity
encoding, exact body length where declared, strict JSON parse and exact
metadata identity via the unchanged v0.1 normalizer internals. Rate
limits/401/403/404/redirects and transport failure are terminal observations
without reading an error body or attempting another route. The only
projected successful value is the **server-declared comment count**, with
exact response body SHA and byte count, as a separate public metadata
observation. It has no observed comments count, no complete scope count
and **coverage_status UNKNOWN**. It never calls the v0.1 synthetic
coverage/claim validator with a real response and is not a live
multi-page collector. No raw body is projected or saved.

Official reference: [GitHub REST issue metadata](https://docs.github.com/en/rest/issues/issues#get-an-issue),
[REST pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api).

### Actual environment check

An explicitly selected public metadata check was executed once. Its output reported
`metadata_status=configured_proxy_unsupported`, `request_attempted=false`,
`http_status=null`, `coverage_status=UNKNOWN`. No GET was sent, no route
was changed, no alternative credentials or fallback was used. See
`qa/public-check-environment-v2.json` for the recorded redacted CLI result.
The public transport shape is tested with in-process response fixtures only;
there is **no successful live API result** in this release.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
```

The original v0.1 tests remain. Additional matrix and public metadata tests
exercise deterministic redaction, independent scopes, complete/partial
count reconciliation, replay and clock fencing, unexpected input identity,
digest/filename/size bounds, static rendering and explicit one-request
metadata behavior using mocked response objects. No network in automated
tests. The public check described above was a separate explicitly selected
manual entrypoint run.
