# Strict offline fixture integration

The lead CLI selects bounded original fixture scenarios, never arbitrary
source URLs or private credentials. Every transport step must originate from
the exact selected provider/target/collection scope. A synthetic response
is exposed only to the currently reserved matching request token. The
transport guardian owns monotonic virtual time, bounded bytes/pages,
continuation frontier and terminal no-fallback state. It is not actual
network I/O/authentication.

The normalized envelope is produced from only the selected observed raw
responses (including matching rejected observations when appropriate),
not unseen rows remaining in a scenario after transport stops. Normalized
body/record digests bind selected bytes but do not establish real origin.
Coverage is independently derived from envelope scope, page sequence,
terminal evidence, metadata counts, freshness and exact item inventory.
Adapter terminal labels alone never grant completeness. Claims are
separate narrow typed checks over current validated evidence; no arbitrary
semantic claim, global extrapolation or raw instruction can authorize
an action. The report contains only redacted synthetic scope/receipt/claim
aliases and closed status/reason vocabulary; it does not expose raw
comments or actual source identities.

Scenario families: exact 74 comments in 50+24 rows; truncated after 50 with
missing continuation, and a distinct terminal-short-74 fixture (50 items,
explicit terminal, independent stable total 74, exact missing 24; still PARTIAL);
duplicate item/page; stale evidence; HTTP forbidden/rate limit no fallback;
opening/closing count drift; wrong target; exact empty; explicit typed
PR merged versus closed-unmerged; malicious raw comment instruction inert.
Exact fixture schemas are frozen by the independent modules.


## Manually selected JSON fixture

The manual CLI takes an explicit regular local file (not symlink; maximum
12 MiB) and the expected full SHA-256 of its exact bytes. Strict JSON
(no duplicate keys, floats or nonfinite values); exact top-level keys:

```json
{
  "schema": "research-gate.manual-fixture.v1",
  "mode": "offline_fixture",
  "simulated": true,
  "scope": {},
  "responses": {"opening": null, "pages": [], "closing": null},
  "fetched_at": 1798675204000,
  "evaluated_at": 1798675204000,
  "max_age_ms": 300000,
  "claims": []
}
```

The illustrative empty scope above is intentionally invalid until replaced
with the exact canonical adapter/evidence scope (provider, lower-case
repository, target_kind, target_number, collection, scope_key).
Generate a valid example with `sample --scenario complete-74`.
Response rows must use the exact adapter GET observation shape: method,
request_url, http_status, headers, headers_complete, body_complete,
body_b64 and observed_at. Only the adapter's four selected response header
names are accepted; credentials or other arbitrary header names reject.
URLs are never accessed; exact canonical selected routes and scope/body
identities must pass the guardian and independent normalizer. Max 20 comment
pages (one pull detail), per selected raw fixture body max 1 MiB, bounded
aggregate encoded body and guardian stricter admission caps. Virtual time
and maximum freshness are fixture inputs. Claim values typed by policy;
semantic/raw-text claims stay inert and withheld.

Matching synthetic HTTP block/failure observations are not hidden.
Transport rejected response bodies for a deadline, byte or unusable metadata
boundary are withheld from normalization (counts in --metrics distinguish
accounted versus normalization-observed). Scope/replay/identity failures
cannot be rescued by a parser disagreement. The transport's exhausted plan
is not a completeness claim; adapter/evidence/policy must independently agree.


## Consecutive observations (run-scoped)

Every public CLI execution uses a fresh CoverageLedger. The `session` CLI
and ResearchSession API preserve one exact ledger over up to 16 explicitly
selected manual fixtures, with clock and same-scope receipt replay/conflict
fencing. Policy revalidates each observation against this shared ledger
before any scoped claim. A newer valid blocked/partial/error observation
fences older complete even within the requested age. A new process or
separate ResearchSession does not know independently observed newest
receipts; there is no durable ledger, trusted external clock, global latest,
actual source authentication, or real action authority.

All Link relations (including first/prev/last, not just next) must pass the
reviewed adapter's scope/sequence checks and exact canonical URL binding
BEFORE any subsequent reservation. Unknown/inconsistent/foreign relations,
noncanonical aliases or unexpected Link on exact pull-detail/metadata stop
the synthetic guardian without another request.

Guard report/permit must preserve exact selected scope/budget and counter
identity. A matching observation contributes usable evidence only when
the accepted-page/response counter deltas and typed state/result agree.
A rejected over-budget or late body cannot become an observed count by a
changed presentation reason or accepted flag; rejected diagnostic metadata
is allowlisted from the exact terminal state stop reason.

A selected attempt with invalid/unbound evidence that cannot establish an
exact observation does not supersede the prior valid receipt. The ledger
orders validated observations of the same exact scope only, not all input
attempts or globally latest source state. This limitation is also displayed
in the read-only report.
