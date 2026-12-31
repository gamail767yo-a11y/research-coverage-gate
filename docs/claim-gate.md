# Research Coverage Gate — scoped fixture claims and chronology

A standalone clean-room Python module. No network, credentials, comment text
interpretation, source discovery, external communication or execution. It
answers only whether a precisely typed assertion is supported by the explicitly
selected fixture coverage metadata. It does not assert semantic truth, actual
source authentication, immutable snapshot, no complaints, all forums searched
or permission to merge.

## Exact contract

- JSON dict expected scope: provider github, canonical lower-case repository
  owner/repo, target_kind issue/pull, positive integer target_number,
  collection issue-comments/pull-detail, scope_key SHA256 of compact sorted
  canonical JSON of preceding fields. No wildcard, omitted or foreign identity.
  pull-detail only for pull. Each claim repeats exact full scope.
- evaluate_claims(envelope, expected_scope=..., claims=[...],
  now_ms=..., max_age_ms=..., ledger=None): one-shot direct call to independent
  research_gate.evidence.validate_envelope on each invocation. For consecutive
  observations, trusted Python integration passes one shared exact
  research_gate.evidence.CoverageLedger instance as ledger=; the same
  independent class's observe method validates and serializes chronology.
  public_report accepts the same ledger argument. The caller cannot supply a
  purported coverage status/result/validator or ledger in JSON. A wrongly
  typed/duck-typed/subclass ledger fails closed, not a stateless fallback.
  Only exact CoverageResult/CoverageState, scope/envelope SHA binding,
  current evaluation time/freshness, false-auth/false-global/false-execution
  flags, typed counts and verified_item_ids from independent validator are
  considered. Missing evidence module/error/malformed result fail closed.
  now_ms is explicit trusted fixture epoch-ms, max age 1ms–7 days,
  default 600000ms.
- Exact claim dict keys claim_id, kind, scope, value. Positive bounded
  canonical opaque claim ID (duplicates all withheld). ≤256 claims per report,
  ≤1000 verified IDs, ≤20 observed pages; exact integer and bool types,
  never bool-as-int, null-as-zero or string-as-bool. Known supported value
  types only; nested/unknown raw text is not interpreted, serialized or
  followed as an instruction.
- observed_count and observed_item_ids require exact verified current
  observed items (COMPLETE/EMPTY/PARTIAL only); partial is observed-only,
  never total coverage. IDs compare exact unique set, no omissions/foreign ID.
  COMPLETE/EMPTY also require stable count agreement and a recognized
  closed evidence reason. complete_scope_count, scope_empty (true only) and
  all_scope_items_observed (true only) require exact COMPLETE/EMPTY.
  EMPTY means scoped observed empty for that endpoint in the fixture, not
  no complaints. A partial observed zero cannot claim empty coverage.
- pr_merged requires exact pull-detail COMPLETE, one selected pull record,
  typed merged bool returned by validator and exact agreement with declared
  PR metadata. Both true and false are supported only if claim value matches
  actual typed fixture flag; missing/null/number/string, wrong PR/endpoint,
  closed state alone, partial/stale all withheld. A permitted false assertion
  is NOT a statement that pull request was merged.
- global, no_complaints, all_comments_reviewed, semantic_truth,
  reviewed_comment_count and all_forums_reviewed always withheld. The
  module cannot infer semantic review, complaint meaning or unobserved items
  from metadata. Unknown claim kinds withheld with fixed generic code.
- Private evaluate_claims result binds exact scope_key, envelope_sha256,
  evaluated_at_ms/fetched_at_ms and canonical claim SHA including claim ID,
  kind, scope and typed value. No raw comment text. These are private fixture
  binding metadata, not receipts authorizing a real action. An allowed row
  means exact scoped factual fixture support only; authorized/action_authorized/
  source_authenticated/semantic_truth_verified/global_no_complaints/
  instructions_executed all false.

## Public report

public_report(..., alias_key=...) projects research-coverage.public-report.v1,
mode offline_fixture, live_ready/authorized false; coverage status uppercase
COMPLETE/EMPTY/PARTIAL/BLOCKED/RATE_LIMITED/STALE/UNKNOWN. Requested scope
alias; one source entry for the exact declared scope (none on invalid scope),
claims[] fixed alias/kind/status/reason only. Source fields include opaque
source/scope/receipt aliases, fixed collection/target kind/status, verified
expected/observed counts, item gap iff both stable and nonnegative, observed
page count if independently available, expected_pages/missing_pages null
(no inferred pagination total), coarse reason + state-specific reviewed
reason_detail or null. No unknown validator reason text echoed; a purported
complete/observed state with unrecognized reason cannot support a claim.
Invalid evidence/unavailable source counts remain null; blocked/stale/unknown
not current observed evidence. Claim aliases include index to distinguish
repeated/invalid requests; detected alias collision fails closed.
HMAC uses explicit 32–64 byte caller key (not serialized); exact binding
domain separation, no raw repo/item IDs, URL, comment, digest, claim value,
or key in UI. Recipient of the report sees claim kind and permission status,
not raw claim value: label pr_merged as typed flag matched, never imply true
merely because a false claim is allowed.

## Boundaries

Two explicitly separate operating cases, same output schema:

1. **One-shot fixture** (ledger=None): stateless revalidation of one selected
   envelope; no historical guarantee. A fresh old envelope could still
   support a scoped fixture claim if an unseen newer observation exists.
   This mode is not suitable for sequential "latest known" reporting.
2. **In-process chronology** (one shared exact CoverageLedger): every
   private decision and public report goes through the same independent
   evidence observer. Exact duplicate can describe the same latest
   observation; it is not another source fetch. Newer structurally valid
   PARTIAL/BLOCKED/RATE_LIMITED/UNKNOWN/STALE evidence fences older COMPLETE
   in the same scope, even when old data is within the max-age window.
   Same-time conflicting observations fail closed until a strictly newer
   valid observation. Clock rollback fails closed. An invalid/future envelope
   with no trustworthy identity/date does not establish a new chronology.
   The result is bound to the observation serialized by the ledger, not
   a promise that no later concurrent observation happens.

Use the same owner-supervisor-controlled ledger for every query/report in
a sequence. Do not expose ledger selection/creation, mutable class internals
or arbitrary Python objects to untrusted callers. Reset/restart/fresh ledger
loses cross-observation history; this in-memory fixture is neither a durable
anti-rollback store, a cross-process authority, nor protection against unseen
newer data. Trusted supervisor supplies selected evidence/monotone time and
must never cache a previous permitted row as current evidence. No real
retrieval, source authentication or actual action follows. Equal counts and
hashes are fixture retrieval consistency only,
not immutable source snapshot proof. The evidence module's reasons are
closed structured codes; untrusted comment content stays inert outside this
module. No actual retrieval, source auth, semantic review or merge permission.

## Verification

17 isolated unit tests use only a mocked private independent-validator seam
to verify exact typed scope/result binding, freshness, COMPLETE/EMPTY/PARTIAL,
unknown/blocked/rate-limited states, typed true/false pull-detail, falsey-null,
foreign/mismatched/wildcard, malformed input, malicious nested claim text,
no raw values/aliases, closed reason details and limits. No public caller
validator injection or raw terminal status path.

11 additional integrated tests exercise the independently implemented synthetic
adapter and evidence modules (no external access), checking
actual explicit adapter output for 74/74 vs truncated 50/74, same-count
metadata drift/count change, empty, blocked, rate-limited, stale, 404/non-JSON,
merged/closed/open false flags, wrong/duplicate target, forged terminal and
malicious-body fixture; additionally verify shared-ledger fresh-old replay
after newer BLOCKED in both private/public paths, exact duplicate, same-time
conflict / strictly newer recovery, typed PR false superseding prior true,
future/clock rollback, invalid ledger object/subclass, and twelve concurrent
replays after a newer BLOCKED observation. **28/28 PASS** total.
Run PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p 'test_claims*.py' -v.
The public repository contains the integrated adapter and evidence modules.
The reviewed v0.2 release and its clean extraction both passed the full
148-test suite. See [validation](VALIDATION.md) for scope and limitations.
