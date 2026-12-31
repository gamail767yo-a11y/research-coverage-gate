# Research Coverage Gate: bounded GitHub REST-shaped fixture intake

This clean-room, standalone Python 3 stdlib module does **not** make network calls, login, inspect browser/cookies, configure proxies, launch subprocesses or install tools. It accepts already selected synthetic JSON-compatible input from a trusted local fixture, not arbitrary real response capture or a user-site scraper. All output says `simulated: true`; the hashes bind exact data, not source authentication, permission or a claim that live GitHub was checked.

## Scope and API

```python
from research_gate.github_adapter import make_scope, normalize_pages, metadata_url, page_url
from research_gate.github_fixtures import make_fixture
scope, responses, fetched_at = make_fixture("complete-74")
result = normalize_pages(scope, responses, fetched_at)
assert result["terminal"] == "complete"  # simulated advisory label
```

`make_scope("owner/repo", "issue" | "pull", issue_or_pr_number, "issue-comments" | "pull-detail")` creates canonical lowercase repository scope, positive bounded number, provider github, exact collection and SHA-256 scope key. `pull-detail` requires pull kind. The issue-comments collection is issue/PR conversation comments only; **not** PR inline review comments, reviews, commits, search, all repository issues, or external posts.

Input responses must be exactly `{"opening": response_or_null, "pages":[response,...], "closing": response_or_null}`. Each response has these JSON-compatible fields:

- `method: "GET"`; `request_url` exact HTTPS official host and known bounded path only. Metadata paths `/repos/{owner}/{repo}/issues/{n}` (issue) or `/pulls/{n}` (pull), no queries; comments `/repos/{owner}/{repo}/issues/{n}/comments?page=N&per_page=50`. Repo/owner comparison is case-insensitive only for those path segments. No arbitrary origins, redirects, userinfo, fragments, token/query inputs, encoded paths or alternate routes.
- `http_status`, `observed_at` (positive integer Unix epoch ms), `headers_complete`, `body_complete` explicit bools.
- `headers` dictionary of optional lower-case **relevant response headers only**: content-type, link, retry-after, x-ratelimit-remaining. Preserve absence only when caller explicitly observes complete headers. No auth/cookie/unknown header. Unsupported media values redacted to null; failed status remains explicit. No retries.
- `body_b64` canonical standard-base64 of exact captured raw UTF-8 JSON bytes, or null when unavailable. Capturing/decoding the actual HTTP response is outside this component; do not reconstruct from summarized/parsed objects and call it raw. Whole-body SHA-256 present for complete captured pages even on errors, null when unavailable/truncated. JSON duplicate keys/nonfinite (including overflowed numeric exponents)/invalid UTF-8 rejected as unknown. Data is never executed; no raw body/text/URL/header is emitted in the report.

Opening and closing metadata must match exact target URL, number, internal ID and source timestamps. Counts must be explicitly known, unchanged, and the **whole metadata body digest** stable for COMPLETE/EMPTY. A change in metadata bytes (even formatting) conservatively holds; this still is not proof of a transactionally frozen source. Comments require exact per-item ID/issue URL/item URL/GitHub comment link, ascending IDs, valid association enum, exact UTC timestamps normalized to epoch ms, and bounded body text; source timestamps cannot be after observation. Preserve only SHA-256 of exact UTF-8 comment body, not text or author account names. For PR detail, body field can be null and hashes a tagged canonical JSON value to distinguish null from string. Pull typed merged bool must agree with merged_at, closed_at and state; any close/merge event after the returned updated_at is conservatively incoherent, so no merge-state evidence. PR detail only yields non-null `pr_merged` after opening/detail/closing matching full-body digest and metadata; comment collection can have PR-state context but never authorizes merge-state claim.

## Coverage semantics

- Max 20 sequential pages, 50 items per page, 1,000 results, 1 MiB per raw body, 8 MiB whole batch, 64 KiB per comment body. No further page is accepted after a terminal, malformed, failed or unknown-continuation page.
- Follow nothing. A well-formed same-origin same-scope `rel="next"` must be exactly page N+1; the observer supplies the next response independently. Foreign, numeric repository-ID (unbound to exact repo in this version), malformed, missing-completeness or contradictory continuation yields unknown continuation. Absence of Link means end only if headers were fully captured. Positive next on a short page is held in v1. Any repeated or out-of-order item IDs reject ingestion. No claim about whole website/sources.
- `complete` is an advisory fixture label only if explicit stable opening/closing metadata, complete page chain and count exactly match observed unique IDs. `empty` means the selected bounded collection has zero actual items with the same conditions and one explicit successful page, not "nobody complained". Equal counts/hashes don't guarantee atomic consistency or hidden/deleted records. Unknown, missing, changed count/metadata, short/truncated capture or incomplete chain cannot produce a completeness claim.
- 401/403 blocked, 429 or explicit 403 rate-limit response headers rate_limited, 404 not_found (can be masked access; never proof of absence), other non-200 or 200 non-JSON/wrong shape unknown. If an earlier page was observed, terminal may be partial while the final page retains its precise error. An explicit access refusal/rate-limit/not-found response in opening/page stops the fixture chain; even a supplied later closing/read is rejected (unknown malformed metadata alone is not an access-refusal state). No backend switch, retry, account change, private resource read, browser or request generation.
- `fetched_at` is supplied batch extraction/finish time, not source publication time or a trusted current clock. Page observation times ordered between opening and closing metadata when present. Stale fixture remains structurally valid but independent evidence evaluator compares explicit age policy before approving any typed claim. `terminal` is not an authorization signal; ledger independently verifies exact scope, page and envelope canonical hashes and current evidence, claims evaluator handles allowed assertions. No general semantic truth, source independence, actual human reading, popularity, or proof of live access.

Output: canonical flat envelope `schema:"research-coverage.github.v1", simulated:true, scope, fetched_at, expected_count_start/end, opening_observed_at/closing_observed_at, opening_sha256/closing_sha256, pages, pr_state, pr_merged, terminal, envelope_sha256`. Metadata count is null if metadata wasn't successfully normalized; observed timestamp/full-body digest may still exist for a captured failure, and both are null when the metadata response is unavailable. Failed comment pages likewise retain digest/status when exact captured bytes exist; neither hash nor timestamp establishes a valid count. Each page includes seq, request_page, next_page, continuation_known, exact scope_key, observed_at, http_status, canonical content_type (or null), body_sha256 (or null), observed item_ids, redacted records (item_id, created_at, updated_at, author_association, body_sha256), outcome and page_sha256. A non-ok page has no records/IDs and unknown continuation. Seal uses SHA-256 of sorted compact ASCII JSON excluding each object's own hash. Strict bounds and canonical types are expected, no signed/cryptographically authenticated source proof. Caller must select independently trusted local source; malicious caller can fabricate an entire fixture and recompute hashes.

Primary public API specification consulted for shape: [issue comments](https://docs.github.com/en/rest/issues/comments), [pull request detail](https://docs.github.com/en/rest/pulls/pulls), [GitHub REST pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api), [rate limit and masked 404 guidance](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api). No upstream code copied. Future explicitly authorized transport must use only official documented public GET, respect access restrictions and Retry-After, no proxies/cookie copying/stealth/account switching or automatic forbidden-path fallback. This fixture module will not initiate that transport.

## Run

```text
python -m unittest discover -s tests -v
python -m research_gate.github_adapter --fixture complete-74
python -m research_gate.github_adapter --fixture truncated
python -m research_gate.github_adapter --fixture merged
```

All inputs invented. CLI rejects explicit scope or identity mismatch with fixed code/exit2 (wrong-target, duplicate). Failure envelope outputs exit0 for a structurally valid diagnostic, not live success or authorization.
