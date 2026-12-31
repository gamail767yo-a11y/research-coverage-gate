# Research Coverage Gate: offline request/replay guardian

**Pure offline fixture only.** No network client, DNS, sockets, browser, remote service calls, credentials, proxy/account switching, scraping/fallback or retry. A request envelope and permit are synthetic plans, not authorization or proof of transport. The caller must not use this fixture to bypass a provider restriction. A terminal block remains terminal in returned state; do not recreate the same scope state, switch accounts, route through a proxy, browse fallback pages, or start another provider as a workaround. No actual data-source coverage or external response authenticity is established here.

## Exact scope and flow

`GitHubScope(repository, target_kind, target_number, collection="issue-comments", per_page=50)` accepts a bounded canonical lowercase owner/repo and an explicit issue or pull number. `issue-comments` opens the exact issue/pull metadata endpoint, requests sequential exact issue-comment pages `https://api.github.com/repos/{owner}/{repo}/issues/{number}/comments?page=N&per_page=P`, then closes with the same metadata endpoint. `pull-detail` requires target_kind `pull`: exact opening/detail/closing `/repos/{owner}/{repo}/pulls/{number}` (three stages, ordinal 0). These duplicate metadata requests are deliberate stage observations, not accidental same-token retries. The separate GitHub adapter fixes P=50 and independently evaluates opening/closing stability, page completeness and evidence; the guard accepts bounded P 1..100 for synthetic fixtures.

`HNThreadScope(root_item_id)` starts only the exact selected official Firebase `https://hacker-news.firebaseio.com/v0/item/{id}.json`, then breadth-first typed child IDs from the validated accepted parent's `kids` list. Each child response must match exact item ID, type comment and parent ID. Repeated/cyclic IDs, malformed/oversized child inventory or wrong parent stop. This HN path is standalone fixture behavior, not yet integrated to GitHub adapter or live HN coverage.

```python
from research_gate.transport import (
    GitHubScope, create_guard, preview_next, reserve_request,
    ResponseEnvelope, observe_response,
)
s = create_guard(GitHubScope("fixture-owner/fixture-repo", "issue", 42), now_ms=0)
p = preview_next(s, now_ms=0)       # exact envelope, no reservation yet
r = reserve_request(p.state, p.request, now_ms=0)  # one outstanding fixture permit
assert r.permit.envelope.method == "GET" and not r.permit.authorized
# Invented local response; no HTTP action occurred.
a = observe_response(r.state, ResponseEnvelope(
    r.permit.request_sha256, r.permit.envelope.url, 200, "application/json",
    b'{"number":42,"comments":0,"url":"https://api.github.com/repos/fixture-owner/fixture-repo/issues/42"}', 1), now_ms=1)
assert a.report.pages_accepted == 1 and not a.report.live_network
```

The typed next request contains a scope/stage/ordinal/parent-bound deterministic continuation digest, exact canonical GET URL and fixed harmless Accept/User-Agent headers. Reserve checks the **exact generated envelope** (not URL prefix matching or permissive canonicalization). Other host, userinfo, percent-encoded route, duplicate/extra/reordered query, fragment, other issue, wrong method, added auth headers, proxy, credentials, account, switching or browser fallback do not match. No alternate host/path is tried. `Permit` binds sequence, exact envelope, scope-derived request digest, virtual issue/deadline and maximum bytes for this request; never dispatch actual network from it. Only a serialized caller can consume each returned state; stale/forked local state is not a durable anti-replay system. No cryptographic authentication, credential use or actual connection established.

`ResponseEnvelope` must correlate the active exact `request_sha256`, exact final URL (not a redirect), HTTP code, typed content/media and bytes, same-epoch local observed timestamp, and explicit continuation classification. Metadata and HN use `not_applicable`; GitHub comments use `next` with exact expected canonical next-page URL or explicit `end` with no URL. `unknown`, arbitrary pagination URL, alternate repository-ID URL, wrong page size or noncanonical query order stop. Adapter must independently parse official Link metadata and supply exact classification; no blindly following Link or using an invented `end`. The envelope is explicit `source_kind="synthetic_fixture"`. For a bounded successful JSON fixture, parse strict UTF-8 with duplicate keys/nonfinite rejected, validate only minimal scoped metadata: GitHub exact `url` and number/comments count, comment IDs and exact comments `url`/`issue_url`; HN exact item/parent/type/kids. Raw posts/content are never retained in state/report, only bounded IDs internally for duplicate/descendant validation and body digests. Repeated page body, duplicate or reordered comment IDs reject rather than inflating counts. A positive next on a short page is held under the same conservative adapter v1 policy; only a full page may continue; identical open/close/pull-detail metadata body is legitimate. Unmatched/replayed responses cannot consume the active request or mutate coverage.

## Budget and stopping

- Defaults 32 total request permits (metadata included), 8 MiB total supplied body bytes, 256 KiB response byte cap, 60s explicit monotonic elapsed (hard maximum 128 permits, 16 MiB total, 1 MiB per response, one-hour elapsed, 512 queued HN steps/256 child IDs per item). One request pending at a time, no speculative pages, no unbounded history or waits. Preview alone does not reserve; reserve returns exact `byte_limit` and deadline. The future adapter would need to enforce that cap **before reading network bytes**; this offline guardian only observes already supplied fixture bytes. A matching response that exceeds its permit is rejected and supplied byte count records actual local body length, potentially over logical budget. No physical traffic/savings claim.
- A matching response supplied after deadline before the request was already closed is counted as observed bytes/response and stopped **without parsing**. Previously closed/unmatched/duplicate replies are not counted as another response. Invalid clock or impossible state gives no report. Time/counter source is caller-supplied virtual fixture; persistent anti-rollback and current trusted clocks are outside scope.
- 403, 429, 401/407, login/block flag, redirect/location, wrong final URL, missing/unknown transport status, other HTTP status, non-JSON or malformed body, invalid scope/continuation, unavailable transport, oversize or exhausted budget stop terminally. No retry after these conditions, no account/proxy/source fallback. An explicit exact `stop_unavailable` transition handles a pending transport timeout with zero received body, no fabricated response. Ordinary read-only inspection cannot revive a stop.
- A valid response can be accepted while the next request is held by page/byte budget, so check `report.stop_reason` rather than treating `accepted` as complete. Only `scope_exhausted` means the **synthetic declared request traversal** reached its exact closing/leaf, not proof all published records, all forums, a real API source, completeness or actionable evidence. An unrepresented empty state cannot claim exhaustion. Scope coverage/stability and independent evidence remain the adapter/core's separate checks.
- `TransportReport` is aggregate provider name, request/response/accepted-page/byte/time budget counters, fixed reason, synthetic exhaust flag and offline/no-network/no-authorization flags only. No raw post text, IDs, query URLs, keys, tokens, request/response headers or credentials. Exact request/continuation and ID state are private fixture integration data, never serialized into public reports.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
```

18/18 tests passed (cloud Linux x86_64, Python 3.12.16), including final short-next/order adapter consistency regression. Includes exact GH issue/pull detail stages, 128-request deterministic stress (6,251 synthetic comments, all request hashes distinct), HN parent/FIFO/child-cycle/frontier cap, URL injection/userinfo/scope/query/headers/proxy/account/fallback rejection, 403/429/login/redirect/unavailable terminal stop, byte/page/time and late-body accounting, malformed JSON/duplicate keys/nonfinite/mismatched body identities, comment/page replay, wrong continuation, private reports. No external request or actual service result was used. These are invented records and virtual time, not real public-source sample size, benchmark throughput, quota recovery or production evidence.
