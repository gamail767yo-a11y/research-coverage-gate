"""Reconcile explicitly selected GitHub REST comment exports, without fetching.

An ordinary body-only export is not a trusted observation of live coverage.
The report never authorizes a claim, even when counts and selected pages match.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import html
import json
import math
import os
from pathlib import Path
import stat

from . import github_adapter as github

SCHEMA = "research-coverage.export-audit.v1"
MAX_PAGES = 20
MAX_ITEMS = 2_000
MAX_PAGES_BYTES = 16 * 1024 * 1024
MAX_META_BYTES = 512 * 1024
MAX_BODY_BYTES = 65_536


class ExportError(ValueError):
    """Fixed redacted reason, never includes source text or paths."""


def _fail(code):
    raise ExportError(code)


def _integer(value, low=0, high=github.MAX_SAFE):
    return type(value) is int and low <= value <= high


def _file_signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def _read_pinned(selected, cap):
    """Only explicit regular file inputs; bounded, hash before parsing."""
    if type(selected) not in (tuple, list) or len(selected) != 2:
        _fail("invalid_selection")
    path, pin = selected
    if type(pin) is not str or not github.HEX.fullmatch(pin):
        _fail("invalid_sha256")
    try:
        p = Path(path)
        # Reject known nonregular files before opening, then recheck the actual
        # descriptor. O_NOFOLLOW/O_NONBLOCK mitigate raced-in symlinks/FIFOs.
        initial = p.lstat()
        if not stat.S_ISREG(initial.st_mode):
            _fail("nonregular_input")
        if initial.st_size > cap:
            _fail("input_byte_limit")
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0))
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                _fail("nonregular_input")
            if _file_signature(initial) != _file_signature(before):
                _fail("input_changed")
            retained = bytearray()
            while True:
                block = os.read(fd, min(256 * 1024, cap - len(retained) + 1))
                if not block:
                    break
                retained.extend(block)
                if len(retained) > cap:
                    _fail("input_byte_limit")
            after = os.fstat(fd)
            final = p.lstat()
            if (len(retained) != before.st_size or
                    _file_signature(before) != _file_signature(after) or
                    _file_signature(before) != _file_signature(final)):
                _fail("input_changed")
            data = bytes(retained)
        finally:
            # Close even if fstat/read/parser setup fails. Never transfer FD
            # ownership into a wrapper that may raise before taking ownership.
            os.close(fd)
    except ExportError:
        raise
    except (OSError, ValueError, TypeError):
        _fail("input_unavailable")

    if len(data) > cap:
        _fail("input_byte_limit")
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, pin):
        _fail("sha256_mismatch")

    def pairs(rows):
        value = {}
        for key, item in rows:
            if key in value:
                _fail("duplicate_json_key")
            value[key] = item
        return value

    def reject_constant(_):
        _fail("nonfinite_json")

    def parse_float(token):
        value = float(token)
        if not math.isfinite(value):
            _fail("nonfinite_json")
        return value

    try:
        obj = json.loads(data.decode("utf-8", "strict"), object_pairs_hook=pairs,
                         parse_constant=reject_constant, parse_float=parse_float)
    except ExportError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        _fail("invalid_json")
    return obj, digest


def _timestamp(value):
    if type(value) is not str or not github.TS.fullmatch(value):
        _fail("invalid_timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail("invalid_timestamp")


def _scope_url(value, host, expected, code):
    try:
        parsed = github._parts(value, host)
        if not github._same_path(parsed, expected) or parsed.query or parsed.fragment:
            _fail(code)
    except github.AdapterError:
        _fail(code)


def _optional_scope_urls(obj, definitions, code):
    # These are documented redundant scope identifiers, not arbitrary URLs in
    # bodies, users or unrelated content. Never fetch any of them.
    for field, host, expected in definitions:
        if field in obj:
            _scope_url(obj[field], host, expected, code)


def _metadata(scope, obj):
    """The issue endpoint identifies both issues and PR conversation threads."""
    if (type(obj) is not dict or not _integer(obj.get("id"), 1) or
            not _integer(obj.get("number"), 1) or
            not _integer(obj.get("comments"), 0, github.MAX_COUNT)):
        _fail("invalid_metadata_shape")
    if obj["number"] != scope["target_number"]:
        _fail("metadata_scope_mismatch")
    repo, number = scope["repository"], scope["target_number"]
    expected_api = f"/repos/{repo}/issues/{number}"
    is_pull = scope["target_kind"] == "pull"
    expected_web = f"/{repo}/{'pull' if is_pull else 'issues'}/{number}"
    _scope_url(obj.get("url"), "api.github.com", expected_api, "metadata_scope_mismatch")
    _scope_url(obj.get("html_url"), "github.com", expected_web, "metadata_scope_mismatch")
    _optional_scope_urls(obj, (
        ("repository_url", "api.github.com", f"/repos/{repo}"),
        ("comments_url", "api.github.com", expected_api + "/comments"),
        ("events_url", "api.github.com", expected_api + "/events"),
        ("timeline_url", "api.github.com", expected_api + "/timeline"),
        ("labels_url", "api.github.com", expected_api + "/labels{/name}"),
    ), "metadata_scope_mismatch")
    if "repository" in obj:
        supplied_repo = obj["repository"]
        if type(supplied_repo) is not dict:
            _fail("metadata_scope_mismatch")
        if "full_name" in supplied_repo:
            try:
                if github._repo(supplied_repo["full_name"]) != repo:
                    _fail("metadata_scope_mismatch")
            except github.AdapterError:
                _fail("metadata_scope_mismatch")
        _optional_scope_urls(supplied_repo, (
            ("url", "api.github.com", f"/repos/{repo}"),
            ("html_url", "github.com", f"/{repo}"),
        ), "metadata_scope_mismatch")
    pull_field = obj.get("pull_request")
    if (is_pull and type(pull_field) is not dict) or (not is_pull and pull_field is not None):
        _fail("metadata_kind_mismatch")
    if is_pull:
        _optional_scope_urls(pull_field, (
            ("url", "api.github.com", f"/repos/{repo}/pulls/{number}"),
            ("html_url", "github.com", expected_web),
            ("diff_url", "github.com", expected_web + ".diff"),
            ("patch_url", "github.com", expected_web + ".patch"),
        ), "metadata_scope_mismatch")
    created, updated = _timestamp(obj.get("created_at")), _timestamp(obj.get("updated_at"))
    if created > updated:
        _fail("timestamp_order")
    state = obj.get("state")
    if state not in ("open", "closed"):
        _fail("invalid_metadata_state")
    return (obj["id"], obj["number"], obj["comments"], obj["created_at"],
            obj["updated_at"], state, is_pull)


def _pages(scope, obj, page_size):
    """Return counts only. No raw text, author, timestamps or IDs leave this audit."""
    if type(obj) is not list or not 1 <= len(obj) <= MAX_PAGES:
        _fail("expected_nonempty_slurped_page_array")
    seen = set()
    prior = 0
    counts = []
    for index, page in enumerate(obj):
        if type(page) is not list or len(page) > page_size:
            _fail("invalid_page")
        if index < len(obj) - 1 and len(page) != page_size:
            _fail("short_nonfinal_page")
        if len(obj) > 1 and not page:
            _fail("unexpected_empty_page")
        for comment in page:
            if type(comment) is not dict or not _integer(comment.get("id"), 1):
                _fail("invalid_comment_identity")
            identifier = comment["id"]
            if identifier in seen or identifier <= prior:
                _fail("duplicate_or_reordered_comments")
            try:
                github._comment_identity(scope, comment, identifier)
            except github.AdapterError:
                _fail("comment_scope_mismatch")
            created, updated = (_timestamp(comment.get("created_at")),
                                _timestamp(comment.get("updated_at")))
            if created > updated:
                _fail("timestamp_order")
            body = comment.get("body")
            if type(body) is not str:
                _fail("comment_body_unavailable")
            try:
                if len(body) > MAX_BODY_BYTES or len(body.encode("utf-8", "strict")) > MAX_BODY_BYTES:
                    _fail("comment_body_limit")
            except UnicodeError:
                _fail("invalid_comment_body")
            seen.add(identifier)
            prior = identifier
            if len(seen) > MAX_ITEMS:
                _fail("item_limit")
        counts.append(len(page))
    return counts


def _base(status, reason):
    return {
        "schema": SCHEMA, "mode": "offline_selected_body_export",
        "export_status": status, "reason": reason,
        # No transport headers, trusted capture order, authenticated source or
        # replay ledger in this import. Count agreement is not a live verdict.
        "live_coverage_status": "UNKNOWN", "coverage_status": "UNKNOWN",
        "source_authenticated": False, "transport_verified": False,
        "authorized": False, "live_ready": False,
        "collection": "issue-conversation-comments-only",
    }


def audit(repository, kind, number, pages, *, before=None, after=None, page_size=100):
    """Audit supplied slurped JSON; optional pinned issue metadata on both sides.

    A RECONCILED_EXPORT means only selected JSON shape, scope, ID ordering and
    reported counts agree. It is not COMPLETE and cannot certify a live source.
    """
    if not _integer(page_size, 1, 100):
        _fail("invalid_page_size")
    try:
        scope = github.make_scope(repository, kind, number)
    except github.AdapterError:
        _fail("invalid_scope")
    body, pages_digest = _read_pinned(pages, MAX_PAGES_BYTES)
    counts = _pages(scope, body, page_size)
    # Don't hold on to the parsed comment bodies while opening the next input.
    del body
    start, end = None, None
    pins = {"pages": pages_digest}
    if before is not None:
        obj, pins["before"] = _read_pinned(before, MAX_META_BYTES)
        start = _metadata(scope, obj)
        del obj
    if after is not None:
        obj, pins["after"] = _read_pinned(after, MAX_META_BYTES)
        end = _metadata(scope, obj)
        del obj
    if start and end and start[0] != end[0]:
        _fail("metadata_identity_changed")

    observed = sum(counts)
    stable = bool(start is not None and end is not None and start == end)
    expected = start[2] if stable else None
    if start is None or end is None:
        status, reason = "UNKNOWN_METADATA", "missing_before_or_after"
    elif not stable:
        status, reason = "UNSTABLE_METADATA", "reported_metadata_changed"
    elif observed < expected:
        status, reason = "PARTIAL_EXPORT", "observed_count_below_reported_count"
    elif observed > expected:
        status, reason = "COUNT_CONFLICT", "observed_count_above_reported_count"
    else:
        status, reason = "RECONCILED_EXPORT", "selected_counts_match"
    result = _base(status, reason)
    result.update({
        "page_size": page_size,
        "page_counts": counts,
        "selected_page_count": len(counts),
        "observed_count": observed,
        "expected_count_before": start[2] if start else None,
        "expected_count_after": end[2] if end else None,
        "expected_count_if_stable": expected,
        "missing_count_if_stable": max(0, expected - observed)
            if expected is not None and observed <= expected else None,
        "metadata_values_match": stable,
        "sha256_pins": pins,
    })
    return result


def error_report(error):
    return _base("INVALID_EXPORT", str(error))


def render(report):
    """Static no-script, no external asset report; known scalar counts only."""
    def value(key):
        val = report.get(key)
        return "—" if val is None else html.escape(str(val))

    status = report["export_status"]
    style = ("match" if status == "RECONCILED_EXPORT" else "hold")
    fields = [("Before count", "expected_count_before"), ("After count", "expected_count_after"),
              ("Selected comments", "observed_count"),
              ("Missing (stable counts only)", "missing_count_if_stable"),
              ("Selected pages", "selected_page_count")]
    cards = "".join(f'<div class="card"><span>{title}</span><strong>{value(key)}</strong></div>'
                    for title, key in fields)
    counts = report.get("page_counts", [])
    rows = "".join(f'<tr><th scope="row">{i}</th><td>{html.escape(str(n))}</td></tr>'
                   for i, n in enumerate(counts, 1))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Research Coverage Gate | Local export audit</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#08121c;color:#e5f1fc;font:16px/1.5 system-ui,sans-serif}}main{{max-width:900px;margin:auto;padding:2rem 1rem}}
small,span{{color:#a6bad0}}h1{{line-height:1.15;font-size:clamp(1.7rem,5vw,2.7rem);overflow-wrap:anywhere}}
.badge{{display:inline-block;padding:.35rem .7rem;border:1px solid currentColor;border-radius:.4rem;font-weight:700;overflow-wrap:anywhere}}.match{{color:#76e3b2}}.hold{{color:#ffcb78}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(150px,100%),1fr));gap:.75rem}}
.card,section{{border:1px solid #30445a;border-radius:.75rem;padding:1rem;background:#132333}}strong{{display:block;font-size:1.8rem}}
section{{margin-top:1rem}}table{{border-collapse:collapse;width:100%;text-align:left}}td,th{{border-bottom:1px solid #30445a;padding:.4rem}}p{{max-width:72ch;overflow-wrap:anywhere}}
</style></head>
<body><main><small>Research Coverage Gate · selected local files</small>
<h1>Reconcile a GitHub comment export</h1>
<p class="badge {style}">{html.escape(status)}</p>
<p>Live coverage: <b>UNKNOWN</b>. No source authentication, transport verification or claim authorization.</p>
<div class="grid">{cards}</div>
<section><h2>Selected pages</h2><table><thead><tr><th scope="col">Page</th><th scope="col">Comments</th></tr></thead><tbody>{rows}</tbody></table>
<p>Reason: {value("reason")}. Selected body exports do not contain trusted headers or collection chronology. Matching counts do not prove complete, current or true source coverage.</p></section>
<p>Issue conversation comments only; does not include PR code review comments, reviews, reactions, source text, account details or URLs.</p>
</main></body></html>'''
