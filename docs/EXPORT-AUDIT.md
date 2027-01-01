# Audit a selected GitHub comment export

Research Coverage Gate v0.3 preview imports real-user-selected **local** JSON files. It makes no requests and never invokes an installed GitHub CLI.

The narrow use case is checking a single GitHub issue or pull request's **conversation comments**, before passing the collected data to an AI researcher. This is separate from review comments, reviews, reactions, source authentication and semantic truth.

## Run the invented example

From a repository checkout, with Python 3.12+:

```bash
python examples/export-audit/demo.py
python examples/export-audit/demo.py --complete
python examples/export-audit/demo.py --html > export-audit.html
```

The packaged 50/74 fixture returns `PARTIAL_EXPORT` and a gap of 24. The 74/74 fixture returns `RECONCILED_EXPORT`. The latter is not a claim about a live source: both still report `live_coverage_status: UNKNOWN`.

## Import your own selected files

Prepare these files outside the repository:

- **Pages**: one JSON array containing per-page JSON arrays, the original body shape from `gh api --paginate --slurp`. Do not flatten, sort, filter or deduplicate it to make counts match.
- **Before / after (recommended)**: one issue metadata JSON object from the Issues endpoint before collecting comments and again afterwards, including for a pull request. Never invent these.
- Exact SHA-256 pins for each of those files, recorded when selecting them. Pins detect file changes relative to the selected bytes; they do not prove source identity.

For your own authorized scope, one way to create the files is to use the official [GitHub CLI](https://cli.github.com/manual/gh_api), separately from this tool. This makes actual read-only GitHub requests using your existing GitHub CLI access. Review the endpoint, use only a repository and issue you are authorized to read, and stop if any command fails. Do not copy tokens or HTTP headers into these files. If you already have files in the right shape, no requests are needed.

### Check the optional collector first

If you collect with GitHub CLI, use **gh 2.48.0 or later** with `--slurp`
support (introduced in [GitHub CLI 2.48.0](https://github.com/cli/cli/releases/tag/v2.48.0))
and authorized, signed-in access. Run `gh api --help` and check for
`--slurp` before collecting; older installations may return
`unknown flag: --slurp`. Update through the [official GitHub CLI
installation instructions](https://github.com/cli/cli#installation), or use
already selected nested-page JSON files. Do not remove `--slurp` as a
workaround: plain `--paginate` emits separate JSON documents, not the
required single array of pages.

The offline importer and invented fixture need neither `gh` nor a GitHub
account. The optional collection example below uses your own authorized
GitHub CLI session; it does not ask for or record a token.

Example for Bash or zsh; **replace the checkout path and placeholders**
and run this block as a script in a private local directory:

```bash
set -e
umask 077
REPO='OWNER/REPOSITORY'
NUMBER=123
CHECKOUT='/absolute/path/to/research-coverage-gate'

# Stop before creating captures if this gh cannot preserve page boundaries.
if ! gh api --help 2>/dev/null | grep -q -- '--slurp'; then
  printf '%s\n' 'GitHub CLI with --slurp support is required (gh 2.48+).' >&2
  exit 2
fi

ROOT=$(mktemp -d "$HOME/private-research-export.XXXXXX")
cd "$ROOT"

# A new private directory avoids mixing old and new captures.
gh api --hostname github.com --method GET "repos/$REPO/issues/$NUMBER" > before.json
gh api --hostname github.com --method GET --paginate --slurp \
  "repos/$REPO/issues/$NUMBER/comments?per_page=100" > pages.json
gh api --hostname github.com --method GET "repos/$REPO/issues/$NUMBER" > after.json

# Pin the bytes now, before other editing. Keep the files out of public commits.
pin() { python -c 'import sys,hashlib; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"; }
before_pin=$(pin before.json)
pages_pin=$(pin pages.json)
after_pin=$(pin after.json)

cd "$CHECKOUT"
python -m research_gate audit-export --repository "$REPO" --number "$NUMBER" \
  --before "$ROOT/before.json" "$before_pin" \
  --pages "$ROOT/pages.json" "$pages_pin" \
  --after "$ROOT/after.json" "$after_pin"
```

Add `--target-kind pull` for the PR conversation, `--page-size N` if you exported with another explicit page size (default 100), or `--html` for a standalone report. If either metadata snapshot is unavailable, omit its flag: the count gap remains unknown. There is no live authentication or timestamp-of-capture assertion. The command accepts plain JSON on all platforms; on PowerShell use `Get-FileHash -Algorithm SHA256` for lowercase pins, and preserve the original exported bytes.

The selected raw input may contain private comments and identities. The redacted report includes file digests and counts but not comment bodies, author names, selected paths or scope URLs. Sharing a report is your separate decision.

## What results mean

| Export status | Meaning |
|---|---|
| RECONCILED_EXPORT | Selected JSON metadata values and comment count reconcile; not a claim of live coverage or verified capture chronology. |
| PARTIAL_EXPORT | Both selected metadata values match but observed count is lower than reported. |
| COUNT_CONFLICT | Selected comment count exceeds the matching metadata count. |
| UNSTABLE_METADATA | Selected before/after fields disagree; gap cannot be established. |
| UNKNOWN_METADATA | One or both metadata inputs absent. |
| INVALID_EXPORT | Invalid/wrong scope, file integrity mismatch, unsupported shape, duplicate/reordered items, or other bounded validation failure. |

Exit codes: `0` means a diagnostic report was produced, not that coverage passed. Invalid input returns `2`. Add `--require-reconciled` to return `3` for nonreconciled valid exports (useful in a CI workflow that checks file consistency, **not** to approve live-source claims). All output statuses keep the live coverage verdict UNKNOWN; the new path never feeds its result into the fixture's claim-authority ledger.

The importer checks exact selected scope (official GitHub URL shapes, issue/PR distinction, and known redundant metadata scope URLs when present), strictly ascending unique positive IDs, page cardinality and full intermediate pages, comment body and timestamp availability, and selected metadata identity, count, timestamps and state. Maximum 20 pages, 2,000 comments, 16 MiB page file, 512 KiB per metadata file, and 65,536 UTF-8 bytes per comment body. The reader rejects known nonregular inputs before opening, rechecks descriptor identity and file status, and closes descriptors on errors. Use a local controlled filesystem; metadata sampling and a byte pin do not make this an OS security sandbox. Limits may reject legitimate large exports; use a different collector or inspect scope separately. A multi-page body-only export has no trusted Link header or request chronology. Even a perfectly reconciled export could omit one actual comment and substitute another, represent a changing source, or be fabricated. We make **no** live COMPLETE/EMPTY claim.

## References

The GitHub [issue-comment API](https://docs.github.com/en/rest/issues/comments#list-issue-comments) documents ascending IDs and bounded pagination. The [Issues API](https://docs.github.com/en/rest/issues/issues) distinguishes issue and PR metadata. [GitHub's pagination documentation](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api) and [GitHub CLI](https://cli.github.com/manual/gh_api) describe the page export mechanism. A public [Agent-Reach issue #1140](https://github.com/Panniantong/Agent-Reach/issues/1140) reports missing later comments from a 50-of-74 result; this is motivation, not an independently reproduced failure or claim about the current competitor version. No competitor implementation is copied.
