# Quickstart — reproducible selected fixture coverage

## Requirements

Python 3.12+ for the CLI. No runtime third-party Python packages. Node.js is required only for deterministic DOM tests.

## Audit a real-user export (separate v0.3 candidate)

Run `python examples/export-audit/demo.py` from the repository root for the 50/74 invented case. For user-selected exported JSON, see [export audit](EXPORT-AUDIT.md), not the legacy fixture commands.

## Matrix workflow

From the repository root:

```bash
python -m research_gate matrix-demo-plan > plan.json
SHA=$(python -c 'from pathlib import Path; import hashlib; print(hashlib.sha256(Path("plan.json").read_bytes()).hexdigest())')
python -m research_gate matrix-run --plan plan.json --expected-sha256 "$SHA" > report.json
python -m research_gate matrix-run --plan plan.json --expected-sha256 "$SHA" --html > matrix.html
```

On PowerShell, write the plan using Python bytes to avoid changing the output encoding before hashing:

```powershell
python -c "import subprocess,sys,pathlib; pathlib.Path('plan.json').write_bytes(subprocess.check_output([sys.executable,'-m','research_gate','matrix-demo-plan']))"
$sha = (Get-FileHash plan.json -Algorithm SHA256).Hash.ToLower()
python -m research_gate matrix-run --plan plan.json --expected-sha256 $sha
```

The output is a matrix of five invented selected scopes. Overall INCOMPLETE, covered 2/5. A missing file, stale observation, blocked access, or incomplete page is not a verified empty scope. Open the generated HTML locally; the file cannot fetch data.

## Create a selected plan

```bash
python -m research_gate matrix-plan \
  --scope fixture-team/project issue 12 issue-comments \
  --scope fixture-other/project issue 9 issue-comments \
  --observation 1 builtin complete-74 - \
  --observation 2 builtin terminal-short-74 - \
  --evaluation-ms 1798675204000 > plan.json
```

The first observation value is the 1-based slot. Built-in scenarios require a `fixture-*` owner name and remain simulated. The example evaluation time belongs to the invented fixture, not a measurement of current time.

Manual inputs are explicit basename-only JSON files beside the plan, pinned by SHA-256. See [matrix contract](matrix-and-public-api-v0.2.md) and [fixture schema](FIXTURE-CONTRACT.md).

## Single-scope observations

```bash
python -m research_gate demo --scenario complete-74
python -m research_gate demo --scenario terminal-short-74
python -m research_gate demo --scenario truncated
python -m research_gate demo --scenario rate-limited
python -m research_gate demo --scenario empty
```

Use `--metrics` to inspect redacted synthetic transport counts. Transport exhaustion does not establish scope coverage.

Create an explicit single manual fixture:

```bash
python -m research_gate sample --scenario complete-74 > selected.json
SHA=$(python -c 'from pathlib import Path; import hashlib; print(hashlib.sha256(Path("selected.json").read_bytes()).hexdigest())')
python -m research_gate manual --fixture selected.json --expected-sha256 "$SHA"
```

Use the `session --input FILE SHA` command for a bounded sequence of selected observations with a shared in-process ledger; a new process has no durable latest history.

## Public metadata preview (opt-in only)

The separate `public-check` command, documented [here](matrix-and-public-api-v0.2.md), is not part of this offline tutorial or the automated tests. It is a single selected public metadata GET, never a complete comments collector. The environment check is unresolved and no live coverage claim is made.
