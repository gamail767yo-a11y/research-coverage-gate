# Architecture and trust boundaries

Research Coverage Gate is an original, bounded evidence contract for independently selected fixture scopes. It separates transport planning, normalization, coverage evaluation, scoped claim support, and presentation.

| Module | Responsibility |
|---|---|
| `transport.py` | Offline request intents, canonical continuation, fixed budgets and response correlation. |
| `github_adapter.py` | Strict selected REST-shaped response identity, body digests, page and typed pull-detail metadata. |
| `evidence.py` | Independent scope, ordered pages, stable metadata/count and freshness validation; replay ledger. |
| `claims.py` | Typed scoped claim withholding or support, never semantic/global authorization. |
| `scenario.py` | Explicit synthetic single-scope composition; no hidden source access. |
| `matrix.py` | Exact multi-scope SHA-pinned plan, independent ledgers, deterministic redacted report and missing-source list. |
| `dashboard.py` | Strict single-source public presentation. |
| `public_api.py` | Separate one-request opt-in public metadata preview; never calls the synthetic coverage/claim validator. |

Transport planning is not a network permission. A fixture hash is not a source signature. Equal opening/closing metadata is useful consistency evidence but does not prove a stable source snapshot. Source text is never trusted as an instruction.

The matrix accepts up to eight independently declared source scopes and sixteen explicit observations. In-process per-scope chronology cannot establish durable cross-process state. Newer same-scope evidence fences old observations only within the selected evaluation contract.

The report deliberately excludes source content, real source identifiers, credentials, private receipt digests, and aggregate comment totals across possibly overlapping scopes. A private input plan includes exact selected scope identities; keep non-synthetic material private.

See the [fixture contract](FIXTURE-CONTRACT.md), [GitHub adapter](github-adapter.md), [evidence and claim gate](claim-gate.md), [transport guardian](transport-guardian.md), and [matrix/public preview](matrix-and-public-api-v0.2.md).
