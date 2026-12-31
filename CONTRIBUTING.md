# Contributing

Thank you for helping make research evidence more honest and reproducible.

1. Open an issue with a small original synthetic reproduction. Describe the expected coverage state and which exact scope is affected.
2. Keep changes focused and preserve the difference between selected scope evidence and semantic/global claims.
3. Run `python -m unittest discover -s tests -v` with Python 3.12+ and Node.js available. Run the matrix quickstart and inspect its exact redacted report.
4. Add regressions for malformed/foreign/duplicate input, stale receipts, blocked-versus-empty behavior, and any new schema boundary.
5. Do not add live requests, credentials, scraping fallback, or public data to tests. Never include private observations, tokens, personal IDs, or user-provided source bodies in reports or issues.

The offline fixture runtime is intentionally dependency-free. New provider access and persistent history features require a separate explicit security design and independent review.
