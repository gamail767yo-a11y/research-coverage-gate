# Validation and reproducibility

The v0.2 reviewed offline release passed 148/148 tests in the original candidate, after independent review, and after clean archive extraction. This includes the original 121 tests and 27 additions. The public staging preserves the reviewed runtime and test code. Local Python 3.12 and Node.js support the full suite; the GitHub Actions workflow is newly prepared and does not claim a hosted run result.

Actual local Chrome 159 browser QA passed the exact matrix report at 1440, 390, and 320 pixel viewport widths. The desktop and mobile PNGs under `assets/` are the exact recorded local synthetic report captures. The matrix shows five selected scopes; two covered, three incomplete; S02 74 expected/50 observed/24 missing. Narrow tables scroll internally. No external page requests, JavaScript errors, or page overflow were observed in this specific local matrix check.

The fixtures also test exact page identity, missing stable counts, contradictory continuation, error/empty separation, typed pull merge state, newer blocked observations fencing older complete receipts, malformed inputs and deterministic redaction. An actual arbitrary source or production network collector is not tested.

The separately selected public metadata command stopped before any HTTP request on an unsupported proxy configuration; its redacted result is provided in `qa/public-check-environment-v2.json`. No successful public API response is claimed. Mocked transport tests are not live network evidence.

Run:

```bash
python -m unittest discover -s tests -v
```

Recreate the actual synthetic matrix using [Quickstart](QUICKSTART.md); report JSON and static HTML should reproduce for the same plan and exact fixture inputs.
