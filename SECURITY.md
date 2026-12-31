# Security

Research Coverage Gate is an **offline preview**, not a production access-control, authentication, or security boundary.

- The export audit reads only explicitly selected pinned regular files. It does not call GitHub CLI, HTTP APIs or authenticate a source; it outputs counts and pins, not comment bodies, names or scope URLs. Keep imported source files local and out of public commits.
- Never place real tokens, cookies, internal scope IDs, or private observation files in public reports or issue attachments.
- The synthetic transport never authorizes or sends requests; retrieved strings are inert.
- The separate public metadata preview uses an explicit selected official endpoint and stops on errors; no auth/account fallback, redirect or retry.
- SHA-256 selection pins are integrity checks, not signatures or source authentication.

If you find a potential security issue, use GitHub private vulnerability reporting if it is enabled for the repository. Otherwise open a minimal non-sensitive issue asking for a private reporting route. Do not disclose credentials, exploit details affecting real third parties, or private source material in a public issue.

Provide the version, a minimal invented fixture, expected and actual behavior, and relevant redacted output. No external system access is needed to reproduce the offline suite.
