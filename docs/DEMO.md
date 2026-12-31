# Walkthrough media

The included original English tutorial is 34.23 seconds, 1920×1080 at 24 FPS, H.264 video and AAC mono narration at 48 kHz. Captions are burned into the video; the same authored words are in the SRT sidecar. Narration is locally synthesized English speech (Flite), not an impersonation or recorded third-party voice. No music is used.

The commands on screen were executed on the selected public staging: generate the exact plan, hash it, run the matrix, export the local HTML. The plan, JSON report and HTML reproduce the supplied `examples/matrix/` bytes.

Exact actual local browser captures:

- `assets/coverage-desktop.png` — 1440×1000, SHA-256 `5fe02c4bad0af5e9de2acef435bcd62a3163c89f3bcad7024d4f2a990c124d41`
- `assets/coverage-mobile.png` — 390×844, SHA-256 `6563f47fd5c9b7707063a7d81730481a66c1b74007fde30bea7ffe3050824d11`

All values shown are derived from the actual **synthetic fixture** report: 74 expected, 50 observed, gap 24 for S02, and 2/5 selected sources covered overall. No live source, account, quota, successful public API response, or global completeness is claimed. The UI captures show a local offline report, not actual source retrieval.

The final video was decoded end-to-end and five representative decoded frames were visually checked for wording, legibility, screenshot cropping, and captions. The audio stream was decoded and checked for measured non-silence and absence of digital clipping; no external listening service was used.
