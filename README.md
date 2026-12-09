# CodeAlpha Task 3 — Secure Coding Review

Audited app: `~/workspace/scripts/edge_ws_tts.py` — a small Python script that sends
Urdu text to Microsoft Edge TTS over a WebSocket and saves the spoken audio as MP3.

## Result in one line

**7 findings (1 Medium, 5 Low, 1 Informational) — all fixed in
`edge_ws_tts_fixed.py`. Bandit: 1 Medium issue → 0 issues. The fixed script was
verified end-to-end with a real TTS call (valid 13,104-byte MP3).**

## Findings

| ID | Severity | Finding | Status |
|----|----------|---------|--------|
| F1 | Medium | Default input file in world-writable `/tmp` (Bandit B108) | Fixed |
| F2 | Low | Hardcoded absolute venv path in `sys.path` | Fixed |
| F3 | Low | SSML injection via the `voice` argument (proven with a payload) | Fixed |
| F4 | Low | Unbounded receive loop — no size cap, no deadline | Fixed |
| F5 | Low | No error handling / cleanup; silent empty output | Fixed |
| F6 | Low | Arbitrary file read/write via CLI paths | Hardened; residual risk accepted |
| F7 | Info | Proxy password not percent-decoded | Fixed |
| A1 | Accepted | Egress proxy's CA bundle trusted (proxy can inspect TLS) | Accepted by design |

Also verified safe: TLS certificate verification is **on** (proven with a local
self-signed-cert test), no hardcoded secrets, no subprocess/shell, no unsafe
deserialization, SSML text escaping is correct.

## Files

| File | Contents |
|------|----------|
| `secure-coding-review.md` | Full report with evidence, impact and remediation per finding |
| `secure-coding-review.pdf` | Same report as PDF |
| `edge_ws_tts_original.py` | Byte-identical copy of the audited script (before) |
| `edge_ws_tts_fixed.py` | Hardened version (after) |
| `bandit_before.txt` | Bandit 1.9.4 on the original — 1 Medium |
| `bandit_after.txt` | Bandit 1.9.4 on the fixed copy — no issues |

## How the fixed script was verified

- `bandit edge_ws_tts_fixed.py` → "No issues identified."
- Injection payload as voice, bad rate, missing file, symlinked input → all
  rejected with a clean error and exit code 1, no network call.
- Live TTS call (`السلام علیکم`) → `saved: ... bytes: 13104`, valid MP3.

## Run the fixed script

```bash
/home/hatch/workspace/venvs/edge-tts/bin/python edge_ws_tts_fixed.py \
    "ur-PK-AsadNeural" <text-file> <output.mp3> ["+0%" "+0%" "+0Hz"]
```

Optional env vars: `EDGE_TTS_SITE_PACKAGES`, `EDGE_TTS_CA_BUNDLE`.
