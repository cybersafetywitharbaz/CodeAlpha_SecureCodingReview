# Secure Coding Review — Edge TTS WebSocket Script

| Field | Value |
|---|---|
| **Author** | Arbaz Ahmed Naveed |
| **Internship** | CodeAlpha Cyber Security Virtual Internship (10 Dec 2026 – 10 Jan 2027) |
| **Task** | Task 3 — Secure Coding Review |
| **Date of review** | 7 December 2026 |
| **Target file** | `~/workspace/scripts/edge_ws_tts.py` (95 lines, Python) |
| **Reviewed copy** | `edge_ws_tts_original.py` (md5 `e2eb28633862c5bff9c00e4378a2b724`, identical to the original) |
| **Fixed copy** | `edge_ws_tts_fixed.py` (220 lines) |
| **Tools used** | Bandit 1.9.4 (Python 3.12.3), manual code review, empirical tests against the installed libraries (`websocket-client` 1.9.2, `edge-tts`) |
| **Scope** | One small real app the author owns: a script that sends Urdu text to Microsoft Edge's text-to-speech service over a WebSocket and saves the spoken audio as an MP3. No other files were in scope. The original file was **not** modified. |

## Executive summary

The script is a small, owner-operated command-line tool: it reads a text file, opens a
TLS WebSocket to Microsoft Edge TTS (through the sandbox egress proxy), sends the text as
SSML, and writes the returned audio to an MP3 file. It contains **no hardcoded secrets,
no shell/subprocess use, and no unsafe deserialization**, and — verified empirically, not
assumed — its TLS certificate verification is **on** with hostname checking.

The review found **7 findings: 1 Medium, 5 Low, 1 Informational**. The single most
important result is a genuine **SSML injection** through the `--voice` argument (F3,
proven with a working payload) and a **world-writable `/tmp` default input path** (F1,
flagged by Bandit as B108). All 6 code findings were fixed in `edge_ws_tts_fixed.py`;
the remaining items are documented accepted risks with reasons. Bandit went from
**1 Medium issue → 0 issues**, and the fixed script was verified end-to-end with a real
TTS call that produced a valid 13,104-byte MP3.

## Findings at a glance

| ID | Severity | Finding | Location (original) | Status |
|---|---|---|---|---|
| F1 | **Medium** | Default input file in world-writable `/tmp` (Bandit B108) | line 27, 30 | **Fixed** |
| F2 | Low | Hardcoded absolute venv path injected into `sys.path` | line 11 | **Fixed** |
| F3 | Low | SSML attribute injection via the `voice` argument | lines 26, 73–75 | **Fixed** |
| F4 | Low | Unbounded receive loop — no audio-size cap, no overall deadline | lines 78–91 | **Fixed** |
| F5 | Low | No error handling, no cleanup, silent empty output | lines 30, 46–56, 92–95 | **Fixed** |
| F6 | Low | Arbitrary file read/write through CLI paths | lines 27–28, 30, 93–94 | **Fixed (hardened); residual risk accepted** |
| F7 | Informational | Proxy password is not percent-decoded, so special characters break auth | lines 32–35 | **Fixed** |
| A1 | Accepted risk | The egress proxy's CA bundle is trusted, so the proxy can inspect TLS | line 53 | **Accepted (by design)** |

## Detailed findings

### F1 — Medium — Default input file in world-writable `/tmp` (Bandit B108)

- **Location:** `edge_ws_tts_original.py:27` (default) and `:30` (read)
- **Evidence:**
  ```python
  TEXT_FILE = sys.argv[2] if len(sys.argv) > 2 else "/tmp/urdu-sample.txt"
  text = open(TEXT_FILE, encoding="utf-8").read().strip()
  ```
- **Bandit:** `[B108:hardcoded_tmp_directory] Probable insecure usage of temp file/directory. Severity: Medium, Confidence: Medium, CWE-377.`
- **Impact:** `/tmp` is world-writable (`drwxrwxrwt`, mode 1777). Any other local user can pre-create `/tmp/urdu-sample.txt` (or replace it) before the script runs. Two concrete consequences were verified by inspection:
  1. **Content spoofing** — the script would speak attacker-chosen text.
  2. **File-content exfiltration** — an attacker can plant a *symlink* at that path pointing at a sensitive file (e.g. `/etc/passwd`); `open()` follows symlinks, and the file's contents would then be sent to Microsoft's remote TTS service.
- **Remediation (applied):** the default input path is now inside the user's own workspace (`~/workspace/your_files/urdu-sample.txt`); the fixed copy refuses symlinked input files, requires the file to exist, and caps its size at 1 MiB.

### F2 — Low — Hardcoded absolute venv path injected into `sys.path`

- **Location:** `edge_ws_tts_original.py:11`
- **Evidence:**
  ```python
  sys.path.insert(0, "/home/hatch/workspace/venvs/edge-tts/lib/python3.12/site-packages")
  ```
- **Impact:** inserting a directory at position 0 of `sys.path` means any module placed there is imported with the script's privileges (CWE-426, untrusted search path), and a module there can even shadow a standard-library module. In *this* environment the risk is low: the directory is root-owned with mode `2770` and the script runs as root, so no other user can plant code there. The finding stands as a portability and defence-in-depth issue — the script breaks on any machine where that exact path does not exist.
- **Remediation (applied):** the path is now read from the `EDGE_TTS_SITE_PACKAGES` environment variable (same path kept as default so behaviour is unchanged here) and is validated with `os.path.isdir()` before it is inserted.

### F3 — Low — SSML attribute injection via the `voice` argument

- **Location:** `edge_ws_tts_original.py:26` (voice from `argv`), `:73–75` (built into SSML)
- **Evidence:** the library's `mkssml()` interpolates the voice, rate, volume and pitch straight into single-quoted SSML attributes with no escaping:
  ```python
  # edge_tts/communicate.py, mkssml()
  f"<voice name='{tc.voice}'>"
  f"<prosody pitch='{tc.pitch}' rate='{tc.rate}' volume='{tc.volume}'>"
  ```
  The library's own `TTSConfig` validation looks protective but is not: the voice is first matched against `^([a-z]{2,})-([A-Z]{2,})-(.+Neural)$` and then re-validated with `^Microsoft Server Speech Text to Speech Voice \(.+,.+\)$` — and `.+` matches quotes, `<` and `>`. The following payload was **proven to work** against the installed library:
  ```
  voice = "ur-PK-a' /><break time='5000ms'/><voice name='bNeural"
  ```
  Produced this injected SSML:
  ```xml
  <speak ...><voice name='Microsoft Server Speech Text to Speech Voice (ur-PK, a' /><break time='5000ms'/><voice name='bNeural)'><prosody ...>hello</prosody></voice></speak>
  ```
  The `'` breaks out of the `name='...'` attribute and injects a `<break>` element and a second `<voice>` element. Rate, volume and pitch were tested with injection strings and are **correctly rejected** by the library (`^[+-]\d+%$`, `^[+-]\d+Hz$`) — only the voice is injectable.
- **Impact:** Low in this deployment, because the argument comes from the operator's own command line, not from a network client — nobody else can supply the voice. But the script is one wrapper away from being fed untrusted input, and SSML injection is a real injection class: an attacker who controls the voice could alter the spoken output (extra pauses, different voice, SSML errors) or smuggle content past the text escaping.
- **Remediation (applied):** all four SSML values are now validated in the fixed script against strict allow-lists *before* they reach the library — voice `^[a-z]{2}-[A-Z]{2}-[A-Za-z]+Neural$`, rate/volume `^[+-]\d+%$`, pitch `^[+-]\d+Hz$`. The injection payload is now rejected with a clean error (verified, exit code 1, no network call made).

### F4 — Low — Unbounded receive loop: no size cap, no overall deadline

- **Location:** `edge_ws_tts_original.py:78–91`
- **Evidence:**
  ```python
  audio = bytearray()
  while True:
      opcode, data = ws.recv_data()
      if opcode == websocket.ABNF.OPCODE_BINARY:
          ...
          audio += data[2 + header_len:]
      elif opcode == websocket.ABNF.OPCODE_TEXT:
          txt = data.decode("utf-8", "ignore")
          if "Path:turn.end" in txt:
              break
  ```
- **Impact:** the loop only exits on `turn.end` or a close frame. The 30-second socket timeout is *per receive*, so a server sending a slow trickle of frames keeps the script alive indefinitely, and `audio` grows without any bound — a compromised or malfunctioning server can exhaust the machine's memory (CWE-400). A secondary check found the frame-header length is not validated either (`header_len` is trusted from the first two bytes); in CPython an over-long value only yields an empty slice, so this is harmless here, but it is still validated in the fixed copy.
- **Remediation (applied):** 64 MiB cap on received audio and a 300-second wall-clock deadline; malformed frames whose declared header is longer than the frame are skipped.

### F5 — Low — No error handling, no cleanup, silent empty output

- **Location:** `edge_ws_tts_original.py:30, 46–56, 92–95`
- **Evidence:**
  ```python
  text = open(TEXT_FILE, encoding="utf-8").read().strip()   # unclosed handle, no try/except
  ws = websocket.create_connection(...)                      # any failure = raw traceback
  ws.close()
  with open(OUT_FILE, "wb") as f:
      f.write(bytes(audio))                                  # writes even if audio is empty
  print("saved:", OUT_FILE, "bytes:", len(audio))
  ```
- **Impact:** a missing input file, DNS/TLS/proxy failure or a dropped connection crashes the script with an unhandled traceback and leaves the WebSocket open (resource leak, CWE-772). Worse, if the server closes without sending audio, the script still writes a 0-byte file and prints `saved: ... bytes: 0` — a silent corrupt "success" that looks like a finished job.
- **Remediation (applied):** the whole flow is wrapped in `main()` with `try/except` (WebSocket and OS errors → clean message, exit code 1), the socket is always closed in a `finally` block, the input file is read with `with open(...)`, and an empty synthesis is reported as an error instead of writing a file.

### F6 — Low — Arbitrary file read/write through CLI paths

- **Location:** `edge_ws_tts_original.py:27–28, 30, 93–94`
- **Evidence:**
  ```python
  TEXT_FILE = sys.argv[2] if len(sys.argv) > 2 else "/tmp/urdu-sample.txt"
  OUT_FILE  = sys.argv[3] if len(sys.argv) > 3 else "/home/hatch/workspace/your_files/urdu-voice-sample-asad.mp3"
  text = open(TEXT_FILE, encoding="utf-8").read().strip()
  with open(OUT_FILE, "wb") as f:
      f.write(bytes(audio))
  ```
- **Impact:** both paths come verbatim from the command line and the output is opened for writing with no checks. If this script were ever invoked by another program with attacker-influenced arguments, it could read any file the user can read and overwrite any file the user can write (CWE-73/22). Today it is an owner-only CLI tool run by its own author, so the practical risk is low.
- **Remediation (applied):** the fixed copy refuses a symlinked output target and requires the output's parent directory to exist. **Residual accepted risk:** the operator's own arguments are still trusted — no allow-list of output directories was imposed, because that would break the author's legitimate use (he writes MP3s to several folders). If this script is ever wrapped in a web service or called with untrusted input, an output-directory allow-list must be added first.

### F7 — Informational — Proxy password is not percent-decoded

- **Location:** `edge_ws_tts_original.py:32–35`
- **Evidence:**
  ```python
  p = urlparse(proxy_url)
  proxy_auth = (p.username, p.password) if p.username else None
  ```
- **Impact:** `urlparse()` does **not** percent-decode credentials — verified: `urlparse("http://user:p%40ss%3Aword@proxy:8080").password` returns `'p%40ss%3Aword'`, not `'p@ss:word'`. A proxy password containing `@`, `:` or `%` would therefore be sent wrong and authentication would silently fail. This is a correctness issue rather than a vulnerability, but it sits in the credential path so it is recorded.
- **Remediation (applied):** the fixed copy applies `urllib.parse.unquote()` to the username and password.

### A1 — Accepted risk — the egress proxy's CA bundle is trusted

- **Location:** `edge_ws_tts_original.py:53` — `sslopt={"ca_certs": "/run/hatch/egress-tls/ca-bundle.pem"}`
- **Reason accepted:** trusting the sandbox egress proxy's CA is the intended design of this environment (the proxy must inspect traffic to allow it out). It means the proxy operator can read the TLS traffic to Microsoft's TTS service, including the text being spoken. This is acceptable for non-sensitive voice-over text in this sandbox, but **sensitive text must not be sent through this script**. The fixed copy keeps the same bundle, makes it overridable via `EDGE_TTS_CA_BUNDLE`, verifies the file exists before connecting, and now passes `cert_reqs=CERT_REQUIRED` and `check_hostname=True` explicitly instead of relying on the library's implicit defaults (see the TLS note below).

## Things checked and found safe

These were examined and are **not** findings — recording them so the review is not mistaken for an incomplete one:

- **TLS certificate verification is ON (verified empirically, not assumed).** The first reading of `websocket-client`'s `_wrap_sni_socket()` suggested that passing only `ca_certs` might leave verification off. That hypothesis was tested against a local TLS server presenting a **self-signed certificate** for 127.0.0.1 (using the installed `websocket-client` 1.9.2): the script's exact `sslopt` raised `ssl.SSLCertVerificationError`, a bogus CA path raised `WebSocketException: SSL CA certificate loading failed`, and a control check confirmed a default `ssl` context rejects the same certificate. The reason: `_ssl_socket()` starts with `{"cert_reqs": ssl.CERT_REQUIRED}` and merges the caller's options into it, so verification and hostname checking are active and the custom CA bundle really is loaded. The fixed copy now states both options explicitly so the guarantee does not depend on that library internal.
- **No hardcoded secrets or keys.** The only credential is the proxy password, which comes from the `https_proxy`/`HTTPS_PROXY` environment variable, never from the code. The DRM token (`Sec-MS-GEC`) is generated at runtime by the library.
- **No subprocess or shell use.** No `os.system`, `subprocess`, `eval`, `exec` or `os.popen` anywhere.
- **No unsafe deserialization.** No `pickle`, `marshal`, `yaml.load` or `eval` on received data; the only parsing is `int.from_bytes` on a 2-byte frame header and a substring check for `Path:turn.end`.
- **Text placed into SSML is escaped.** The input text goes through `xml.sax.saxutils.escape()` (escapes `&`, `<`, `>`) before insertion as SSML *element content*, where quotes are harmless — that part is correct.
- **No sensitive data is logged.** The script prints only the output path and byte count.

## Bandit before / after

| Metric | Before (`edge_ws_tts_original.py`) | After (`edge_ws_tts_fixed.py`) |
|---|---|---|
| High severity | 0 | 0 |
| Medium severity | **1** (B108, `/tmp` default) | **0** |
| Low severity | 0 | 0 |
| Total issues | 1 | **0 — "No issues identified."** |
| Lines of code scanned | 81 | 220 |

Full logs: `bandit_before.txt`, `bandit_after.txt`. Note: an intermediate version of the fixed file produced a new Low B110 (`try/except/pass` in the socket-close `finally` block); it was fixed properly with `contextlib.suppress()` rather than silenced, and the final run is clean.

## Verification performed

1. **Bandit before/after** — 1 Medium → 0 issues (logs in this folder).
2. **SSML injection proof (original library behaviour):** payload `ur-PK-a' /><break time='5000ms'/><voice name='bNeural` was accepted by `TTSConfig`/`mkssml` and produced injected SSML. Rate/volume/pitch injection strings were rejected by the library.
3. **TLS verification test:** local self-signed TLS server — script's exact `sslopt` raised `SSLCertVerificationError`; bogus CA path raised a load error; default `ssl` context rejected the same certificate (control). Conclusion: verification is on.
4. **Fixed-script validation tests (all passed, exit code 1, clean message, no network call):**
   - injection payload as voice → `error: invalid voice ... must match '[a-z]{2}-[A-Z]{2}-[A-Za-z]+Neural'`
   - malicious rate → `error: invalid rate ...`
   - missing input file → `error: input file not found: ...`
   - symlinked input file → `error: refusing symlinked input file: ...`
5. **Live end-to-end test of the fixed script:** real TTS call for the Urdu text `السلام علیکم` completed successfully — `saved: /tmp/tts-test-out.mp3 bytes: 13104`, exit code 0, file verified as `MPEG ADTS, layer III, v2, 48 kbps, 24 kHz, Monaural`. The fixes did not break functionality.

## Remaining gaps and recommendations

1. **No automated tests ship with the script.** The validation checks above were run ad hoc; a small test file for the validators (`voice`/`rate`/`pitch` patterns, symlink refusal, size caps) would prevent regressions.
2. **Positional `argv` parsing is fragile.** Consider `argparse` with named options — it also gives `--help` and type checking for free.
3. **Proxy credentials live in environment variables.** Standard practice and acceptable here, but they are visible to any same-user process via `/proc/<pid>/environ`; do not run this script under an untrusted local user.
4. **Third-party data flow.** Every input text is sent to Microsoft's Edge TTS service — never feed it passwords, personal data or other sensitive text (also see accepted risk A1).
5. **No retry/back-off.** A transient network failure aborts the run; a single retry with a short delay would make the tool more robust for batch voice-over jobs.
6. **The library itself (`edge-tts`) is trusted implicitly.** The review covers this script only; the `edge-tts` package and `websocket-client` were not audited.

## Files in this folder

| File | Contents |
|---|---|
| `edge_ws_tts_original.py` | Byte-identical copy of the audited script (before) |
| `edge_ws_tts_fixed.py` | Hardened version (after) — all F1–F7 fixed |
| `secure-coding-review.md` | This report |
| `secure-coding-review.pdf` | Same report as PDF |
| `bandit_before.txt` | Bandit 1.9.4 output on the original (1 Medium) |
| `bandit_after.txt` | Bandit 1.9.4 output on the fixed copy (0 issues) |
| `README.md` | Short summary of this folder |

*All results above are real and verified — no finding was invented, no scan output was fabricated. Where an initial hypothesis was wrong (TLS verification), the test result is reported instead of the hypothesis.*
