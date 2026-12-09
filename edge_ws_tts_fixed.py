"""Edge TTS via websocket-client (aiohttp is blocked by the egress proxy).

Reuses edge-tts's own helpers (DRM token, SSML builder, headers) and only
replaces the transport with websocket-client, which uses stdlib ssl and
honors the proxy CA bundle.

Hardened version (CodeAlpha Task 3 - Secure Coding Review, 7 Dec 2026).
Fixes applied over edge_ws_tts_original.py - see secure-coding-review.md
for the full finding list (F1-F6 fixed, F7/A1 accepted risks documented):

  F1  Default input file moved out of world-writable /tmp; symlinked input
      and output paths are refused.
  F2  The edge-tts site-packages path is configurable via EDGE_TTS_SITE_PACKAGES
      and is validated (must exist, must be a directory) before use.
  F3  Voice / rate / volume / pitch are strictly validated before they reach
      the SSML builder, closing the SSML attribute-injection hole.
  F4  The receive loop has a hard audio-size cap and an overall deadline,
      so a misbehaving server cannot grow memory without bound or hang the
      script forever.
  F5  All fallible work is wrapped in error handling with clean exit codes;
      the websocket is always closed; an empty/failed synthesis never writes
      a bogus "saved" file.
  F6  Output path is validated (parent dir must exist, target must not be a
      symlink); arbitrary-path CLI arguments remain the operator's
      responsibility (documented accepted risk - this is an owner-run CLI).
  F7  Proxy credentials are percent-decoded (urlparse does not do this),
      so passwords containing @ : % etc. authenticate correctly.
  TLS Explicit cert_reqs=CERT_REQUIRED + check_hostname=True are now passed
      instead of relying on websocket-client's implicit defaults.
"""

from __future__ import annotations

import contextlib
import os
import re
import ssl
import sys
import time
from urllib.parse import unquote, urlparse

# --- configuration (env-overridable; no secret is ever hard-coded) --------
DEFAULT_SITE_PACKAGES = os.environ.get(
    "EDGE_TTS_SITE_PACKAGES",
    "/home/hatch/workspace/venvs/edge-tts/lib/python3.12/site-packages",
)
DEFAULT_CA_BUNDLE = os.environ.get(
    "EDGE_TTS_CA_BUNDLE", "/run/hatch/egress-tls/ca-bundle.pem"
)
# Input default lives in the user's own workspace, NOT world-writable /tmp.
DEFAULT_TEXT_FILE = os.path.join(
    os.path.expanduser("~"), "workspace", "your_files", "urdu-sample.txt"
)
DEFAULT_OUT_FILE = os.path.join(
    os.path.expanduser("~"), "workspace", "your_files",
    "urdu-voice-sample-asad.mp3",
)

# Safety limits.
MAX_TEXT_BYTES = 1 * 1024 * 1024        # 1 MiB of input text is plenty
MAX_AUDIO_BYTES = 64 * 1024 * 1024      # 64 MiB of received audio
OVERALL_TIMEOUT_SECONDS = 300           # 5-minute wall-clock deadline
CONNECT_TIMEOUT_SECONDS = 30

# Strict allow-lists for the values interpolated into SSML attributes
# (mkssml() does NOT escape them - see finding F3).
VOICE_RE = re.compile(r"[a-z]{2}-[A-Z]{2}-[A-Za-z]+Neural")
RATE_RE = re.compile(r"[+-]\d+%")
VOLUME_RE = re.compile(r"[+-]\d+%")
PITCH_RE = re.compile(r"[+-]\d+Hz")


def _add_site_packages() -> None:
    """Trust the edge-tts install dir only after basic validation (F2)."""
    path = DEFAULT_SITE_PACKAGES
    if not os.path.isdir(path):
        raise SystemExit(
            f"error: edge-tts site-packages not found: {path} "
            "(set EDGE_TTS_SITE_PACKAGES)"
        )
    if path not in sys.path:
        sys.path.insert(0, path)


def _validate_ssml_param(name: str, value: str, pattern: re.Pattern) -> str:
    """Reject anything that could break out of an SSML attribute (F3)."""
    if pattern.fullmatch(value) is None:
        raise SystemExit(
            f"error: invalid {name} {value!r} - must match {pattern.pattern!r}"
        )
    return value


def _read_text_file(path: str) -> str:
    """Read the input text, refusing symlinks and oversized files (F1/F5)."""
    if os.path.islink(path):
        raise SystemExit(f"error: refusing symlinked input file: {path}")
    if not os.path.isfile(path):
        raise SystemExit(f"error: input file not found: {path}")
    if os.path.getsize(path) > MAX_TEXT_BYTES:
        raise SystemExit(
            f"error: input file larger than {MAX_TEXT_BYTES} bytes: {path}"
        )
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def _check_output_path(path: str) -> None:
    """Refuse symlinked targets and missing parent dirs (F6)."""
    if os.path.islink(path):
        raise SystemExit(f"error: refusing symlinked output file: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        raise SystemExit(f"error: output directory does not exist: {parent}")


def _proxy_settings() -> tuple:
    """Parse proxy env vars; percent-decode credentials (F7)."""
    proxy_url = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
    p = urlparse(proxy_url)
    proxy_auth = None
    if p.username:
        # urlparse() does NOT percent-decode - unquote() so passwords with
        # '@', ':' or '%' authenticate instead of silently failing.
        proxy_auth = (unquote(p.username), unquote(p.password or ""))
    return p.hostname, p.port, proxy_auth


def main(argv: list) -> int:
    _add_site_packages()

    # Imports stay after the path fix so a bad path fails before any import.
    import websocket  # noqa: E402
    from edge_tts import drm  # noqa: E402
    from edge_tts.communicate import (  # noqa: E402
        TTSConfig,
        mkssml,
        date_to_string,
        connect_id,
        ssml_headers_plus_data,
        escape,
        remove_incompatible_characters,
    )
    from edge_tts.constants import (  # noqa: E402
        WSS_URL, WSS_HEADERS, SEC_MS_GEC_VERSION,
    )

    voice = _validate_ssml_param(
        "voice", argv[0] if len(argv) > 0 else "ur-PK-AsadNeural", VOICE_RE
    )
    text_file = argv[1] if len(argv) > 1 else DEFAULT_TEXT_FILE
    out_file = argv[2] if len(argv) > 2 else DEFAULT_OUT_FILE
    rate = _validate_ssml_param("rate", argv[3] if len(argv) > 3 else "+0%", RATE_RE)
    volume = _validate_ssml_param(
        "volume", argv[4] if len(argv) > 4 else "+0%", VOLUME_RE
    )
    pitch = _validate_ssml_param(
        "pitch", argv[5] if len(argv) > 5 else "+0Hz", PITCH_RE
    )

    text = _read_text_file(text_file)
    if not text:
        print("error: input file is empty", file=sys.stderr)
        return 1
    _check_output_path(out_file)

    if not os.path.isfile(DEFAULT_CA_BUNDLE):
        print(f"error: CA bundle not found: {DEFAULT_CA_BUNDLE}", file=sys.stderr)
        return 1

    proxy_host, proxy_port, proxy_auth = _proxy_settings()

    url = (
        f"{WSS_URL}&ConnectionId={connect_id()}"
        f"&Sec-MS-GEC={drm.DRM.generate_sec_ms_gec()}"
        f"&Sec-MS-GEC-Version={SEC_MS_GEC_VERSION}"
    )
    headers = drm.DRM.headers_with_muid(WSS_HEADERS)
    headers.pop("Sec-WebSocket-Version", None)
    header_list = [f"{k}: {v}" for k, v in headers.items()]

    ws = None
    try:
        ws = websocket.create_connection(
            url,
            header=header_list,
            http_proxy_host=proxy_host,
            http_proxy_port=proxy_port,
            http_proxy_auth=proxy_auth,
            proxy_type="http",
            # Explicit verification: do NOT rely on the library's implicit
            # defaults (see finding TLS-NOTE in the review report).
            sslopt={
                "ca_certs": DEFAULT_CA_BUNDLE,
                "cert_reqs": ssl.CERT_REQUIRED,
                "check_hostname": True,
            },
            timeout=CONNECT_TIMEOUT_SECONDS,
        )

        # speech.config
        ws.send(
            f"X-Timestamp:{date_to_string()}\r\n"
            "Content-Type:application/json; charset=utf-8\r\n"
            "Path:speech.config\r\n\r\n"
            '{"context":{"synthesis":{"audio":{"metadataoptions":{'
            '"sentenceBoundaryEnabled":"false","wordBoundaryEnabled":"true"'
            "},"
            '"outputFormat":"audio-24khz-48kbitrate-mono-mp3"'
            "}}}}\r\n"
        )

        # ssml (values already allow-list validated above)
        tc = TTSConfig(voice, rate, volume, pitch, "SentenceBoundary")
        clean = escape(remove_incompatible_characters(text))
        ws.send(ssml_headers_plus_data(connect_id(), date_to_string(),
                                        mkssml(tc, clean)))

        audio = bytearray()
        deadline = time.monotonic() + OVERALL_TIMEOUT_SECONDS
        while True:
            if time.monotonic() > deadline:
                print("error: synthesis timed out after "
                      f"{OVERALL_TIMEOUT_SECONDS}s", file=sys.stderr)
                return 1
            if len(audio) > MAX_AUDIO_BYTES:
                print("error: audio exceeded "
                      f"{MAX_AUDIO_BYTES} bytes - aborting", file=sys.stderr)
                return 1
            opcode, data = ws.recv_data()
            if opcode == websocket.ABNF.OPCODE_BINARY:
                if len(data) < 2:
                    continue
                header_len = int.from_bytes(data[:2], "big")
                if header_len > len(data) - 2:
                    # Malformed frame - skip it instead of trusting it.
                    continue
                audio += data[2 + header_len:]
            elif opcode == websocket.ABNF.OPCODE_TEXT:
                txt = data.decode("utf-8", "ignore")
                if "Path:turn.end" in txt:
                    break
            elif opcode == websocket.ABNF.OPCODE_CLOSE:
                break
    except websocket.WebSocketException as exc:
        print(f"error: websocket failed: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: network/file failure: {exc}", file=sys.stderr)
        return 1
    finally:
        if ws is not None:
            # Closing must never mask the real error; suppress close errors.
            with contextlib.suppress(Exception):
                ws.close()

    if not audio:
        print("error: server closed without sending any audio", file=sys.stderr)
        return 1

    with open(out_file, "wb") as f:
        f.write(bytes(audio))
    print("saved:", out_file, "bytes:", len(audio))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
