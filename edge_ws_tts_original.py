"""Edge TTS via websocket-client (aiohttp is blocked by the egress proxy).

Reuses edge-tts's own helpers (DRM token, SSML builder, headers) and only
replaces the transport with websocket-client, which uses stdlib ssl and
honors the proxy CA bundle.
"""
import os
import sys
from urllib.parse import urlparse

sys.path.insert(0, "/home/hatch/workspace/venvs/edge-tts/lib/python3.12/site-packages")

import websocket
from edge_tts import drm
from edge_tts.communicate import (
    TTSConfig,
    mkssml,
    date_to_string,
    connect_id,
    ssml_headers_plus_data,
    escape,
    remove_incompatible_characters,
)
from edge_tts.constants import WSS_URL, WSS_HEADERS, SEC_MS_GEC_VERSION

VOICE = sys.argv[1] if len(sys.argv) > 1 else "ur-PK-AsadNeural"
TEXT_FILE = sys.argv[2] if len(sys.argv) > 2 else "/tmp/urdu-sample.txt"
OUT_FILE = sys.argv[3] if len(sys.argv) > 3 else "/home/hatch/workspace/your_files/urdu-voice-sample-asad.mp3"

text = open(TEXT_FILE, encoding="utf-8").read().strip()

proxy_url = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
p = urlparse(proxy_url)
proxy_host, proxy_port = p.hostname, p.port
proxy_auth = (p.username, p.password) if p.username else None

url = (
    f"{WSS_URL}&ConnectionId={connect_id()}"
    f"&Sec-MS-GEC={drm.DRM.generate_sec_ms_gec()}"
    f"&Sec-MS-GEC-Version={SEC_MS_GEC_VERSION}"
)
headers = drm.DRM.headers_with_muid(WSS_HEADERS)
headers.pop("Sec-WebSocket-Version", None)
header_list = [f"{k}: {v}" for k, v in headers.items()]

ws = websocket.create_connection(
    url,
    header=header_list,
    http_proxy_host=proxy_host,
    http_proxy_port=proxy_port,
    http_proxy_auth=proxy_auth,
    proxy_type="http",
    sslopt={"ca_certs": "/run/hatch/egress-tls/ca-bundle.pem"},
    timeout=30,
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

# ssml
RATE = sys.argv[4] if len(sys.argv) > 4 else "+0%"
VOLUME = sys.argv[5] if len(sys.argv) > 5 else "+0%"
PITCH = sys.argv[6] if len(sys.argv) > 6 else "+0Hz"
tc = TTSConfig(VOICE, RATE, VOLUME, PITCH, "SentenceBoundary")
clean = escape(remove_incompatible_characters(text))
ws.send(ssml_headers_plus_data(connect_id(), date_to_string(), mkssml(tc, clean)))

audio = bytearray()
while True:
    opcode, data = ws.recv_data()
    if opcode == websocket.ABNF.OPCODE_BINARY:
        if len(data) < 2:
            continue
        header_len = int.from_bytes(data[:2], "big")
        audio += data[2 + header_len:]
    elif opcode == websocket.ABNF.OPCODE_TEXT:
        txt = data.decode("utf-8", "ignore")
        if "Path:turn.end" in txt:
            break
    elif opcode == websocket.ABNF.OPCODE_CLOSE:
        break

ws.close()
with open(OUT_FILE, "wb") as f:
    f.write(bytes(audio))
print("saved:", OUT_FILE, "bytes:", len(audio))
