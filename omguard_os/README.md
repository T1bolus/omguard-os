# OMGuard OS — standalone library & tools

Open re-implementation of the proprietary **OMGuard HD camera protocol** (JSW SDK;
sold as ABUS OMGuard HD, Silvercrest and other white labels). Rebuilt purely from the
vendor app's decompiled Java + native libraries — no proprietary code, no external
Python dependencies.

Wire-protocol documentation: [`../docs/`](../docs/) — Home Assistant
integration: [`../custom_components/omguard/`](../custom_components/omguard/).

## Status (live-verified against a GMAPP4-class camera, FW 1.0.8.12)

| Feature | Status |
|---|---|
| LAN discovery (WAI UDP 7200 + PPPP `F1 30` UDP 32108) | ✅ |
| PPPP session (PunchPkt → P2PRdy ×4, DRW channels, keepalives) | ✅ |
| AES challenge/response auth (security code, ECB) | ✅ |
| Device info (IOCTRL 5/6) | ✅ |
| Live video H264 720p ~25 fps (IOCTRL 1, ffmpeg-verified) | ✅ |
| Device audio PCM 8 kHz (IOCTRL 3) | ✅ |
| ADPCM decoder (ffmpeg byte-exact) | ✅ |
| PTZ commands (IOCTRL 9) | ✅ |
| Request/response IOCTRL (settings) | ✅ (write path verified: quality, detect mode) |
| Event push (IOCTRL 12, PIR) | ✅ (PIR mode write: byte[4] LE32) |
| SD event list (IOCTRL 10/11) | ✅ (records listed, newest first) |
| SD recording — PIR auto-record + MANU_REC (41/42) | ✅ (4/4 PIR events recorded) |
| SD playback (IOCTRL 7, ch3) → interleaved H264 + PCM | ✅ event → MP4 with audio |
| Permanent event watcher (`omguard_watch.py`) | ✅ PIR event → auto-archived MP4 |
| RTSP bridge (`rtsp://localhost:8554/omguard`) | ✅ (ffmpeg/VLC-verified) |
| P2P/relay handshake (Hello/P2PReq/relay FSM) | ✅ implemented — device never cloud-registered |
| Cloud API + wakeup (web.omguard.com / apigw.omguard.com) | ✅ (gateway alive; unregistered device → error 5) |
| OTA firmware URL structure + vendor firmware backup | ✅ (see [`../docs/OTA_FIRMWARE.md`](../docs/OTA_FIRMWARE.md)) |

## Usage

```bash
# discover + connect + device info
python omguard_cli.py info

# record 10 s of live video -> H264 file
python omguard_cli.py record 10 out.h264
ffmpeg -i out.h264 -c copy out.mp4

# record 10 s of device audio -> WAV
python omguard_cli.py record-audio 10

# list SD events from the last 7 days
python omguard_cli.py events

# play back event 0 (newest) -> split A/V -> muxed MP4 with sound
python omguard_cli.py playback 0

# wait for a PIR event, then record & auto-playback it -> pir_event.mp4
python omguard_cli.py listen 120

# show / change settings
python omguard_cli.py settings
python omguard_cli.py set-pir 1      # PIR detect on/off

# live view via RTSP (VLC / ffmpeg / any RTSP player)
python omguard_rtsp.py --ip <camera ip> --password <security code> --port 8554
# or set the OMGUARD_PASSWORD / OMGUARD_HOST environment variables once

# move the camera (if it has PTZ)
python omguard_cli.py ptz left 5
```

Credentials are never hardcoded: pass `--password`/`--ip` or set `OMGUARD_PASSWORD` /
`OMGUARD_HOST`. An empty `--ip` autodiscovers the camera on the LAN.

## Library API

```python
from omguard import OMGuardCamera

cam = OMGuardCamera("<security code>")              # PPPP view/security code
cam.connect_lan(target_ip="192.168.1.123", timeout=4)   # or autodiscover
print(cam.device_info)                             # model, fw, sd stats
cam.start_video(0, 4)                              # 0=ch, quality=VGA_HIGH
def on_video(fh, payload): ...                     # H264 Annex-B frames
cam.stop()
```

## Protocol documentation

- [`docs/PROTOCOL_JSW_IOCTRL.md`](../docs/PROTOCOL_JSW_IOCTRL.md) — JSW framing,
  encryption, auth, all IOCTRL codes (incl. the admin-unlock backdoor)
- [`docs/PROTOCOL_PPP.md`](../docs/PROTOCOL_PPP.md) — PPPP/PPCS P2P transport wire spec
- [`docs/CLOUD_API.md`](../docs/CLOUD_API.md) — web.omguard.com XML API, MagicCrypt, wakeup
- [`docs/OTA_FIRMWARE.md`](../docs/OTA_FIRMWARE.md) — OTA URL structure, CDN tree, firmware backup

## Package layout

```
omguard/
  framing.py    JSW stream/AV frame heads
  crypto.py     AES-128/192/256 ECB + CBC (pure Python, FIPS-verified)
  ioctrl.py     IOCTRL command codes (incl. verified settings setters)
  session.py    packet codec (AES-ECB head + XOR payload key chain)
  pppp.py       UDP transport: discovery, punch, DRW seq/ack/keepalive,
                P2P-server handshake (Hello/P2PReq) + relay FSM
  camera.py     high-level client: auth, video, audio, PTZ, events, playback,
                settings (detect mode / quality / sensitivity / format SD)
  events.py     Ex_DayTime_t, LISTEVENT, RECORD_PLAYCONTROL, EVENT_NOTIFY parse
  adpcm.py      IMA-ADPCM decoder + WAV writer
  cloud.py      portal API client (MagicCrypt, OTP, DID list, wakeup)
bridge/
  rtsp_bridge.py  RTSP/RTP pull server (RFC 2326/6184, pure stdlib) + camera
                  supervisor; serves rtsp://localhost:8554/omguard
tools (top level):
  omguard_cli.py    CLI: info, record, record-audio, events, playback, listen,
                    settings, set-pir, ptz, watch
  omguard_rtsp.py   RTSP bridge starter
  omguard_watch.py  permanent watcher: PIR event -> auto-archived MP4
```

All long-running tools connect with retry loops (the camera rejects sessions
for ~1 min after a reboot and allows one session at a time — cooldowns are
handled automatically).

The Home Assistant integration under [`../custom_components/omguard/`](../custom_components/omguard/)
embeds this library (see its `vendor/` copy) plus a minimal H264-over-HTTP loopback
source in a single-session runtime.
