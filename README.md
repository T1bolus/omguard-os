# OMGuard OS

**Open-source re-implementation of the OMGuard HD camera protocol** (JSW SDK — sold as
ABUS OMGuard HD, Silvercrest, Blaupunkt, Smartwares and other white labels).

Use the camera completely without the vendor app or cloud: live view, motion events,
SD recordings, settings — all in open Python code, with the full wire protocol
documented.

> The contribution of this project is the **reverse-engineered protocol implementation**:
> PPPP/P2P transport, JSW framing + AES authentication, the complete IOCTRL command set,
> cloud and OTA endpoints — rebuilt from the vendor app's decompiled code and documented
> in [`docs/`](docs/).

## Features

| Area | What works |
|---|---|
| Live video | H264 up to 720p @ 25 fps — as RTSP (VLC/ffmpeg) or Home Assistant live view (HLS/WebRTC) |
| Audio | device microphone (PCM 8 kHz), archived into event MP4s |
| Events | PIR/motion push notifications, SD recording list, PIR auto-record |
| Playback | SD-card event playback → MP4 with audio |
| Settings | PIR on/off, video quality, sensitivity, SD format |
| Firmware | OTA URL structure + vendor firmware backup (see [`docs/OTA_FIRMWARE.md`](docs/OTA_FIRMWARE.md)) |
| Home Assistant | camera entity, motion binary sensor, PIR switch, SD sensors, `omguard_event` bus event |

## Get the video stream running

### Option 1 — Home Assistant (recommended)

1. Copy `custom_components/omguard/` into your HA config folder:
   `<config>/custom_components/omguard/`
2. Restart Home Assistant.
3. **Settings → Devices & Services → Add Integration → OMGuard OS** — enter the camera's
   IP address and the security code (the *view password* from the vendor app).
4. Open the camera tile in a dashboard — the live view starts on demand.

No extra configuration is needed for iOS/Apple devices: the integration automatically
forces classic HLS for its own stream (LL-HLS breaks the instant start on WebKit; the
override is applied per camera, so other cameras keep LL-HLS). If a future Home
Assistant version changes stream internals, you can force it globally instead:

```yaml
stream:
  ll_hls: false
```

What the integration does under the hood: it keeps **one** camera session, serves all
viewers from it through an internal loopback source bound to 127.0.0.1 (never exposed),
normalizes the camera's non-standard H264 framing (required for iOS/HLS), and stops the
video feed when nobody is watching (battery camera).

### Option 2 — Standalone RTSP (VLC / ffmpeg / any player)

```bash
cd omguard_os
python omguard_rtsp.py --ip <camera-ip> --password <security-code>
```

Then open `rtsp://localhost:8554/omguard` in VLC. Pass `--ffmpeg <path>` only if ffmpeg
is not on your PATH (needed for `--snapshot`).

Credentials are never hardcoded: pass `--password`/`--ip` or set the environment
variables `OMGUARD_PASSWORD` / `OMGUARD_HOST`. An empty `--ip` autodiscovers the camera.

### Option 3 — Archive motion events as MP4

```bash
cd omguard_os
python omguard_watch.py <output-folder>
```

Runs a daemon that waits for PIR events and saves each one as a playable MP4
(video + audio). One event = one file.

## Requirements

- Python 3.10+ — pure standard library, **no pip dependencies**
- Home Assistant 2025.12+ (for the integration only)

## Repository layout

```
docs/                        reverse-engineered wire-protocol documentation
omguard_os/                  standalone protocol library + CLI tools
  omguard/                   PPPP transport, JSW framing, crypto, IOCTRL, events, cloud
  bridge/rtsp_bridge.py      camera → RTSP bridge with reconnect + fan-out
custom_components/omguard/   Home Assistant custom integration (self-contained)
tests/                       local protocol/stream tests (no camera needed)
```

## Camera behaviour worth knowing

- **One session at a time** — the camera accepts a single client. All tools retry
  gracefully; after a cold boot it refuses sessions for ~1 minute.
- **Battery device** — the integration streams only while someone watches.
- The PPPP password is the **security code** (view password), not the admin/web-UI
  password.

## Tests

```bash
python tests/test_normalize.py          # H264 Annex-B fix (serial start codes)
python tests/test_rtsp_multiclient.py   # RTSP fan-out
python tests/test_h264_http.py          # loopback fan-out
python tests/test_h264_http_libav.py    # libav/ffmpeg consumes the loopback source
```

## Disclaimer

Independent clean-room implementation, reverse engineered from the vendor app's public
distribution. Not affiliated with OMGuard, JSW, ABUS, Lidl/Silvercrest or any reseller.
Use only with hardware you own. No proprietary source code was copied.

## License

[MIT](LICENSE)
