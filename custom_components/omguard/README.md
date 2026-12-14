# OMGuard OS — Home Assistant Integration

Custom integration for **OMGuard HD / JSW cameras** (ABUS, Silvercrest and other JSW-SDK
white labels). Runs entirely on the LAN — no cloud and no vendor app.

## Installation

1. Copy the folder `custom_components/omguard` completely into the HA config directory:
   ```
   <ha-config>/custom_components/omguard/
   ```
2. Restart Home Assistant
3. **Settings → Devices & Services → Add Integration → "OMGuard OS"**
4. Enter the camera's IP address + security code (device code / view password)

## Entities

| Entity | Type | Meaning |
|---|---|---|
| `camera.omguard_live_view` | Camera | Live stream (H264, VGA-high) via the embedded loopback H264 source |
| `binary_sensor.omguard_motion` | Binary sensor | "on" for 2 minutes after every new PIR/recording event |
| `switch.omguard_pir_detection` | Switch | camera PIR detection on/off (read live from the camera) |
| `sensor.omguard_sd_free_space` | Sensor | free SD space (MiB, diagnostic) |
| `sensor.omguard_sd_total_space` | Sensor | total SD size (MiB, diagnostic) |

Additionally, a `omguard_event` event is fired on the HA event bus for every new event
(data: `time`, `record_type`, `epoch`) — ideal for automations:

```yaml
automation:
  - trigger:
      platform: event
      event_type: omguard_event
    action:
      - service: notify.mobile_app
        data:
          title: "Camera: motion"
          message: "Event at {{ trigger.event.data.time }}"
```

## Stability design (camera offline / unreachable)

This integration is deliberately built so that an **unreachable camera never causes
problems**:

- **A single PPPP session** for everything (live view + queries). The camera accepts only
  one client at a time — the integration shares that session internally instead of
  blocking itself. The **embedded H264-over-HTTP source fans the received stream out to
  up to 6 simultaneous viewers** (per-viewer queue + writer thread; slow readers never
  block the others) — dashboard, iOS app and Frigate can watch in parallel while the
  camera still sees only one session.
- **Minimal internal source instead of an RTSP server** (`vendor/omguard/h264_http_server.py`,
  ~150 lines): HA's camera stack is URL-based (`stream_source()` must return a URL libav can
  open) and has multiple internal consumers (stream worker for HLS/stills, go2rtc producer
  for WebRTC) while the camera allows exactly ONE PPPP session — so an internal fan-out
  point is unavoidable. The smallest such point is raw H264 (Annex-B) over HTTP bound to
  **127.0.0.1** (`http://127.0.0.1:8554/live.h264`): no RTSP state machine, no RTP/SDP, one
  `write()` per frame — and on the reader side the RTP reassembly disappears completely.
  **Bound to 127.0.0.1 only — never reachable from outside**; viewers connect exclusively
  through Home Assistant's authenticated HLS/WebRTC endpoints.
- **NAL normalization (H264)**: the camera's frames contain serial start codes around
  SPS/PPS/IDR; every access unit is rebuilt in canonical form before serving
  (`vendor/omguard/annexb.py`). Without this, MP4/fMP4 outputs (HA HLS segments, MP4
  muxing) are corrupt — Annex-B players tolerate it, MP4 muxers do not.
- **Connection handling is fully encapsulated**: bounded timeouts, retries with pauses,
  no exceptions escaping. If the camera is off/asleep the entities simply show
  "unavailable" — without log spam.
- **Video only runs while someone watches**: with no viewer the video feed stops after
  30 s (battery friendly) and starts instantly when a viewer connects. Note: HA's HLS
  worker and go2rtc producer stay connected briefly after watching (HA idle ~5 min) —
  during that window the video feed keeps running.
- **HLS compatibility (Apple/WebKit)**: the integration forces classic HLS for its own
  stream automatically — `Camera.async_create_stream` flips `ll_hls` off on the
  per-stream settings copy (`Stream._stream_settings` in HA 2026.12), so **no
  `configuration.yaml` change is needed** and other cameras keep LL-HLS. Background:
  LL-HLS only serves the master playlist once part data exists (~10–20 s on this
  camera) → iOS/WebKit gives up and shows stills, while classic HLS serves instantly
  (keyframe-aligned ~2 s fMP4 segments). If a future HA version renames the stream
  internals, the override no-ops safely — then set `stream: ll_hls: false` in
  `configuration.yaml` as fallback. Additionally the entity prepares the HA stream at
  startup
  (stream object + HLS provider, **without** starting the worker — battery), so the first
  viewer never hits a stream-object race.
- **Polling always answers immediately** with `available=False` when no session exists;
  the coordinator never raises.
- **Events are captured via polling** (diffing the event list), not only via push —
  lost pushes don't fall through the cracks.
- Removing/reloading the integration **stops all threads cleanly**.

## Known limitations

- The camera allows **one session at a time**. Running `omguard_watch.py` or the CLI in
  parallel competes with the integration (both sides have retry loops — it works, but it
  flaps). Recommendation: **either** the watcher **or** the HA integration with event
  archiving — not both at the same time.
- After a cold boot the camera needed ~1 minute in tests before accepting sessions again
  (SD indexing). The integration survives this automatically.
- Live stream start: ~1–2 s delay because video only starts when someone watches.
