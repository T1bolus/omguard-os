"""
OMGuard camera — full CLI demo / diagnostic tool.
Discovery, connect, auth, devinfo, video capture, audio capture, events,
playback -> mp4, settings, PTZ.

Usage:
  python omguard_cli.py info                 # connect + device info
  python omguard_cli.py record 10 out.h264   # record 10 s of live video
  python omguard_cli.py record-audio 10      # record 10 s of audio -> wav
  python omguard_cli.py events [days]        # list SD events (default 7 days)
  python omguard_cli.py playback [n]         # play event n (default: newest) -> mp4
  python omguard_cli.py listen [secs]        # wait for PIR push, then playback it
  python omguard_cli.py settings             # detect mode, quality, on/off flags
  python omguard_cli.py set-pir 1            # PIR detect on/off (1=on, 0=off)
  python omguard_cli.py ptz left 5           # move camera
  python omguard_cli.py watch                # live frame stats
"""
import os
import shutil
import subprocess
import sys
import time
import wave

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from omguard.camera import OMGuardCamera, PTZ_UP, PTZ_DOWN, PTZ_LEFT, PTZ_RIGHT
from omguard import events, ioctrl

VIEW_PASSWORD = os.environ.get("OMGUARD_PASSWORD", "")   # PPPP security code
CAMERA_IP = os.environ.get("OMGUARD_HOST", "")   # empty = autodiscover
FFMPEG = os.environ.get("OMGUARD_FFMPEG") or shutil.which("ffmpeg") or "ffmpeg"
FFPROBE = os.environ.get("OMGUARD_FFPROBE") or shutil.which("ffprobe") or "ffprobe"

CODEC_H264 = 3
CODEC_PCM = 1279


def connect(retries: int = 6):
    """Connect with retry — the camera needs a cooldown after a session closes."""
    for i in range(retries):
        cam = OMGuardCamera(VIEW_PASSWORD)
        cam.connect_lan(target_ip=CAMERA_IP, timeout=4.0, auth_timeout=8.0)
        if cam.authorized:
            print(f"connected: {cam.did} (attempt {i + 1})")
            info = cam.get_device_info(timeout=8.0)
            if info:
                print(f"  model={info.model} vendor={info.vendor} fw={info.fw_version / 1000:.3f} "
                      f"api={info.api_version} sd={info.sd_total}/{info.sd_free} "
                      f"sd_status={info.sd_status} upgrade={info.need_upgrade}")
            return cam
        cam.stop()
        print(f"  connect attempt {i + 1}: camera busy, cooling down ...")
        time.sleep(8)
    raise SystemExit("could not authorize (camera busy?)")


def list_events(cam, days: int = 7):
    now_ms = int(time.time() * 1000)
    return cam.list_events(now_ms - days * 24 * 3600 * 1000, now_ms,
                           event_type=events.EVENT_ALL, timeout=12.0)


def capture_playback(cam, rec: events.EventRecord, seconds: float, out_base: str):
    """Play back one record, split A/V, mux to mp4 (or save raw parts)."""
    vid, aud = bytearray(), bytearray()

    def on_playback(sio_type, fh, payload):
        if fh.codec_id == CODEC_H264:
            vid.extend(payload)
        elif fh.codec_id == CODEC_PCM:
            aud.extend(payload)

    cam.on_playback = on_playback
    dt = rec.time
    daytime = events.pack_daytime(dt["year"], dt["month"], dt["day"],
                                  dt["hour"], dt["minute"], max(dt["second"], 0))
    resp = cam.playback_start_raw(daytime, timeout=8.0)
    print(f"  playcontrol: {resp}")
    t0 = time.time()
    while time.time() - t0 < seconds:
        time.sleep(1)
        print(f"    ... video {len(vid) // 1024} KiB, audio {len(aud) // 1024} KiB")
        if not cam._playback_running:
            break
    cam.playback_stop()
    cam.on_playback = None
    h264, pcm = out_base + ".h264", out_base + ".pcm"
    with open(h264, "wb") as f:
        f.write(bytes(vid))
    with open(pcm, "wb") as f:
        f.write(bytes(aud))
    print(f"  video: {len(vid)} B  audio: {len(aud)} B")
    if os.path.exists(FFMPEG) and vid and aud:
        mp4 = out_base + ".mp4"
        r = subprocess.run([FFMPEG, "-y", "-v", "error", "-f", "h264", "-i", h264,
                            "-f", "s16le", "-ar", "8000", "-ac", "1", "-i", pcm,
                            "-c:v", "copy", "-c:a", "aac", "-shortest", mp4],
                           capture_output=True, text=True)
        if r.returncode == 0:
            print(f"  muxed -> {mp4}")
            return mp4
        print(f"  mux failed: {r.stderr[-300:]}")
    return None


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"

    if cmd == "info":
        cam = connect()
        cam.stop()

    elif cmd == "record":
        secs = float(sys.argv[2]) if len(sys.argv) > 2 else 10
        path = sys.argv[3] if len(sys.argv) > 3 else "capture.h264"
        n = [0]
        out = open(path, "wb")

        def on_video(fh, payload):
            out.write(payload)
            out.flush()
            n[0] += 1
        cam = OMGuardCamera(VIEW_PASSWORD, on_video=on_video)
        cam.connect_lan(target_ip=CAMERA_IP, timeout=4.0, auth_timeout=8.0)
        cam.start_video(0, 4, 0)
        t0 = time.time()
        while time.time() - t0 < secs:
            time.sleep(0.2)
        cam.stop_video()
        time.sleep(0.5)
        cam.stop()
        out.close()
        print(f"recorded {n[0]} frames -> {path}")

    elif cmd == "record-audio":
        secs = float(sys.argv[2]) if len(sys.argv) > 2 else 10
        path = sys.argv[3] if len(sys.argv) > 3 else "capture.wav"
        pcm = bytearray()

        def on_audio(fh, data):
            pcm.extend(data)
        cam = OMGuardCamera(VIEW_PASSWORD, on_audio=on_audio)
        cam.connect_lan(target_ip=CAMERA_IP, timeout=4.0, auth_timeout=8.0)
        cam.start_video(0, 4, 0)            # audio piggybacks on the AV stream
        time.sleep(0.05)
        cam.start_audio()
        t0 = time.time()
        while time.time() - t0 < secs:
            time.sleep(0.2)
        cam.stop_audio()
        cam.stop_video()
        time.sleep(0.3)
        cam.stop()
        with wave.open(path, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(bytes(pcm))
        print(f"recorded {len(pcm) // 2} samples -> {path}")

    elif cmd == "events":
        days = int(sys.argv[2]) if len(sys.argv) > 2 else 7
        cam = connect()
        recs = list_events(cam, days)
        print(f"{len(recs)} events in the last {days} days:")
        for i, r in enumerate(recs):
            print(f"  [{i}] ", events.daytime_str(r.time), f"type={r.event_type}")
        cam.stop()

    elif cmd == "playback":
        idx = int(sys.argv[2]) if len(sys.argv) > 2 else 0
        cam = connect()
        recs = list_events(cam, 7)
        if not recs:
            print("no events on the SD card")
            cam.stop()
            return
        if idx >= len(recs):
            print(f"index {idx} out of range ({len(recs)} events)")
            cam.stop()
            return
        rec = recs[idx]
        print(f"playing event [{idx}] {events.daytime_str(rec.time)} type={rec.event_type}")
        out_base = os.path.abspath(f"playback_{events.daytime_str(rec.time).replace(':', '').replace(' ', '_').replace('-', '')}")
        mp4 = capture_playback(cam, rec, 25.0, out_base)
        cam.stop()
        if mp4:
            print(f"done: {mp4}")

    elif cmd == "listen":
        secs = int(sys.argv[2]) if len(sys.argv) > 2 else 120
        cam = connect()
        mode = cam.get_detect_mode()
        if mode != 1:
            print(f"detect mode {mode} -> switching PIR on")
            cam.set_detect_mode(1)
        before = list_events(cam, 1)
        keys = {(r.time["year"], r.time["month"], r.time["day"], r.time["hour"],
                 r.time["minute"], r.time["second"]) for r in before}
        print(f"baseline: {len(before)} records (24h) — PIR armed for {secs} s")
        print("*** WALK PAST THE CAMERA ***")
        t0 = time.time()
        while time.time() - t0 < secs:
            time.sleep(2)
            now = list_events(cam, 1)
            fresh = [r for r in now if (r.time["year"], r.time["month"], r.time["day"],
                                        r.time["hour"], r.time["minute"],
                                        r.time["second"]) not in keys]
            if fresh:
                rec = fresh[0]
                print(f"NEW EVENT: {events.daytime_str(rec.time)} type={rec.event_type}")
                print("playing it back ...")
                out_base = os.path.abspath("pir_event")
                mp4 = capture_playback(cam, rec, 25.0, out_base)
                if mp4:
                    print(f"saved: {mp4}")
                break
        cam.stop()

    elif cmd == "settings":
        cam = connect()
        m = cam.get_detect_mode()
        q = cam.get_video_quality()
        sens = cam.get_motion_sensitivity()
        onoff = cam.request_ioctrl(ioctrl.GET_ON_OFF_VALUE_REQ, b"", timeout=4.0,
                                   resp_type=ioctrl.GET_ON_OFF_VALUE_RESP)
        ts = cam.request_ioctrl(114, b"\x00" * 8, timeout=4.0, resp_type=115)
        print(f"detect_mode      : {m} (0=off, 1=PIR, 3=software, 11=IPD)")
        print(f"video_quality    : {q} (2=vga-high, 5=hd-high)")
        print(f"sensitivity      : day={sens[0] if sens else '?'} night={sens[1] if sens else '?'} "
              f"(camera scale, UI = 100 - value)")
        print(f"on_off_value(18) : {onoff.hex() if onoff else 'NONE'}")
        print(f"timestamp_osd(115): {ts.hex() if ts else 'NONE'}")
        cam.stop()

    elif cmd == "set-pir":
        on = sys.argv[2] if len(sys.argv) > 2 else "1"
        value = 1 if on in ("1", "on", "true") else 0
        cam = connect()
        ok = cam.set_detect_mode(value)
        print(f"set_detect_mode({value}) -> {'OK' if ok else 'FAILED'}")
        print(f"verify: detect_mode = {cam.get_detect_mode()}")
        cam.stop()

    elif cmd == "ptz":
        direction = {"up": PTZ_UP, "down": PTZ_DOWN, "left": PTZ_LEFT, "right": PTZ_RIGHT}
        d = direction.get(sys.argv[2], PTZ_LEFT)
        steps = int(sys.argv[3]) if len(sys.argv) > 3 else 5
        cam = connect()
        cam.ptz(d, steps)
        time.sleep(1)
        cam.stop()
        print(f"ptz {sys.argv[2]} {steps} sent")

    elif cmd == "watch":
        stats = {"frames": 0, "bytes": 0}

        def on_video(fh, payload):
            stats["frames"] += 1
            stats["bytes"] += len(payload)
            if stats["frames"] % 25 == 0:
                print(f"{stats['frames']} frames, {stats['bytes'] / 1024:.0f} KiB, "
                      f"flag={fh.flag}, ts={fh.timestamp}")
        cam = OMGuardCamera(VIEW_PASSWORD, on_video=on_video)
        cam.connect_lan(target_ip=CAMERA_IP, timeout=4.0, auth_timeout=8.0)
        cam.start_video(0, 4, 0)
        print("streaming for 30 s ... (Ctrl+C to stop)")
        try:
            time.sleep(30)
        except KeyboardInterrupt:
            pass
        cam.stop_video()
        cam.stop()
        print(f"total: {stats['frames']} frames, {stats['bytes'] / 1024:.0f} KiB")

    else:
        print(__doc__)


if __name__ == "__main__":
    main()
