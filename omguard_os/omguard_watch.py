"""
OMGuard OS — permanent event watcher daemon.

Replaces the phone app's background job: keeps a session to the camera, waits
for PIR EVENT_NOTIFY pushes, and archives every event as a playable MP4
(video + audio) into an output folder. Auto-reconnects on any drop.

Usage:
  python omguard_watch.py [outdir] [--ip <camera ip>] [--password <security code>]
  (or set the OMGUARD_PASSWORD environment variable)

Stop with Ctrl+C. One event = one MP4 named YYYYmmdd_HHMMSS.mp4.
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from omguard.camera import OMGuardCamera
from omguard import events, ioctrl

FFMPEG = os.environ.get("OMGUARD_FFMPEG") or shutil.which("ffmpeg") or "ffmpeg"

# PIR clips are ~19.5 s (verified); rely on stall detection, keep a generous cap
CAPTURE_SECONDS = 45.0
STALL_SECONDS = 3.0          # no new frames for this long -> recording finished


def record_event(cam, rec: events.EventRecord, outdir: str) -> str | None:
    vid, aud = bytearray(), bytearray()
    last = {"t": time.time(), "n": 0}

    def on_playback(sio_type, fh, payload):
        if fh.codec_id == 3:
            vid.extend(payload)
        elif fh.codec_id == 1279:
            aud.extend(payload)
        last["t"] = time.time()
        last["n"] += 1

    cam.on_playback = on_playback
    dt = rec.time
    daytime = events.pack_daytime(dt["year"], dt["month"], dt["day"],
                                  dt["hour"], dt["minute"], max(dt["second"], 0))
    resp = cam.playback_start_raw(daytime, timeout=8.0)
    if not resp:
        cam.on_playback = None
        return None
    t0 = time.time()
    n_at_start = last["n"]
    while time.time() - t0 < CAPTURE_SECONDS:
        time.sleep(0.5)
        if last["n"] > n_at_start and time.time() - last["t"] > STALL_SECONDS:
            break                     # stream went quiet -> clip complete
    cam.playback_stop()
    cam.on_playback = None

    if not vid:
        return None
    h264 = os.path.join(outdir, ".tmp.h264")
    pcm = os.path.join(outdir, ".tmp.pcm")
    with open(h264, "wb") as f:
        f.write(bytes(vid))
    with open(pcm, "wb") as f:
        f.write(bytes(aud))
    name = (f"{dt['year']:04d}{dt['month']:02d}{dt['day']:02d}_"
            f"{dt['hour']:02d}{dt['minute']:02d}{dt['second']:02d}.mp4")
    out = os.path.join(outdir, name)
    args = [FFMPEG, "-y", "-v", "error", "-f", "h264", "-i", h264]
    if aud:
        args += ["-f", "s16le", "-ar", "8000", "-ac", "1", "-i", pcm,
                 "-c:v", "copy", "-c:a", "aac"]
    else:
        args += ["-c:v", "copy"]
    args += ["-shortest", out]
    r = subprocess.run(args, capture_output=True, text=True)
    try:
        os.remove(h264)
        os.remove(pcm)
    except OSError:
        pass
    if r.returncode == 0:
        return out
    print(f"  mux failed: {r.stderr[-300:]}", flush=True)
    return None


def connect(args):
    for attempt in range(1, 11):
        cam = OMGuardCamera(args.password)
        cam.connect_lan(target_ip=args.ip, timeout=4.0, auth_timeout=8.0)
        if cam.authorized:
            print(f"[watch] connected {cam.did} (attempt {attempt})", flush=True)
            return cam
        cam.stop()
        print(f"[watch] connect attempt {attempt} failed, retrying ...", flush=True)
        time.sleep(10)
    return None


def list_records(cam):
    now_ms = int(time.time() * 1000)
    return cam.list_events(now_ms - 24 * 3600 * 1000, now_ms,
                           event_type=events.EVENT_ALL, timeout=8.0)


def known_keys(records):
    return {(r.time["year"], r.time["month"], r.time["day"], r.time["hour"],
             r.time["minute"], r.time["second"]) for r in records}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir", nargs="?", default="events")
    ap.add_argument("--ip", default=os.environ.get("OMGUARD_HOST", ""),
                    help="camera IP (or set OMGUARD_HOST); empty = autodiscover")
    ap.add_argument("--password", default=os.environ.get("OMGUARD_PASSWORD", ""),
                    help="view password/security code (or set OMGUARD_PASSWORD)")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    while True:
        cam = connect(args)
        if cam is None:
            print("[watch] camera unreachable, retrying in 60 s", flush=True)
            time.sleep(60)
            continue

        if cam.get_detect_mode() != 1:
            print("[watch] PIR mode off -> switching on", flush=True)
            cam.set_detect_mode(1)

        seen = known_keys(list_records(cam))
        print(f"[watch] armed; {len(seen)} records known. Waiting for PIR events ...", flush=True)

        def on_event(t, payload):
            if t != ioctrl.EVENT_NOTIFY:
                return
            try:
                ev = events.parse_event_notify(payload)
            except Exception:
                return
            print(f"[watch] EVENT type={ev['event_type']} at "
                  f"{events.daytime_str(ev['time'])}", flush=True)

        cam.on_event = on_event

        try:
            while True:
                time.sleep(5)
                fresh = [r for r in list_records(cam)
                         if (r.time["year"], r.time["month"], r.time["day"], r.time["hour"],
                             r.time["minute"], r.time["second"]) not in seen]
                for rec in fresh:
                    k = (rec.time["year"], rec.time["month"], rec.time["day"],
                         rec.time["hour"], rec.time["minute"], rec.time["second"])
                    seen.add(k)
                    print(f"[watch] new record {events.daytime_str(rec.time)} -> recording ...",
                          flush=True)
                    out = record_event(cam, rec, args.outdir)
                    if out:
                        print(f"[watch] saved {out}", flush=True)
                    else:
                        print("[watch] no data for this record", flush=True)
        except Exception as e:
            print(f"[watch] session lost ({e!r}), reconnecting ...", flush=True)
        finally:
            try:
                cam.stop()
            except Exception:
                pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[watch] stopped", flush=True)
