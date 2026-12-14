"""
OMGuard OS — RTSP bridge CLI.
Exposes the OMGuard camera's live H264 stream as a standard RTSP URL:

    rtsp://localhost:8554/omguard

Playback (README):
    Open the URL in VLC (Media -> Open Network Stream) or any RTSP-capable
    player:  vlc rtsp://<this-pc>:8554/omguard
    ffmpeg/ffplay work as clients too:
        ffplay -rtsp_transport tcp rtsp://localhost:8554/omguard

The bridge keeps the PPPP camera session alive (automatic re-discovery,
re-connect and re-auth on drop or stream stall) and serves exactly one RTSP
client at a time (the first one that connects, like ffmpeg's old listen
mode).  While nobody is watching, frames are dropped but the camera keeps
streaming, so a client starts instantly.

Usage:
    python omguard_rtsp.py                          # serve on 0.0.0.0:8554
    python omguard_rtsp.py --port 9000 --verbose    # RTSP chatter
    python omguard_rtsp.py --snapshot snap.jpg      # one JPEG, then exit

All ffmpeg invocations use list arguments (no shell), so the default
ffmpeg path containing spaces is quoted correctly by subprocess.
"""
from __future__ import annotations
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bridge.rtsp_bridge import FFMPEG_DEFAULT, RTSPBridge
from omguard.camera import QUALITY_VALUES

DEFAULT_IP = os.environ.get("OMGUARD_HOST", "")
DEFAULT_PASSWORD = os.environ.get("OMGUARD_PASSWORD", "")


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="OMGuard camera -> RTSP bridge (rtsp://<ip>:<port>/omguard)")
    ap.add_argument("--ip", default=DEFAULT_IP, help="camera IP (or set OMGUARD_HOST)")
    ap.add_argument("--password", default=DEFAULT_PASSWORD,
                    help="view password/security code (or set OMGUARD_PASSWORD)")
    ap.add_argument("--port", type=int, default=8554, help="RTSP port (default 8554)")
    ap.add_argument("--ffmpeg", default=FFMPEG_DEFAULT, help="path to ffmpeg.exe")
    ap.add_argument("--framerate", type=int, default=25,
                    help="nominal H264 framerate (default 25)")
    ap.add_argument("--quality", default="vga_high", choices=sorted(QUALITY_VALUES),
                    help="camera stream quality (default vga_high)")
    ap.add_argument("--stall-timeout", type=float, default=10.0,
                    help="seconds without frames before reconnect (default 10)")
    ap.add_argument("--snapshot", metavar="PATH",
                    help="save one JPEG via ffmpeg from the live stream and exit")
    ap.add_argument("--verbose", action="store_true", help="verbose protocol logs")
    return ap.parse_args()


def print_stats(bridge: RTSPBridge, last: dict, interval: float = 5.0) -> dict:
    srv = bridge.server
    now = {
        "received": srv.frames_received,
        "served": srv.frames_served,
        "dropped": srv.frames_dropped,
        "bytes": srv.bytes_served,
    }
    fps_recv = (now["received"] - last.get("received", 0)) / interval
    fps_serve = (now["served"] - last.get("served", 0)) / interval
    kbps = (now["bytes"] - last.get("bytes", 0)) * 8 / interval / 1000
    print(f"[stats] recv {now['received']} ({fps_recv:.1f}/s)  "
          f"served {now['served']} ({fps_serve:.1f}/s)  "
          f"dropped {now['dropped']}  {kbps:.0f} kbit/s  "
          f"viewer={'yes' if srv.client_connected else 'no'}")
    return now


def main() -> None:
    args = parse_args()
    bridge = RTSPBridge(ip=args.ip, password=args.password, port=args.port,
                        ffmpeg_path=args.ffmpeg, framerate=args.framerate,
                        quality=QUALITY_VALUES[args.quality],
                        stall_timeout=args.stall_timeout, verbose=args.verbose)

    if args.snapshot:
        bridge.start()
        print(f"[rtsp-bridge] connecting to {args.ip} ...")
        deadline = time.time() + 30.0
        while bridge.cam is None:
            if time.time() > deadline:
                print("[rtsp-bridge] camera did not connect within 30 s")
                bridge.stop()
                return 1
            time.sleep(0.2)
        print(f"[rtsp-bridge] capturing {args.snapshot} ...")
        path = bridge.snapshot(args.snapshot)
        print(f"[rtsp-bridge] snapshot saved: {path}")
        bridge.stop()
        return 0

    bridge.start()
    print(f"[rtsp-bridge] serving {bridge.server.url}")
    print("[rtsp-bridge] open in VLC: Media -> Open Network Stream -> "
          f"{bridge.server.url}  (Ctrl+C to stop)")
    last = {"received": 0, "served": 0, "dropped": 0, "bytes": 0}
    try:
        while True:
            time.sleep(5.0)
            last = print_stats(bridge, last)
    except KeyboardInterrupt:
        print("\n[rtsp-bridge] shutting down ...")
    finally:
        bridge.stop()
        print("[rtsp-bridge] stopped "
              f"(frames served: {bridge.server.frames_served}, "
              f"dropped: {bridge.server.frames_dropped}, "
              f"clients: {bridge.server.clients_served})")


if __name__ == "__main__":
    sys.exit(main())
