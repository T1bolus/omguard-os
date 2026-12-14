"""E2E: libav (ffmpeg/ffprobe) consumes the H264-over-HTTP loopback source.

This is the exact consumption path of HA's stream worker (PyAV/libav): open
`http://127.0.0.1:<port>/live.h264` with NO format hint and decode.  Uses a
REAL x264-encoded elementary stream (synthetic NALs only prove framing, not
decodability).

Run: python tests/test_h264_http_libav.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FFMPEG = os.environ.get("OMGUARD_FFMPEG") or shutil.which("ffmpeg")
if not FFMPEG:
    print("SKIP: ffmpeg not found (set OMGUARD_FFMPEG or add it to PATH)")
    sys.exit(0)
FFPROBE = str(Path(FFMPEG).with_name("ffprobe.exe"))

sys.path.insert(0, str(ROOT / "custom_components" / "omguard" / "vendor"))
from omguard.h264_http_server import H264HTTPServer  # noqa: E402

PORT = 18558
tmp = Path(tempfile.mkdtemp(prefix="omguard_http_e2e_"))
src = tmp / "test.h264"
out = tmp / "frame.jpg"

# 1) encode a real H264 Annex-B elementary stream (test pattern)
r = subprocess.run([FFMPEG, "-y", "-v", "error",
                    "-f", "lavfi", "-i", "testsrc=duration=2:size=320x240:rate=25",
                    "-c:v", "libx264", "-preset", "ultrafast", "-g", "25",
                    "-f", "h264", str(src)], capture_output=True, text=True)
assert r.returncode == 0, f"encode failed: {r.stderr[-400:]}"
data = src.read_bytes()
print(f"elementary stream: {len(data)} bytes")
assert len(data) > 10000

# 2) serve it like a live camera: keep feeding (each repetition starts with
# SPS/PPS + IDR, so decoders resync) once a viewer connects
srv = H264HTTPServer(bind="127.0.0.1", port=PORT, verbose=True)
srv.start()
stop_feed = threading.Event()


def feed() -> None:
    i = 0
    while not stop_feed.is_set():
        if srv.client_connected:
            # GOP of 25: an IDR every 25th blob, like the real camera (viewers
            # that join mid-stream resync at the next flag==0 frame)
            srv.submit_frame(0 if i % 25 == 0 else 1, 0, data)
            i += 1
            time.sleep(0.02)                    # ~2.5 Mbit/s, camera-like
        else:
            time.sleep(0.05)


threading.Thread(target=feed, daemon=True).start()

# 3) ffprobe: auto-detection over HTTP (what libav does inside HA)
r = subprocess.run([FFPROBE, "-v", "error", "-show_entries",
                    "stream=codec_name,width,height,nb_frames",
                    "-of", "default=nw=1", f"http://127.0.0.1:{PORT}/live.h264"],
                   capture_output=True, text=True, timeout=30)
probe_ok = r.returncode == 0 and "codec_name=h264" in r.stdout \
    and "width=320" in r.stdout
print(f"ffprobe: rc={r.returncode}\n{r.stdout.strip()}\n{r.stderr[-300:] if r.returncode else ''}")

# 4) ffmpeg as player: decode frames over HTTP; -t 1 bounds the run by stream
# time (live sources never EOF).  Popen+kill so we can see WHERE it stalls.
proc = subprocess.Popen([FFMPEG, "-y", "-v", "debug", "-t", "1",
                         "-i", f"http://127.0.0.1:{PORT}/live.h264",
                         "-frames:v", "1", str(out)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    _, err = proc.communicate(timeout=20)
    rc = proc.returncode
except subprocess.TimeoutExpired:
    proc.kill()
    _, err = proc.communicate()
    rc = "TIMEOUT (killed)"
err_txt = err.decode("utf-8", "replace")
jpg_ok = out.exists() and out.stat().st_size > 1000
print(f"ffmpeg decode: rc={rc} jpg={out.stat().st_size if out.exists() else 0} bytes")
print("ffmpeg stderr tail:\n" + "\n".join(err_txt.splitlines()[-25:]))
print(f"server stats: served={srv.frames_served} dropped={srv.frames_dropped} "
      f"bytes={srv.bytes_served}")

srv.stop()
ok = probe_ok and jpg_ok
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
