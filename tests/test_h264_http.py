"""Local functional test: the minimal H264-over-HTTP loopback source.

Feeds synthetic Annex-B frames into submit_frame() and connects THREE HTTP
viewers concurrently; all must receive the H264 byte stream.
Run: python tests/test_h264_http.py
"""
from pathlib import Path
import socket
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components" / "omguard" / "vendor"))
from omguard.h264_http_server import H264HTTPServer as hs  # noqa: E402

PORT = 18557
results: list[int] = []
connected_seen = threading.Event()

srv = hs(bind="127.0.0.1", port=PORT, verbose=True, max_clients=4)
srv.start()

stop_feed = threading.Event()


def feed() -> None:
    sps = b"\x00\x00\x00\x01" + b"\x67\x42\x00\x1e\xd9\x00" + b"\x00" * 20
    pps = b"\x00\x00\x00\x01" + b"\x68\xc2\x34\xcd\x0c" + b"\x00" * 20
    idr = b"\x00\x00\x00\x01" + b"\x65\x88\x84\x00\x21" + b"\x11" * 400
    p = b"\x00\x00\x00\x01" + b"\x41\x9a\x02\x05\x93" + b"\x22" * 150
    ts = 1000
    i = 0
    while not stop_feed.is_set():
        if i % 25 == 0:
            payload, flag = sps + pps + idr, 0
        else:
            payload, flag = p, 1
        srv.submit_frame(flag, ts, payload)
        ts += 40
        i += 1
        time.sleep(0.04)


def viewer(idx: int) -> None:
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.settimeout(5)
    s.sendall(f"GET /live.h264 HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n"
              f"Accept: */*\r\n\r\n".encode())
    total, t0 = 0, time.time()
    header_done = False
    while time.time() - t0 < 3.0:
        try:
            d = s.recv(8192)
        except socket.timeout:
            break
        if not d:
            break
        if not header_done:
            if b"\r\n\r\n" in d:
                header_done = True
                total += max(0, len(d) - d.index(b"\r\n\r\n") - 4)
        else:
            total += len(d)
    s.close()
    results.append(total)


t = threading.Thread(target=feed, daemon=True)
t.start()
time.sleep(0.5)

threads = [threading.Thread(target=viewer, args=(n,)) for n in (1, 2, 3)]
for th in threads:
    th.start()
for th in threads:
    th.join()

if srv.client_connected:
    connected_seen.set()

stop_feed.set()
time.sleep(0.3)
srv.stop()

print(f"\nRESULT: bytes per viewer = {results}")
print(f"client_connected observed: {connected_seen.is_set()}")
ok = len(results) == 3 and all(b > 5000 for b in results) and connected_seen.is_set()
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
