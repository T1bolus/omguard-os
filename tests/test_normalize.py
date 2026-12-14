"""Unit tests: Annex-B split/normalize against BOTH stream implementations.

1. vendor/omguard/annexb.py        (shared by the HA integration's H264 HTTP source)
2. omguard_os/bridge/rtsp_bridge.py (standalone bridge, own copy)

Run: python tests/test_normalize.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "omguard_os"))
sys.path.insert(0, str(ROOT / "custom_components" / "omguard" / "vendor" / "omguard"))

import annexb  # noqa: E402  (vendor shared module)
from bridge.rtsp_bridge import RTSPServer as BridgeRTSPServer  # noqa: E402

SC = b"\x00\x00\x00\x01"
cases = {
    "serial 4-byte startcodes": (
        SC + b"\x67\x01\x02" + SC + SC + b"\x68\x03",
        SC + b"\x67\x01\x02" + SC + b"\x68\x03"),
    "serial 3-byte startcodes": (
        b"\x00\x00\x01\x67\x01\x02\x00\x00\x01\x68\x03",
        SC + b"\x67\x01\x02" + SC + b"\x68\x03"),
    "clean frame (unchanged)": (
        SC + b"\x65\xaa\xbb" + SC + b"\x41\xcc\xdd",
        SC + b"\x65\xaa\xbb" + SC + b"\x41\xcc\xdd"),
    "trailing zero pad dropped": (
        SC + b"\x65\xaa\xbb\x00\x00\x00" + SC + b"\x41\xcc\xdd",
        SC + b"\x65\xaa\xbb" + SC + b"\x41\xcc\xdd"),
    "quadruple serial codes": (
        SC + b"\x67" + SC + SC + SC + SC + b"\x68",
        SC + b"\x67" + SC + b"\x68"),
    "payload without startcodes": (
        b"\x65\xaa\xbb",
        SC + b"\x65\xaa\xbb"),
    "no nal content (only codes)": (
        SC + SC,
        b""),
}


def run(cases, normalize, label):
    for name, (inp, want) in cases.items():
        got = normalize(inp)
        status = "OK  " if got == want else "FAIL"
        print(f"{status} [{label}] {name}: {got.hex()}")
        assert got == want, f"{name}: got {got.hex()} want {want.hex()}"


run(cases, annexb.normalize_annexb, "vendor annexb")
run(cases, BridgeRTSPServer._normalize_annexb, "bridge")

# also verify split_annexb itself on the camera-style payload (serial codes
# yield an empty entry by design — normalize must skip it)
n = annexb.split_annexb(SC + b"\x67\x01\x02" + SC + SC + b"\x68\x03")
print("split_annexb:", [x.hex() for x in n])
assert [x for x in n if x] == [b"\x67\x01\x02", b"\x68\x03"], "split_annexb still wrong"

print("ALL SPLIT/NORMALIZE CASES PASS (vendor annexb + bridge)")
