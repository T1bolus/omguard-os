"""H264 Annex-B utilities shared by the OMGuard OS stream components."""
from __future__ import annotations


def split_annexb(buf: bytes) -> list[bytes]:
    """Split an Annex-B byte stream into NAL units (start codes stripped).

    Handles 3-byte (00 00 01) AND 4-byte (00 00 00 01) start codes plus serial
    start codes (00 00 00 01 00 00 00 01) — the camera emits those around
    SPS/PPS/IDR.  Serial codes yield empty NAL entries which callers must
    skip; a real NAL never starts with 0x00 (nal_unit_type 0 is illegal), so
    any 0x00-leading remainder is start-code residue, not payload.
    """
    nals: list[bytes] = []
    n = len(buf)
    i, nal_start = 0, None
    while i + 2 < n:
        if buf[i] == 0 and buf[i + 1] == 0 and buf[i + 2] == 1:
            if nal_start is not None:
                nals.append(buf[nal_start:i])
            i += 3
            nal_start = i
        elif (buf[i] == 0 and buf[i + 1] == 0 and buf[i + 2] == 0
              and i + 3 < n and buf[i + 3] == 1):
            if nal_start is not None:
                nals.append(buf[nal_start:i])
            i += 4
            nal_start = i
        else:
            i += 1
    if nal_start is not None:
        nals.append(buf[nal_start:])
    if not nals and buf:
        nals.append(buf)        # not start-code framed; treat as one NAL
    return nals


def normalize_annexb(payload: bytes) -> bytes:
    """Rebuild an Annex-B access unit in canonical form.

    The camera's frame payloads contain serial start codes around SPS/PPS/IDR
    (e.g. `... SPS 00 00 00 01 00 00 00 01 PPS ...`).  Those create fake/empty
    NAL units which Annex-B decoders tolerate but MP4/fMP4 muxers cannot (AVCC
    zero lengths -> "Invalid NAL unit size") — that corruption broke HA's HLS
    segments and iOS/WebKit playback.  Splitting, dropping fake NALs and
    joining with exactly one 4-byte start code per NAL fixes all muxers
    without changing any NAL payload bytes.
    """
    nals = []
    for n in split_annexb(payload):
        n = n.rstrip(b"\x00")               # drop start-code/alignment zero pads
        # empty or 0x00-leading: start-code residue (nal_unit_type 0 is
        # illegal per spec) — never a real NAL header.
        if not n or n[0] == 0x00:
            continue
        nals.append(n)
    return b"".join(b"\x00\x00\x00\x01" + n for n in nals)
