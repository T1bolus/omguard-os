"""
OMGuard OS — JSW framing layer
Reverse engineered from: com.p2p.* (jadx) / libAESCodec.so + libPPCS_API.so (Ghidra)
Spec: docs/PROTOCOL_JSW_IOCTRL.md

Wire packet on a PPPP DRW data channel:
    [4B AVStreamIOHead][16B head][payload]

streamIOType: 1=AUTH 2=VIDEO 3=AUDIO 4=IOCTRL 5=FILE 6=AUTH_REQ

Encrypted wire format (both directions, after session key established):
    [4B AVStreamIOHead  - PLAIN: size LE24 | streamIOType]
    [16B head           - AES-128-ECB(sessionKey) single block]
    [payload            - XOR with head's XorKey byte]
Exceptions: SIO_TYPE_AUTH (1) and SIO_TYPE_AUTH_REQ (6) are always plaintext.
"""
from __future__ import annotations
import struct
from dataclasses import dataclass

SIO_TYPE_UNKNOWN = 0
SIO_TYPE_AUTH = 1
SIO_TYPE_VIDEO = 2
SIO_TYPE_AUDIO = 3
SIO_TYPE_IOCTRL = 4
SIO_TYPE_FILE = 5
SIO_TYPE_AUTH_REQ = 6


# ---------------------------------------------------------------- AVStreamIOHead
def pack_stream_head(data_size: int, stream_io_type: int) -> bytes:
    """4 bytes: 24-bit LE length of (head + payload), 1 byte type."""
    if not 0 <= data_size <= 0xFFFFFF:
        raise ValueError("data_size too large")
    return bytes([data_size & 0xFF,
                  (data_size >> 8) & 0xFF,
                  (data_size >> 16) & 0xFF,
                  stream_io_type & 0xFF])


def unpack_stream_head(buf: bytes) -> tuple[int, int]:
    """-> (data_size_after_header, streamIOType)"""
    if len(buf) < 4:
        raise ValueError("short stream head")
    return buf[0] | (buf[1] << 8) | (buf[2] << 16), buf[3] & 0xFF


# ---------------------------------------------------------------- AVIOCtrlHead
@dataclass
class IOCtrlHead:
    io_ctrl_type: int   # u16 LE command code
    data_size: int      # u16 LE payload length
    xor_key: int        # payload XOR key byte

    @classmethod
    def unpack(cls, buf: bytes) -> "IOCtrlHead":
        t, s = struct.unpack_from("<HH", buf, 0)
        return cls(t, s, buf[4] if len(buf) > 4 else 0)

    def pack(self) -> bytes:
        return struct.pack("<HH", self.io_ctrl_type & 0xFFFF, self.data_size & 0xFFFF) \
            + bytes([self.xor_key & 0xFF]) + b"\x00" * 11


# ---------------------------------------------------------------- AVFrameHead
@dataclass
class FrameHead:
    codec_id: int       # u16 LE (3 = H264)
    online_num: int     # low nibble b[2]: connected clients
    status: int         # high nibble b[2]: device record/SD status
    flag: int           # video 0=I/1=P/2=B; audio TX=2; download = pct+1
    xor_key: int
    codec_para1: int    # ADPCM index
    codec_para2: int    # u16 LE ADPCM pre-sample
    data_size: int      # u32 LE
    timestamp: int      # u32 LE ms (FILE frames: file offset)

    @classmethod
    def unpack(cls, buf: bytes) -> "FrameHead":
        codec, = struct.unpack_from("<H", buf, 0)
        data_size, ts = struct.unpack_from("<II", buf, 8)
        return cls(codec,
                   buf[2] & 0x0F, (buf[2] >> 4) & 0x0F,
                   buf[3], buf[4], buf[5],
                   struct.unpack_from("<H", buf, 6)[0],
                   data_size, ts)

    def pack(self) -> bytes:
        b2 = ((self.status & 0x0F) << 4) | (self.online_num & 0x0F)
        return (struct.pack("<H", self.codec_id)
                + bytes([b2, self.flag & 0xFF, self.xor_key & 0xFF, self.codec_para1 & 0xFF])
                + struct.pack("<H", self.codec_para2)
                + struct.pack("<II", self.data_size, self.timestamp))


# ---------------------------------------------------------------- packet codecs
def build_packet(stream_io_type: int, head16: bytes, payload: bytes) -> bytes:
    """Assemble [4B stream head][16B head][payload] (head NOT yet AES-encrypted)."""
    inner = len(head16) + len(payload)
    return pack_stream_head(inner, stream_io_type) + head16 + payload


def xor_flat(buf: bytearray, xor_key: int, start: int, length: int) -> None:
    """Flat payload XOR with a single key byte (both TX and RX)."""
    for i in range(start, start + length):
        buf[i] ^= xor_key & 0xFF


def parse_packet(buf: bytes) -> tuple[int, int, bytes]:
    """Parse a decrypted JSW packet: -> (streamIOType, head16, payload)."""
    size, t = unpack_stream_head(buf)
    head = bytes(buf[4:20])
    payload = bytes(buf[20:4 + size])
    return t, head, payload
