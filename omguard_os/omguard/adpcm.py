"""
OMGuard OS — IMA-ADPCM decoder
Matches the camera's audio codec: CODECID_A_ADPCM = 1280 (0x0500), 160-byte blocks
-> 640 bytes PCM (320 samples, 16-bit mono LE, 8 kHz on GM8126 / 16 kHz on OV788).

Per JSW convention each block carries its own decoder state in the AVFrameHead:
    codecPara2 (u16 LE) = preSample (predictor), codecPara1 = index
so the decoder is reset per block with those values (PROTOCOL_JSW_IOCTRL.md §7.2).
"""
from __future__ import annotations
import struct

IMA_STEP_TABLE = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
    50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230,
    253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963,
    1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327,
    3660, 3696, 4014, 4415, 4857, 5343, 5877, 6465, 7111, 7823, 8605, 9466,
    10412, 11453, 12599, 13858, 15244, 16768, 18445, 20290, 22319, 24551, 27006,
    29706, 32677, 35945, 39539, 43495, 47845, 52630, 57894, 63683, 70051, 77056,
]
IMA_INDEX_TABLE = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8]

CODEC_A_PCM = 1279      # 0x04FF
CODEC_A_ADPCM = 1280    # 0x0500
CODEC_A_SPEEX = 1281
CODEC_A_AMR = 1282
CODEC_A_AAC = 1283


class ImaAdpcmDecoder:
    """Streaming IMA-ADPCM decoder (per-block state from the frame head)."""

    def __init__(self, sample_rate: int = 8000):
        self.sample_rate = sample_rate
        self.predictor = 0
        self.index = 0

    def reset(self, predictor: int = 0, index: int = 0) -> None:
        self.predictor = max(-32768, min(32767, predictor))
        self.index = max(0, min(88, index))

    def decode_block(self, data: bytes, pre_sample: int | None = None,
                     pre_index: int | None = None) -> bytes:
        """Decode one ADPCM block to 16-bit little-endian PCM bytes."""
        if pre_sample is not None or pre_index is not None:
            self.reset(pre_sample if pre_sample is not None else self.predictor,
                       pre_index if pre_index is not None else self.index)
        out = bytearray()
        predictor = self.predictor
        index = self.index
        for byte in data:
            for nibble in (byte & 0x0F, (byte >> 4) & 0x0F):
                step = IMA_STEP_TABLE[index]
                diff = step >> 3
                if nibble & 4:
                    diff += step
                if nibble & 2:
                    diff += step >> 1
                if nibble & 1:
                    diff += step >> 2
                if nibble & 8:
                    diff = -diff
                predictor += diff
                if predictor > 32767:
                    predictor = 32767
                elif predictor < -32768:
                    predictor = -32768
                index += IMA_INDEX_TABLE[nibble]
                index = 0 if index < 0 else (88 if index > 88 else index)
                out += struct.pack("<h", predictor)
        self.predictor = predictor
        self.index = index
        return bytes(out)


def pcm_to_wav(pcm: bytes, sample_rate: int = 8000, channels: int = 1,
               bits: int = 16) -> bytes:
    """Wrap raw 16-bit LE PCM in a WAV container."""
    import io
    buf = io.BytesIO()
    byte_rate = sample_rate * channels * (bits // 8)
    block_align = channels * (bits // 8)
    buf.write(b"RIFF")
    buf.write(struct.pack("<I", 36 + len(pcm)))
    buf.write(b"WAVE")
    buf.write(b"fmt ")
    buf.write(struct.pack("<IHHIIHH", 16, 1, channels, sample_rate,
                          byte_rate, block_align, bits))
    buf.write(b"data")
    buf.write(struct.pack("<I", len(pcm)))
    buf.write(pcm)
    return buf.getvalue()
