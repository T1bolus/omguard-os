"""
OMGuard OS — JSW session packet codec
Builds and parses encrypted JSW packets (post-auth), matching P2PDev.sendIOCtrl /
encryptPacket / decryptPacket exactly (PROTOCOL_JSW_IOCTRL.md §2.4/§2.5).

TX IOCTRL XOR-key chain: starts at 2; after each packet
    next_key = (packet_size_after_streamhead_total & 0xFF) ^ cur_key
where the chained value uses pkt[0] = low byte of (16 + payloadLen) — i.e. the
LE32-written size field's low byte — XOR the key that was used.
"""
from __future__ import annotations
import struct
from . import framing, crypto, ioctrl


class SessionCodec:
    """Stateful codec for one authorized session (holds m_bytSessionKey)."""

    def __init__(self, session_key: bytes):
        if len(session_key) < 16:
            session_key = bytes(session_key).ljust(16, b"\x00")
        self.session_key = bytes(session_key[:16])
        self.next_io_xor_key = 2   # m_nextXorKeyForIO

    # ---------------------------------------------------------------- TX
    def build_ioctrl(self, io_ctrl_type: int, payload: bytes) -> bytes:
        """IOCTRL packet (SIO_TYPE_IOCTRL=4), head AES-encrypted, payload XORed."""
        payload = bytes(payload)
        head = framing.IOCtrlHead(io_ctrl_type, len(payload), 0)
        pkt = bytearray(framing.pack_stream_head(16 + len(payload), framing.SIO_TYPE_IOCTRL)
                        + head.pack() + payload)
        # XorKey = current chain key, chain advance BEFORE/AFTER? Java:
        #   pkt[8] = m_nextXorKeyForIO; m_nextXorKeyForIO = (byte)(pkt[0] ^ pkt[8]);
        pkt[8] = self.next_io_xor_key & 0xFF
        self.next_io_xor_key = (pkt[0] ^ pkt[8]) & 0xFF
        framing.xor_flat(pkt, pkt[8], 20, len(payload))
        enc_head = crypto.aes128_ecb_encrypt_block(bytes(pkt[4:20]), self.session_key)
        pkt[4:20] = enc_head
        return bytes(pkt)

    def build_av_frame(self, stream_io_type: int, frame: framing.FrameHead, payload: bytes) -> bytes:
        """VIDEO/AUDIO frame packet TX (client->device audio: flag=2, XorKey=0)."""
        head = frame.pack()
        pkt = bytearray(framing.pack_stream_head(16 + len(payload), stream_io_type)
                        + head + payload)
        # TX side: audio/file frames have XorKey=0 and payload untouched
        pkt[8] = 0
        enc_head = crypto.aes128_ecb_encrypt_block(bytes(pkt[4:20]), self.session_key)
        pkt[4:20] = enc_head
        return bytes(pkt)

    @staticmethod
    def build_auth(stream_io_type: int, auth_type: int, data: bytes) -> bytes:
        """Plaintext AUTH packet: [4B streamhead][16B AuthHead][data]; never encrypted."""
        head = struct.pack("<HH", auth_type, len(data)) + b"\x00" * 12
        return framing.pack_stream_head(16 + len(data), stream_io_type) + head + bytes(data)

    @staticmethod
    def build_auth_request() -> bytes:
        """OV-style 'start auth' (type 0, no payload, SIO_TYPE_AUTH_REQ)."""
        return framing.pack_stream_head(16, framing.SIO_TYPE_AUTH_REQ) + b"\x00" * 16

    # ---------------------------------------------------------------- RX
    def parse_frame(self, stream_io_type: int, buf: bytes) -> tuple[framing.FrameHead | None,
                                                                  framing.IOCtrlHead | None,
                                                                  bytes]:
        """buf = packet WITHOUT the 4-byte stream head (as JSW receive threads deliver it).
        Returns (frame_head, ioctrl_head, payload)."""
        buf = bytearray(buf)
        dec = crypto.aes128_ecb_decrypt_block(bytes(buf[0:16]), self.session_key)
        buf[0:16] = dec
        if stream_io_type in (framing.SIO_TYPE_VIDEO, framing.SIO_TYPE_AUDIO):
            fh = framing.FrameHead.unpack(bytes(buf[0:16]))
            expected = 16 + fh.data_size
            if len(buf) != expected:
                raise ValueError(f"frame size mismatch: got {len(buf)}, want {expected}")
            framing.xor_flat(buf, fh.xor_key, 16, fh.data_size)
            return fh, None, bytes(buf[16:])
        if stream_io_type == framing.SIO_TYPE_IOCTRL:
            ih = framing.IOCtrlHead.unpack(bytes(buf[0:16]))
            expected = 16 + ih.data_size
            if len(buf) != expected:
                raise ValueError(f"ioctrl size mismatch: got {len(buf)}, want {expected}")
            framing.xor_flat(buf, ih.xor_key, 16, ih.data_size)
            return None, ih, bytes(buf[16:])
        raise ValueError(f"unsupported encrypted streamIOType {stream_io_type}")

    # ---------------------------------------------------------------- convenience
    def build_auth_resp(self, challenge: bytes, password: str) -> bytes:
        """AuthType=2: AES-128-ECB(password, 16B challenge)"""
        cipher = crypto.aes128_ecb_encrypt_block(challenge, password.encode())
        return self.build_auth(framing.SIO_TYPE_AUTH, ioctrl.AUTH_TYPE_RESP, cipher)

    @staticmethod
    def parse_auth_packet(buf: bytes) -> tuple[int, bytes]:
        """Parse plaintext AUTH packet (incl. stream head) -> (authType, data16+)."""
        size, t = framing.unpack_stream_head(buf)
        auth_type, dsize = struct.unpack_from("<HH", buf, 4)
        data = bytes(buf[20:20 + dsize])
        return auth_type, data

    def session_key_from_ok(self, blob: bytes, password: str) -> None:
        """AuthType=3: device sent AES-128-ECB(pwd, sessionKey) -> store session key."""
        self.session_key = crypto.aes128_ecb_decrypt_block(blob, password.encode())[:16]
