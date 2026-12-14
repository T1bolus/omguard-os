"""
OMGuard OS — RTSP live-view bridge
Serves the camera's raw H264 (Annex-B) video as a standard RTSP stream that
any player can open:

    rtsp://localhost:8554/omguard        (VLC: Media -> Open Network Stream)

Implementation note — why the RTSP server is Python, not ffmpeg:
    ffmpeg cannot act as a *pull-mode* RTSP server (the mode VLC speaks):

        ffmpeg -f h264 -framerate 25 -i - -c copy -f rtsp -rtsp_flags listen \\
               rtsp://0.0.0.0:8554/omguard

    In ffmpeg 9.1 (and >= 6.1) the rtsp MUXER has no `listen` flag at all
    (`ffmpeg -h muxer=rtsp`: only latm/rfc2190/skip_rtcp/h264_mode0/send_bye);
    rtsp_write_header() (libavformat/rtspenc.c) always CONNECTS OUT to the URL
    and sends ANNOUNCE/RECORD, i.e. it is a client.  The `listen` flag exists
    only on the rtsp DEMUXER (libavformat/rtspdec.c, rtsp_listen()), and that
    server only answers ANNOUNCE/SETUP(mode=record)/RECORD push clients — a
    pull client (VLC DESCRIBE/SETUP/PLAY) is rejected in the IDLE state.
    Verified empirically: with `-f rtsp -rtsp_flags listen rtsp://0.0.0.0:8554/...`
    as output, ffmpeg never binds the port.

    Therefore this module implements the small pull-mode RTSP/RTP server
    (RFC 2326 + RFC 6184 packetization-mode=1, single NAL unit + FU-A
    fragmentation, RTP over UDP or TCP-interleaved) in pure stdlib Python,
    fed by a bounded frame queue from the camera callback.  ffmpeg is still
    used where it genuinely helps: the optional one-shot JPEG snapshot
    (RTSPBridge.snapshot) decodes H264 via an ffmpeg subprocess.

Structure:
    RTSPServer   — multi-client RTSP/RTP server for an H264 Annex-B frame
                   source (fan-out to up to `max_clients` simultaneous
                   viewers, per-client queue + sender thread; submit_frame()
                   from any thread, e.g. the camera callback).
    RTSPBridge   — connects an OMGuardCamera to an RTSPServer and keeps the
                   camera session alive (reconnect on drop/stall).
"""
from __future__ import annotations
import base64
import os
import queue
import secrets
import shutil
import socket
import struct
import subprocess
import threading
import time

from omguard.camera import OMGuardCamera, QUALITY_VGA_HIGH
from omguard.framing import FrameHead

FFMPEG_DEFAULT = (os.environ.get("OMGUARD_FFMPEG")
                  or shutil.which("ffmpeg")
                  or "ffmpeg")

RTP_PT_H264 = 96
RTP_CLOCK = 90000
MAX_RTP_PAYLOAD = 1200          # stay below the 1500 MTU with RTP/UDP/IP overhead
NAL_FU_A = 28                   # RFC 6184 fragmentation unit type A


# ------------------------------------------------------------------ H264 utils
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


def _rtp_header(marker: bool, seq: int, ts: int, ssrc: int) -> bytes:
    return struct.pack(">BBHI", 0x80, RTP_PT_H264 | (0x80 if marker else 0),
                       seq & 0xFFFF, ts & 0xFFFFFFFF) + struct.pack(">I", ssrc)


def h264_frame_to_rtp(nals: list[bytes], ts: int, ssrc: int, seq: int,
                      max_payload: int = MAX_RTP_PAYLOAD) -> list[bytes]:
    """Packetize one access unit (list of NAL units) into RTP packets.

    Uses RFC 6184: single NAL unit packets for small NALs, FU-A fragmentation
    otherwise.  The last packet of the access unit carries the marker bit.
    """
    out: list[bytes] = []
    for i, nal in enumerate(nals):
        last_nal = i == len(nals) - 1
        if len(nal) <= max_payload:
            out.append(_rtp_header(last_nal, seq, ts, ssrc) + nal)
            seq = (seq + 1) & 0xFFFF
            continue
        # FU-A fragmentation (RFC 6184 section 5.8)
        indicator = (nal[0] & 0xE0) | NAL_FU_A
        nal_type = nal[0] & 0x1F
        data = nal[1:]
        offset = 0
        while offset < len(data):
            chunk = data[offset:offset + max_payload - 2]
            first, last = offset == 0, offset + len(chunk) >= len(data)
            fu_header = ((0x80 if first else 0) | (0x40 if last else 0)) | nal_type
            marker = last_nal and last
            out.append(_rtp_header(marker, seq, ts, ssrc)
                       + bytes([indicator, fu_header]) + chunk)
            seq = (seq + 1) & 0xFFFF
            offset += len(chunk)
    return out


# ------------------------------------------------------------------ RTSP server
class RTSPServer:
    """Multi-client RTSP server fanning out one H264 video track.

    Pull-mode only (what VLC/ffmpeg clients speak): OPTIONS, DESCRIBE,
    SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER.  RTP over UDP or TCP
    (interleaved).  Feed frames with submit_frame() from the camera thread;
    every connected client gets its own bounded queue (overflow drops the
    frame for that client only, resync at the next I-frame) and its own
    sender thread, so one slow viewer never blocks the others.  The camera
    itself stays a single PPPP session - only the RTSP side fans out.

    Usage:
        srv = RTSPServer(port=8554)
        srv.start()                        # listener thread
        srv.submit_frame(fh.flag, fh.timestamp, payload)   # from cam.on_video
        ...
        srv.stop()
    """

    def __init__(self, bind: str = "0.0.0.0", port: int = 8554, path: str = "omguard",
                 framerate: int = 25, queue_size: int = 64, verbose: bool = False,
                 max_clients: int = 4):
        self.bind = bind
        self.port = port
        self.path = path.strip("/")
        self.framerate = framerate
        self.verbose = verbose
        self.queue_size = queue_size
        self.max_clients = max_clients
        self._running = False
        self._listener: threading.Thread | None = None
        self._listener_sock: socket.socket | None = None
        self._clients: list[_ClientSession] = []        # guarded by _client_lock
        self._client_lock = threading.Lock()
        self._sprop_ready = threading.Event()
        self._sps_b64: bytes | None = None
        self._pps_b64: bytes | None = None

        # stats: frames received from submit_frame / actually served to a client
        self.frames_received = 0
        self.frames_served = 0
        self.frames_dropped = 0
        self.bytes_served = 0
        self.clients_served = 0

    # ------------------------------------------------------------- frame input
    def submit_frame(self, fh_flag: int, fh_timestamp: int, payload: bytes) -> None:
        """Fan one H264 frame (Annex-B) out to every connected client.

        fh_flag is the JSW FrameHead.flag (0 = I-frame, 1 = P, 2 = B) and
        fh_timestamp the FrameHead.timestamp (ms).  Non-blocking: each client
        has a bounded queue; when it overflows the frame is dropped for that
        client only and its sender resynchronises at the next I-frame.
        """
        self.frames_received += 1
        if not self._running:
            return
        payload = self._normalize_annexb(payload)
        if not self._sprop_ready.is_set():             # SPS/PPS for the SDP
            self._scan_sps_pps(payload)
        with self._client_lock:
            clients = list(self._clients)
        if not clients:
            self.frames_dropped += 1
            return
        served = False
        for client in clients:
            try:
                client.queue.put_nowait((fh_flag, fh_timestamp, payload))
                served = True
            except queue.Full:
                client.need_keyframe.set()             # resync at the next IDR
        if served:
            self.frames_served += 1
        else:
            self.frames_dropped += 1

    @staticmethod
    def _normalize_annexb(payload: bytes) -> bytes:
        """Rebuild an Annex-B access unit in canonical form.

        The camera's frame payloads contain doubled start codes around
        SPS/PPS/IDR (e.g. `... SPS 00 00 00 01 00 00 00 01 PPS ...`).  Those
        produce EMPTY NAL units downstream: our packetizer sends them as RTP
        packets with zero-length payload and libav's reassembly then writes
        start code + start code, which is legal Annex-B (every Annex-B decoder
        tolerates it — VLC, ffmpeg CLI, go2rtc all decode fine) but FATAL for
        MP4/fMP4 muxing: the AVCC length-prefix reader hits a zero length
        ("Invalid NAL unit size (0 > ...)"), which broke HA's HLS segments and
        therefore iOS/WebKit playback.  Splitting, dropping the empty NALs and
        joining with exactly one 4-byte start code per NAL fixes all muxers
        without changing any NAL payload bytes.
        """
        nals = []
        for n in split_annexb(payload):
            n = n.rstrip(b"\x00")           # drop start-code/alignment zero pads
            # empty or 0x00-leading: start-code residue (nal_unit_type 0 is
            # illegal per spec) — never a real NAL header.
            if not n or n[0] == 0x00:
                continue
            nals.append(n)
        return b"".join(b"\x00\x00\x00\x01" + n for n in nals)

    def _scan_sps_pps(self, payload: bytes) -> None:
        """Remember SPS/PPS base64 (NAL types 7/8) for the SDP fmtp line."""
        for nal in split_annexb(payload):
            if len(nal) < 4:
                continue
            t = nal[0] & 0x1F
            if t == 7 and self._sps_b64 is None:
                self._sps_b64 = base64.b64encode(nal)
            elif t == 8 and self._pps_b64 is None:
                self._pps_b64 = base64.b64encode(nal)
        if self._sps_b64 and self._pps_b64:
            self._sprop_ready.set()

    def wait_sprop(self, timeout: float = 5.0) -> bool:
        """True once SPS/PPS have been seen (needed for the SDP fmtp line)."""
        return self._sprop_ready.wait(timeout)

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._listener_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener_sock.bind((self.bind, self.port))
        self._listener_sock.listen(max(4, self.max_clients))
        self._listener = threading.Thread(target=self._serve_loop, daemon=True,
                                          name="rtsp-serve")
        self._listener.start()

    def stop(self) -> None:
        self._running = False
        self._sprop_ready.set()
        self._kick_client()
        if self._listener_sock:
            try:
                self._listener_sock.close()
            except OSError:
                pass
        if self._listener:
            self._listener.join(timeout=3.0)
            self._listener = None

    @property
    def url(self) -> str:
        host = "localhost" if self.bind in ("0.0.0.0", "") else self.bind
        return f"rtsp://{host}:{self.port}/{self.path}"

    # ------------------------------------------------------------- serve loop
    def _serve_loop(self) -> None:
        sock = self._listener_sock
        assert sock is not None
        sock.settimeout(0.5)
        while self._running:
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._client_lock:
                full = len(self._clients) >= self.max_clients
            if full:
                if self.verbose:
                    print(f"[rtsp] refusing client {addr[0]}:{addr[1]} "
                          f"({self.max_clients} concurrent max)")
                try:
                    conn.sendall(b"RTSP/1.0 453 Not Enough Bandwidth\r\n"
                                 b"CSeq: 0\r\nServer: OMGuardOS\r\n\r\n")
                except OSError:
                    pass
                conn.close()
                continue
            self.clients_served += 1
            session = _ClientSession(self, conn, addr)
            with self._client_lock:
                self._clients.append(session)
            if self.verbose:
                print(f"[rtsp] client connected: {addr[0]}:{addr[1]}")
            threading.Thread(target=self._client_lifecycle, args=(session,),
                             daemon=True, name="rtsp-client").start()

    def _client_lifecycle(self, session: _ClientSession) -> None:
        """Run one client session to completion, then clean it up."""
        try:
            session.run()                      # blocks until the client leaves
        except Exception:                      # a bug must not kill the server
            if self.verbose:
                import traceback
                traceback.print_exc()
            session.shutdown()
        finally:
            with self._client_lock:
                try:
                    self._clients.remove(session)
                except ValueError:
                    pass
            if session._sender and session._sender.is_alive():
                session._sender.join(timeout=1.5)  # sender must not eat new frames
            try:
                session.sock.close()
            except OSError:
                pass
            if self.verbose:
                print(f"[rtsp] client disconnected: {session.addr[0]}:"
                      f"{session.addr[1]}")

    def _kick_client(self) -> None:
        """Disconnect every client (used by stop())."""
        with self._client_lock:
            sessions = list(self._clients)
        for session in sessions:
            session.shutdown()

    @property
    def client_connected(self) -> bool:
        with self._client_lock:
            return bool(self._clients)


class _ClientSession:
    """State for one accepted RTSP client (RTSP state machine + RTP sender)."""

    def __init__(self, server: RTSPServer, sock: socket.socket, addr):
        self.server = server
        self.sock = sock
        self.addr = addr
        self.session_id = f"{secrets.randbits(48):012X}"
        self.mode = "udp"                          # or "tcp" (interleaved)
        self.interleaved = (0, 1)
        self.client_addr: tuple[str, int] | None = None
        self.udp_sock: socket.socket | None = None
        self.ssrc = secrets.randbits(32)
        self.seq = secrets.randbits(16)
        self.stream_path = f"rtsp://{server.path}/stream0"
        self.streaming = False
        self.need_keyframe = threading.Event()      # per-session IDR resync
        self.dead = threading.Event()
        self.queue: queue.Queue[tuple[int, int, bytes]] = queue.Queue(
            maxsize=server.queue_size)
        self._sender: threading.Thread | None = None

    # ------------------------------------------------------------- plumbing
    def shutdown(self) -> None:
        self.dead.set()
        self.streaming = False
        try:
            self.sock.close()
        except OSError:
            pass
        if self.udp_sock:
            try:
                self.udp_sock.close()
            except OSError:
                pass
            self.udp_sock = None

    def _reply(self, seq: int, code: str = "200 OK", headers: str = "") -> None:
        self.sock.sendall(f"RTSP/1.0 {code}\r\nCSeq: {seq}\r\n"
                          f"Server: OMGuardOS\r\n{headers}\r\n".encode("ascii"))

    # ------------------------------------------------------------- request loop
    def run(self) -> None:
        buf = b""
        self.sock.settimeout(0.5)
        try:
            while not self.dead.is_set() and self.server._running:
                # drain inbound data (interleaved RTP/RTCP + requests)
                try:
                    data = self.sock.recv(4096)
                except socket.timeout:
                    if self.streaming and not self._sender_alive():
                        break                  # sender died -> client is gone
                    continue
                except OSError:
                    break
                if not data:
                    break
                buf += data
                while True:
                    if buf[:1] == b"$":        # RTP/RTCP interleaved block
                        if len(buf) < 4:
                            break
                        length = struct.unpack(">H", buf[2:4])[0]
                        if len(buf) < 4 + length:
                            break
                        buf = buf[4 + length:]  # inbound RTCP/keepalive: ignore
                        continue
                    msg = self._parse_message(buf)
                    if msg is None:
                        break                  # incomplete: wait for more bytes
                    method, url, headers, body, rest = msg
                    buf = rest
                    if not self._dispatch(method, url, headers, body):
                        self.shutdown()
                        return
        except (OSError, ValueError):
            pass                               # client vanished / malformed request
        self.shutdown()

    def _parse_message(self, buf: bytes):
        """Parse one RTSP request from buf; None while incomplete."""
        while buf[:2] == b"\r\n":                  # tolerate stray blank lines
            buf = buf[2:]
        end = buf.find(b"\r\n\r\n")
        if end < 0:
            return None
        lines = buf[:end].split(b"\r\n")
        rest = buf[end + 4:]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, _, v = line.decode("latin-1").partition(":")
            headers[k.strip().lower()] = v.strip()
        clen = int(headers.get("content-length", "0") or 0)
        if len(rest) < clen:
            return None
        body, rest2 = rest[:clen], rest[clen:]
        method, _, rest1 = lines[0].decode("latin-1").partition(" ")
        url = rest1.strip().rpartition(" ")[0]
        return method, url, headers, body, rest2

    def _dispatch(self, method: str, url: str, headers: dict, body: bytes) -> bool:
        seq = int(headers.get("cseq", "0") or 0)
        if self.server.verbose:
            print(f"[rtsp] {method} {url} (cseq {seq}) from {self.addr[0]}")
        if method == "OPTIONS":
            self._reply(seq, "200 OK",
                        "Public: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, "
                        "TEARDOWN, GET_PARAMETER\r\n")
        elif method == "DESCRIBE":
            self._reply_describe(seq, url)
        elif method == "SETUP":
            if not self._setup(headers):
                self._reply(seq, "461 Unsupported transport")
                return False
        elif method == "PLAY":
            self._reply_play(seq)
            self._start_sender()
        elif method == "PAUSE":
            self.streaming = False
            self._reply(seq, "200 OK", f"Session: {self.session_id}\r\n")
        elif method == "TEARDOWN":
            self.streaming = False
            self._reply(seq, "200 OK", f"Session: {self.session_id}\r\n")
            return False
        elif method in ("GET_PARAMETER", "SET_PARAMETER"):
            self._reply(seq, "200 OK", f"Session: {self.session_id}\r\n")
        else:
            self._reply(seq, "501 Not Implemented")
        return True

    # ------------------------------------------------------------- RTSP handlers
    def _reply_describe(self, seq: int, url: str) -> None:
        server = self.server
        sprop = ""
        # Non-blocking: serve sprop only if already seen. Blocking here (up to
        # 5 s) burned the read-timeout budget of impatient clients (go2rtc's
        # rtsp producer times out after ~3 s of no data -> "i/o timeout" ->
        # producer chain dead -> WebRTC broken). SPS/PPS also arrive in-band
        # with every IDR, so waiting for them is never necessary.
        if server._sps_b64 and server._pps_b64:
            sprop = ("; sprop-parameter-sets="
                     f"{server._sps_b64.decode()},{server._pps_b64.decode()}")
        base = (url or server.url).rstrip("/") + "/"
        sdp = (f"v=0\r\n"
               f"o=- {self.session_id} 1 IN IP4 0.0.0.0\r\n"
               f"s=OMGuard live stream\r\n"
               f"t=0 0\r\n"
               f"m=video 0 RTP/AVP {RTP_PT_H264}\r\n"
               f"c=IN IP4 0.0.0.0\r\n"
               f"a=control:stream0\r\n"
               f"a=rtpmap:{RTP_PT_H264} H264/{RTP_CLOCK}\r\n"
               f"a=fmtp:{RTP_PT_H264} packetization-mode=1{sprop}\r\n")
        body = sdp.encode()
        self.sock.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {seq}\r\n"
                          f"Server: OMGuardOS\r\n"
                          f"Content-Type: application/sdp\r\n"
                          f"Content-Base: {base}\r\n"
                          f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)

    def _setup(self, headers: dict) -> bool:
        transport = headers.get("transport", "")
        upper = transport.upper()
        if "RTP/AVP/TCP" in upper:
            self.mode = "tcp"
            self.interleaved = self._parse_pair(transport, "interleaved", (0, 1))
        elif "RTP/AVP" in upper:
            self.mode = "udp"
            pair = self._parse_pair(transport, "client_port", None)
            if not pair:
                return False
            self.client_addr = (self.addr[0], pair[0])
        else:
            return False
        if self.mode == "udp" and self.udp_sock is None:
            self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp_sock.bind((self.server.bind, 0))
        if self.mode == "tcp":
            tinfo = (f"RTP/AVP/TCP;unicast;"
                     f"interleaved={self.interleaved[0]}-{self.interleaved[1]}")
        else:
            local = self.udp_sock.getsockname()[1] if self.udp_sock else 0
            tinfo = (f"RTP/AVP;unicast;client_port={self.client_addr[1]}-"
                     f"{self.client_addr[1] + 1};server_port={local}-{local + 1}")
        self._reply(int(headers.get("cseq", "0") or 0), "200 OK",
                    f"Session: {self.session_id}\r\nTransport: {tinfo}\r\n")
        return True

    def _reply_play(self, seq: int) -> None:
        self._reply(seq, "200 OK",
                    f"Session: {self.session_id}\r\n"
                    f"RTP-Info: url={self.stream_path};seq={self.seq & 0xFFFF}\r\n")
        self.streaming = True

    def _start_sender(self) -> None:
        self.need_keyframe.set()                    # (re)start on a clean IDR
        if self._sender and self._sender.is_alive():
            return
        self._sender = threading.Thread(target=self._send_loop, daemon=True,
                                        name="rtsp-rtp-send")
        self._sender.start()

    def _sender_alive(self) -> bool:
        return bool(self._sender and self._sender.is_alive())

    # ------------------------------------------------------------- RTP sending
    def _send_loop(self) -> None:
        clock_inc = RTP_CLOCK // max(1, self.server.framerate)
        last_ts = 0
        try:
            while not self.dead.is_set() and self.streaming:
                try:
                    fh_flag, fh_ts, payload = self.queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if self.need_keyframe.is_set():
                    if fh_flag != 0:               # resynchronise at the next IDR
                        self.server.frames_dropped += 1
                        continue
                    self.need_keyframe.clear()
                nals = split_annexb(payload)
                if not nals:
                    continue
                if fh_ts:                          # camera ms clock -> 90 kHz
                    ts = fh_ts * (RTP_CLOCK // 1000)
                else:
                    ts = last_ts + clock_inc       # fallback: fixed-rate pacing
                if ts <= last_ts:                  # RTP timestamps must advance
                    ts = last_ts + clock_inc
                last_ts = ts
                pkts = h264_frame_to_rtp(nals, ts, self.ssrc, self.seq)
                self.seq = (self.seq + len(pkts)) & 0xFFFF
                try:
                    self._send_packets(pkts)
                except OSError:
                    self.dead.set()
                    break
                self.server.bytes_served += len(payload)
        except Exception:
            if self.server.verbose:
                import traceback
                traceback.print_exc()
            self.dead.set()

    def _send_packets(self, pkts: list[bytes]) -> None:
        if self.mode == "tcp":
            ch = self.interleaved[0]
            for pkt in pkts:
                self.sock.sendall(b"$" + bytes([ch]) + struct.pack(">H", len(pkt)) + pkt)
        else:
            if self.udp_sock is None or self.client_addr is None:
                raise OSError("no udp transport")
            for pkt in pkts:
                self.udp_sock.sendto(pkt, self.client_addr)

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _parse_pair(text: str, key: str, default):
        for part in text.split(";"):
            k, _, v = part.strip().partition("=")
            if k.strip().lower() == key.lower():
                try:
                    a, _, b = v.partition("-")
                    return (int(a), int(b) if b else int(a))
                except ValueError:
                    return None
        return default


# ------------------------------------------------------------------ bridge
class RTSPBridge:
    """Camera -> RTSP bridge with automatic reconnect.

    Usage:
        bridge = RTSPBridge("<camera ip>", "<security code>")
        bridge.start()          # RTSP server + camera supervisor threads
        ...
        bridge.stop()           # Ctrl+C in the CLI calls this

    While no RTSP client is connected the camera still streams and frames
    are dropped (the connection stays warm, so a viewer starts instantly).
    If the PPPP session drops or no frames arrive for `stall_timeout`
    seconds, the camera is re-discovered, re-connected and re-authenticated.
    """

    def __init__(self, ip: str = "", password: str = "",
                 port: int = 8554, ffmpeg_path: str = FFMPEG_DEFAULT,
                 framerate: int = 25, quality: int = QUALITY_VGA_HIGH,
                 cam_index: int = 0, audio_notify: int = 0,
                 stall_timeout: float = 10.0, verbose: bool = False,
                 max_clients: int = 4):
        self.ip = ip
        self.password = password
        self.port = port
        self.ffmpeg_path = ffmpeg_path
        self.framerate = framerate
        self.quality = quality
        self.cam_index = cam_index
        self.audio_notify = audio_notify
        self.stall_timeout = stall_timeout
        self.verbose = verbose
        self.server = RTSPServer(port=port, framerate=framerate, verbose=verbose,
                                 max_clients=max_clients)
        self.cam: OMGuardCamera | None = None
        self._stop = threading.Event()
        self._supervisor: threading.Thread | None = None
        self._last_frame_time = 0.0
        self._video_started = False

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        """Start the RTSP server and the camera supervisor (non-blocking)."""
        self.server.start()
        self._supervisor = threading.Thread(target=self._supervise, daemon=True,
                                            name="bridge-supervisor")
        self._supervisor.start()

    def run_forever(self) -> None:
        """start() + block until stop() (lets Ctrl+C interrupt the sleep)."""
        self.start()
        while not self._stop.wait(1.0):
            pass

    def stop(self) -> None:
        self._stop.set()
        self._teardown_camera()
        self.server.stop()

    # ------------------------------------------------------------- camera side
    def _on_video(self, fh: FrameHead, payload: bytes) -> None:
        self._last_frame_time = time.time()
        self.server.submit_frame(fh.flag, fh.timestamp, payload)

    def _connect_camera(self) -> bool:
        """PPPP discovery + connect + auth + start video (one attempt)."""
        cam = OMGuardCamera(self.password, on_video=self._on_video,
                            verbose=self.verbose)
        disc = cam.connect_lan(target_ip=self.ip, timeout=4.0)
        if disc is None:
            return False
        cam.start_video(self.cam_index, self.quality, self.audio_notify)
        self.cam = cam
        self._video_started = True
        self._last_frame_time = time.time()
        return True

    def _teardown_camera(self) -> None:
        self._video_started = False
        cam, self.cam = self.cam, None
        if cam:
            try:
                cam.stop_video()
            except OSError:
                pass
            cam.stop()

    def _supervise(self) -> None:
        attempts = 0
        while not self._stop.is_set():
            if self._video_started:
                stalled = (time.time() - self._last_frame_time) > self.stall_timeout
                dead = (self.cam is None or self.cam.pppp is None
                        or self.cam.pppp.closed)
                if not dead and not stalled:
                    self._stop.wait(1.0)
                    continue
                reason = ("session closed" if dead
                          else f"no frames for {self.stall_timeout:.0f}s")
                print(f"[bridge] camera stream lost ({reason}); reconnecting ...")
                self._teardown_camera()
                attempts = 0
            self._stop.wait(1.0)
            if self._stop.is_set():
                break
            attempts += 1
            try:
                if self._connect_camera():
                    print(f"[bridge] camera connected: {self.cam.did}")
                    attempts = 0
                    continue
            except (OSError, PermissionError, ValueError) as e:
                if self.verbose:
                    print(f"[bridge] connect error: {e!r}")
            if attempts <= 3 or attempts % 10 == 0:
                print(f"[bridge] camera not reachable (attempt {attempts}), "
                      f"retrying every second ...")

    # ------------------------------------------------------------- snapshot
    def snapshot(self, out_path: str, seconds: float = 3.0,
                 jpeg_quality: int = 2) -> str:
        """Grab one JPEG from the live H264 stream via an ffmpeg subprocess.

        Collects `seconds` of video (starting at the next I-frame), then runs
        ffmpeg once to decode and dump a single frame:

            ffmpeg -f h264 -framerate 25 -i pipe:0 -frames:v 1 -q:v N out.jpg

        (subprocess list args keep the Windows ffmpeg path with spaces quoted
        correctly).  Returns out_path; raises RuntimeError on failure.
        """
        if self.cam is None or not self._video_started:
            raise RuntimeError("camera not connected/streaming")
        cam = self.cam
        collected: dict = {"have_i": False, "buf": bytearray(), "frames": 0}

        def collect(fh: FrameHead, payload: bytes) -> None:
            if fh.flag == 0:
                collected["have_i"] = True
            if collected["have_i"]:
                collected["buf"].extend(payload)
                collected["frames"] += 1

        saved_cb = cam.on_video
        cam.on_video = collect
        try:
            deadline = time.time() + seconds + 10.0
            while time.time() < deadline:
                # enough data once we've seen an I-frame plus `seconds` of frames
                if collected["frames"] >= seconds * self.framerate:
                    break
                time.sleep(0.1)
            if not collected["have_i"]:
                raise RuntimeError("no I-frame received (no stream data?)")
        finally:
            cam.on_video = saved_cb

        cmd = [self.ffmpeg_path, "-hide_banner", "-loglevel", "error",
               "-f", "h264", "-framerate", str(self.framerate),
               "-i", "pipe:0", "-frames:v", "1", "-q:v", str(jpeg_quality),
               "-y", out_path]
        proc = subprocess.run(cmd, input=bytes(collected["buf"]),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"ffmpeg snapshot failed: {err}")
        return out_path
