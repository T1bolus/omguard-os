"""OMGuard OS - minimal loopback H264 source for Home Assistant.

Serves the camera's raw H264 (Annex-B) byte stream over HTTP on 127.0.0.1 so
libav-based consumers (HA's PyAV stream worker, go2rtc's ffmpeg producer) can
open it as `http://127.0.0.1:<port>/live.h264`.

Why HTTP instead of RTSP: HA's camera stack is URL-based (stream_source() must
return something libav can open) and has multiple internal consumers (the
stream worker for HLS/stills, go2rtc's ffmpeg producer for WebRTC) while the
camera allows exactly ONE PPPP session - so an internal fan-out point is
unavoidable.  Raw H264 over HTTP is the smallest possible such point: no RTSP
state machine, no RTP packetization/SDP, one writer thread per viewer and one
write() per frame.  libav's h264 demuxer reads the Annex-B byte stream
directly (no RTP reassembly on the consumer side either).

Security: bound to 127.0.0.1 only - never reachable from outside.  Viewers
connect exclusively through Home Assistant's own authenticated HLS/WebRTC
endpoints.
"""
from __future__ import annotations

import queue
import socket
import threading

from .annexb import normalize_annexb

# NOTE: intentionally no RTP/RTSP/SDP code in here.  The Annex-B payloads fed
# in via submit_frame() are written out byte-exact after normalization.
_HEAD = (b"HTTP/1.1 200 OK\r\n"
         b"Content-Type: application/octet-stream\r\n"
         b"Connection: close\r\n"
         b"Cache-Control: no-store\r\n"
         b"\r\n")
_BUSY = (b"HTTP/1.1 503 Service Unavailable\r\n"
         b"Connection: close\r\n"
         b"Content-Length: 0\r\n\r\n")


class H264HTTPServer:
    """Multi-viewer HTTP source fanning out one H264 (Annex-B) byte stream.

    Feed frames with submit_frame(fh_flag, fh_timestamp, payload) from the
    camera thread.  Every connected viewer gets its own bounded queue
    (overflow drops the frame for that viewer only, resync at the next
    I-frame) and its own writer thread, so one slow reader never blocks the
    others.  The camera itself stays a single PPPP session.
    """

    def __init__(self, bind: str = "127.0.0.1", port: int = 8554,
                 path: str = "/live.h264", queue_size: int = 64,
                 max_clients: int = 6, verbose: bool = False):
        self.bind = bind
        self.port = port
        self.path = path if path.startswith("/") else "/" + path
        self.queue_size = queue_size
        self.max_clients = max_clients
        self.verbose = verbose
        self._running = False
        self._listener: threading.Thread | None = None
        self._listener_sock: socket.socket | None = None
        self._clients: list[_ViewerConn] = []           # guarded by _client_lock
        self._client_lock = threading.Lock()

        # stats: frames received from submit_frame / actually served to viewers
        self.frames_received = 0
        self.frames_served = 0
        self.frames_dropped = 0
        self.bytes_served = 0
        self.clients_served = 0

    # ------------------------------------------------------------- frame input
    def submit_frame(self, fh_flag: int, fh_timestamp: int, payload: bytes) -> None:
        """Fan one H264 frame (Annex-B) out to every connected viewer.

        fh_flag is the JSW FrameHead.flag (0 = I-frame, 1 = P, 2 = B) and
        fh_timestamp the FrameHead.timestamp (ms; unused on a raw byte
        stream, consumers derive timing themselves).  Non-blocking: when a
        viewer's queue overflows the frame is dropped for that viewer only.
        """
        self.frames_received += 1
        if not self._running:
            return
        payload = normalize_annexb(payload)
        with self._client_lock:
            clients = list(self._clients)
        if not clients:
            self.frames_dropped += 1
            return
        served = False
        for client in clients:
            try:
                client.queue.put_nowait((fh_flag, payload))
                served = True
            except queue.Full:
                client.need_keyframe.set()             # resync at the next IDR
        if served:
            self.frames_served += 1
        else:
            self.frames_dropped += 1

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
                                          name="h264-http-serve")
        self._listener.start()

    def stop(self) -> None:
        self._running = False
        with self._client_lock:
            clients = list(self._clients)
        for client in clients:
            client.shutdown()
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
        host = "127.0.0.1" if self.bind in ("0.0.0.0", "") else self.bind
        return f"http://{host}:{self.port}{self.path}"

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
                    print(f"[h264-http] refusing viewer {addr[0]}:{addr[1]} "
                          f"({self.max_clients} concurrent max)")
                try:
                    conn.sendall(_BUSY)
                except OSError:
                    pass
                conn.close()
                continue
            self.clients_served += 1
            client = _ViewerConn(self, conn, addr)
            with self._client_lock:
                self._clients.append(client)
            if self.verbose:
                print(f"[h264-http] viewer connected: {addr[0]}:{addr[1]}")
            threading.Thread(target=self._client_lifecycle, args=(client,),
                             daemon=True, name="h264-http-client").start()

    def _client_lifecycle(self, client: _ViewerConn) -> None:
        """Read+answer the request, then stream until the viewer leaves."""
        try:
            client.serve()
        except Exception:                      # a bug must not kill the server
            if self.verbose:
                import traceback
                traceback.print_exc()
            client.shutdown()
        finally:
            with self._client_lock:
                try:
                    self._clients.remove(client)
                except ValueError:
                    pass
            try:
                client.sock.close()
            except OSError:
                pass
            if self.verbose:
                print(f"[h264-http] viewer disconnected: "
                      f"{client.addr[0]}:{client.addr[1]}")

    @property
    def client_connected(self) -> bool:
        with self._client_lock:
            return bool(self._clients)


class _ViewerConn:
    """One accepted HTTP viewer: request handshake + frame writer."""

    def __init__(self, server: H264HTTPServer, sock: socket.socket, addr):
        self.server = server
        self.sock = sock
        self.addr = addr
        self.need_keyframe = threading.Event()      # start on a clean IDR
        self.dead = threading.Event()
        self.queue: queue.Queue[tuple[int, bytes]] = queue.Queue(
            maxsize=server.queue_size)
        self._writer: threading.Thread | None = None

    def serve(self) -> None:
        """Answer the GET, then stream frames until the viewer goes away."""
        self.sock.settimeout(5.0)
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = self.sock.recv(4096)
            if not data:
                return
            buf += data
            if len(buf) > 16384:
                return                  # nonsense request
        self.sock.settimeout(None)
        try:
            self.sock.sendall(_HEAD)
        except OSError:
            return
        self.need_keyframe.set()
        self._writer = threading.Thread(target=self._write_loop, daemon=True,
                                        name="h264-http-write")
        self._writer.start()
        self._writer.join()             # writer ends when the viewer leaves

    def _write_loop(self) -> None:
        try:
            while not self.dead.is_set():
                try:
                    fh_flag, payload = self.queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if self.need_keyframe.is_set():
                    if fh_flag != 0:               # resynchronise at the next IDR
                        self.server.frames_dropped += 1
                        continue
                    self.need_keyframe.clear()
                try:
                    self.sock.sendall(payload)
                except OSError:
                    return                         # viewer vanished
                self.server.bytes_served += len(payload)
        except Exception:
            if self.server.verbose:
                import traceback
                traceback.print_exc()
        finally:
            self.dead.set()

    def shutdown(self) -> None:
        self.dead.set()
        try:
            self.sock.close()
        except OSError:
            pass
