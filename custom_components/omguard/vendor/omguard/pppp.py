"""
OMGuard OS — PPPP/PPCS transport layer (UDP)
Reverse engineered from libPPCS_API.so (see docs/PROTOCOL_PPP.md).

Outer header (4 B):  F1 | msgType u8 | payloadLen u16 BE
DRW data packet:     F1 D0 | len(8+n) | D1 | channel u8 | seq u16 BE | data (<=1024)
DRWAck:              F1 D1 | len | D1 | channel u8 | count u16 BE | count x seq u16 BE
Alive/AliveAck/Close: F1 E0/E1/F0 | len 0
LAN search:          F1 30 0000 broadcast to UDP 32108
PunchPkt:            F1 41 0018 | did1[8] | sess u32 BE | did2[8]
P2PRdy:              F1 42 0018 | did1[8] | sess u32 BE | did2[8]

DIDs on the wire are 8-byte fields: 7 ASCII chars + NUL
(prefix "XXXXXXX", number 6 digits as u32 BE, suffix).
"""
from __future__ import annotations
import socket
import struct
import threading
import time
from collections import deque

FLAG = 0xF1
MSG_HELLO = 0x00
MSG_HELLOACK = 0x01
MSG_HELLOTO = 0x02
MSG_HELLOTOACK = 0x03
MSG_DEVLGN = 0x10
MSG_DEVLGNACK = 0x11
MSG_DEVLGN_CRC = 0x12
MSG_DEVLGN1_CRC = 0x13
MSG_P2PREQ = 0x20
MSG_P2PREQACK = 0x21
MSG_LANSEARCH = 0x30
MSG_PUNCHTO = 0x40
MSG_PUNCHPKT = 0x41
MSG_P2PRDY = 0x42
MSG_LISTREQ1 = 0x67
MSG_LISTREQ = 0x68
MSG_LISTREQACK = 0x69
MSG_RLYHELLO = 0x70
MSG_RLYHELLOACK = 0x71
MSG_RLYPORT = 0x72
MSG_RLYPORTACK = 0x73
MSG_BYTECOUNT = 0x78
MSG_RLYREQ = 0x80
MSG_RLYREQACK = 0x81
MSG_RLYTO = 0x82
MSG_RLYPKT = 0x83
MSG_RLYRDY = 0x84
MSG_DRW = 0xD0
MSG_DRWACK = 0xD1
MSG_PSR = 0xD8
MSG_ALIVE = 0xE0
MSG_ALIVEACK = 0xE1
MSG_CLOSE = 0xF0

PORT_LANSEARCH = 32108        # 0x7D6C
PORT_P2P_SERVER = 32100       # 0x7D64
MAX_SEGMENT = 1024
MAX_PACKET = 0x5A0

# JSW logical channels
CH_IOCTRL = 0
CH_AVDATA_DTOC = 1
CH_AVDATA_CTOD = 2
CH_PLAYBACK = 3
CH_DOWNLOAD = 4


def pack_header(msg_type: int, payload: bytes) -> bytes:
    if len(payload) > 0xFFFF:
        raise ValueError("payload too large")
    return bytes([FLAG, msg_type]) + struct.pack(">H", len(payload)) + payload


def did_field(s: str) -> bytes:
    """8-byte wire DID field: 7 chars + NUL."""
    b = s.encode("ascii")[:7]
    return b + b"\x00" * (8 - len(b))


def parse_did_field(b: bytes) -> str:
    return b[:7].split(b"\x00")[0].decode("ascii", "replace")


class DiscoveredCamera:
    def __init__(self, addr, prefix: str, session_num: int, suffix: str, raw: bytes):
        self.addr = addr                # (ip, port)
        self.prefix = prefix
        self.session_num = session_num
        self.suffix = suffix
        self.raw = raw

    @property
    def did(self) -> str:
        return f"{self.prefix}-{self.session_num:06d}-{self.suffix}"

    def __repr__(self):
        return f"<DiscoveredCamera {self.did} @ {self.addr[0]}:{self.addr[1]}>"


def parse_punchpkt(data: bytes) -> DiscoveredCamera | None:
    """Parse a PunchPkt/P2PRdy packet (outer header + 20 B DID/session payload)."""
    if len(data) < 4 + 20 or data[0] != FLAG:
        return None
    if data[1] not in (MSG_PUNCHPKT, MSG_P2PRDY):
        return None
    p = data[4:]
    prefix = parse_did_field(p[0:8])
    sess = struct.unpack(">I", p[8:12])[0]
    suffix = parse_did_field(p[12:20])
    return DiscoveredCamera((None, None), prefix, sess, suffix, data)


def lan_search(sock: socket.socket, timeout: float = 2.0,
               targets: list[tuple[str, int]] | None = None) -> list[DiscoveredCamera]:
    """Broadcast a PPPP LAN search and collect camera answers."""
    results: dict[tuple, DiscoveredCamera] = {}
    pkt = pack_header(MSG_LANSEARCH, b"")
    dsts = targets or [("255.255.255.255", PORT_LANSEARCH)]
    for dst in dsts:
        try:
            sock.sendto(pkt, dst)
        except OSError:
            pass
    sock.settimeout(0.3)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) >= 4 and data[0] == FLAG and data[1] == MSG_PUNCHPKT:
            cam = parse_punchpkt(data)
            if cam:
                cam.addr = addr
                results[addr] = cam
    return list(results.values())


PORT_WAI = 7200
WAI_REQ = (b"WAI0" + bytes([0x00, 0x20]) + b"\x00" * 18
           + bytes([0xA8, 0x9E, 0xB6, 0xCF]) + b"\x00" * 4)


def parse_wai_reply(data: bytes) -> tuple[str, int] | None:
    """Parse a WAI1 reply -> (DID, session_number). DevID = 17 chars + NUL at
    offset 16..33 (the suffix can be 5 chars, so the field is wider than 16)."""
    if len(data) < 34 or data[:4] != b"WAI1":
        return None
    did_raw = data[16:34]
    did = did_raw.split(b"\x00")[0].decode("ascii", "replace")
    parts = did.split("-")
    if len(parts) != 3:
        return None
    try:
        return did, int(parts[1])
    except ValueError:
        return None


def wai_search(sock: socket.socket, timeout: float = 2.0) -> list[DiscoveredCamera]:
    """JSW WAI discovery (UDP 7200 broadcast). Works without knowing the IP.
    Returns cameras with DID + the WAI reply source address (the PPPP session
    port is found afterwards via a targeted lan_search)."""
    results: dict[str, DiscoveredCamera] = {}
    try:
        sock.sendto(WAI_REQ, ("255.255.255.255", PORT_WAI))
        sock.sendto(WAI_REQ, ("10.1.1.255", PORT_WAI))
    except OSError:
        pass
    sock.settimeout(0.3)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        parsed = parse_wai_reply(data)
        if parsed:
            did, _ = parsed
            cam = _did_to_camera(did)
            if cam:
                cam.addr = addr
                results[did] = cam
    return list(results.values())


def _did_to_camera(did: str) -> DiscoveredCamera | None:
    """Build a DiscoveredCamera from a 'PREFIX-NNNNNN-SUFFIX' string."""
    parts = did.split("-")
    if len(parts) != 3:
        return None
    try:
        num = int(parts[1])
    except ValueError:
        return None
    return DiscoveredCamera((None, None), parts[0], num, parts[2], b"")


# ---------------------------------------------------------------- P2P servers
P2P_SERVERS = ["23.21.195.143", "122.248.232.207", "176.34.104.236"]


def hello_servers(sock: socket.socket, timeout: float = 3.0,
                  servers: list[str] | None = None) -> dict[str, tuple]:
    """Send Hello (0x00) to every P2P server (UDP 32100).

    Returns {server_ip: public_sockaddr_bytes} from the HelloAck (0x01) replies —
    the server tells us how it sees us (NAT mapping)."""
    results: dict[str, tuple] = {}
    for srv in (servers or P2P_SERVERS):
        try:
            sock.sendto(pack_header(MSG_HELLO, b""), (srv, PORT_P2P_SERVER))
        except OSError:
            pass
    sock.settimeout(0.4)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) >= 4 and data[0] == FLAG and data[1] == MSG_HELLOACK:
            results[addr[0]] = data[4:20]
    return results


def parse_did_triplet(did: str) -> tuple[str, int, str] | None:
    parts = did.split("-")
    if len(parts) != 3:
        return None
    try:
        return parts[0], int(parts[1]), parts[2]
    except ValueError:
        return None


def p2p_request(sock: socket.socket, did: str, session_num: int,
                servers: list[str] | None = None, timeout: float = 4.0,
                local_addr: bytes = b"") -> dict[str, int]:
    """P2PReq (0x20) to every server: is this device registered for P2P?

    P2PReqAck (0x21) status: 0 = device registered (can punch via server),
    other values = not registered / error. Returns {server_ip: status}.

    local_addr should be the public sockaddr bytes from hello_servers() (the
    server needs it for the punch exchange)."""
    results: dict[str, int] = {}
    payload = did_field(did.split("-")[0]) + struct.pack(">I", session_num) \
        + did_field(did.split("-")[2]) + (local_addr + b"\x00" * 16)[:16]
    req = pack_header(MSG_P2PREQ, payload)
    for srv in (servers or P2P_SERVERS):
        try:
            sock.sendto(req, (srv, PORT_P2P_SERVER))
        except OSError:
            pass
    sock.settimeout(0.4)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) >= 12 and data[0] == FLAG and data[1] == MSG_P2PREQACK:
            status = struct.unpack(">I", data[4:8])[0]
            results[addr[0]] = status
    return results


# ---------------------------------------------------------------- relay FSM
def parse_listreq_ack(payload: bytes) -> list[tuple[str, int]]:
    """ListReqAck (0x69): count u8, pad, n × 16 B sockaddr -> [(ip, port), ...]."""
    if len(payload) < 8:
        return []
    count = payload[0]
    addrs = []
    off = 8
    for _ in range(count):
        if off + 16 > len(payload):
            break
        a = payload[off:off + 16]
        # htohAddr-style sockaddr: family(2 BE) port(2 BE) ip(4) pad(8)
        ip = ".".join(str(b) for b in a[4:8])
        port = int.from_bytes(a[2:4], "big")
        if ip != "0.0.0.0" and port:
            addrs.append((ip, port))
        off += 16
    return addrs


def relay_connect(sock: socket.socket, did: str, session_num: int,
                  servers: list[str] | None = None, timeout: float = 10.0,
                  verbose: bool = False) -> tuple[tuple[str, int], int] | None:
    """Relay fallback FSM (spec §9.1 step 3, states 0xFB..0xFF):

    ListReq1 (0x67) -> ListReqAck (relay candidates)
    -> RlyHello (0x70)/RlyHelloAck (0x71)
    -> RlyPort (0x72)/RlyPortAck (0x73)  [relay session + relay port]
    -> RlyReq (0x80)/RlyReqAck (0x81)    [asks relay to contact the device]
    (relay sends RlyTo 0x82 to the device; the device answers RlyRdy 0x84)

    Returns (relay_addr, relay_session) once the relay is ready, else None.
    NOTE: untested live — our camera is not registered on the P2P servers."""
    prefix, _sess, suffix = did.split("-")
    did_struct = did_field(prefix) + struct.pack(">I", session_num) \
        + did_field(suffix) + b"\x00" * 4

    # 1) discover relay candidates
    acked: dict[tuple, int] = {}
    deadline = time.time() + timeout
    try:
        for srv in (servers or P2P_SERVERS):
            try:
                sock.sendto(pack_header(MSG_LISTREQ1, (did_field(prefix)
                            + struct.pack(">I", session_num) + did_field(suffix)
                            + b"\x00" * 4)), (srv, PORT_P2P_SERVER))
            except OSError:
                pass
        sock.settimeout(0.4)
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) >= 4 and data[0] == FLAG and data[1] == MSG_LISTREQACK:
                relays = parse_listreq_ack(data[4:])
                acked[addr] = len(relays)
                if verbose:
                    print(f"[relay] ListReqAck from {addr[0]}: "
                          f"{len(relays)} candidates {relays[:3]}")
                for r in relays:
                    if r not in acked:
                        acked[r] = -1
                break
    except OSError:
        return None
    candidates = [a for a in acked if acked[a] in (-1,) or isinstance(a, tuple)][:6]
    if not candidates:
        return None

    for relay in candidates:
        try:
            sock.sendto(pack_header(MSG_RLYHELLO, b""), relay)
        except OSError:
            continue
        sock.settimeout(1.0)
        if not _wait_for(sock, MSG_RLYHELLOACK, deadline):
            continue
        sock.sendto(pack_header(MSG_RLYPORT, b""), relay)
        rly_port_ack = _wait_for_payload(sock, MSG_RLYPORTACK, deadline)
        if rly_port_ack is None or len(rly_port_ack) < 6:
            continue
        relay_session = struct.unpack(">I", rly_port_ack[0:4])[0]
        relay_port = struct.unpack(">H", rly_port_ack[4:6])[0]
        relay_endpoint = (relay[0], relay_port)
        if verbose:
            print(f"[relay] RlyPortAck sess={relay_session} port={relay_port}")
        # RlyReq at the relay's learned port: DID + target addr (unknown → zeros) + extra
        req = (did_field(prefix) + struct.pack(">I", session_num) + did_field(suffix)
               + b"\x00" * 16 + struct.pack(">I", relay_session))
        sock.sendto(pack_header(MSG_RLYREQ, req), relay_endpoint)
        ack = _wait_for_payload(sock, MSG_RLYREQACK, deadline)
        if ack is None or len(ack) < 4:
            continue
        status = struct.unpack(">I", ack[0:4])[0]
        if verbose:
            print(f"[relay] RlyReqAck status={status} endpoint={relay_endpoint}")
        if status == 0:
            return relay_endpoint, relay_session
    return None


def _wait_for(sock: socket.socket, msg_type: int, deadline: float) -> bool:
    return _wait_for_payload(sock, msg_type, deadline) is not None


def _wait_for_payload(sock: socket.socket, msg_type: int, deadline: float) -> bytes | None:
    """Receive datagrams until a packet of msg_type arrives or the deadline passes.
    Returns its payload (bytes after the 4-byte header) or None."""
    while time.time() < deadline:
        try:
            data, _addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            return None
        if len(data) >= 4 and data[0] == FLAG and data[1] == msg_type:
            return data[4:]
    return None


class PPPPSession:
    """
    One PPPP session to a camera over UDP (LAN mode).

    Implements the client side of: LAN discovery, punch handshake, P2PRdy,
    DRW sequenced channels (seq/ack/retransmit), Alive keepalive, Close.
    """

    def __init__(self, local_port: int = 0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", local_port))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.peer: tuple[str, int] | None = None
        self.camera: DiscoveredCamera | None = None
        self.connected = False
        self.closed = False

        # DRW state per channel
        self._send_seq = {}            # ch -> next seq to assign
        self._inflight = {}            # ch -> {seq: (data, first_sent, retries, last_sent)}
        self._recv_expected = {}       # ch -> expected seq
        self._recv_started = {}        # ch -> bool (first packet seen)
        self._recv_hold = {}           # ch -> {seq: data} out-of-order hold
        self._recv_queue = {}          # ch -> deque of bytes (ordered stream)
        self._pending_acks = {}        # ch -> list of seqs to ack
        for ch in range(8):
            self._send_seq[ch] = 0
            self._inflight[ch] = {}
            self._recv_expected[ch] = 0
            self._recv_started[ch] = False
            self._recv_hold[ch] = {}
            self._recv_queue[ch] = deque()
            self._pending_acks[ch] = []

        self._lock = threading.Lock()
        self._rx_thread = threading.Thread(target=self._rx_loop, daemon=True)
        self._tx_thread = threading.Thread(target=self._tx_loop, daemon=True)
        self._keepalive_thread = threading.Thread(target=self._keepalive_loop, daemon=True)
        self._last_alive_ack = time.time()
        self._running = False

    # ------------------------------------------------------------- discovery
    def discover(self, timeout: float = 2.0, target_ip: str | None = None) -> list[DiscoveredCamera]:
        targets = [("255.255.255.255", PORT_LANSEARCH)]
        if target_ip:
            targets.append((target_ip, PORT_LANSEARCH))
        return lan_search(self.sock, timeout, targets)

    def discover_wai(self, timeout: float = 2.0) -> list[DiscoveredCamera]:
        """WAI discovery (UDP 7200). Gives DID + IP even when the PPPP port is
        unknown; resolve the real PPPP endpoint with a targeted lan_search."""
        cams = wai_search(self.sock, timeout)
        for cam in cams:
            if cam.addr and cam.addr[0]:
                exact = lan_search(self.sock, 1.5, targets=[(cam.addr[0], PORT_LANSEARCH)])
                if exact:
                    # keep the WAI-identified DID, take the real PPPP endpoint
                    cam.prefix, cam.session_num, cam.suffix = \
                        exact[0].prefix, exact[0].session_num, exact[0].suffix
                    cam.addr = exact[0].addr
        return cams

    # ------------------------------------------------------------- connect
    def connect(self, camera: DiscoveredCamera, retries: int = 8) -> bool:
        """LAN punch handshake with a discovered camera.

        Observed camera behaviour: on receiving our PunchPkt it replies with
        P2PRdy x4 (and considers the session up), then immediately starts the
        JSW auth challenge and Alive keepalives.
        """
        self.camera = camera
        self.peer = camera.addr
        payload = did_field(camera.prefix) + struct.pack(">I", camera.session_num) \
            + did_field(camera.suffix) + b"\x00" * 4
        punch = pack_header(MSG_PUNCHPKT, payload)
        p2prdy = pack_header(MSG_P2PRDY, payload)
        self.sock.settimeout(0.25)
        established = False
        for _ in range(retries):
            try:
                self.sock.sendto(punch, self.peer)
            except OSError:
                pass
            deadline = time.time() + 1.0
            while time.time() < deadline:
                try:
                    data, addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError:
                    return False
                if len(data) < 4 or data[0] != FLAG:
                    continue
                self.peer = addr
                mtype = data[1]
                if mtype in (MSG_PUNCHPKT, MSG_P2PRDY):
                    established = True
                elif mtype == MSG_DRW:
                    self._on_drw(data[4:])       # early data (auth challenge!)
                elif mtype == MSG_PSR:
                    self._on_psr(data[4:])
                elif mtype == MSG_ALIVE:
                    try:
                        self.sock.sendto(pack_header(MSG_ALIVEACK, b""), addr)
                    except OSError:
                        pass
            if established:
                break
        if not established:
            return False
        for _ in range(4):
            try:
                self.sock.sendto(p2prdy, self.peer)
            except OSError:
                pass
            time.sleep(0.01)
        self.connected = True
        self._running = True
        self._rx_thread.start()
        self._tx_thread.start()
        self._keepalive_thread.start()
        return True

    def connect_by_discovery(self, target_ip: str | None = None, did_filter: str | None = None,
                             timeout: float = 3.0) -> bool:
        cams = self.discover(timeout=timeout, target_ip=target_ip)
        if did_filter:
            cams = [c for c in cams if c.did == did_filter]
        if not cams:
            return False
        return self.connect(cams[0])

    # ------------------------------------------------------------- data plane
    def write(self, channel: int, data: bytes) -> None:
        """Queue data on a channel; segmented into <=1024 B DRW packets."""
        if not self.connected:
            raise ConnectionError("session not connected")
        offset = 0
        while offset < len(data):
            chunk = data[offset:offset + MAX_SEGMENT]
            offset += len(chunk)
            with self._lock:
                seq = self._send_seq[channel]
                self._send_seq[channel] = (seq + 1) & 0xFFFF
                self._inflight[channel][seq] = [bytes(chunk), time.time(), 0, time.time()]
        self._pump_channel(channel)

    def read(self, channel: int, size: int, timeout: float = 1.0) -> bytes:
        """Read up to size bytes from the ordered channel stream."""
        deadline = time.time() + timeout
        out = bytearray()
        while len(out) < size:
            with self._lock:
                q = self._recv_queue[channel]
                while q and len(out) < size:
                    chunk = q.popleft()
                    need = size - len(out)
                    if len(chunk) > need:
                        out += chunk[:need]
                        q.appendleft(chunk[need:])   # keep remainder for next read
                    else:
                        out += chunk
            if len(out) >= size or time.time() >= deadline:
                break
            time.sleep(0.005)
        return bytes(out)

    def read_exact(self, channel: int, size: int, timeout: float = 2.0) -> bytes:
        """Block until exactly size bytes are available (or TimeoutError)."""
        deadline = time.time() + timeout
        out = bytearray()
        while len(out) < size:
            chunk = self.read(channel, size - len(out), timeout=max(0.05, deadline - time.time()))
            if chunk:
                out += chunk
            elif time.time() >= deadline:
                break
        if len(out) < size:
            raise TimeoutError(f"read_exact: got {len(out)} of {size} bytes")
        return bytes(out)

    def close(self) -> None:
        if self.peer and self._running:
            try:
                self.sock.sendto(pack_header(MSG_CLOSE, b""), self.peer)
            except OSError:
                pass
        self._running = False
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass

    # ------------------------------------------------------------- internals
    @staticmethod
    def _is_from_peer(addr, data: bytes) -> bool:
        """Minimal validity check (address filtering is deliberately loose: the
        camera may answer from any of its ports)."""
        return len(data) >= 4 and data[0] == FLAG

    def _pump_channel(self, channel: int) -> None:
        """Send (or resend) in-flight segments that are due."""
        now = time.time()
        with self._lock:
            inflight = dict(self._inflight[channel])
        for seq, item in inflight.items():
            data, first, retries, last = item
            if now - last >= 1.0 / (2 ** retries):
                if retries >= 3:
                    with self._lock:
                        self._inflight[channel].pop(seq, None)
                    continue
                try:
                    inner = bytes([0xD1, channel & 0xFF]) + struct.pack(">H", seq) + data
                    self.sock.sendto(pack_header(MSG_DRW, inner), self.peer)
                except OSError:
                    pass
                with self._lock:
                    cur = self._inflight[channel].get(seq)
                    if cur:
                        cur[2] += 1
                        cur[3] = time.time()

    def _send_drwack(self, channel: int, seqs: list[int]) -> None:
        inner = bytes([0xD1, channel & 0xFF]) + struct.pack(">H", len(seqs)) \
            + b"".join(struct.pack(">H", s) for s in seqs)
        try:
            self.sock.sendto(pack_header(MSG_DRWACK, inner), self.peer)
        except OSError:
            pass

    def _rx_loop(self) -> None:
        self.sock.settimeout(0.2)
        while self._running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                self._pump_all()
                continue
            except OSError:
                break
            if len(data) < 4 or data[0] != FLAG:
                continue
            if not self._is_from_peer(addr, data):
                continue
            mtype = data[1]
            payload = data[4:]
            if mtype == MSG_DRW:
                self._on_drw(payload)
            elif mtype == MSG_PSR:
                self._on_psr(payload)
            elif mtype == MSG_DRWACK:
                self._on_drwack(payload)
            elif mtype == MSG_ALIVE:
                try:
                    self.sock.sendto(pack_header(MSG_ALIVEACK, b""), addr)
                except OSError:
                    pass
            elif mtype == MSG_ALIVEACK:
                self._last_alive_ack = time.time()
            elif mtype == MSG_PUNCHPKT or mtype == MSG_P2PRDY:
                pass  # late handshake retransmits, ignore
            elif mtype == MSG_CLOSE:
                self._running = False
                self.closed = True
            self._pump_all()

    def _on_drw(self, payload: bytes) -> None:
        if len(payload) < 4 or payload[0] != 0xD1:
            return
        ch = payload[1]
        seq = struct.unpack(">H", payload[2:4])[0]
        data = payload[4:]
        with self._lock:
            if not self._recv_started[ch]:
                # first data on this channel: resync to the camera's sequence base
                self._recv_started[ch] = True
                self._recv_expected[ch] = seq
                self._recv_hold[ch].clear()
            exp = self._recv_expected[ch]
            if seq < exp and (exp - seq) < 0x8000:
                # already-seen retransmit -> just ack again
                self._pending_acks[ch].append(seq)
                return
            if seq == exp:
                self._recv_queue[ch].append(data)
                self._recv_expected[ch] = (exp + 1) & 0xFFFF
                self._pending_acks[ch].append(seq)
                # drain held in-order segments
                hold = self._recv_hold[ch]
                nxt = self._recv_expected[ch]
                while nxt in hold:
                    self._recv_queue[ch].append(hold.pop(nxt))
                    self._recv_expected[ch] = (nxt + 1) & 0xFFFF
                    self._pending_acks[ch].append(nxt)
                    nxt = self._recv_expected[ch]
            else:
                self._recv_hold[ch][seq] = data
        if len(self._pending_acks[ch]) > 16:
            with self._lock:
                seqs = self._pending_acks[ch][:16]
                del self._pending_acks[ch][:16]
            self._send_drwack(ch, seqs)

    def _on_psr(self, payload: bytes) -> None:
        """PSR (datagram-style, used by the camera for small pushes). No acks."""
        if len(payload) < 4 or payload[0] != 0xD1:
            return
        ch = payload[1]
        seq = struct.unpack(">H", payload[2:4])[0]
        data = payload[4:]
        with self._lock:
            if not self._recv_started[ch]:
                self._recv_started[ch] = True
                self._recv_expected[ch] = seq
            self._recv_queue[ch].append(data)
            self._recv_expected[ch] = (self._recv_expected[ch] + 1) & 0xFFFF

    def _on_drwack(self, payload: bytes) -> None:
        if len(payload) < 4 or payload[0] != 0xD1:
            return
        ch = payload[1]
        count = struct.unpack(">H", payload[2:4])[0]
        seqs = struct.unpack_from(">" + "H" * count, payload, 4) if count else ()
        with self._lock:
            for s in seqs:
                self._inflight[ch].pop(s, None)

    def _pump_all(self) -> None:
        for ch in range(8):
            if self._inflight[ch]:
                self._pump_channel(ch)
            with self._lock:
                if self._pending_acks[ch]:
                    seqs = self._pending_acks[ch][:16]
                    del self._pending_acks[ch][:16]
                else:
                    seqs = None
            if seqs:
                self._send_drwack(ch, seqs)

    def _tx_loop(self) -> None:
        while self._running:
            self._pump_all()
            time.sleep(0.01)

    def _keepalive_loop(self) -> None:
        while self._running:
            try:
                self.sock.sendto(pack_header(MSG_ALIVE, b""), self.peer)
            except OSError:
                break
            if time.time() - self._last_alive_ack > 6:
                self.closed = True
                self._running = False
                break
            time.sleep(1.0)
