"""
OMGuard OS — high-level camera client
Implements the JSW application layer over a PPPPSession:
auth handshake (AES challenge/response), IOCTRL requests, video/audio reception.

Spec: docs/PROTOCOL_JSW_IOCTRL.md
"""
from __future__ import annotations
import struct
import threading
import time
from datetime import datetime, timezone
from . import events, framing, ioctrl, session as session_mod
from .pppp import PPPPSession, DiscoveredCamera, CH_IOCTRL, CH_AVDATA_DTOC, CH_AVDATA_CTOD, CH_PLAYBACK, CH_DOWNLOAD
from .adpcm import ImaAdpcmDecoder, CODEC_A_PCM, CODEC_A_ADPCM

QUALITY_QVGA_HIGH = 2
QUALITY_VGA_HIGH = 4
QUALITY_HD_HIGH = 6
QUALITY_HD_LOW = 5
QUALITY_VALUES = {"qvga_high": 2, "vga_high": 4, "hd_high": 6, "hd_low": 5}

PTZ_STOP = 0
PTZ_UP = 1
PTZ_DOWN = 2
PTZ_LEFT = 3
PTZ_RIGHT = 4
PTZ_LEFT_UP = 5
PTZ_LEFT_DOWN = 6
PTZ_RIGHT_UP = 7
PTZ_RIGHT_DOWN = 8
PTZ_ZOOM_IN = 9
PTZ_ZOOM_OUT = 10
PTZ_AUTO_SCAN = 11
PTZ_PRESET_POINT = 12
PTZ_SET_PRESET_POINT = 13
PTZ_CALIBRATION = 16

CODEC_H264 = 3


class DeviceInfo:
    def __init__(self, raw: bytes):
        self.raw = raw
        self.model = raw[0:16].split(b"\x00")[0].decode("ascii", "replace")
        self.vendor = raw[16:32].split(b"\x00")[0].decode("ascii", "replace")
        self.fw_version_raw = raw[32:36]
        # displayed reversed: b[3]*1000 + b[2]*100 + b[1]*10 + b[0]
        self.fw_version = (raw[35] * 1000 + raw[34] * 100 + raw[33] * 10 + raw[32])
        self.api_version = struct.unpack_from("<I", raw, 36)[0]
        self.sd_total = struct.unpack_from("<I", raw, 40)[0]
        self.sd_free = struct.unpack_from("<I", raw, 44)[0]
        self.sd_status = raw[48]
        self.need_upgrade = raw[49]

    def __repr__(self):
        return (f"<DeviceInfo model={self.model} fw={self.fw_version / 1000:.3f} "
                f"sd_total={self.sd_total} sd_free={self.sd_free if hasattr(self, 'sd_free') else self.sd_free}>")


class OMGuardCamera:
    """Client for one camera. Usage:

        cam = OMGuardCamera("<security code>")     # required, no default
        cam.connect_lan("192.168.1.123", did="GMAPP4-123456-ABCED")   # or autodiscover
        print(cam.device_info)
        cam.start_video()                                          # frames -> on_video
        cam.ptz(PTZ_LEFT, 5)
        cam.stop()
    """

    def __init__(self, password: str = "", on_video=None, on_audio=None,
                 on_event=None, on_playback=None, verbose: bool = False):
        self.password = password
        self.on_video = on_video          # callable(FrameHead, h264_payload)
        self.on_audio = on_audio          # callable(FrameHead, pcm_payload)
        self.on_event = on_event          # callable(ioCtrlType, payload)
        self.on_playback = on_playback    # callable(streamIOType, FrameHead, payload)
        self.verbose = verbose

        self.pppp: PPPPSession | None = None
        self.codec: session_mod.SessionCodec | None = None
        self.device_info: DeviceInfo | None = None
        self.session_key: bytes | None = None
        self.authorized = False

        self._video_running = False
        self._audio_running = False
        self._av_thread = None
        self._playback_running = False
        self._playback_thread = None
        self._adpcm = ImaAdpcmDecoder(8000)
        self._cond = threading.Condition()
        self._resp_waiters: dict[int, int] = {}    # ioctrl_type -> pending waiter count
        self._resp_payloads: dict[int, list] = {}  # ioctrl_type -> queued payloads (fifo)

    # ------------------------------------------------------------- connection
    def connect_lan(self, target_ip: str | None = None, did: str | None = None,
                    timeout: float = 4.0, auth_timeout: float = 20.0) -> DiscoveredCamera | None:
        """Discover cameras on the LAN, connect, run the auth handshake.

        auth_timeout: the camera can be slow to start the auth challenge after a
        cold boot (SD indexing); 8 s proved too short, so we default to 20 s."""
        self.pppp = PPPPSession()
        cams = self.pppp.discover(timeout=timeout, target_ip=target_ip)
        if did:
            cams = [c for c in cams if c.did == did]
        if not cams and not target_ip:
            # no target IP: fall back to WAI discovery (UDP 7200)
            cams = self.pppp.discover_wai(timeout=timeout)
            if did:
                cams = [c for c in cams if c.did == did]
        if not cams:
            self.pppp.close()
            self.pppp = None
            return None
        cam = cams[0]
        if not self.pppp.connect(cam):
            self.pppp.close()
            self.pppp = None
            return None
        self.codec = session_mod.SessionCodec(b"\x00" * 16)
        self._start_ioctrl_thread()
        # Client-initiated auth start (the app sends SIO_TYPE_AUTH_REQ with an
        # all-zero AuthHead; without it the camera may never push a challenge,
        # e.g. right after a cold boot, and closes the session after ~8 s).
        auth_req = self.codec.build_auth_request()
        deadline = time.time() + auth_timeout
        while not self._wait_authorized(timeout=3.0):
            if time.time() >= deadline or not self.pppp:
                break
            try:
                self.pppp.write(CH_IOCTRL, auth_req)
            except Exception:
                break
        if not self.authorized:
            self.stop()
            return None
        # GM devices push GET_DEVINFO_RESP shortly after auth; wait a bit for it
        self.device_info = self.get_device_info(timeout=8.0)
        if self.device_info is None:
            # maybe it arrived late and is cached by the rx thread
            with self._cond:
                lst = self._resp_payloads.get(ioctrl.GET_DEVINFO_RESP)
                if lst:
                    self.device_info = DeviceInfo(lst.pop(0))
        return cam

    @property
    def did(self) -> str | None:
        return self.pppp.camera.did if self.pppp and self.pppp.camera else None

    # ------------------------------------------------------------- auth
    def _wait_authorized(self, timeout: float = 8.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.authorized:
                return True
            time.sleep(0.05)
        return False

    def _handle_auth_packet(self, stream_io_type: int, pkt: bytes) -> None:
        """Plaintext auth packets (SIO_TYPE_AUTH=1 / SIO_TYPE_AUTH_REQ=6)."""
        auth_type, data = session_mod.SessionCodec.parse_auth_packet(pkt)
        if auth_type == ioctrl.AUTH_TYPE_REQ and len(data) >= 16:
            challenge = data[:16]
            resp = self.codec.build_auth_resp(challenge, self.password)
            self.pppp.write(CH_IOCTRL, resp)
            if self.verbose:
                print("[auth] challenge received, response sent")
        elif auth_type == ioctrl.AUTH_TYPE_OK and len(data) >= 16:
            blob = data[:16]
            self.session_key = self.codec.session_key_from_ok(blob, self.password)
            self.authorized = True
            if self.verbose:
                print("[auth] session key acquired")
        elif auth_type == ioctrl.AUTH_TYPE_FAILED:
            raise PermissionError("wrong password (AUTH_TYPE_FAILED)")

    # ------------------------------------------------------------- IOCTRL layer
    def send_ioctrl(self, io_ctrl_type: int, payload: bytes = b"") -> None:
        pkt = self.codec.build_ioctrl(io_ctrl_type, payload)
        self.pppp.write(CH_IOCTRL, pkt)

    def request_ioctrl(self, io_ctrl_type: int, payload: bytes = b"", timeout: float = 4.0,
                       resp_type: int | None = None) -> bytes | None:
        """Send an IOCTRL and wait for its response payload."""
        want = resp_type if resp_type is not None else io_ctrl_type + 1
        with self._cond:
            self._resp_waiters[want] = self._resp_waiters.get(want, 0) + 1
        try:
            self.send_ioctrl(io_ctrl_type, payload)
            deadline = time.time() + timeout
            with self._cond:
                while True:
                    store = self._resp_payloads.get(want)
                    if store:
                        return store.pop(0)
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        return None
                    self._cond.wait(min(remaining, 0.25))
        finally:
            with self._cond:
                self._resp_waiters[want] = max(0, self._resp_waiters.get(want, 1) - 1)
                self._cond.notify_all()

    def _start_ioctrl_thread(self) -> None:
        self._ioctrl_thread = threading.Thread(target=self._ioctrl_loop, daemon=True)
        self._ioctrl_thread.start()

    def _ioctrl_loop(self) -> None:
        while self.pppp and not self.pppp.closed:
            try:
                head4 = self.pppp.read_exact(CH_IOCTRL, 4, timeout=0.5)
            except TimeoutError:
                continue
            size, sio_type = framing.unpack_stream_head(head4)
            rest = self.pppp.read_exact(CH_IOCTRL, size, timeout=2.0)
            pkt = head4 + rest
            if sio_type in (framing.SIO_TYPE_AUTH, framing.SIO_TYPE_AUTH_REQ):
                try:
                    self._handle_auth_packet(sio_type, pkt)
                except PermissionError:
                    if self.verbose:
                        print("[auth] AUTH_TYPE_FAILED (wrong password)")
                except Exception as e:
                    if self.verbose:
                        print(f"[auth] handler error: {e!r}")
                continue
            try:
                fh, ih, payload = self.codec.parse_frame(sio_type, rest)
            except ValueError as e:
                if self.verbose:
                    print("[ioctrl] parse error:", e)
                continue
            if ih is not None:
                try:
                    self._dispatch_ioctrl(ih.io_ctrl_type, payload)
                except Exception as e:  # a bad callback must not kill the session
                    if self.verbose:
                        print(f"[ioctrl] dispatch error for "
                              f"{ioctrl.name_of(ih.io_ctrl_type)}: {e!r}")
            elif fh is not None and sio_type == framing.SIO_TYPE_AUDIO and self.on_audio:
                self.on_audio(fh, payload)

    def _dispatch_ioctrl(self, io_ctrl_type: int, payload: bytes) -> None:
        if self.verbose:
            print(f"[ioctrl] RX {ioctrl.name_of(io_ctrl_type)} ({len(payload)}B)")
        with self._cond:
            self._resp_payloads.setdefault(io_ctrl_type, []).append(payload)
            self._cond.notify_all()
        if io_ctrl_type == ioctrl.EVENT_NOTIFY and self.on_event:
            self.on_event(io_ctrl_type, payload)
        if io_ctrl_type == ioctrl.GET_PICTURE_RESP and self.on_event:
            self.on_event(io_ctrl_type, payload)

    # ------------------------------------------------------------- commands
    def get_device_info(self, timeout: float = 8.0) -> DeviceInfo | None:
        """Wait for the device's devinfo (GM devices push it after auth; we also
        poll with explicit IOCTRL 5 requests as a fallback)."""
        deadline = time.time() + timeout
        sent = 0
        while time.time() < deadline:
            with self._cond:
                lst = self._resp_payloads.get(ioctrl.GET_DEVINFO_RESP)
                if lst:
                    return DeviceInfo(lst.pop(0))
            if time.time() > deadline - timeout + 1.0 + sent * 3.0 and sent < 2:
                self.send_ioctrl(ioctrl.GET_DEVINFO_REQ, b"\x00" * 4)
                sent += 1
            time.sleep(0.1)
        return None

    def admin_login(self, password: str | None = None, timeout: float = 3.0) -> bool:
        """IOCTRL 47 with the admin password (or the master unlock string)."""
        pwd = (password or self.password).encode()[:32]
        payload = pwd.ljust(40, b"\x00")
        resp = self.request_ioctrl(ioctrl.AUTH_ADMIN_PASSWORD_REQ, payload, timeout=timeout,
                                   resp_type=ioctrl.AUTH_ADMIN_PASSWORD_RESP)
        return bool(resp) and resp[0] == 0

    # ---------------------------------------------------------- settings (verified)
    def get_detect_mode(self, timeout: float = 4.0) -> int | None:
        """GET_DETECT_MODE (67/68). Byte[4] LE32: 0=off, 1=PIR, 3=software, 11=IPD."""
        resp = self.request_ioctrl(ioctrl.GET_DETECT_MODE_REQ, b"\x00" * 8,
                                   timeout=timeout, resp_type=ioctrl.GET_DETECT_MODE_RESP)
        return int.from_bytes(resp[4:8], "little") if resp and len(resp) >= 8 else None

    def get_motion_sensitivity(self, timeout: float = 4.0) -> tuple[int, int] | None:
        """GET_MOTION_SENSITIVITY (77/78), 2-byte request! Resp [0]=day, [1]=night,
        camera scale 0..100 (UI progress = 100 - value). Verified live: 25/20."""
        resp = self.request_ioctrl(ioctrl.GET_MOTION_SENSITIVITY_REQ, b"\x00" * 2,
                                   timeout=timeout, resp_type=ioctrl.GET_MOTION_SENSITIVITY_RESP)
        return (resp[0], resp[1]) if resp and len(resp) >= 2 else None

    def set_motion_sensitivity(self, day: int, night: int, timeout: float = 4.0) -> bool:
        """SET_MOTION_SENSITIVITY (75/76), 2-byte payload [day, night] (0..100,
        inverted vs. the app's seekbar: value = 100 - progress)."""
        payload = bytes([max(0, min(100, day)), max(0, min(100, night))])
        resp = self.request_ioctrl(ioctrl.SET_MOTION_SENSITIVITY_REQ, payload,
                                   timeout=timeout, resp_type=ioctrl.SET_MOTION_SENSITIVITY_RESP)
        return resp is not None

    def set_detect_mode(self, mode: int, timeout: float = 4.0) -> bool:
        """SET_DETECT_MODE (65/66). The mode value goes into byte[4] as LE32
        (verified live: 0=off, 1=PIR on GMAPP4)."""
        payload = bytearray(8)
        payload[4:8] = int(mode).to_bytes(4, "little")
        resp = self.request_ioctrl(ioctrl.SET_DETECT_MODE_REQ, bytes(payload),
                                   timeout=timeout, resp_type=ioctrl.SET_DETECT_MODE_RESP)
        return bool(resp) and int.from_bytes(resp[4:8], "little") == mode

    def get_video_quality(self, timeout: float = 4.0) -> int | None:
        """GET_VIDEO_PARAMETER (25/26). Byte[2] = quality (5=HD high, 2=VGA high)."""
        resp = self.request_ioctrl(ioctrl.GET_VIDEO_PARAMETER_REQ, b"\x00" * 8,
                                   timeout=timeout, resp_type=ioctrl.GET_VIDEO_PARAMETER_RESP)
        return resp[2] if resp and len(resp) >= 3 else None

    def set_video_quality(self, quality: int, timeout: float = 4.0) -> int | None:
        """SET_VIDEO_PARAMETER (23/24), app layout: [0]=0, [1]=1, [2]=quality.
        (NOT the GET bytes! Verified live: 5 -> 2 -> 5 round-trip.)"""
        payload = bytearray(8)
        payload[1] = 1
        payload[2] = quality & 0xFF
        return self.request_ioctrl(ioctrl.SET_VIDEO_PARAMETER_REQ, bytes(payload),
                                   timeout=timeout, resp_type=ioctrl.SET_VIDEO_PARAMETER_RESP)

    def format_sd_card(self, storage: int = 0, timeout: float = 60.0) -> int | None:
        """FORMATEXTSTORAGE (39/40). Returns the result byte:
        0=SUCC 1=NO_SDCARD 2=READ_ONLY 3=HW_ERR 4=FAIL 5=REBOOT 255=NO_SUPPORT."""
        payload = bytearray(8)
        payload[0] = storage & 0xFF
        resp = self.request_ioctrl(ioctrl.FORMATEXTSTORAGE_REQ, bytes(payload),
                                   timeout=timeout, resp_type=ioctrl.FORMATEXTSTORAGE_RESP)
        if resp and len(resp) >= 2:
            r = resp[1]
            return r - 256 if r > 127 else r
        return None

    def _ensure_av_thread(self) -> None:
        if self._av_thread is None or not self._av_thread.is_alive():
            self._av_thread = threading.Thread(target=self._av_loop, daemon=True)
            self._av_thread.start()

    def start_video(self, cam_index: int = 0, quality: int = QUALITY_VGA_HIGH,
                    audio_notify: int = 0) -> None:
        payload = bytearray(8)
        payload[0] = cam_index
        payload[4] = quality
        payload[5] = audio_notify
        self.send_ioctrl(ioctrl.VIDEO_START, bytes(payload))
        self._video_running = True
        self._ensure_av_thread()

    def stop_video(self) -> None:
        payload = bytearray(8)
        payload[0] = 0
        self.send_ioctrl(ioctrl.VIDEO_STOP, bytes(payload))
        self._video_running = False

    def start_audio(self, cam_index: int = 0, quality: int = 0,
                    audio_notify: int = 0) -> None:
        """IOCTRL 3: start the device->client audio stream."""
        payload = bytearray(8)
        payload[0] = cam_index
        payload[4] = quality
        payload[5] = audio_notify
        self._adpcm.reset(0, 0)
        self._audio_running = True
        self.send_ioctrl(ioctrl.AUDIO_START, bytes(payload))
        self._ensure_av_thread()

    def stop_audio(self) -> None:
        payload = bytearray(8)
        payload[0] = 0
        self.send_ioctrl(ioctrl.AUDIO_STOP, bytes(payload))
        self._audio_running = False

    def ptz(self, action: int, param: int = 0) -> None:
        payload = bytearray(8)
        payload[0] = action
        payload[1] = param
        self.send_ioctrl(ioctrl.PTZ_COMMAND, bytes(payload))

    def _av_loop(self) -> None:
        while (self._video_running or self._audio_running) \
                and self.pppp and not self.pppp.closed:
            try:
                head4 = self.pppp.read_exact(CH_AVDATA_DTOC, 4, timeout=0.5)
            except TimeoutError:
                continue
            size, sio_type = framing.unpack_stream_head(head4)
            try:
                rest = self.pppp.read_exact(CH_AVDATA_DTOC, size, timeout=2.0)
            except TimeoutError:
                continue
            try:
                fh, ih, payload = self.codec.parse_frame(sio_type, rest)
            except ValueError as e:
                if self.verbose:
                    print("[av] parse error:", e)
                continue
            if fh is None:
                continue
            if sio_type == framing.SIO_TYPE_VIDEO and self.on_video:
                self.on_video(fh, payload)
            elif sio_type == framing.SIO_TYPE_AUDIO:
                if not self.on_audio:
                    continue
                if fh.codec_id == CODEC_A_ADPCM:
                    pcm = self._adpcm.decode_block(payload, fh.codec_para2,
                                                   fh.codec_para1)
                    self.on_audio(fh, pcm)
                else:  # PCM (1279) or unknown codec: pass through
                    self.on_audio(fh, payload)

    # ------------------------------------------------------------- events / playback
    def list_events(self, start_ms: int, end_ms: int, event_type: int = 0,
                    cam_index: int = 0, timeout: float = 4.0) -> list[events.EventRecord]:
        """Query the device's SD event list between two UTC millisecond stamps.
        Handles the endFlag-0xFF pagination."""
        start = events.pack_daytime_utc(start_ms)
        end = events.pack_daytime_utc(end_ms)
        records: list[events.EventRecord] = []
        lo = start_ms
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = self.request_ioctrl(ioctrl.LISTEVENT_REQ,
                                      events.build_listevent_req(cam_index, start, end, event_type),
                                      timeout=4.0, resp_type=ioctrl.LISTEVENT_RESP)
            if raw is None:
                break
            page, more = events.parse_listevent_resp(raw)
            records.extend(page)
            if not more or not page:
                break
            # shrink the window: continue from the last record's timestamp + 1 s
            last = page[-1].time
            next_ms = int(datetime(last["year"], last["month"], last["day"],
                                   last["hour"], last["minute"], max(last["second"], 0),
                                   tzinfo=timezone.utc).timestamp() * 1000) + 1000
            end = events.pack_daytime_utc(next_ms)
            end_ms = next_ms
        return records

    def playback_start(self, event_ms: int, cam_index: int = 0,
                       timeout: float = 5.0) -> dict | None:
        """Start playing back the event closest to event_ms on channel 3."""
        return self.playback_start_raw(events.pack_daytime_utc(event_ms), cam_index,
                                       timeout)

    def playback_start_raw(self, daytime: bytes, cam_index: int = 0,
                           timeout: float = 5.0) -> dict | None:
        """IOCTRL 7 PLAY_START with exact DayTime bytes (e.g. from an event push)."""
        req = events.build_playcontrol_req(cam_index, events.PLAY_START, daytime)
        self._playback_running = True
        self._ensure_playback_thread()
        raw = self.request_ioctrl(ioctrl.RECORD_PLAYCONTROL_REQ, req,
                                  timeout=timeout, resp_type=ioctrl.RECORD_PLAYCONTROL_RESP)
        return events.parse_playcontrol_resp(raw) if raw else None

    def playback_stop(self, cam_index: int = 0) -> dict | None:
        req = events.build_playcontrol_req(cam_index, events.PLAY_STOP,
                                           events.pack_daytime_utc(0))
        raw = self.request_ioctrl(ioctrl.RECORD_PLAYCONTROL_REQ, req,
                                  timeout=3.0, resp_type=ioctrl.RECORD_PLAYCONTROL_RESP)
        self._playback_running = False
        return events.parse_playcontrol_resp(raw) if raw else None

    def _ensure_playback_thread(self) -> None:
        if self._playback_thread is None or not self._playback_thread.is_alive():
            self._playback_thread = threading.Thread(target=self._playback_loop, daemon=True)
            self._playback_thread.start()

    def _playback_loop(self) -> None:
        while self._playback_running and self.pppp and not self.pppp.closed:
            try:
                head4 = self.pppp.read_exact(CH_PLAYBACK, 4, timeout=0.5)
            except TimeoutError:
                continue
            size, sio_type = framing.unpack_stream_head(head4)
            try:
                rest = self.pppp.read_exact(CH_PLAYBACK, size, timeout=3.0)
            except TimeoutError:
                continue
            try:
                fh, ih, payload = self.codec.parse_frame(sio_type, rest)
            except ValueError as e:
                if self.verbose:
                    print("[playback] parse error:", e)
                continue
            if self.on_playback and fh is not None:
                self.on_playback(sio_type, fh, payload)

    # ------------------------------------------------------------- teardown
    def stop(self) -> None:
        self._video_running = False
        self._audio_running = False
        self._playback_running = False
        if self.pppp:
            self.pppp.close()
        self.authorized = False
