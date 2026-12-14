"""OMGuard OS runtime for Home Assistant.

One shared PPPP session serves everything:
  - the embedded H264-over-HTTP source (live view, streamed only while a
    viewer is connected)
  - the coordinator polling (device info / SD / PIR events)

Design rules (the camera is a battery device that accepts ONE client at a time
and has a cooldown after a session closes):
  * the video-pump thread owns the connection lifecycle; it reconnects with
    pauses and never raises
  * poll() never connects — it uses the current session or reports
    "unavailable"; failures flag the pump for a reconnect
  * every blocking call is bounded by timeouts; no exceptions ever escape
  * unreachable camera == entities show "unavailable", zero log spam
"""
from __future__ import annotations

import logging
import threading
import time

from .const import MOTION_ACTIVE_SECONDS, VIDEO_QUALITY
from .vendor.omguard import events as om_events
from .vendor.omguard.camera import OMGuardCamera
from .vendor.omguard import h264_http_server

_LOGGER = logging.getLogger(__name__)

CONNECT_TIMEOUT = 4.0          # PPPP discovery/connect
AUTH_TIMEOUT = 8.0             # auth handshake wait
RETRY_PAUSE_OFFLINE = 15.0     # pause between connect rounds while camera is gone
RETRY_PAUSE_DROP = 5.0         # pause after a session drop
VIDEO_STALL_SECONDS = 15.0     # no frames while streaming -> session is dead
IDLE_VIDEO_STOP = 30.0         # stop video after the last viewer left


def _event_key(rec: om_events.EventRecord) -> tuple:
    t = rec.time
    return (t["year"], t["month"], t["day"], t["hour"], t["minute"], t["second"])


class OMGuardRuntime:
    """Owns the single camera session, the H264 source server and the status cache."""

    def __init__(self, host: str, password: str, stream_port: int = 8554):
        self.host = host
        self.password = password
        self.stream_port = stream_port
        self.source = h264_http_server.H264HTTPServer(bind="127.0.0.1",
                                                      port=stream_port,
                                                      verbose=True, max_clients=6)
        self._cam: OMGuardCamera | None = None
        self._cam_lock = threading.Lock()
        self._stopping = threading.Event()
        self._reconnect_needed = threading.Event()
        self._pump_thread: threading.Thread | None = None

        # status for entities (updated by poll())
        self.motion_until = 0.0          # epoch: motion sensor is on until this
        self.last_event: dict | None = None
        self._event_keys_known = False
        self._known_keys: set[tuple] = set()

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self.source.start()
        self._pump_thread = threading.Thread(target=self._video_loop,
                                             name="omguard-video", daemon=True)
        self._pump_thread.start()

    def stop(self) -> None:
        self._stopping.set()
        try:
            self.source.stop()
        except Exception:            # noqa: BLE001 — shutdown must never raise
            pass
        with self._cam_lock:
            cam = self._cam
        if cam is not None:
            try:
                cam.stop()
            except Exception:        # noqa: BLE001
                pass
        if self._pump_thread is not None:
            self._pump_thread.join(timeout=12)

    # ------------------------------------------------------------ video pump
    def _connect_once(self) -> OMGuardCamera | None:
        """One bounded connect attempt; None when the camera is unreachable."""
        cam = OMGuardCamera(self.password)
        try:
            cam.connect_lan(target_ip=self.host, timeout=CONNECT_TIMEOUT,
                            auth_timeout=AUTH_TIMEOUT)
        except Exception as e:       # noqa: BLE001
            _LOGGER.warning("omguard: connect to %s failed: %r", self.host, e)
            cam = None
        if cam is None or not cam.authorized:
            _LOGGER.info("omguard: camera %s not authorized (attempt failed)",
                         self.host)
            try:
                if cam is not None:
                    cam.stop()
            except Exception:        # noqa: BLE001
                pass
            return None
        _LOGGER.info("omguard: connected to %s", self.host)
        return cam

    def _video_loop(self) -> None:
        """Session supervisor. Keeps exactly one authenticated session alive,
        streams video only while a viewer is connected to the H264 source."""
        while not self._stopping.is_set():
            cam = self._connect_once()
            if cam is None:
                self._stopping.wait(RETRY_PAUSE_OFFLINE)
                continue
            with self._cam_lock:
                self._cam = cam
            stats = {"n": 0, "t": time.time()}

            def on_video(fh, payload, _stats=stats):
                _stats["n"] += 1
                _stats["t"] = time.time()
                self.source.submit_frame(fh.flag, fh.timestamp, payload)

            streaming = False
            idle_since: float | None = None
            try:
                cam.on_video = on_video
                while not self._stopping.is_set():
                    want = self.source.client_connected
                    if want and not streaming:
                        _LOGGER.info("omguard: viewer connected -> start_video")
                        try:
                            cam.start_video(0, VIDEO_QUALITY, 0)
                            streaming = True
                            idle_since = None
                        except Exception as e:   # noqa: BLE001
                            _LOGGER.warning("omguard: start_video failed: %r", e)
                            break               # dead session -> reconnect below
                    elif not want and streaming:
                        if idle_since is None:
                            idle_since = time.time()
                        elif time.time() - idle_since > IDLE_VIDEO_STOP:
                            _LOGGER.info("omguard: no viewer for %.0fs -> stop_video",
                                         IDLE_VIDEO_STOP)
                            try:
                                cam.stop_video()
                            except Exception:   # noqa: BLE001
                                pass
                            streaming = False
                            idle_since = None
                    if streaming and stats["n"] > 0 \
                            and time.time() - stats["t"] > VIDEO_STALL_SECONDS:
                        _LOGGER.info("omguard: video stalled (%d frames so far) -> reconnect",
                                     stats["n"])
                        break               # stall -> session is dead
                    if self._reconnect_needed.is_set():
                        _LOGGER.info("omguard: poll requested reconnect")
                        break               # polling asked for a fresh session
                    self._stopping.wait(2.0)
            except Exception as e:          # noqa: BLE001 — never escape the pump
                _LOGGER.warning("omguard: video loop error: %r", e)
            finally:
                try:
                    cam.stop()
                except Exception:            # noqa: BLE001
                    pass
                with self._cam_lock:
                    self._cam = None
            self._reconnect_needed.clear()
            self._stopping.wait(RETRY_PAUSE_DROP)

    # ------------------------------------------------------------ polling
    def poll(self) -> dict:
        """Coordinator update. Never connects and never raises; when the
        camera/session is unavailable it simply reports available=False."""
        out: dict = {
            "available": False,
            "model": None,
            "fw_version": None,
            "sd_total": None,
            "sd_free": None,
            "detect_mode": None,
            "new_events": [],
            "motion_until": self.motion_until,
            "last_event": self.last_event,
        }
        with self._cam_lock:
            cam = self._cam
        if cam is None or not cam.authorized or self._stopping.is_set():
            return out
        try:
            info = cam.get_device_info(timeout=6.0)
            if info is None:
                raise ConnectionError("no devinfo response")
            mode = cam.get_detect_mode(timeout=5.0)
            now_ms = int(time.time() * 1000)
            recs = cam.list_events(now_ms - 24 * 3600 * 1000, now_ms,
                                   event_type=om_events.EVENT_ALL, timeout=6.0)
        except Exception:                # noqa: BLE001 — camera became unreachable
            self._reconnect_needed.set()
            return out

        new: list[dict] = []
        keys = {_event_key(r) for r in recs}
        if self._event_keys_known:
            for rec in recs:
                k = _event_key(rec)
                if k not in self._known_keys:
                    entry = {
                        "time": om_events.daytime_str(rec.time),
                        "record_type": rec.event_type,
                        "epoch": time.mktime((rec.time["year"], rec.time["month"],
                                              rec.time["day"], rec.time["hour"],
                                              rec.time["minute"],
                                              max(rec.time["second"], 0), 0, 0, -1)),
                    }
                    new.append(entry)
                    self.last_event = entry
                    self.motion_until = time.time() + MOTION_ACTIVE_SECONDS
        self._known_keys = keys
        self._event_keys_known = True

        out.update({
            "available": True,
            "model": info.model,
            "fw_version": info.fw_version,
            "sd_total": info.sd_total,
            "sd_free": info.sd_free,
            "detect_mode": mode,
            "new_events": new,
            "motion_until": self.motion_until,
            "last_event": self.last_event,
        })
        if new:
            _LOGGER.info("omguard: %d new event(s), latest %s", len(new),
                         new[-1]["time"])
        return out

    # ------------------------------------------------------------ commands
    def set_pir(self, enabled: bool) -> bool:
        with self._cam_lock:
            cam = self._cam
        if cam is None or not cam.authorized:
            return False
        try:
            return bool(cam.set_detect_mode(1 if enabled else 0))
        except Exception:                # noqa: BLE001
            self._reconnect_needed.set()
            return False

    @property
    def stream_url(self) -> str:
        return self.source.url
