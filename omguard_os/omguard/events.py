"""
OMGuard OS — event list & playback structures
Ex_DayTime_t (8 bytes): year u16 LE, month (1-based), day, wday, hour, minute, second
LISTEVENT_REQ (10) / LISTEVENT_RESP (11), RECORD_PLAYCONTROL_REQ (7) / RESP (8).
Spec: docs/PROTOCOL_JSW_IOCTRL.md §6.5 / §6.5b
"""
from __future__ import annotations
import struct
from dataclasses import dataclass
from datetime import datetime

# ---- event types (IOCTRL_EVENT_*) -------------------------------------------
EVENT_ALL = 0
EVENT_MD = 1            # motion detect
EVENT_IOALARM = 2
EVENT_VIDEOLOST = 3
EVENT_VIDEORESUME = 4
EVENT_SD_EXCEP = 5

# ---- playback commands (RECORD_PLAYCONTROL_REQ) ------------------------------
PLAY_START = 0
PLAY_PAUSE = 1
PLAY_RESUME = 2
PLAY_STOP = 3
PLAY_END = 4
DL_UPDATE_STATE = 15
DL_START = 16
DL_PAUSE = 17
DL_RESUME = 18
DL_CANCEL = 19
DL_END = 20
DL_FAILURE = 21
DL_INTEGRITY_FAILURE = 22


def pack_daytime(year: int, month: int, day: int, hour: int, minute: int,
                 second: int, wday: int = 0) -> bytes:
    """Pack Ex_DayTime_t (8 bytes). wday is advisory; devices tolerate 0."""
    return struct.pack("<HBBBBBB", year, month, day, wday, hour, minute, second)


def pack_daytime_utc(ms: int) -> bytes:
    """Ex_DayTime_t from milliseconds since epoch (UTC, as the app does)."""
    dt = datetime.utcfromtimestamp(ms / 1000.0)
    return pack_daytime(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def unpack_daytime(buf: bytes) -> dict:
    year, month, day, wday, hour, minute, second = struct.unpack_from("<HBBBBBB", buf, 0)
    return {"year": year, "month": month, "day": day, "wday": wday,
            "hour": hour, "minute": minute, "second": second}


def daytime_str(d: dict) -> str:
    return (f"{d['year']:04d}-{d['month']:02d}-{d['day']:02d} "
            f"{d['hour']:02d}:{d['minute']:02d}:{d['second']:02d}")


@dataclass
class EventRecord:
    time: dict           # Ex_DayTime_t fields
    event_type: int
    status: int

    def __repr__(self):
        names = {0: "ALL", 1: "MD", 2: "IOALARM", 3: "VIDEOLOST",
                 4: "VIDEORESUME", 5: "SD_EXCEP"}
        t = names.get(self.event_type, str(self.event_type))
        return f"<Event {daytime_str(self.time)} {t}>"


def parse_event_notify(payload: bytes) -> dict:
    """EVENT_NOTIFY (IOCTRL 12), 24 bytes device push:
    [0..3] channel LE32, [4..7] eventType LE32, [8..15] Ex_DayTime_t, [16..23] reserved."""
    if len(payload) < 16:
        raise ValueError(f"EVENT_NOTIFY too short: {len(payload)}B")
    return {
        "channel": int.from_bytes(payload[0:4], "little"),
        "event_type": int.from_bytes(payload[4:8], "little"),
        "time": unpack_daytime(payload[8:16]),
        "raw": payload,
    }


def build_listevent_req(cam_index: int, start: bytes, end: bytes,
                        event_type: int = 0, param: int = 0) -> bytes:
    """LISTEVENT_REQ (IOCTRL 10), 24 bytes, UTC flag set."""
    b = bytearray(24)
    struct.pack_into("<I", b, 0, cam_index)
    b[4] = event_type
    b[5] = param
    b[6] = 1                                   # UTC flag
    b[8:16] = start
    b[16:24] = end
    return bytes(b)


def parse_listevent_resp(payload: bytes) -> tuple[list[EventRecord], bool]:
    """-> (records, more_following). endFlag 0xFF means more pages."""
    if len(payload) < 12:
        return [], False
    end_flag = payload[9]
    count = payload[10]
    records: list[EventRecord] = []
    off = 12
    for _ in range(count):
        if off + 12 > len(payload):
            break
        rec = EventRecord(unpack_daytime(payload[off:off + 8]),
                          payload[off + 8], payload[off + 9])
        records.append(rec)
        off += 12
    return records, end_flag == 0xFF


def build_playcontrol_req(cam_index: int, cmd: int, daytime: bytes) -> bytes:
    """RECORD_PLAYCONTROL_REQ (IOCTRL 7): parseConent(camIndex, camIndex, cmd, utc)."""
    b = bytearray(24)
    struct.pack_into("<I", b, 0, cam_index)
    struct.pack_into("<I", b, 4, cmd)
    b[12:20] = daytime
    b[20] = 1
    b[21] = cam_index
    return bytes(b)


def build_download_event_req(cam_index: int, daytime: bytes, file_idx: int = 0,
                             utc_flag: int = 0) -> bytes:
    """Sensor-cam variant (IOCTRL 188): parseSensorConent — for CO*/DO* devices."""
    b = bytearray(24)
    struct.pack_into("<I", b, 0, cam_index)
    b[9] = 1
    b[10] = 1
    b[11] = 0
    b[12:20] = daytime
    b[20] = file_idx
    b[21] = 0
    b[22] = utc_flag
    b[23] = 0
    return bytes(b)


def parse_playcontrol_resp(payload: bytes) -> dict:
    """RECORD_PLAYCONTROL_RESP (8), 12 bytes:
    [0..1] cmd u16 LE, [2..3] percentage u16 LE, [4] result,
    [6..7] file_packet u16 LE, [8..11] file_size u32 LE."""
    cmd, pct = struct.unpack_from("<HH", payload, 0)
    result = payload[4]
    file_packet = struct.unpack_from("<H", payload, 6)[0] if len(payload) >= 8 else 0
    file_size = struct.unpack_from("<I", payload, 8)[0] if len(payload) >= 12 else 0
    return {"cmd": cmd, "percentage": pct, "result": result,
            "file_packet": file_packet, "file_size": file_size}
