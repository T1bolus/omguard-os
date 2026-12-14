"""Constants for the OMGuard OS Home Assistant integration."""
from __future__ import annotations

DOMAIN = "omguard"

# bus event fired for every new PIR/recording event
EVENT_OMGUARD_EVENT = "omguard_event"

CONF_HOST = "host"
CONF_PASSWORD = "password"
CONF_STREAM_PORT = "stream_port"
CONF_POLL_INTERVAL = "poll_interval"

DEFAULT_HOST = ""
DEFAULT_PASSWORD = ""
DEFAULT_STREAM_PORT = 8554
DEFAULT_POLL_INTERVAL = 30
MIN_POLL_INTERVAL = 10
MAX_POLL_INTERVAL = 600

# how long the motion binary sensor stays "on" after a new event (seconds)
MOTION_ACTIVE_SECONDS = 120

# camera AV quality (JSW value: 2 = VGA high, 5 = HD high)
VIDEO_QUALITY = 4
