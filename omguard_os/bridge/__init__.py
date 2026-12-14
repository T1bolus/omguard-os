"""OMGuard OS — bridge subpackage.

Bridges between the proprietary camera protocol (omguard package) and
standard streaming protocols that off-the-shelf players understand.

Currently: RTSP live view (rtsp_bridge.RTSPBridge).
"""
from .rtsp_bridge import RTSPBridge, RTSPServer

__all__ = ["RTSPBridge", "RTSPServer"]
