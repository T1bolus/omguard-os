"""Live-view camera entity (served by the embedded H264-over-HTTP source)."""
from __future__ import annotations

import logging

from homeassistant.components.camera import Camera, CameraEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import EVENT_HOMEASSISTANT_STARTED, HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .runtime import OMGuardRuntime

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    data = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OMGuardCameraEntity(data["runtime"], entry)])


class OMGuardCameraEntity(Camera):
    """Live view via the integration's embedded H264-over-HTTP source.

    The source runs inside HA (bound to 127.0.0.1 only, never reachable from
    outside) and is fed from the single shared PPPP session; video is only
    streamed while a viewer is connected.
    """

    _attr_has_entity_name = True
    _attr_name = "Live view"
    _attr_supported_features = CameraEntityFeature.STREAM
    # We have no JPEG decoder in the integration: HA generates stills from the
    # live stream itself (async_get_stream_image -> async_create_stream).
    use_stream_for_stills = True

    def __init__(self, runtime: OMGuardRuntime, entry: ConfigEntry) -> None:
        super().__init__()
        self._runtime = runtime
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}-camera"
        # The embedded source streams raw H264 over HTTP on 127.0.0.1 —
        # libav detects the Annex-B format from the bytes, no transport
        # options needed.  use_wallclock_as_timestamps: HA's stream worker
        # silently DISCARDS packets whose dts <= previous dts (stream/worker.py
        # TimestampValidator) -> master playlist never gets segment #2 -> 60 s
        # hang -> 404 -> the frontend spinner with ZERO log lines. P2P cameras
        # with coarse frame timestamps hit exactly this (Tapo hard-codes this
        # option for the same reason; generic exposes it as "may correct
        # segmenting issues").
        self.stream_options = {
            "use_wallclock_as_timestamps": True,
        }

    async def stream_source(self) -> str | None:
        """HA >= 2025.12: async method (the old _attr_stream_source is ignored).

        Served by the integration's embedded H264-over-HTTP source inside HA
        (127.0.0.1 only)."""
        return self._runtime.stream_url

    async def async_create_stream(self):
        """Create/reuse the HA stream and force classic HLS for THIS camera.

        HA's stream component copies its global settings into every stream
        (per-stream copy in stream/_convert_stream_options).  LL-HLS only
        renders the master playlist once part data exists (~10-20 s on this
        camera) and WebKit/iOS gives up before that -> spinner/stills.
        Flipping ll_hls off on the per-stream copy affects only this camera;
        no configuration.yaml change is needed and other cameras keep LL-HLS.
        NOTE: the Stream object stores its settings copy as the private
        attribute `_stream_settings` (verified in HA 2026.12 — add_provider
        and the worker both receive that same object).  Guarded with getattr:
        if a future HA version renames it, this no-ops — then use the
        documented `stream: ll_hls: false` fallback in configuration.yaml.
        """
        stream = await super().async_create_stream()
        if stream is not None:
            settings = getattr(stream, "_stream_settings", None)
            if settings is not None and getattr(settings, "ll_hls", False):
                settings.ll_hls = False
                _LOGGER.info("omguard: per-stream classic HLS forced (LL-HLS off)")
        return stream

    async def async_added_to_hass(self) -> None:
        """Prepare the HA Stream object like HA's own preload mechanism.

        async_create_stream() is idempotent (lock + reuse). add_provider("hls")
        arms the HLS output so a token can be minted (endpoint_url requires the
        format to be registered) — but we do NOT start() the worker here, so
        the camera only streams while a viewer is connected (battery!)."""
        await super().async_added_to_hass()

        async def _prepare_stream(_event=None) -> None:
            try:
                stream = await self.async_create_stream()
                if stream is not None:
                    stream.add_provider("hls")
                    self.async_write_ha_state()
            except Exception:
                _LOGGER.warning("omguard: eager stream preparation failed",
                                exc_info=True)

        if self.hass.is_running:
            self.hass.async_create_task(_prepare_stream())
        else:
            self.hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED,
                                            _prepare_stream)

    @property
    def device_info(self) -> DeviceInfo:
        return DeviceInfo(
            identifiers={(DOMAIN, self._entry.entry_id)},
            name="OMGuard Camera",
            manufacturer="OMGuard OS (open source)",
            model="OMGuard HD / JSW camera",
        )

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        """Diagnostic: token of HA's underlying HLS stream (playlist URL).

        endpoint_url("hls") requires the "hls" provider to be registered on
        the stream (done eagerly in async_added_to_hass). Stream.stop() resets
        access_token to None after the idle timeout, so re-minting here keeps
        the attribute always in sync with a *usable* token."""
        token = None
        try:
            stream = getattr(self, "stream", None)
            if stream is not None:
                # Stream.stop() clears BOTH access_token AND all provider
                # outputs (self._outputs = {}), so re-arm the provider exactly
                # like HA's own websocket camera/stream handler does, then mint.
                stream.add_provider("hls")
                stream.endpoint_url("hls")
                token = stream.access_token
        except Exception:  # never break state writes with diagnostics
            token = None
        return {"hls_stream_token": token} if token else {}

    async def async_camera_image(self, extra_options: dict | None = None,
                                 width: int | None = None,
                                 height: int | None = None) -> bytes | None:
        """No direct JPEG source — HA's snapshot service pulls from the stream.

        HA >= 2025.12 calls this with width/height kwargs (accepted for
        compatibility); we have no built-in JPEG decoder, so the live stream
        is the picture path."""
        return None
