"""Data update coordinator for the OMGuard OS integration."""
from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN, EVENT_OMGUARD_EVENT
from .runtime import OMGuardRuntime

_LOGGER = logging.getLogger(__name__)


class OMGuardCoordinator(DataUpdateCoordinator[dict]):
    """Polls the runtime; unreachable camera -> data.available False (no errors)."""

    def __init__(self, hass: HomeAssistant, runtime: OMGuardRuntime,
                 poll_interval: int) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=poll_interval),
        )
        self.runtime = runtime

    async def _async_update_data(self) -> dict:
        try:
            data = await self.hass.async_add_executor_job(self.runtime.poll)
        except Exception as err:      # noqa: BLE001 — belt and braces
            raise UpdateFailed(f"poll failed: {err!r}") from err
        # publish each newly recorded event on the bus (for automations)
        for ev in data.get("new_events", []):
            self.hass.bus.async_fire(EVENT_OMGUARD_EVENT, ev)
        return data
