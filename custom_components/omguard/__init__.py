"""OMGuard OS — Home Assistant integration for OMGuard HD / JSW cameras."""
from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.typing import ConfigType
from homeassistant.const import Platform

from .const import (CONF_HOST, CONF_PASSWORD, CONF_POLL_INTERVAL,
                    CONF_STREAM_PORT, DEFAULT_STREAM_PORT, DOMAIN)
from .coordinator import OMGuardCoordinator
from .runtime import OMGuardRuntime

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.CAMERA, Platform.BINARY_SENSOR, Platform.SENSOR, Platform.SWITCH]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up via YAML is not supported — config flow only."""
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up OMGuard OS from a config entry."""
    runtime = OMGuardRuntime(
        host=entry.data[CONF_HOST],
        password=entry.data[CONF_PASSWORD],
        stream_port=entry.data.get(CONF_STREAM_PORT, DEFAULT_STREAM_PORT),
    )
    coordinator = OMGuardCoordinator(
        hass, runtime, entry.data.get(CONF_POLL_INTERVAL, 30)
    )

    # starts the loopback source listener + the video-pump thread (both
    # daemonized, bounded retries — safe even when the camera is offline)
    await hass.async_add_executor_job(runtime.start)

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = {
        "runtime": runtime,
        "coordinator": coordinator,
    }
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry and stop every camera thread."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        data = hass.data[DOMAIN].pop(entry.entry_id)
        await hass.async_add_executor_job(data["runtime"].stop)
    return unload_ok
