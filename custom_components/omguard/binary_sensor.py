"""Motion (PIR) binary sensor."""
from __future__ import annotations

import logging
import time

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import OMGuardCoordinator
from .runtime import OMGuardRuntime

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    data = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OMGuardMotionSensor(data["runtime"], data["coordinator"], entry)])


class OMGuardMotionSensor(CoordinatorEntity[OMGuardCoordinator], BinarySensorEntity):
    """On for MOTION_ACTIVE_SECONDS after each new recording/event."""

    _attr_has_entity_name = True
    _attr_name = "Motion"
    _attr_device_class = BinarySensorDeviceClass.MOTION

    def __init__(self, runtime: OMGuardRuntime, coordinator: OMGuardCoordinator,
                 entry: ConfigEntry) -> None:
        super().__init__(coordinator)
        self._runtime = runtime
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}-motion"

    @property
    def device_info(self) -> DeviceInfo:
        return DeviceInfo(identifiers={(DOMAIN, self._entry.entry_id)})

    @property
    def available(self) -> bool:
        data = self.coordinator.data
        return bool(self.coordinator.last_update_success
                    and data and data.get("available"))

    @property
    def is_on(self) -> bool:
        return time.time() < self._runtime.motion_until
