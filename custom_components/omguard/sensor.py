"""SD card sensors (total / free space) — camera scale is MiB."""
from __future__ import annotations

import logging

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import UnitOfInformation
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import OMGuardCoordinator

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    coordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]
    async_add_entities([
        OMGuardSdSensor(coordinator, entry, "sd_free", "SD free space"),
        OMGuardSdSensor(coordinator, entry, "sd_total", "SD total space"),
    ])


class OMGuardSdSensor(CoordinatorEntity[OMGuardCoordinator], SensorEntity):
    """One SD-card size value from the device info."""

    _attr_has_entity_name = True
    _attr_device_class = SensorDeviceClass.DATA_SIZE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = UnitOfInformation.MEBIBYTES
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: OMGuardCoordinator, entry: ConfigEntry,
                 key: str, name: str) -> None:
        super().__init__(coordinator)
        self._key = key
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}-{key}"
        self._attr_name = name

    @property
    def device_info(self) -> DeviceInfo:
        data = self.coordinator.data or {}
        sw = data.get("fw_version")
        return DeviceInfo(
            identifiers={(DOMAIN, self._entry.entry_id)},
            name="OMGuard Camera",
            manufacturer="OMGuard OS (open source)",
            model=data.get("model") or "OMGuard HD / JSW camera",
            sw_version=str(sw) if sw else None,
        )

    @property
    def available(self) -> bool:
        data = self.coordinator.data
        return bool(self.coordinator.last_update_success
                    and data and data.get("available"))

    @property
    def native_value(self) -> float | None:
        data = self.coordinator.data or {}
        val = data.get(self._key)
        return float(val) if val is not None else None
