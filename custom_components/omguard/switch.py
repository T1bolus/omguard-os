"""PIR detection switch (writes SET_DETECT_MODE on the camera)."""
from __future__ import annotations

import logging

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import OMGuardCoordinator
from .runtime import OMGuardRuntime

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    data = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OMGuardPirSwitch(data["runtime"], data["coordinator"], entry)])


class OMGuardPirSwitch(CoordinatorEntity[OMGuardCoordinator], SwitchEntity,
                        RestoreEntity):
    """PIR detection on/off — the switch state always comes from the camera."""

    _attr_has_entity_name = True
    _attr_name = "PIR detection"

    def __init__(self, runtime: OMGuardRuntime, coordinator: OMGuardCoordinator,
                 entry: ConfigEntry) -> None:
        super().__init__(coordinator)
        self._runtime = runtime
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}-pir"
        self._assumed_state: bool | None = None

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        restored = await self.async_get_last_state()
        if restored is not None:
            self._assumed_state = restored.state == "on"

    @property
    def device_info(self) -> DeviceInfo:
        return DeviceInfo(identifiers={(DOMAIN, self._entry.entry_id)})

    @property
    def available(self) -> bool:
        data = self.coordinator.data
        return bool(self.coordinator.last_update_success
                    and data and data.get("available"))

    @property
    def is_on(self) -> bool | None:
        data = self.coordinator.data or {}
        mode = data.get("detect_mode")
        if mode is None:
            return self._assumed_state
        return mode == 1

    async def async_turn_on(self, **kwargs) -> None:
        ok = await self.hass.async_add_executor_job(self._runtime.set_pir, True)
        if ok:
            self._assumed_state = True
            await self.coordinator.async_request_refresh()

    async def async_turn_off(self, **kwargs) -> None:
        ok = await self.hass.async_add_executor_job(self._runtime.set_pir, False)
        if ok:
            self._assumed_state = False
            await self.coordinator.async_request_refresh()
