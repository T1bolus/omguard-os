"""Config flow for the OMGuard OS integration."""
from __future__ import annotations

import logging

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResult  # noqa: F401 (base type)
from homeassistant.config_entries import ConfigFlowResult

from .const import (
    CONF_HOST, CONF_PASSWORD, CONF_POLL_INTERVAL, CONF_STREAM_PORT,
    DEFAULT_HOST, DEFAULT_PASSWORD, DEFAULT_POLL_INTERVAL, DEFAULT_STREAM_PORT,
    DOMAIN, MIN_POLL_INTERVAL, MAX_POLL_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

USER_SCHEMA = vol.Schema({
    vol.Required(CONF_HOST, default=DEFAULT_HOST): str,
    vol.Required(CONF_PASSWORD, default=DEFAULT_PASSWORD): str,
    vol.Optional(CONF_STREAM_PORT, default=DEFAULT_STREAM_PORT): vol.All(
        vol.Coerce(int), vol.Range(min=1024, max=65535)),
    vol.Optional(CONF_POLL_INTERVAL, default=DEFAULT_POLL_INTERVAL): vol.All(
        vol.Coerce(int), vol.Range(min=MIN_POLL_INTERVAL, max=MAX_POLL_INTERVAL)),
})


def _try_connect(host: str, password: str) -> bool:
    """One bounded connect attempt (runs in the executor)."""
    from .vendor.omguard.camera import OMGuardCamera
    cam = OMGuardCamera(password)
    try:
        cam.connect_lan(target_ip=host, timeout=4.0, auth_timeout=8.0)
        return cam.authorized
    except Exception:            # noqa: BLE001
        return False
    finally:
        try:
            cam.stop()
        except Exception:        # noqa: BLE001
            pass


class OmguardConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle the initial setup."""

    VERSION = 1

    async def async_step_user(self, user_input: dict | None = None) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            await self.async_set_unique_id(f"omguard-{user_input[CONF_HOST]}")
            self._abort_if_unique_id_configured()
            ok = await self.hass.async_add_executor_job(
                _try_connect, user_input[CONF_HOST], user_input[CONF_PASSWORD]
            )
            if ok:
                return self.async_create_entry(title=f"OMGuard ({user_input[CONF_HOST]})",
                                               data=user_input)
            errors["base"] = "cannot_connect"
        return self.async_show_form(step_id="user", data_schema=USER_SCHEMA,
                                    errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry) \
            -> OmguardOptionsFlow:
        return OmguardOptionsFlow(config_entry)


class OmguardOptionsFlow(config_entries.OptionsFlow):
    """Change poll interval / stream port without deleting the entry."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_init(self, user_input: dict | None = None) -> FlowResult:
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)
        cur = {**self._entry.data, **self._entry.options}
        schema = vol.Schema({
            vol.Optional(CONF_POLL_INTERVAL,
                         default=cur.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)):
                vol.All(vol.Coerce(int), vol.Range(min=MIN_POLL_INTERVAL,
                                                   max=MAX_POLL_INTERVAL)),
            vol.Optional(CONF_STREAM_PORT,
                         default=cur.get(CONF_STREAM_PORT, DEFAULT_STREAM_PORT)):
                vol.All(vol.Coerce(int), vol.Range(min=1024, max=65535)),
        })
        return self.async_show_form(step_id="init", data_schema=schema)
