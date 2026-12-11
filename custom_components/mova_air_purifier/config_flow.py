"""Config flow for MOVA Air Purifier integration."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME

from .api import MovaAuthError, MovaCloudAPI, MovaConnectionError
from .const import (
    CONF_BIND_DOMAIN,
    CONF_COUNTRY,
    CONF_DEVICE_NAME,
    CONF_DID,
    CONF_MODEL,
    COUNTRY_OPTIONS,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


class MovaAirPurifierConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for MOVA Air Purifier."""

    VERSION = 1

    def __init__(self) -> None:
        self._username: str = ""
        self._password: str = ""
        self._country: str = "eu"
        self._purifiers: dict[str, dict[str, Any]] = {}

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial credentials step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._username = user_input[CONF_USERNAME].strip()
            self._password = user_input[CONF_PASSWORD]
            self._country = user_input[CONF_COUNTRY]

            api = MovaCloudAPI(self._username, self._password, self._country)
            try:
                await self.hass.async_add_executor_job(api.login)
                purifiers = await self.hass.async_add_executor_job(api.get_purifiers)
            except MovaAuthError:
                errors["base"] = "invalid_auth"
            except MovaConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during MOVAhome login")
                errors["base"] = "unknown"
            finally:
                await self.hass.async_add_executor_job(api.close)

            if not errors:
                if not purifiers:
                    errors["base"] = "no_devices"
                elif len(purifiers) == 1:
                    return await self._create_device_entry(purifiers[0])
                else:
                    self._purifiers = {str(d["did"]): d for d in purifiers}
                    return await self.async_step_select_device()

        schema = vol.Schema(
            {
                vol.Required(CONF_USERNAME, default=self._username): str,
                vol.Required(CONF_PASSWORD): str,
                vol.Required(CONF_COUNTRY, default=self._country): vol.In(COUNTRY_OPTIONS),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_select_device(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let the user choose which purifier to add when multiple are found."""
        if user_input is not None:
            did = user_input[CONF_DID]
            return await self._create_device_entry(self._purifiers[did])

        options = {
            did: (
                dev.get("customName")
                or dev.get("deviceInfo", {}).get("displayName")
                or dev.get("model", did)
            )
            for did, dev in self._purifiers.items()
        }
        schema = vol.Schema({vol.Required(CONF_DID): vol.In(options)})
        return self.async_show_form(step_id="select_device", data_schema=schema)

    async def _create_device_entry(self, dev: dict[str, Any]) -> ConfigFlowResult:
        did = str(dev["did"])
        await self.async_set_unique_id(did)
        self._abort_if_unique_id_configured()

        name = (
            dev.get("customName")
            or dev.get("deviceInfo", {}).get("displayName")
            or "MOVA Air Purifier"
        )
        return self.async_create_entry(
            title=name,
            data={
                CONF_USERNAME: self._username,
                CONF_PASSWORD: self._password,
                CONF_COUNTRY: self._country,
                CONF_DID: did,
                CONF_MODEL: dev.get("model", "mova.airp.ap2508"),
                CONF_BIND_DOMAIN: dev.get("bindDomain"),
                CONF_DEVICE_NAME: name,
            },
        )
