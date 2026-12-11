"""DataUpdateCoordinator for MOVA Air Purifier."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import logging
from typing import Any, Dict, Tuple

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import MovaAuthError, MovaCloudAPI, MovaConnectionError
from .const import DEFAULT_SCAN_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)


class MovaAirPurifierCoordinator(DataUpdateCoordinator[Dict[Tuple[int, int], Any]]):
    """Coordinator that polls the MOVAhome cloud for a single air purifier."""

    def __init__(
        self,
        hass: HomeAssistant,
        api: MovaCloudAPI,
        did: str,
        bind_domain: str | None,
        model: str,
        device_name: str,
        sw_version: str | None = None,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{did}",
            update_interval=timedelta(seconds=DEFAULT_SCAN_INTERVAL),
        )
        self.api = api
        self.did = did
        self.bind_domain = bind_domain
        self.model = model
        self.device_name = device_name
        self.sw_version = sw_version

    async def _async_update_data(self) -> Dict[Tuple[int, int], Any]:
        """Fetch latest MIoT properties from MOVAhome cloud."""
        try:
            data = await self.hass.async_add_executor_job(
                self.api.poll_properties, self.did, self.bind_domain
            )
        except MovaAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except MovaConnectionError as err:
            raise UpdateFailed(f"Error communicating with MOVAhome cloud: {err}") from err
        except Exception as err:
            raise UpdateFailed(f"Unexpected error updating MOVA purifier: {err}") from err

        if not data:
            raise UpdateFailed("No properties returned from MOVA air purifier")
        return data

    async def async_set_property(self, prop: Tuple[int, int], value: int) -> None:
        """Send a set_properties command and optimistically update local state."""
        siid, piid = prop
        ok = await self.hass.async_add_executor_job(
            self.api.set_property, self.did, self.bind_domain, siid, piid, value
        )
        if ok and self.data is not None:
            updated = dict(self.data)
            updated[prop] = value
            self.async_set_updated_data(updated)
            await asyncio.sleep(2.0)
        await self.async_request_refresh()
