"""The MOVA Air Purifier integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady

from .api import MovaAuthError, MovaCloudAPI, MovaConnectionError
from .const import (
    CONF_BIND_DOMAIN,
    CONF_COUNTRY,
    CONF_DEVICE_NAME,
    CONF_DID,
    CONF_MODEL,
    DOMAIN,
)
from .coordinator import MovaAirPurifierCoordinator

PLATFORMS: list[Platform] = [
    Platform.FAN,
    Platform.SWITCH,
    Platform.SENSOR,
]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up MOVA Air Purifier from a config entry."""
    api = MovaCloudAPI(
        username=entry.data[CONF_USERNAME],
        password=entry.data[CONF_PASSWORD],
        country=entry.data[CONF_COUNTRY],
    )

    try:
        await hass.async_add_executor_job(api.login)
    except MovaAuthError as err:
        raise ConfigEntryAuthFailed(str(err)) from err
    except MovaConnectionError as err:
        raise ConfigEntryNotReady(str(err)) from err

    did = str(entry.data[CONF_DID])
    bind_domain = entry.data.get(CONF_BIND_DOMAIN)
    model = entry.data.get(CONF_MODEL, "mova.airp.ap2508")
    device_name = entry.data.get(CONF_DEVICE_NAME, "MOVA Stellar X10 Plus")

    sw_version = None
    try:
        devices = await hass.async_add_executor_job(api.get_devices)
        for dev in devices:
            if str(dev.get("did")) == did:
                bind_domain = dev.get("bindDomain") or bind_domain
                sw_version = dev.get("ver")
                break
    except MovaConnectionError:
        pass

    coordinator = MovaAirPurifierCoordinator(
        hass=hass,
        api=api,
        did=did,
        bind_domain=bind_domain,
        model=model,
        device_name=device_name,
        sw_version=sw_version,
    )
    await coordinator.async_config_entry_first_refresh()

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a MOVA Air Purifier config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        coordinator: MovaAirPurifierCoordinator = hass.data[DOMAIN].pop(entry.entry_id)
        await hass.async_add_executor_job(coordinator.api.close)
    return unload_ok
