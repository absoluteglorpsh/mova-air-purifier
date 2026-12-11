"""Switch platform for MOVA Air Purifier."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN, PROP_DISPLAY
from .coordinator import MovaAirPurifierCoordinator
from .entity import MovaAirPurifierEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up MOVA Air Purifier switch entities."""
    coordinator: MovaAirPurifierCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([MovaDisplaySwitch(coordinator)])


class MovaDisplaySwitch(MovaAirPurifierEntity, SwitchEntity):
    """Switch to toggle the front LED display."""

    _attr_translation_key = "display"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator: MovaAirPurifierCoordinator) -> None:
        super().__init__(coordinator, "display")

    @property
    def icon(self) -> str:
        return "mdi:led-on" if self.is_on else "mdi:led-off"

    @property
    def is_on(self) -> bool | None:
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(PROP_DISPLAY)
        return None if val is None else int(val) == 1

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Turn on the LED display."""
        await self.coordinator.async_set_property(PROP_DISPLAY, 1)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn off the LED display."""
        await self.coordinator.async_set_property(PROP_DISPLAY, 0)
