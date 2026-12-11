"""Fan platform for MOVA Air Purifier."""

from __future__ import annotations

from typing import Any

from homeassistant.components.fan import FanEntity, FanEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util.percentage import (
    ordered_list_item_to_percentage,
    percentage_to_ordered_list_item,
)

from .const import (
    DOMAIN,
    MODE_TO_PRESET,
    ORDERED_SPEEDS,
    PRESET_MODES,
    PRESET_TO_MODE,
    PROP_FAN_MODE,
    PROP_POWER,
)
from .coordinator import MovaAirPurifierCoordinator
from .entity import MovaAirPurifierEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up MOVA Air Purifier fan entity."""
    coordinator: MovaAirPurifierCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([MovaAirPurifierFan(coordinator)])


class MovaAirPurifierFan(MovaAirPurifierEntity, FanEntity):
    """Representation of a MOVA Air Purifier."""

    _attr_name = None
    _attr_preset_modes = PRESET_MODES
    _attr_speed_count = len(ORDERED_SPEEDS)
    _attr_supported_features = (
        FanEntityFeature.SET_SPEED
        | FanEntityFeature.PRESET_MODE
        | FanEntityFeature.TURN_ON
        | FanEntityFeature.TURN_OFF
    )

    def __init__(self, coordinator: MovaAirPurifierCoordinator) -> None:
        super().__init__(coordinator, "fan")

    @property
    def is_on(self) -> bool | None:
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(PROP_POWER)
        return None if val is None else int(val) == 1

    @property
    def preset_mode(self) -> str | None:
        if not self.coordinator.data:
            return None
        mode = self.coordinator.data.get(PROP_FAN_MODE)
        return MODE_TO_PRESET.get(mode)

    @property
    def percentage(self) -> int | None:
        if self.is_on is False:
            return 0
        if not self.coordinator.data:
            return None
        mode = self.coordinator.data.get(PROP_FAN_MODE)
        if mode in ORDERED_SPEEDS:
            return ordered_list_item_to_percentage(ORDERED_SPEEDS, mode)
        return None

    async def async_turn_on(
        self,
        percentage: int | None = None,
        preset_mode: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Turn on the air purifier."""
        if not self.is_on:
            await self.coordinator.async_set_property(PROP_POWER, 1)
        if preset_mode is not None:
            await self.async_set_preset_mode(preset_mode)
        elif percentage is not None and percentage > 0:
            await self.async_set_percentage(percentage)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn off the air purifier."""
        await self.coordinator.async_set_property(PROP_POWER, 0)

    async def async_set_percentage(self, percentage: int) -> None:
        """Set the fan speed percentage (Low / Medium / High)."""
        if percentage == 0:
            await self.async_turn_off()
            return
        if not self.is_on:
            await self.coordinator.async_set_property(PROP_POWER, 1)
        target_mode = percentage_to_ordered_list_item(ORDERED_SPEEDS, percentage)
        await self.coordinator.async_set_property(PROP_FAN_MODE, target_mode)

    async def async_set_preset_mode(self, preset_mode: str) -> None:
        """Set the operating mode (auto, low, medium, high)."""
        mode_val = PRESET_TO_MODE.get(preset_mode)
        if mode_val is None:
            raise ValueError(f"Unsupported preset mode: {preset_mode}")
        if not self.is_on:
            await self.coordinator.async_set_property(PROP_POWER, 1)
        await self.coordinator.async_set_property(PROP_FAN_MODE, mode_val)
