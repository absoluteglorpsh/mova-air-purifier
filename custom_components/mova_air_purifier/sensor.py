"""Sensor platform for MOVA Air Purifier."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
    PERCENTAGE,
    EntityCategory,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import (
    AQI_LEVEL_MAP,
    DOMAIN,
    PROP_AQI_LEVEL,
    PROP_FILTER_LIFE,
    PROP_PM25,
)
from .coordinator import MovaAirPurifierCoordinator
from .entity import MovaAirPurifierEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up MOVA Air Purifier sensor entities."""
    coordinator: MovaAirPurifierCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        [
            MovaPM25Sensor(coordinator),
            MovaFilterLifeSensor(coordinator),
            MovaAirQualitySensor(coordinator),
        ]
    )


class MovaPM25Sensor(MovaAirPurifierEntity, SensorEntity):
    """PM2.5 particulate matter sensor."""

    _attr_translation_key = "pm25"
    _attr_device_class = SensorDeviceClass.PM25
    _attr_native_unit_of_measurement = CONCENTRATION_MICROGRAMS_PER_CUBIC_METER
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: MovaAirPurifierCoordinator) -> None:
        super().__init__(coordinator, "pm25")

    @property
    def native_value(self) -> int | None:
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(PROP_PM25)
        return None if val is None else int(val)


class MovaFilterLifeSensor(MovaAirPurifierEntity, SensorEntity):
    """HEPA filter remaining life sensor."""

    _attr_translation_key = "filter_life"
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_icon = "mdi:air-filter"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: MovaAirPurifierCoordinator) -> None:
        super().__init__(coordinator, "filter_life")

    @property
    def native_value(self) -> int | None:
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(PROP_FILTER_LIFE)
        return None if val is None else int(val)


class MovaAirQualitySensor(MovaAirPurifierEntity, SensorEntity):
    """Air quality level sensor (siid=2, piid=9)."""

    _attr_translation_key = "air_quality"
    _attr_icon = "mdi:air-purifier"

    def __init__(self, coordinator: MovaAirPurifierCoordinator) -> None:
        super().__init__(coordinator, "air_quality")

    @property
    def native_value(self) -> str | None:
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(PROP_AQI_LEVEL)
        if val is None:
            return None
        return AQI_LEVEL_MAP.get(int(val), str(val))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if not self.coordinator.data:
            return {}
        return {"raw_value": self.coordinator.data.get(PROP_AQI_LEVEL)}
