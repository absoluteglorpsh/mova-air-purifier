"""Base entity for MOVA Air Purifier."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import MovaAirPurifierCoordinator


class MovaAirPurifierEntity(CoordinatorEntity[MovaAirPurifierCoordinator]):
    """Shared base class for MOVA Air Purifier entities."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: MovaAirPurifierCoordinator, suffix: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.did}_{suffix}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, coordinator.did)},
            name=coordinator.device_name,
            manufacturer="MOVA",
            model=coordinator.model,
            sw_version=coordinator.sw_version,
        )
