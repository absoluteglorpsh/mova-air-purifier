"""Constants for the MOVA Air Purifier integration."""

from __future__ import annotations

DOMAIN = "mova_air_purifier"
DEFAULT_SCAN_INTERVAL = 30

CONF_COUNTRY = "country"
CONF_DID = "did"
CONF_MODEL = "model"
CONF_BIND_DOMAIN = "bind_domain"
CONF_DEVICE_NAME = "device_name"

COUNTRY_OPTIONS = ["eu", "us", "cn", "sg", "kr", "ru"]

# MIoT properties for MOVA Stellar X10 Plus (mova.airp.ap2508)
PROP_POWER = (1, 1)        # int: 0=Off, 1=On
PROP_FAN_MODE = (1, 4)     # int: 1=Low, 2=Medium, 3=High, 4=Auto
PROP_DISPLAY = (1, 8)      # int: 0=Off, 1=On

PROP_PM25 = (2, 2)         # int: µg/m³
PROP_FILTER_LIFE = (2, 5)  # int: 0-100 %
PROP_AQI_LEVEL = (2, 9)    # int: air quality level (1=Good, 2=Moderate, 3=Poor)

POLL_BATCHES = [
    [PROP_POWER, PROP_FAN_MODE, PROP_DISPLAY],
    [PROP_PM25, PROP_FILTER_LIFE, PROP_AQI_LEVEL],
]

# Fan mode / speed values (siid=1, piid=4)
MODE_LOW = 1
MODE_MEDIUM = 2
MODE_HIGH = 3
MODE_AUTO = 4

PRESET_LOW = "low"
PRESET_MEDIUM = "medium"
PRESET_HIGH = "high"
PRESET_AUTO = "auto"

PRESET_MODES = [PRESET_AUTO, PRESET_LOW, PRESET_MEDIUM, PRESET_HIGH]

MODE_TO_PRESET = {
    MODE_LOW: PRESET_LOW,
    MODE_MEDIUM: PRESET_MEDIUM,
    MODE_HIGH: PRESET_HIGH,
    MODE_AUTO: PRESET_AUTO,
}

PRESET_TO_MODE = {v: k for k, v in MODE_TO_PRESET.items()}

# Ordered manual speeds for FanEntity percentage (3 steps: 33%, 66%, 100%)
ORDERED_SPEEDS = [MODE_LOW, MODE_MEDIUM, MODE_HIGH]

AQI_LEVEL_MAP = {
    1: "Good",
    2: "Moderate",
    3: "Poor",
}
