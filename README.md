# MOVA Stellar X10 Plus Air Purifier — Home Assistant Integration

Custom Home Assistant (HACS) integration for the **MOVA Stellar X10 Plus** (`mova.airp.ap2508`) air purifier via the MOVAhome Cloud API.

## Features

| Entity | Platform | MIoT Property | Details |
| :--- | :--- | :--- | :--- |
| **Air Purifier** | `fan` | `siid=1, piid=1` & `siid=1, piid=4` | Power On/Off, Speed (Low / Medium / High), Preset Modes (`auto`, `low`, `medium`, `high`) |
| **Display** | `switch` | `siid=1, piid=8` | Toggle front LED display |
| **PM2.5** | `sensor` | `siid=2, piid=2` | Particulate matter (µg/m³) |
| **Filter Life** | `sensor` | `siid=2, piid=5` | Remaining HEPA filter life (%) |
| **Air Quality** | `sensor` | `siid=2, piid=9` | Air quality level (`Good` / `Moderate` / `Poor` + `raw_value` attribute) |

## Installation

### Manual Installation
1. Copy `custom_components/mova_air_purifier` into your Home Assistant `config/custom_components/` directory.
2. Restart Home Assistant.
3. Go to **Settings → Devices & Services → Add Integration → MOVA Air Purifier**.
4. Enter your **MOVAhome** email/username, password, and region (`eu`, `us`, `cn`, `sg`, `kr`, `ru`).

### HACS (Custom Repository)
1. Push this repository to GitHub.
2. In Home Assistant, open **HACS → Custom repositories**, add the repo URL as **Integration**, and install **MOVA Air Purifier**.
3. Restart Home Assistant and add the integration via **Settings → Devices & Services**.

> **Note:** If you signed up for MOVAhome with Apple or Google Sign-In, set a standalone password in the MOVAhome app first.
