# athena-home

Home-built smart home: own devices (ESP32) and later an own server.

## Layout

| Folder | Contents |
|---|---|
| [devices/](devices/) | One folder per device: firmware, CAD, exports, parts list |
| [devices/outdoor-light/](devices/outdoor-light/BOM.md) | LED ceiling light for outdoors (XIAO ESP32-S3, SK6812 RGBW matrix; colour, gradient, rainbow and Christmas modes) |
| [devices/gateway/](devices/gateway/README.md) | Bluetooth-to-Wi-Fi gateway for Athena Home (ESP32-S3-WROOM-1 on USB): reaches a light where the phone's Bluetooth does not, over the Wi-Fi or its own Bluetooth relay, lists the lights and other gateways on its Wi-Fi and the lights near it over Bluetooth, and runs the user management (users with a password and a role only, signed tokens and user directory); it never holds a light's phone or session keys; its Wi-Fi is set in the app |
| [app/](app/README.md) | **Athena Home**: the one app (PWA) for all devices, today the outdoor light over Bluetooth, directly or through the best gateway by signal; one home list of all lights; firmware updates for admin phones; Chrome on Android, Chrome or Edge on Windows (iOS: really bad luck ;-)); published on GitHub Pages by `.github/workflows/pages.yml` |
| [shared/](shared/) | Parts used by several devices (e.g. ESP-IDF components) |
| [server/](server/) | Smart home server (to come) |
| [docs/](docs/) | Ideas and outlooks, e.g. [devices without a central server](docs/outlook-decentralized.md) |

## Users

Users have no user name: one password and one role (user or admin) each, managed in the app on one gateway (the
authority). Signed in near any gateway, a phone opens every light of the home through the gateways or directly; at
home nobody has to stand at a light. A changed or removed password stops working on every light that got the newer
user directory (the gateways hand it over within a round). Away from home a signed-in phone opens a light directly
over Bluetooth with its token. The first sign-in on a phone needs it near a gateway, measured by the phone itself:
in Chrome (Android, Windows) and Edge turn on `chrome://flags/#enable-web-bluetooth-new-permissions-backend`
(`edge://flags/#…` in Edge); the app shows how. Details: [gateway README](devices/gateway/README.md#user-management).

## Firmware updates

GitHub Actions builds the outdoor light firmware on every change to it, signs it (ECDSA P-256, the key exists only as
the repository secret `FW_SIGNING_KEY`) and publishes it with its manifest under `fw/` on GitHub Pages. The light
installs only a newer, correctly signed image: it downloads it itself over Wi-Fi, or the app sends it over Bluetooth.
The web update from the PC stays as a way back. Details: [firmware README](devices/outdoor-light/firmware/README.md).

## Conventions

- One device = one folder under `devices/`, name in lower case and without spaces.
- Per device: `firmware/` (ESP-IDF project), `fusion/` (Fusion scripts), `export/` (STEP/STL/DXF for manufacturing),
  `tools/`, plus a `BOM.md` or `README.md` as the entry point.
- A component only moves to `shared/` once a second device needs it.
- Not in the repo: build folders, `managed_components/`, logs and secrets (Wi-Fi passwords, keys, tokens).
