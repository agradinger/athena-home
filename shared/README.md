# shared

Shared parts for several devices, e.g. ESP-IDF components (crypto, hub protocol, setup via hotspot).

A component moves here as soon as a second device needs it. Projects add `shared/components` to their
`EXTRA_COMPONENT_DIRS`.

| Component | Contents | Used by |
|---|---|---|
| [components/olp_frame](components/olp_frame/) | OLP1 message framing, pure C, host tested: BLE GATT packets (`lamp_ble_frame.h`, same rules as `app/lib/frame.js`) and the TCP stream of the LAN link (`olp_lan_frame.h`, `[len u16 BE][message]`) | outdoor light (Bluetooth and LAN link), BLE gateway |
| [components/um_format](components/um_format/) | User management formats, pure C, host tested against `app/test/vectors/um-v1.json`: token ATK1, directory AUD1 (header, plaintext), gateway certificate GWC1, the signed inputs, `k_dir_box` and the HKDF and MAC inputs of the boxes, the route MAC and `session.token` (`um_format.h`; crypto stays with the caller) | outdoor light, BLE gateway |
| [components/pw_lock](components/pw_lock/) | Failure lock after wrong passwords, pure C: from the 5th failure 60 s, doubled each time, at most 15 min, restored after a restart (`pw_lock.h`) | outdoor light (`lamp_auth.h`), BLE gateway (the authority's login lock) |

Candidates from the Outdoor Light: `firmware/components/lamp_crypto`, parts of `lamp_core` (Wi-Fi access, login,
hub data).
