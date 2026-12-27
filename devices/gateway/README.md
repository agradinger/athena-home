# BLE Gateway

A small ESP32-S3 on USB power that lets Athena Home reach a paired light where Bluetooth does not reach it
(e.g. two walls between the office and the outdoor light). The phone talks Bluetooth to the gateway, the gateway talks
to the light over the home Wi-Fi:

```
phone ──BLE── gateway ──Wi-Fi (TCP 4280)── light
```

The gateway **holds no keys of the light**. It forwards the light's OLP1 messages byte for byte and never parses them: it
**sees only sealed frames plus the plain hello/session.start metadata** (the light's id, name, firmware and op
list; the phone id and the session nonces). It cannot read, change or replay a sealed message (the light checks the
tag and the counter), and pairing over the gateway is impossible: the light answers every pairing step that comes
over Wi-Fi with `ble_only`. Pair a phone once next to the light, then use it through the gateway.

**Status:** built, tested on hardware since 2026-12-26 (the background search, see below: since 2026-12-27). The light's side is its LAN link (see the light's
[firmware README](../outdoor-light/firmware/README.md#gateway-link-lan)); the gateway firmware is in
[`firmware/`](firmware/), the app support in [`app/`](../../app/README.md).

## Set up a gateway

1. **Flash it once over USB** (see "Build and flash"), then plug it into any USB power supply where both the phone's
   Bluetooth and the home Wi-Fi reach it.
2. In the app: home → **Add a gateway** → pick "Athena Gateway XXXX". Hold the phone close to the gateway.
3. The gateway's card opens by itself while it has no Wi-Fi: pick your home network (**Search**), enter the password,
   **Save**. After a few seconds the card says "connected".
4. The light must be **paired with this phone** (do that next to the light) and **on the same Wi-Fi** (light:
   Settings → Wi-Fi).
5. Open the light as always. The app takes the best route by signal: Bluetooth directly while the light's signal is
   at least -85 dBm, else the gateway with the strongest signal (the light then shows "· via gateway"). On the home
   screen the app asks one gateway which lights and gateways are on the Wi-Fi (`gateway.lan`). The gateway keeps
   that list itself (it searches in the background, see "Background search") and also lists the lights it hears over
   Bluetooth, so every paired light shows whether it is reachable, a light the gateway only hears over Bluetooth
   shows "near the gateway, no Wi-Fi", and a new light shows with "pair it next to the light".

**What does not work through a gateway:**

- **Pairing a phone.** Pair next to the light (the app says "Pairing works only over Bluetooth, next to the light").
- **Lights without Wi-Fi** (Bluetooth only, or still in the setup hotspot): still not reachable through a gateway
  (the app says the gateway could not find the light). When the gateway hears such a light over Bluetooth, the home
  list shows it as "near the gateway, no Wi-Fi"; open or pair it next to the light.
- **Changing the gateway's Wi-Fi from far away or later:** only near the gateway, and only while no Wi-Fi is saved or
  within 10 minutes after plugging it in (see "Setup window").

## Hardware

- ESP32-S3-WROOM-1 board with USB (4 MB flash used, no PSRAM needed), on any USB power supply.
- Place it where both the phone (Bluetooth) and the home Wi-Fi reach it.

## Build and flash

ESP-IDF v6.0.1, flashed over USB (no OTA: the gateway stays reachable by USB, updates are flashed the same way).
One factory app (partition table "single factory app, large"), 4 MB flash.

```powershell
. 'C:\Espressif\tools\Microsoft.v6.0.1.PowerShell_profile.ps1'
cd C:\workspace\smarthome\devices\gateway\firmware
idf.py set-target esp32s3   # first time only
idf.py build
idf.py -p COMx flash monitor
```

## Wi-Fi

The Wi-Fi is set **in the app** over Bluetooth (home → tap the gateway, see "Wi-Fi from the app" below), or as a
fallback over USB. With a saved network the gateway reconnects forever: first after 2 s, doubling up to 60 s. The
network is kept in NVS (namespace `gateway`) **in plain text**, as on the light: whoever has the board in hand can read
it out over USB.

### Setup window

Setting or forgetting the Wi-Fi from the app is allowed only while

- **no Wi-Fi is saved**, or
- **within 10 minutes after a power-on** (unplug the gateway and plug it in again; the reset button and the USB
  reset count too, see "Physical access"),

and in both cases only with the phone near the gateway: Bluetooth RSSI at least **-75 dBm** on that connection (an
unknown RSSI counts as too far). Otherwise the gateway answers `locked` ("Unplug the gateway, plug it in again, then
change Wi-Fi within 10 minutes.") or `too_far` ("Hold the phone closer to the gateway."). Scanning is always allowed.

### Physical access

Whoever can touch the gateway can open the setup window: besides unplugging it, **the reset button and the USB
auto-reset (flashing, opening `idf.py monitor`) count as a power-on on this devkit**, so they reopen the 10 minutes
too. The window and the RSSI check keep out someone who is only nearby with a phone, not someone with the board in
hand (who can also read the saved Wi-Fi over USB). Put the gateway where strangers cannot reach it.

### USB console (fallback)

In `idf.py -p COMx monitor` (an `esp_console` prompt `gateway>`, UART0 at 115200 baud):

- `wifi_set <ssid> [password]` saves the network in NVS and connects. Without a password the network is open. An SSID
  or password with spaces goes in double quotes: `wifi_set "My Wi-Fi" "my password"`.
- `wifi_status` shows the state (`connected`, `connecting` or `none`), the SSID, the IP and the signal.
- `wifi_forget` erases the saved network, then disconnects. If the erase fails, the gateway stays on its network and
  the command reports the error.

The console needs no setup window (USB means the board is in hand). Neither the password nor the SSID is ever logged
(`wifi_status` shows the SSID when asked), and the password is never printed back; the console keeps **no history**
(every line may hold a password, also a mistyped command) and wipes the whole
line buffer (its full allocation, not only up to the first NUL) after each line ran. Logs go to UART0 only (no mirror on the native USB port).

## Bluetooth (GATT)

- Service `e42c0011-3a56-4cf2-afc4-d02c9b039f77`; RX `…0012…` (the phone writes, with or without response), TX
  `…0013…` (the gateway notifies).
- The packet framing is the light's (`lamp_ble_frame.h`, `app/lib/frame.js`): header byte FIRST/LAST/index, the
  total length in the FIRST packet, messages of 1–4096 bytes, any error drops the whole message.
- Advertising carries the service UUID; the scan response carries the name `Athena Gateway XXXX` (XXXX: the last two
  bytes of the Bluetooth address, hex).
- At most 2 phones at a time, preferred ATT MTU 517, transmit power +20 dBm, no Bluetooth bonding.
- Brief scans for lights: 3 s every 30 s (see "Background search"); advertising keeps running meanwhile.

## Messages

The first byte of a message is its kind:

- `0x10` **gateway control**: `[0x10][JSON]`, requests `{id, op, args}` and responses `{id, ok, data|error}` as in
  OLP1. The gateway answers them itself and never forwards them.
- `0x01` (plain) and `0x02` (sealed): forwarded byte for byte to the routed light; every `0x01` and `0x02` message
  from the light comes back byte for byte, any other kind from the light is dropped (a light can never pose as the
  gateway). Without a route they are dropped.
- Any other kind from the phone is dropped.

### Control ops

| Op             | Args → reply                                                                                       |
| -------------- | -------------------------------------------------------------------------------------------------- |
| `gateway.hello` | → `{proto:1, id, mtu, name, fw, wifi, ssid?, ip?, wifi_error?, pk, setup_open, setup_min_left}`; `mtu` is the ATT MTU of this connection (packets: `mtu − 3`); `id` the gateway's Bluetooth address as 12 lowercase hex digits (stable across restarts and a new browser permission: the app keeps each gateway once by it); `wifi` is `connected`, `connecting` or `none`; `ssid` while a network is saved, `ip` while connected; `wifi_error` (`auth`, `no_ap` or `failed`) while connecting after a failed try; `pk` the gateway's public key of this connection (below); `setup_open` whether set and forget are allowed now (without the RSSI check), `setup_min_left` the whole minutes left of the power-on window (0 when closed) |
| `gateway.route` | `{dev}` → `{dev, name}`: connects this Bluetooth connection to the light with id `dev` (`hello.dev.id`); answered once TCP is up |
| `gateway.lan` | → `{lights:[{dev, name, olp, fw?, age}], gateways:[{id, name, age}], near:[{dev, name, rssi, age}], more?:true}`: the lights and other gateways on the Wi-Fi and the lights the gateway hears over Bluetooth; answers at once from its table (see "Background search"); `age` in whole seconds since the entry was last seen |
| `gateway.wifi.scan` | → `{networks:[{ssid, rssi, secure}]}`: strongest first, each SSID once (its strongest), only valid UTF-8 names, at most 20 and within about 3.5 KB of JSON; blocks a few seconds; always allowed. A scan within 10 s after the last one finished returns that list again without scanning the radio (no error) |
| `gateway.wifi.set` | `{ssid, box}` → `{message}`: setup window and RSSI as above; the reply comes first, then the gateway leaves the old network and connects in the background (the app reads `gateway.hello` again for the result) |
| `gateway.wifi.forget` | → `{message}`: setup window and RSSI as above; disconnects and erases the saved network |

Wording of the errors the app shows is in `app/app.js` (`GATEWAY_MESSAGES`).

`gateway.hello` shows the gateway's SSID and IP address to any phone in Bluetooth range, without pairing: by design,
the app needs them before it knows the gateway, and they are no secret on the home network.

`gateway.lan` and `gateway.hello` answer any phone in Bluetooth range, without pairing: `gateway.lan` shows the
names, ids and firmware versions of the lights and gateways on the Wi-Fi and of the lights the gateway hears over
Bluetooth. Accepted by design: the lights and gateways announce the same openly over mDNS and Bluetooth.

#### Background search

The gateway keeps a table of the lights and other gateways it can see (task `gw_disc`, 1 s tick); `gateway.lan`
answers from it at once, without an mDNS query and without waiting for one.

- **mDNS**: right after the Wi-Fi connects, then every 30 s, two PTR queries together, `_outdoor-light._tcp` (lights)
  and `_athena-gw._tcp` (gateways, see "LAN announcement"), 1.5 s each, up to 32 answers of each (duplicates
  included). A round waits up to 4 s for a running `gateway.route` lookup, else it skips. A query that did not end
  is kept (never deleted while it may run) and checked again in the next round; while it hangs, no new query for that
  service starts.
- **Bluetooth**: every 30 s, 15 s after the mDNS round, a 3 s active scan (interval and window 100 ms: scanning the
  whole 3 s, about 10 % of the time on average; the coexistence still shares the radio with Wi-Fi), also without
  Wi-Fi. No scan while any phone has a route open: the scan waits until the route is closed. Advertising keeps running
  during a scan. The log shows one line per scan, `ble scan: N lights heard` (a count only), and
  `ble scan: skipped, a route is open (runs once it closes)` once per scan that waits.
  - A light is a connectable advertisement with the light's service UUID `e42c0001-3a56-4cf2-afc4-d02c9b039f77`
    from a **public** address (random addresses are ignored). Its `dev` is the Bluetooth address with the last byte
    −2 (mod 256, no carry), 12 lowercase hex digits: the light's id is its Wi-Fi station MAC, and its Bluetooth
    address is that MAC with the last byte +2.
  - A scan response with a name from such an address only renames a light already heard over Bluetooth (it never
    adds one).
- **Entries**: a light from mDNS: `dev` = TXT `id` (1–32 bytes of valid UTF-8, else the answer is skipped), `name` =
  TXT `name`, else the instance name (at most 64 bytes, cut at a UTF-8 character boundary; the id if neither is valid
  UTF-8), `olp` whether TXT `olp` is a port (false: the light's firmware has no LAN link), `fw` = TXT `version` (only
  if it is valid UTF-8 of at most 32 bytes). A gateway: `id` and `name` from its TXT, same rules; the gateway itself is
  never listed.
- At most 16 lights (one entry per `dev`, mDNS and Bluetooth merged) and 16 gateways. Within one mDNS round the first
  answer per id wins; a later round updates name, `fw` and `olp`. A name from mDNS beats the Bluetooth name; without
  either the id is the name.
- An mDNS source and a gateway count for 90 s after they were last seen, a Bluetooth source for 160 s (a scan can miss
  a light: it survives up to 4 missed scans in a row); an entry with no source left is removed. When the Wi-Fi drops, every
  mDNS source and every gateway is dropped at once (the lights heard over Bluetooth stay).
- The reply: `lights` and `gateways` hold the entries seen by mDNS, `near` the lights heard over Bluetooth (with
  their last RSSI in dBm; a light can be in both), in this order. The JSON stays within 3.5 KB (the reply within one
  4096-byte message); `more: true` when entries were cut by that, or when an entry did not fit the table in the last
  90 s.
- Errors: `no_wifi` without a Wi-Fi connection; `busy` only when the gateway is out of memory. The gateway only reads
  mDNS and Bluetooth advertisements here, it opens no connection and sends no OLP1 bytes.

Anyone can advertise the light's UUID: such a device shows as a new light (or as "near the gateway"). Nothing follows
from that: pairing is always direct, next to the light, with the matrix check, and the gateway never pairs.

`gateway.route`: the gateway looks up `_outdoor-light._tcp` by mDNS for at most 3 s and stops as soon as a service with
TXT `id` = `dev` is seen; it reads the LAN port from TXT `olp` and connects over TCP within at most 3 s. It may first
wait up to 3 s for a background mDNS round to end. One route per Bluetooth connection; it lasts until either side ends.

| Error         | When                                                                    |
| ------------- | ----------------------------------------------------------------------- |
| `no_wifi`     | the gateway has no Wi-Fi connection                                      |
| `not_found`   | no light with this id answered mDNS within 3 s                          |
| `light_old`   | the light was found but has no TXT `olp` (firmware without a LAN link)  |
| `unreachable` | the TCP connection to the light failed or took longer than 3 s          |
| `busy`        | this Bluetooth connection already has a route; a scan is not possible right now; `gateway.lan`: out of memory (it never waits for a lookup) ("The gateway is busy. Please try again in a moment.") |
| `locked`      | `gateway.wifi.set` or `.forget` outside the setup window                 |
| `too_far`     | `gateway.wifi.set` or `.forget` with an RSSI below -75 dBm (or unknown)  |
| `bad_request` | `dev` missing or not a string, an unknown op, a box that does not open, an SSID outside 1–32 bytes or a password not 0 or 8–63 characters (or 64 hex digits) |

### LAN announcement

While it has Wi-Fi, the gateway announces itself by mDNS as the service `_athena-gw._tcp` (instance: its name), port
**4281** (nominal: nothing listens there), TXT `id` (as in `gateway.hello`) and `name`. Other gateways list it in
`gateway.lan`, so the app can offer to add a gateway it does not know yet.

### Wi-Fi from the app (`box`)

Bluetooth here has no link encryption, so the password travels sealed:

1. Per Bluetooth connection the gateway makes an ephemeral P-256 key pair (on the first `gateway.hello`) and sends
   its public key as `pk` (uncompressed point, 65 bytes, base64url). It is destroyed when the connection ends.
2. The app makes its own ephemeral P-256 key pair, computes the ECDH secret Z (32 bytes, x-coordinate) and
   K = HKDF-SHA256(IKM = Z, salt = `pk` ‖ `pk_app`, info = `athena-gw-wifi-v1`), 32 bytes, an AES-256-GCM key.
3. `box` = `{pk_app, iv, ct}` (base64url without padding): `pk_app` the app's public key (65 bytes), `iv` 12 random
   bytes, `ct` = AES-256-GCM(K, iv, AAD = the SSID as UTF-8, plaintext = JSON `{"ssid","pass"}`) with the 16-byte tag
   appended. The SSID inside must equal `args.ssid`.
4. The gateway wipes Z, K and the plaintext right after use.

This protects the password against **passive** sniffing. It does not authenticate the gateway: someone who can
**actively** impersonate the gateway next to the phone could receive the password. The setup window (a power-on
less than 10 minutes ago, or no Wi-Fi saved) and the RSSI check keep that chance small; set the Wi-Fi next to the
gateway right after plugging it in. Test vectors: `app/test/vectors/gw-wifi-v1.json`.

### Forwarding

- Each forwarded message becomes one LAN frame `[len u16 BE][message]` to the light, each LAN frame from the light one
  Bluetooth message to the phone; the order is kept in both directions.
- If the TCP connection ends, the gateway ends that Bluetooth connection (the app connects again).
- If the Bluetooth connection ends, the gateway closes its TCP connection; the light then wipes the session.
- The gateway never logs message contents, only sizes and errors.
- RAM: the free heap and the stack high-water marks of its tasks (with `gw_disc`) are logged once after the start,
  once after the first route closed and once after the 20th background search (mDNS rounds and Bluetooth scans).

## App

The app treats the gateway as a route, not as a light: Add a light pairs directly over
Bluetooth as before; a light is then opened either directly or "via gateway" (`gateway.hello`, `gateway.route`), by
signal strength. The home screen merges the stored lights with one gateway's `gateway.lan` answer. The app keeps each
gateway once, by its `id`. Tapping a gateway on the home screen opens its card (Wi-Fi state, setup window, scan,
password, Save, Forget network, Forget gateway, and the other gateways on the Wi-Fi with Add). One light per gateway
connection. See [`app/`](../../app/README.md).

## Tests

`firmware\test_apps\host\build.bat` builds the pure part (`firmware/components/gw_core`: setup window and RSSI gate,
UTF-8 check, base64url, scan list and its 10 s reuse, the hex id, the `gateway.lan` table: id and name rules, the
`dev` from the Bluetooth address, merging mDNS and Bluetooth, name priority, first answer per round, 90 s and 160 s
expiry, the 16 cap and `more`, the drop on Wi-Fi loss, the per-scan count) with MSVC and runs its tests.
