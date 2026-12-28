# BLE Gateway

A small ESP32-S3 on USB power that lets Athena Home reach a light where the phone's Bluetooth does not reach it
(e.g. two walls between the office and the outdoor light). The phone talks Bluetooth to the gateway, the gateway talks
to the light over the home Wi-Fi, or, for a light without Wi-Fi, over its own Bluetooth (the relay):

```
phone ──BLE── gateway ──Wi-Fi (TCP 4280)── light
phone ──BLE── gateway ──BLE (relay)─────── light
```

The gateway holds **no key of any light**: no phone key, no session key. It forwards the light's OLP1 messages byte for
byte and does not parse them, with two written exceptions on the relay (see "Bluetooth relay"): it reads the `op` of
plain messages (to gate pairing) and it sends one plain message of its own, `um.directory` (and reads its answer). It
**sees only sealed frames plus the plain hello/session metadata** (the light's id, name, firmware and op list; the
phone id or the token, the public keys and the session nonces). It cannot read, change or replay a sealed message
(the light checks the tag and the counter).

The gateway does hold keys of its own: every gateway has an **identity key**, and the gateway that runs the **user
management** (the authority) also holds its signing key, the directory key and the users' password verifiers (see
"User management"). Users sign in with a password only, near any gateway; at home nobody ever has to stand at a
light: setting up a new light, trusting it, admin tasks, updates and sign-in all work through a gateway.

**Status:** forwarding over Wi-Fi built and tested on hardware since 2026-12-26 (the background search, see below:
since 2026-12-27). **User management, the relay and the directory push (phase 1, one gateway): built, not yet
tested on hardware** (phase 2, several gateways: formats fixed, see "Several gateways (phase 2)"). The light's side is its LAN link
and its user management (see the light's [firmware README](../outdoor-light/firmware/README.md#gateway-link-lan)); the
gateway firmware is in [`firmware/`](firmware/), the app support in [`app/`](../../app/README.md).

## Set up a gateway

1. **Flash it once over USB** (see "Build and flash"), then plug it into any USB power supply where both the phone's
   Bluetooth and the home Wi-Fi reach it.
2. In the app: home → **Add a gateway** → pick "Athena Gateway XXXX". Hold the phone close to the gateway.
3. The gateway's card opens by itself while it has no Wi-Fi: pick your home network (**Search**), enter the password,
   **Save**. After a few seconds the card says "connected".
4. **The first gateway only:** set up the user management in the gateway's card (**Set up users**: your name and
   your admin password, phone near the gateway, within its setup window; see "User management"). This gateway is
   then the authority; the phone is signed in as admin.
5. **A new light:** home → **Add a light through a gateway** (signed in as admin, near any gateway that hears the
   light): the app pairs it over the relay after you compared the pattern with the light's matrix, trusts it, joins
   it to the user management; then set its Wi-Fi in Settings → Wi-Fi. A light paired the old way (next to it) is trusted from its
   settings (**Trust this light**, admin phone). Without a user management the light must be **paired with this
   phone** (next to the light) and **on the same Wi-Fi** (light: Settings → Wi-Fi), as before.
6. Open the light as always. The app takes the best route by signal: Bluetooth directly while the light's signal is
   at least -85 dBm, else the gateway with the strongest signal (the light then shows "· via gateway", or "· via
   gateway (Bluetooth)" over the relay). A signed-in phone opens every light of the user management with its token,
   without pairing. On the home screen the app asks one gateway which lights and gateways are on the Wi-Fi
   (`gateway.lan`). The gateway keeps that list itself (it searches in the background, see "Background search") and
   also lists the lights it hears over Bluetooth, so every light shows whether it is reachable (a light the gateway
   only hears over Bluetooth through the relay), and a new light shows with "add it through the gateway" (signed-in
   admin) or "pair it next to the light" (no user management).

**What works through a gateway:** everything a phone does directly, also for a light without Wi-Fi that the
gateway hears over Bluetooth (the relay), including pairing a new phone (only on a relay opened by a signed-in admin,
only while the gateway hears the light at -75 dBm or better, after comparing the pattern) and a firmware update over
Bluetooth (only when the light has no Wi-Fi; with Wi-Fi the light downloads it itself).

**What does not work through a gateway:**

- **Pairing over Wi-Fi.** Over the Wi-Fi route the light still answers every pairing step with `ble_only`; pairing
  through a gateway goes over the relay only.
- **The factory reset** (5 quick power cycles): at the light's power supply.
- **Lights in the setup hotspot**, and lights the gateway neither finds on the Wi-Fi nor hears over Bluetooth.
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

**Never `erase-flash`** (and no `erase_flash` or `erase-otadata` either): NVS holds the Wi-Fi, the gateway's
identity key and, on the authority, the signing key of the user management and every user. Erasing the authority
loses the user management for good: every trusted light then needs a factory reset (see "User management →
Recovery"). `idf.py flash` keeps NVS.

Settings: `idf.py menuconfig` → "Athena Gateway": the minimum RSSI of a light for pairing over the relay (default
-75 dBm, `ATHENA_GW_RELAY_PAIR_RSSI`) and the PBKDF2 iterations of new password verifiers (default 12000,
`ATHENA_GW_UM_ITER`, range 1000..1000000; set it from `um_bench`, see "USB console").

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

- `um_status` shows the user management without any secret: `none` or `authority` (phase 2 adds `enrolled`); the kid (16 hex
  digits), the directory seq, the number of users, admins, devices and gateways, whether the clock is valid, and the
  failure lock (fails, seconds left).
- `um_reset yes` erases the namespace `um` except the identity key (signing key, directory key, users, devices,
  certificates, directory, lock): the gateway then has no user management. Without `yes` it only says what it would
  erase. The fallback when a gateway was removed from the user management but still believes it is enrolled, or to
  start over (every trusted light then needs `reset.accounts` or a factory reset).
- `um_bench [iter]` runs one PBKDF2-HMAC-SHA256 with `iter` iterations (default: the configured
  `ATHENA_GW_UM_ITER`) over a fixed test input and prints only the time in ms. Measured on the gateway (ESP32-S3 at
  160 MHz): 16000 iterations 1339 ms, so the default 12000 takes about 1.0 s. The light (ESP32-S3 at 240 MHz) checks
  a directory password with the same count: one check of 12000 takes about 0.7 s in its bare test app and about
  0.9 s in the running firmware (scaled linearly from the light's own measurements: 0.56 s per 10000 bare, 1.7–1.9 s
  per 24000 running; see `OUTDOOR_LIGHT_PBKDF2_ITERATIONS`).

The console needs no setup window (USB means the board is in hand). Neither the password nor the SSID is ever logged
(`wifi_status` shows the SSID when asked), and the password is never printed back; no command prints a key, a
verifier, a token or the directory; the console keeps **no history**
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
- **Central role** for the relay and the directory push over Bluetooth: one connection to a light at a time
  (`CONFIG_BT_NIMBLE_ROLE_CENTRAL`, `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=3`: 2 phones and 1 light). The gateway writes the
  light's RX `e42c0002-…` and subscribes to its TX `e42c0003-…`, with the same packet framing, packets of its own ATT
  MTU − 3 on that connection.

## Messages

The first byte of a message is its kind:

- `0x10` **gateway control**: `[0x10][JSON]`, requests `{id, op, args}` and responses `{id, ok, data|error}` as in
  OLP1. The gateway answers them itself and never forwards them (in phase 2 it forwards `um.*` to the authority, see
  "Several gateways (phase 2)").
- `0x01` (plain) and `0x02` (sealed): forwarded byte for byte to the routed light; every `0x01` and `0x02` message
  from the light comes back byte for byte, any other kind from the light is dropped (a light can never pose as the
  gateway). Without a route they are dropped. On a relay a plain pairing step may be refused first (see "Bluetooth
  relay"); then the gateway answers it itself with a control reply (`0x10`) carrying the request's `id`.
- Any other kind from the phone is dropped.

### Control ops

| Op             | Args → reply                                                                                       |
| -------------- | -------------------------------------------------------------------------------------------------- |
| `gateway.hello` | → `{proto:1, id, mtu, name, fw, wifi, ssid?, ip?, wifi_error?, pk, setup_open, setup_min_left, idk, time_ok, um?}`; `mtu` is the ATT MTU of this connection (packets: `mtu − 3`); `id` the gateway's Bluetooth address as 12 lowercase hex digits (stable across restarts and a new browser permission: the app keeps each gateway once by it); `wifi` is `connected`, `connecting` or `none`; `ssid` while a network is saved, `ip` while connected; `wifi_error` (`auth`, `no_ap` or `failed`) while connecting after a failed try; `pk` the gateway's public key of this connection (below); `setup_open` whether set and forget are allowed now (without the RSSI check), `setup_min_left` the whole minutes left of the power-on window (0 when closed); `idk` the gateway's identity key (65 bytes, base64url, the same across restarts); `time_ok` whether its clock is set by SNTP; `um` only while the gateway holds a user management: `{kid, pk, cert, auth_cert, seq}` (see "User management": `kid` 16 hex digits, `pk` the signing key `pk_um`, `cert` this gateway's certificate, `auth_cert` the authority's certificate (equal to `cert` on the authority), `seq` of its newest directory) |
| `gateway.route` | `{dev, via?, auth?}` → `{dev, name, via}`: connects this Bluetooth connection to the light with id `dev` (`hello.dev.id`); `via` `"lan"` (Wi-Fi, TCP) or `"ble"` (the relay); without `via` Wi-Fi first, then the relay (see "Route choice"); `auth` `{token, mac}` opens an admin route (pairing allowed, see "Bluetooth relay"); answered once the light's connection is up |
| `um.nonce` | → `{nonce}`: 16 random bytes (base64url) for the next `um.setup`, `um.login`, `um.call` or `gateway.route` with `auth` on this Bluetooth connection; one per connection (a new one replaces it), used once, valid 60 s |
| `um.setup` | `{box}` → `{box}`: creates the user management on this gateway (it becomes the authority) and its first admin; see "User management" |
| `um.login` | `{box}` → `{box}`: sign in with a password only; the reply holds the token, the user and the directory |
| `um.call` | `{token, box}` → `{box}`: one user management op of a signed-in phone (users, devices, renewal) |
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
  Wi-Fi. No scan while any phone has a route open or the gateway's own Bluetooth connection to a light (relay or
  directory push) is up: the scan waits until it is closed. Advertising keeps running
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
- Errors: `no_wifi` without a Wi-Fi connection; `busy` only when the gateway is out of memory. The search itself only
  reads mDNS and Bluetooth advertisements, it opens no connection and sends no OLP1 bytes (the directory push is
  separate, see "Directory push").

Anyone can advertise the light's UUID: such a device shows as a new light (or as "near the gateway"). Nothing follows
from that: pairing needs the light's own pairing window, its RSSI check and the matrix comparison, and through a
gateway only a signed-in admin's relay passes pairing steps; the gateway never pairs on its own.

`gateway.route` over Wi-Fi (`via: "lan"`): the gateway looks up `_outdoor-light._tcp` by mDNS for at most 3 s and stops
as soon as a service with TXT `id` = `dev` is seen; it reads the LAN port from TXT `olp` and connects over TCP within
at most 3 s. It may first wait up to 3 s for a background mDNS round to end. One route per Bluetooth connection; it
lasts until either side ends. Over the relay (`via: "ble"`) see "Bluetooth relay".

#### Route choice

Without `via`: Wi-Fi first (when the gateway has Wi-Fi); if that ends in `no_wifi`, `not_found`, `light_old` or
`unreachable` and the light was heard over Bluetooth in the last 160 s (`near` in `gateway.lan`), the relay; the
error of the relay try is the answer then (or the Wi-Fi error when the light was not heard). With `via: "lan"` only
Wi-Fi, with `via: "ble"` only the relay (`not_found` when the light was not heard). In phase 2 the relay may be the
one of another gateway that hears the light best (see "Several gateways (phase 2)").

| Error         | When                                                                    |
| ------------- | ----------------------------------------------------------------------- |
| `no_wifi`     | the gateway has no Wi-Fi connection                                      |
| `not_found`   | no light with this id answered mDNS within 3 s                          |
| `light_old`   | the light was found but has no TXT `olp` (firmware without a LAN link)  |
| `unreachable` | the TCP connection to the light failed or took longer than 3 s          |
| `busy`        | this Bluetooth connection already has a route; the relay is in use (one at a time) or a directory push runs over Bluetooth; a scan is not possible right now; `gateway.lan`: out of memory (it never waits for a lookup) ("The gateway is busy. Please try again in a moment.") |
| `locked`      | `gateway.wifi.set` or `.forget` outside the setup window                 |
| `too_far`     | `gateway.wifi.set`, `.forget`, `um.setup` or `um.login` with an RSSI below -75 dBm (or unknown); on a relay: a pairing step while the gateway hears the light below the relay minimum (or not at all) |
| `bad_request` | `dev` missing or not a string, `via` not `"lan"` or `"ble"`, an unknown op, a box that does not open, an SSID outside 1–32 bytes or a password not 0 or 8–63 characters (or 64 hex digits) |
| `pair_forbidden` | a pairing step on a relay that was not opened by a signed-in admin (`auth`) ("Sign in as admin to add a light through the gateway."); over Wi-Fi pairing steps are forwarded and the light answers `ble_only` |

The errors of `um.*` and of `gateway.route` with `auth` are listed under "User management → Errors".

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
- The gateway never logs message contents, only sizes and errors; nor a password, token, key, verifier, `K_dir`, box
  or directory (the user management logs counts and error codes only).
- RAM: the free heap and the stack high-water marks of its tasks (with `gw_disc`) are logged once after the start,
  once after the first route closed, once after the first relay closed and once after the 20th background search
  (mDNS rounds and Bluetooth scans).

## Bluetooth relay

For a light without Wi-Fi (or when the Wi-Fi route fails, see "Route choice") the gateway connects to the light over
its own Bluetooth and forwards as over Wi-Fi:

- `gateway.route {dev, via: "ble"}`: the light must have been heard in the last 160 s (else `not_found`). The gateway
  waits for a running scan to end (at most 3 s), connects to the light's public address (`dev` with the last byte +2,
  mod 256, no carry) as central, exchanges the MTU (517), finds the light's service and subscribes to its TX, all
  within 5 s (else `unreachable`), then answers `{dev, name, via: "ble"}`.
- **One relay at a time** over all phones (a second one: `busy`); no Bluetooth scan and no Bluetooth push while it is
  open. A relay waits at most 5 s for a running directory push, else `busy`.
- Each message of the phone becomes one message to the light (the light's packet framing, packets of the light
  connection's MTU − 3), each message of the light one message to the phone, in order. If the light's connection
  ends, the gateway ends the phone's connection; if the phone's connection ends, the gateway disconnects the light (the
  light then wipes the session).
- **On the light the relay is an ordinary Bluetooth connection** (no new link kind): its `hello` carries the `mtu` of
  the gateway's connection (the app ignores it over a relay and keeps the gateway's packet size); its RSSI checks
  measure the gateway's connection; a sealed request over the relay counts as a Bluetooth request, so it confirms a
  new firmware, and `fw.begin`, `fw.chunk` and `fw.end` work through it. The Wi-Fi route still never confirms.

**Exceptions to "never parses or sends OLP1"** (the complete list; the Wi-Fi route stays byte for byte both ways):

1. On a relay the gateway reads the `op` of every **plain** (`0x01`) message from the phone, nothing else, exactly
   as the light reads it: the nesting check with the limit 8 (`olp_json_depth_ok`, shared with the light), then cJSON
   over the exact bytes, then a JSON object, then its case-sensitive member `op`. A message that does not pass these
   steps is **dropped** on a relay that was not opened with `auth` (fail closed: no answer, it has no id the gateway
   could read); on a relay opened by a signed-in admin it is forwarded unchanged (the light reads it the same way, so
   it cannot see a pairing step in it either). A message that parses but has no string `op` is no pairing step and is
   forwarded. Sealed messages are never opened.
2. In the directory push the gateway sends one plain message of its own, `um.directory`, and reads the light's plain
   answer to it (see "Directory push").

**Pairing gate.** A plain message whose `op` starts with `pair.` is forwarded only when all hold:

- it comes over a **relay** (over Wi-Fi the gateway forwards it and the light answers `ble_only`);
- the relay was opened with `auth` by a **signed-in admin**: the token checks as for `um.call` (format, kid,
  signature, not expired, user present with a current gen, role admin) and the MAC checks with this connection's
  nonce (used once);
- the gateway hears the light at **`ATHENA_GW_RELAY_PAIR_RSSI` (default -75 dBm) or better**: the RSSI of its own
  connection to the light, read for each pairing step; unknown counts as too far.

Otherwise the gateway does not forward it and answers itself with a control reply (`0x10`) with the request's `id`:
`pair_forbidden` (no admin route) or `too_far`. The light keeps all its own rules: the pairing window and
runs, its own -75 dBm check (now measured on the gateway's connection; the gateway sends at +20 dBm) and the pattern:
the user compares the phone's picture with the light's matrix by sight and taps **Matches**. A phone paired through
the relay is stored on the light like a direct one (the first phone of a light without an admin becomes its admin
phone). The gateway never starts a pairing step of its own.

## User management

Users have **no user name**: each user has one password (unique among all users) and one role, **user** (may use the
lights) or **admin** (everything, also users and devices). The name is only a label in the app. At most 8 users and
16 devices. Users are managed only here, on the **authority** gateway, through the app; a trusted light has no
passwords of its own (see the light's [firmware README](../outdoor-light/firmware/README.md#user-management)).

- The **authority** holds the signing key `sk_um` (ECDSA P-256; the public key `pk_um` identifies the user
  management, its `kid` = the first 8 bytes of SHA-256(`pk_um`)), the directory key `K_dir` (AES-256), a global salt
  (16 bytes) and the PBKDF2 iteration count, the users with their password verifiers, the devices, and like every
  gateway its identity key `idk` (static P-256, created at the first start) with a certificate signed by `sk_um`
  (the authority certifies itself).
- It signs **tokens** (one per signed-in phone, 90 days), the **user directory** (for the lights: users, generations,
  roles, verifiers, enrolled gateways) and **certificates** (gateways).
- `um.*` runs **end to end** between the app and the authority: requests and replies are sealed to the authority's
  `idk`. In phase 1 the authority is the only gateway with a user management; any other gateway answers `um.*` with
  `no_um`.
- **Clock:** every gateway takes the time by SNTP (`pool.ntp.org`, and the NTP server the router names over DHCP)
  once its Wi-Fi is up; `gateway.hello` shows `time_ok`. Before the clock is valid (2025-01-01 or later),
  `um.setup`, `um.login`, `um.call` and `gateway.route` with `auth` answer `no_time`.

### Setting up (`um.setup`)

Only while this gateway holds no user management (`um_exists`), inside its setup window (`locked`, as for the Wi-Fi),
with the phone at -75 dBm or better (`too_far`) and with a valid clock (`no_time`). The box (see "Boxes") holds
`{name, password, pk_phone}`. The gateway creates `sk_um`, `K_dir`, the salt, takes the iteration count from
`ATHENA_GW_UM_ITER`, certifies its own `idk`, adds the first user (admin, gen 1) and the first directory (seq 1), and
answers (sealed) `{token, user: {id, name, role}, dir, kid, pk}`. The app pins `pk` (`pk_um`): it is next to the
gateway. From then on the gateway shows `um` in `gateway.hello`.

### Signing in (`um.login`)

Only with the phone near: the phone's own Bluetooth connection to this gateway at -75 dBm or better (known), else
`too_far` (`um.setup` checks the same within its setup window; `renew` and every other `um.call` work at any
distance). The box holds `{password, pk_phone}`: only the password, no name. `pk_phone` is the app's static P-256 key of this
account (a non-extractable key; every use of the token needs its private key). The authority checks the failure lock,
computes the verifier once (PBKDF2-HMAC-SHA256 with the global salt and iteration count) and compares it with every
user's verifier in constant time. A match answers (sealed) `{token, user: {id, name, role}, dir}`; no match answers
`wrong_password` and counts toward the lock.

**Failure lock:** one lock for all logins on the authority (as on the light): from the 5th failed attempt the login is
blocked for 60 s, then twice as long each time, at most 15 minutes (`locked`, with `retry_s`). The count is saved when
a lock begins and survives a restart (the countdown starts again); a successful login resets it.

**First sign-in on a phone:** the app pins `pk_um` from `gateway.hello.um.pk` only when the phone itself measured
that gateway at -75 dBm or better from a fresh advertisement (any gateway; also after the chooser). A browser that
cannot watch advertisements gets no pin and no sign-in (the app shows the Chrome flag to enable, see the app README). After that it accepts a gateway's `um` only if its `cert` verifies under the pinned
`pk_um` and names this gateway (`gw_id` = `id`, key = `idk`); boxes go to the key in `auth_cert` (verified the same
way). Trust on first sight: someone posing as a gateway next to the phone at that first moment could pin their own
user management.

### Users, generations and tokens

A user is `{id (8 random bytes, never reused), name (1–32 bytes of UTF-8, no control characters), role, gen, pw_gen,
verifier}`. `user.add` starts at gen 1 and pw_gen 1. `user.set_password` raises gen and sets pw_gen = gen;
`user.set_role` (to another role) raises gen; `user.remove` deletes the user; `user.rename` changes only the label.
Every change of gen, role, verifier or the user list makes a new directory (seq + 1).

- `password_taken`: `user.add` or `user.set_password` with a password whose verifier equals another user's.
- `last_admin`: removing or demoting the last admin.
- A **token** counts (`um.call`, a light's `session.token`, `gateway.route` with `auth`) while it is not expired, its
  user exists and token.gen ≥ user.gen. **Renewal** (`renew`) also works while token.gen ≥ pw_gen, and **at any
  age**: an expired token renews too (signature, the user present, token.gen ≥ pw_gen, and the proof of `pk_phone`
  by the `um.call` box). Revocation is by gen, not by age: after a role change the app renews at once and gets the
  new role; after a password change or a removal `renew` answers `auth_required` and the user signs in again. The 90
  days stay the offline limit of a light that has no grant for the phone (see the light's README, "Grants").
- A caller changing **its own** password gets a fresh token in the reply: this phone stays signed in, every other
  phone of that user is signed out.

### `um.call`

`{token, box}`: the authority checks the token (format, kid, signature: `bad_token`), opens the box (`bad_box`), reads
`{op, args}` and checks the user per op (missing user or old gen: `auth_required`; an expired token by its clock:
`expired`, except for `renew`, which takes any age). The reply box holds `{ok: true, data}` or `{ok: false, error: {code, message}}`.

| op | Role | args → data |
| --- | --- | --- |
| `renew` | any (token.gen ≥ pw_gen, also an expired token) | → `{token, user, dir}` |
| `user.list` | admin | → `{users: [{id, name, role}]}` |
| `user.add` | admin | `{name, password, role}` → `{user, dir}`; `full`, `password_taken` |
| `user.rename` | admin | `{id, name}` → `{user}` |
| `user.set_password` | admin, or the user itself | `{id, password}` → `{dir, token?}`; `token` when `id` is the caller; `password_taken` |
| `user.set_role` | admin | `{id, role}` → `{user, dir}`; `last_admin` |
| `user.remove` | admin | `{id}` → `{dir}`; `last_admin` |
| `device.add` | admin | `{dev, name, pk_d}` → `{k_dir_box, dir}`: stores the light (an entry with the same `dev` is replaced), `K_dir` sealed to `pk_d`; `full` |
| `device.list` | any | → `{devices: [{dev, name, pk_d}], more?: true}` (phase 1: every device for every user); `more` when the list was cut to fit one reply |

`id` and `kid` are 16 lowercase hex digits; `role` is `"user"` or `"admin"`; keys, tokens, boxes and the directory are
base64url without padding; `password` 1–128 bytes; `name` of a device 1–64 bytes of UTF-8; `dev` 1–32 bytes.

### Errors

| Error | When |
| --- | --- |
| `no_um` | this gateway holds no user management (or, in phase 2, cannot reach the authority) |
| `um_exists` | `um.setup` on a gateway that already holds one |
| `no_time` | the gateway's clock is not set yet |
| `bad_nonce` | no `um.nonce` on this connection, already used, or older than 60 s |
| `bad_box` | a box that does not open, or whose plaintext is not the expected JSON |
| `bad_token` | a token that does not parse, has another kid or a wrong signature |
| `bad_mac` | `gateway.route` with `auth`: the `mac` does not check (the token itself is fine: try again, no new sign-in) |
| `expired` | the token is expired (never for `renew`) |
| `auth_required` | the token's user is gone or its gen is too old ("Please sign in again.") |
| `forbidden` | the op needs an admin |
| `wrong_password` | `um.login`: no user has this password |
| `locked` | failure lock, with `retry_s` (whole seconds left, in `error.retry_s`); `um.setup` outside the setup window ("Unplug the gateway, plug it in again, then set up users within 10 minutes.") |
| `password_taken`, `last_admin`, `full`, `not_found`, `bad_request` | see above; `not_found`: no user with this `id` |
| `busy` | out of memory, or a PBKDF2 already runs |

### Boxes

Bluetooth has no link encryption here, so every `um.*` request and reply is sealed (AES-256-GCM, a 12-byte random
`iv`, the 16-byte tag appended to `ct`). The keys come from the authority's `idk` and the single-use nonce:

- **`um.setup`, `um.login`**: `box = {pk_e, iv, ct}`; `pk_e` a fresh P-256 key of the app; Z = ECDH(e, `idk`);
  salt = nonce ‖ `pk_e` ‖ `idk`; `k_p2g` / `k_g2p` = HKDF-SHA256(Z, salt, `athena-um-box-v1 p2g` / `… g2p`); AAD the
  op name (`um.setup` or `um.login`). The reply is `{box: {iv, ct}}` under `k_g2p`.
- **`um.call`**: `box = {pk_e, iv, ct}`; IKM = ECDH(`sk_phone`, `idk`) ‖ ECDH(e, `idk`) (64 bytes); salt = nonce ‖
  `pk_e` ‖ `idk` ‖ SHA-256(token); `athena-um-call-v1 p2g` / `… g2p`; AAD `um.call`. Only the holder of the token's
  `pk_phone` key can make it.
- **`k_dir_box`** (`K_dir` for a light or a gateway, 125 bytes): `pk_e` (65) ‖ iv (12) ‖ ct (48); Z = ECDH(e,
  `pk_to`); K = HKDF-SHA256(Z, `pk_e` ‖ `pk_to`, `athena-kdir-v1`); AAD = kid (8 bytes); plaintext `K_dir`.
- **Route MAC** (`gateway.route` `auth.mac`, 32 bytes): k = HKDF-SHA256(ECDH(`sk_phone`, `idk` of this gateway),
  salt = nonce, `athena-gw-route-v1`); mac = HMAC-SHA256(k, `athena-gw-route-v1\n` ‖ len(dev) u8 ‖ dev ‖ len(via)
  u8 ‖ via (`""`, `"lan"` or `"ble"`) ‖ SHA-256(token)).

The gateway wipes every ECDH secret, derived key and plaintext right after use.

### Formats

All numbers big-endian, `pk` a 65-byte uncompressed P-256 point, `sig` 64 bytes r ‖ s (ECDSA P-256 over SHA-256 of
the label followed by every byte before `sig`), ‖ concatenation. On the wire each is base64url without padding.

- **kid** = SHA-256(`pk_um`)[0..8].
- **role** byte: bit 0 (1) use the lights, bit 1 (2) admin; a user is 1, an admin 3; anything else is invalid.
- **verifier** = PBKDF2-HMAC-SHA256(password as UTF-8, global salt, iter, 32 bytes).
- **Token ATK1** (167 bytes): ver u8 = 1 ‖ kid 8 ‖ user 8 ‖ gen u32 ‖ role u8 ‖ iat u32 ‖ exp u32 ‖ jti 8 ‖ pk_phone
  65 ‖ sig; label `athena-token-v1\n`. Valid only with exp > iat, exp − iat ≤ 90 days and a role of 1 or 3.
- **Directory AUD1** (at most 869 bytes: 8 users with 32-byte names and 8 gateways; as base64url 1159 characters, inside
  one 4096-byte message also with a token or a `k_dir_box`): ver u8 = 1 ‖ kid 8 ‖ seq u32 (≥ 1, only rises) ‖ issued u32 (Unix time) ‖
  salt 16 ‖ iter u32 (1..1000000) ‖ iv 12 ‖ ct_len u16 ‖ ct ‖ sig; label `athena-dir-v1\n`. ct = AES-256-GCM(`K_dir`,
  iv, AAD = the 51 header bytes before ct, plaintext) with the tag; plaintext = n_users u8 (1..8) ‖ n_users × (id 8 ‖
  gen u32 ‖ role u8 ‖ name_len u8 ‖ name (1..32 bytes of UTF-8, no control characters; the user's name, cut at a UTF-8
  boundary) ‖ verifier 32) ‖ n_gw u8 (0..8) ‖ n_gw × (gw_id 6 ‖ SHA-256(`idk`)[0..8]), nothing after, no id
  twice. Anyone may carry it; only holders of `K_dir` (the authority, enrolled gateways, trusted lights) read the users.
- **Certificate GWC1** (148 bytes): ver u8 = 1 ‖ kid 8 ‖ gw_id 6 (the gateway's Bluetooth address, `id`) ‖ pk 65 (its
  `idk`) ‖ iat u32 ‖ sig; label `athena-gwcert-v1\n`.

Test vectors (TEST keys only): `app/test/vectors/um-v1.json`, written by `app/test/gen-um-vectors.mjs`. The pure C
code is `shared/components/um_format` (layouts, parsing, signature and key inputs) and `shared/components/pw_lock`
(the failure lock).

### Stored (NVS namespace `um`)

`idk` (32, every gateway), `sk` (32), `kdir` (32), `salt` (16), `iter` (u32), `seq` (u32), `users` (blob v1: count u8,
then per user id 8 ‖ gen u32 ‖ pw_gen u32 ‖ role u8 ‖ name_len u8 ‖ name ‖ verifier 32), `devs` (blob v1: count u8,
then per device dev_len u8 ‖ dev ‖ name_len u8 ‖ name ‖ pk_d 65), `cert` (own, 148), `acert` (the authority's, 148),
`pk` (`pk_um`, 65), `dir` (the newest directory) and `lock_f` (u16, the failure count). About 4 KB at most of the
24 KB NVS. `um_reset` erases all but `idk`; never erase the flash (see "Build and flash").

### Recovery and trade-offs

- The signing key exists **only on the authority**, without a backup. If it is lost (broken board, erased flash,
  `um_reset`), the user management is gone: a trusted light is moved to a new one with `reset.accounts` (by an admin
  whose token is still valid) or a factory reset (5 quick power cycles), then trusted again.
- **A stolen light or gateway** (or a removed gateway that was not wiped) carries `K_dir` and every user's verifier
  (PBKDF2, one-way; there is no flash encryption): whoever has it can guess passwords offline. The iteration count is
  therefore as high as the light allows (a login about 1 s, measured with `um_bench`); use long passwords. After such
  a loss change every password (the next directory with new verifiers reaches every light; the old `K_dir` stays).
- A light no gateway reaches learns of a changed or removed password, or a changed role, only when a phone with a
  newer directory connects to it.

## Directory push

Every gateway holding a directory (phase 1: the authority) hands its newest directory to the lights in its
background rounds:

- after each mDNS round to every light on the Wi-Fi with a LAN link: a new TCP connection to its `olp` port, one LAN
  frame `[0x01]{"id":1,"op":"um.directory","args":{"dir":"…"}}`, the plain answer with id 1 within 3 s, then close;
- after each Bluetooth scan to every light heard over Bluetooth that is not on the Wi-Fi: over its own Bluetooth
  connection (as for the relay, 5 s to connect), the same message, the answer within 3 s, then disconnect;
- a light with a route open to it (Wi-Fi or relay) is skipped in that round; one push at a time.

Per light (`dev`) the gateway remembers in RAM (at most 16, the oldest dropped) the highest seq the light confirmed
(`ok` with `data.seq` ≥ the pushed seq: no more pushes until a newer directory). A refusal (`not_trusted`,
`wrong_um`, `not_joined`, `unknown_op`) is remembered too: no push to that light until the gateway holds a newer
directory. No answer or a failed connection: tried again in the next round. After a restart every light gets the
directory once more (it answers `ok` without a change). The log shows one line per round, counts only (`um push: 1
light`, `um push: 2 lights, 1 failed`), never the directory. So a light on the Wi-Fi or near a gateway gets a new
directory within one round (30 s) unless a route to it is open.

## Several gateways (phase 2)

Not built in phase 1; the formats are fixed now (the certificate in `gateway.hello`, the gateway list in the
directory), so phase 2 needs no change of them.

- Gateways talk over TCP port **4281** (the LAN announcement's port) with `olp_lan_frame` framing. **Forward mode**
  (no authentication): a gateway passes a phone's `um.*` end to end to the authority (still sealed to the authority's
  `idk`). **Peer mode**: both send `{cert, pk_e, n}`; keys HKDF(ECDH(e_a, e_b) ‖ ECDH(S_a, e_b) ‖ ECDH(e_a, S_b)),
  messages sealed like OLP1; a peer must be listed in the newest directory. Peer ops `gw.near` (which lights do you
  hear, how well), `gw.relay {dev, pair}` (phone → BLE → A → Wi-Fi → B → BLE → light: B hears the light best and does
  the -75 dBm check), `gw.directory`.
- **Enrolment** by an admin, phone at -75 dBm or better at the new gateway C, inside C's setup window: the app reads
  C's `idk` from its `gateway.hello`, calls `um.call gateway.enroll {gw_id, pk}` → `{cert, k_dir_box, dir}` and sends
  `gateway.enroll {cert, auth_cert, k_dir_box, dir}` to C; C checks that the certificate names its own key and `id`.
  **Removal:** `um.call gateway.remove {id}`; a gateway missing from the newest directory drops its enrolment and keeps
  its Wi-Fi; `um_reset` on the console is the fallback.
- `CONFIG_LWIP_MAX_SOCKETS` is raised for the gateway links.

## App

The app treats the gateway as a route, not as a light: a light is opened either directly or "via gateway"
(`gateway.hello`, `gateway.route`; over the relay "via gateway (Bluetooth)"), by signal strength. The home screen
merges the stored lights with one gateway's `gateway.lan` answer. The app keeps each gateway once, by its `id`.
Tapping a gateway on the home screen opens its card (Wi-Fi state, setup window, scan, password, Save, Forget network,
Forget gateway, Set up users while it has no user management, and the other gateways on the Wi-Fi with Add). The
Account card signs in and out, the Users card (admins) manages users, and **Add a light through a gateway** sets up a
new light without standing next to it. One light per gateway connection. See [`app/`](../../app/README.md).

## Tests

`firmware\test_apps\host\build.bat` builds the pure part (`firmware/components/gw_core`: setup window and RSSI gate,
UTF-8 check, base64url, scan list and its 10 s reuse, the hex id, the `gateway.lan` table: id and name rules, the
`dev` from the Bluetooth address, merging mDNS and Bluetooth, name priority, first answer per round, 90 s and 160 s
expiry, the 16 cap and `more`, the drop on Wi-Fi loss, the per-scan count; the user management: the user store
with its gen and pw_gen rules, `last_admin`, `password_taken`, the stored blobs, building the directory plaintext,
token checks, the single-use nonce, the route choice, the pairing gate with its RSSI check, the push records) and
`shared/components/um_format` with MSVC and runs its tests (layouts against `app/test/vectors/um-v1.json`).
