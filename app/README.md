# Athena Home (app)

**Athena Home** is the one app for the devices of the home: the devices only offer an API, the app shows
everything. Today it is a web app (PWA) that controls the outdoor light over Bluetooth Low Energy. It is
published on GitHub Pages, works offline once opened, and needs no Wi-Fi on the light (gateways: see below).

**Supported** (the app needs Web Bluetooth):

- Chrome on Android; Chrome on Windows: works properly. Open the app there and install it.
- Edge on Windows: works, but cannot remember Bluetooth devices between visits: after each new start or app update the
  home screen shows **Reconnect** (one tap, see below).
- Other browsers (Samsung Internet, Firefox): no Web Bluetooth, the app does not work.
- iPhone and iPad: no browser there has Web Bluetooth, so the PWA cannot work. Using iOS? Really bad luck ;-)

**Use:**

- Add a light: the browser's Bluetooth chooser, then a one-time pairing. Light and phone each show
  a picture of red, green, blue and white stripes; if they look the same (the light's may be turned
  around), tap **Matches**. Hold the phone close to the light.
- Pairing works only for 5 minutes after the light is plugged in (3 tries), or after an admin presses
  **Open pairing** in the app on an admin phone (Settings → Phones) or on the light's web page (Admin
  area → Phones). If the app says "Pairing is closed", unplug the light and plug it back in once
  (not several times quickly: 5 quick power cycles are a factory reset), or use **Open pairing**.
- A new light is set up completely in the app: pair it (the first phone becomes the admin phone), then
  Settings → Wi-Fi.
- Afterwards the phone reconnects on its own and shows the same controls as the light's web page.
  The controls come from the light (`schema.json`) and are drawn by `ui.js`, which the light's own
  page uses as well. Light modes (Colour, Gradient, Rainbow, Christmas) are such controls: a control with
  `show` appears only while every field it lists has one of its values (e.g. Speed only in Gradient and Christmas).
  Colours are pills (ten colours in Colour mode, five gradients in Gradient mode); the last pill of each row,
  **Custom**, is a local view switch (never sent) that shows the colour wheel(s). It opens by itself when the light's
  colour matches no pill and closes when a pill is tapped. Gradient, Rainbow and Christmas have a **Spread / Fade**
  row: Spread draws the picture across the matrix, Fade turns the whole matrix into one colour that runs through
  the picture over time (Rainbow then gets its own speed slider). Over Bluetooth the compact `schema.get` reply
  must fit one 4 KB message (`test/ui.test.mjs` checks it), which is the limit for the size of `schema.json`.
- **Settings** below the controls come from the light as well (`settings_schema.json`, drawn by
  `OLUI.renderSettings`). Admin phones: Wi-Fi (status, Search, Connect, Forget Wi-Fi), Name (Rename),
  Phones (status, Open pairing, Forget all phones, Sign out as admin), Admin password, User password (set, remove), Matrix
  test, Diagnostics (Show diagnostics, Show log), **Firmware** (drawn by the app, see below) and Reset (Reset
  accounts & settings). User phones: Become admin. **Sign out as admin** asks first ("Sign out as admin on this
  phone? You can become admin again with the admin password."), then the phone is stored as a user phone, the light
  screen reads "User · …" and the settings show only Become admin. Everything works in the app, the firmware update
  too (the light's web page keeps its own upload). Shown only if the light lists `settings.schema` in `hello.ops`.
- **Firmware** (admin phones only, lights that list `fw.status` in `hello.ops`; a card of the app itself, between
  Diagnostics and Reset, not part of `settings_schema.json`): the light's version (with "not confirmed yet" while the
  light still checks a new image), and against the published manifest `fw/outdoor-light.json` (fetched with
  `cache: "no-store"`) "Update rN available", "Up to date" (equal or older) or "Could not check for updates". **Install** asks
  `wifi.get`: with Wi-Fi the light downloads the update itself (`fw.fetch`), the card shows its progress (settings
  event `fw`), then the app waits for the restart and connects again; if the download fails or is cancelled, a drop
  of the connection goes home as usual. Without Wi-Fi, or if the download fails, and only on a direct connection,
  the card asks first: "The light has no Wi-Fi. Updating over Bluetooth takes about N minutes; keep the phone next
  to the light and the light plugged in." with **Update over Bluetooth** and **Cancel** (Cancel changes nothing). If
  `wifi.get` fails, the card says the Wi-Fi status could not be read (directly it still offers Bluetooth, through a
  gateway nothing). **Update over Bluetooth** reads the manifest again (`no-store`; not newer or unreadable: nothing
  is sent), then the app downloads the image and sends it piece by piece (`fw.begin`, `fw.chunk`,
  `fw.end`) with a progress screen and **Cancel** (`fw.cancel`); after a dropped connection it connects again once
  and continues from the light's offset. Through a gateway there is no Bluetooth offer ("Connect next to the light
  to update over Bluetooth"). Nothing installs without Install. User phones see nothing of it.
- **Home tile hint:** an admin phone's tile reads "· Update available" when the manifest is newer than the light's
  last known version (from the light's last `hello`, stored with the light, or from a fresh `gateway.lan` answer).
  The manifest is fetched at most every 30 minutes; no light is connected just for this.
- **Gateways** ([BLE gateway](../devices/gateway/README.md)): where Bluetooth does not reach a paired light, the
  app reaches it through a gateway over the home Wi-Fi. To set one up: flash the gateway once over USB and plug it
  in; home → **Add a gateway**; set its Wi-Fi in its card (it opens by itself while the gateway has none); the light
  must be paired with this phone (next to the light) and on the same Wi-Fi. **Not possible through a gateway:**
  pairing a phone, and lights without Wi-Fi. A gateway is a route, not a light: it is kept in a list with
  **Forget**, each gateway once (by the id from `gateway.hello`; an entry saved by an older app version is merged
  with it at its first answer). One gateway connection carries one light at a time.
- **Route by signal:** the app notes the Bluetooth signal (RSSI) of every advertisement it sees, for 30 s. Without
  gateways a light is opened directly, as always. With gateways: a light whose signal is **-85 dBm or better** is
  tried directly first, then the gateways; a weaker one goes through the gateways first, then directly. Gateways are
  tried strongest signal first; those without a known signal come after (the one that worked last for this light
  first, then in stored order). Without any known signal of the light the order is: the gateway that worked last for
  this light, then directly (after waiting up to 6 s for its advertisement; where the browser cannot watch
  advertisements, directly for at most 8 s), then the other gateways; a weak signal seen in that wait moves the
  direct try behind the gateways. If nothing works, the browser's Bluetooth chooser offers lights and gateways. Over
  a gateway everything works as directly (the light is shown "· via gateway"), also changing or forgetting the
  light's Wi-Fi (the reply comes first, then the link drops), except pairing: pair a phone next to the light first.
- **Home list:** on opening the home screen (and when the app comes back to the front, at most every 15 s) the app
  looks for every stored light and gateway without a chooser, watches their advertisements for 5 s, and asks **one**
  gateway (the strongest, at most 2 tries) for the lights and gateways on its Wi-Fi (`gateway.lan`; the connection
  ends right after). Each paired light then reads "Admin · Bluetooth" (signal -85 dBm or better, or weaker and not
  on the gateway's Wi-Fi), "Admin · via gateway" (on the gateway's Wi-Fi), "Admin · near the gateway, no Wi-Fi"
  (no signal at the phone, not on the Wi-Fi, but the gateway hears it over Bluetooth: open it next to the light),
  "Admin · not found right now", or
  "Admin · …" while it checks ("User · …" on user phones). "Not found right now" shows only once an advertisement came in this session (the browser watches
  advertisements); where watching does not work (no `watchAdvertisements`, or Android delivering nothing) a light
  without a known signal reads just "Admin" as before. Each entry of a gateway's answer counts for 2 minutes after
  the gateway last saw it (the answer's time minus the entry's `age`; an entry without `age` counts from the answer),
  a light near the gateway for 190 s (the gateway keeps those 160 s, as its scans can miss a light). A light whose
  firmware has no gateway link adds "· update the light to use a gateway". Lights on the
  Wi-Fi that this phone has not paired show as "New · pair it next to the light", lights the gateway only hears over
  Bluetooth as "New · near the gateway · pair it next to the light": a tap starts **Add a light** (the chooser;
  pairing is always direct, next to the light).
- **Reconnect:** when lights or gateways are stored but the browser hands out none of them (it does not remember
  devices between visits, e.g. Edge, or Chrome without the flag below), home shows a banner with **Reconnect**. It
  opens the chooser once: a gateway brings back every light it reaches over Wi-Fi, a paired light is found again
  directly (a light not paired with this phone is not added: use **Add a light** next to it).
- **Gateway card**: tap a gateway on the home screen. It shows the gateway's Wi-Fi (state, network, address, the
  last failure), whether its setup window is open (and for how many minutes), and offers Search (networks seen by
  the gateway), a password field, **Save**, **Forget network** and **Forget gateway** (on this phone only). Save
  and Forget network work only in the gateway's setup window (no Wi-Fi saved yet, or the first 10 minutes after
  plugging it in) and with the phone near the gateway; after Save the card reads the gateway's state for up to
  30 s and shows connecting, connected (with its address) or the failure. The password is sealed for the gateway
  (`box`, see the [gateway README](../devices/gateway/README.md#wi-fi-from-the-app-box)) and never stored, also
  not for the next gateway. Other gateways on the gateway's Wi-Fi that this phone does not know show as "On your
  Wi-Fi: <name>" with **Add** (the chooser then offers only that gateway).

## Troubleshooting: devices forgotten after an update

After an app update (or a new start of the browser) the app may not find your lights and gateways without the
chooser: the browser forgot its Bluetooth permissions.

- **Chrome on Android and on PC:** open `chrome://flags/#enable-web-bluetooth-new-permissions-backend`, set "Use the
  new permissions backend for Web Bluetooth" to **Enabled** and restart Chrome. Then the permissions stay and no
  chooser is needed after an update.
- **Edge:** has no such setting: tap **Reconnect** on the home screen once and pick a gateway (or a light). On a PC,
  use Chrome instead.

## Files

| Path                                | Contents                                                                   |
| ----------------------------------- | -------------------------------------------------------------------------- |
| `index.html`, `app.js`, `style.css` | App shell: views, pairing screen, light screen                             |
| `ui.js`                             | Shared renderer `OLUI` (classic script; also used by the light's web page) |
| `sw.js`                             | Service worker: precache, cache-first, "Update available"                  |
| `lib/ble.js`                        | The only Web Bluetooth code (thin)                                         |
| `lib/client.js`                     | Requests, responses, events over any packet transport                      |
| `lib/frame.js`                      | GATT fragmentation and reassembly                                          |
| `lib/proto.js`                      | Plain and sealed messages, session keys, counters                          |
| `lib/pairing.js`                    | OLP1 pairing (ECDH P-256, HKDF, HMAC, SHA-256 via Web Crypto)              |
| `lib/patterns.js`                   | Comparison pictures                                                        |
| `lib/route.js`                      | Direct or via a gateway by signal: `gateway.hello`, `gateway.route`, page-session memory; the home list (`homeList`) |
| `lib/gateway.js`                    | Gateway card: settings description, status text, Wi-Fi `box` (ECDH, HKDF, AES-GCM via Web Crypto), polling |
| `lib/store.js`                      | IndexedDB `lights` (key stored as a non-extractable CryptoKey; `fw` and `fw_app` from the light's last `hello`); `gateways` `{id, ble_id, name}` by `id` (DB_VERSION 3; rows from version 2 become `id: "legacy:" + ble_id` and are merged at the gateway's first `gateway.hello`) |
| `lib/update.js`                     | Firmware update: manifest, version comparison, path choice (Wi-Fi or Bluetooth), the piece loop with progress, Cancel and one resume, the home tile hint |
| `test/`                             | Node tests, test vectors (`vectors/pair-v1.json`, `vectors/gw-wifi-v1.json`, `vectors/fw-sign-v1.json`) and their generators |

No dependencies, no build step.

## Publishing

The workflow `.github/workflows/pages.yml` tests and publishes the app on every push to `main`
that touches `app/`, the firmware inputs (see the [firmware README](../devices/outdoor-light/firmware/README.md#build))
or `shared/components/`. **One-time manual step:** in the repository, *Settings → Pages → Source:
GitHub Actions*. Each deploy stamps `sw.js` with the commit, so open apps show "Update available".

The same deploy publishes the light's firmware under `fw/` (not precached by `sw.js`; Pages replaces the whole site,
so every deploy carries it). The job `plan` computes the version `r<seq>-<sha7>`; if the published manifest already
has it and the manifest and image verify against `main/fw_key.c`, they go into the site as they are, and `firmware`
and `sign` are skipped (no build, the secret is not used). Otherwise, or if the download or the check fails, the job
`firmware` builds it in `espressif/idf:v6.0.1` with that version, the job `sign` signs it with the repository secret
`FW_SIGNING_KEY` (written to a temporary file without echo, deleted right after) using
`devices/outdoor-light/firmware/tools/fw_manifest.py` and checks the result against the public key in
`main/fw_key.c`; then `fw/outdoor-light.json` (manifest) and `fw/OutdoorLight-rN.bin` (image) go into the site. A
missing secret or a failed check fails the run.

## Local testing

```
node --test "app/test/*.test.mjs"
python -m http.server 8000 -d app
```

Open http://localhost:8000 in Chrome. `localhost` counts as a secure context, so Web Bluetooth and
the service worker work without HTTPS. The local `sw.js` keeps `VERSION = "dev"` and serves from its
cache: while editing, tick *DevTools → Application → Service workers → Update on reload*.

Test vectors: `node app/test/gen-vectors.mjs --write` regenerates `test/vectors/pair-v1.json`
from fixed inputs with `node:crypto` (independent of `lib/`). The firmware tests use the same file.
`node app/test/gen-gw-vectors.mjs --write` does the same for the gateway's Wi-Fi box (`test/vectors/gw-wifi-v1.json`).
`node app/test/gen-fw-vectors.mjs --write` writes `test/vectors/fw-sign-v1.json`: version strings, a signed manifest
with a **TEST key** (never used for real firmware) and a tampered signature and message; ECDSA picks a random `k`,
so every run writes a different, equally valid signature.

## Protocol overview

**GATT.** Service `e42c0001-3a56-4cf2-afc4-d02c9b039f77`; RX `…0002…` (phone writes, with response),
TX `…0003…` (light notifies).

**Framing.** Each packet starts with a header byte: bit 7 FIRST, bit 6 LAST, bits 0–5 the fragment
index mod 64. The FIRST packet carries the total message length (2 bytes, big-endian) after the
header. Messages are 1–4096 bytes; any error drops the whole message. Packets are 20 bytes until the
light's `hello` reports its ATT MTU (`mtu`), then `mtu − 3` (at most 512).

**Messages.** First byte `0x01` = plain JSON, `0x02` = sealed:
`[0x02][counter u64 BE][AES-256-GCM ciphertext ‖ tag]`, nonce = 4 zero bytes ‖ counter,
AAD = the first 9 bytes. Requests `{"id","op","args"}`, responses `{"id","ok","data"|"error"}`,
events `{"ev":"state","values"}` and `{"ev":"settings","ids":[...]}`. Binary fields are base64url
without padding.

**Pairing (OLP1).** Fresh P-256 keys on both sides per run. The light commits to its key and nonce
(`pair.start`), then reveals the nonce (`pair.nonce`); the phone checks the commitment. Both derive
two pattern numbers A and B (0–34) from a hash of keys and nonces and show them as a picture
(A in the outer rows, B in the middle, each as mirrored stripes). On **Matches** the phone sends a
MAC over the transcript (`pair.confirm`); the light stores the phone and answers with its id, the
role (admin/user) and its own MAC. The phone keeps `K_phone` (from HKDF over the ECDH secret)
as a non-extractable key. A mismatch, **Does not match**, 120 s or a disconnect abort the run.

**Session.** `session.start{phone_id, n_p}` → `{n_d}`; both sides derive one AES key per direction
from `K_phone` and the two nonces. Counters start at 1 and must strictly increase. After that every
request except `hello` is sealed.

| Op                                             | Role         | Args → reply                                                                                                                           |
| ---------------------------------------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `hello`                                        | none (plain) | → `{proto, mtu, dev, pairing{open, runs_left, window_min}, ops}`; no `mtu` over a gateway link                                         |
| `schema.get`, `state.get`, `state.set{values}` | user         | light controls and values                                                                                                              |
| `auth.elevate`                                 | user         | `{password}` → `{role:"admin"}`; a wrong one counts toward the login block                                                             |
| `auth.drop`                                    | admin        | → `{role:"user", message}`; this phone becomes a user phone (saved); `last_admin` without an admin password while it is the only admin phone |
| `settings.schema`                              | user         | → the settings description (below)                                                                                                     |
| `pair.open`                                    | admin        | → `{open, runs_left, window_min, message}`                                                                                             |
| `phones.get`                                   | admin        | → `{text}`: number of phones and admin phones, pairing open or closed                                                                  |
| `phones.forget_all`                            | admin        | → `{message, forget:true}`; every phone is forgotten, this one too                                                                     |
| `wifi.get`                                     | admin        | → `{state, ssid, ip, rssi, text}`; state `connected`, `connecting`, `testing`, `none` or `hotspot`; `text` is a ready sentence         |
| `wifi.scan`                                    | admin        | → `{networks:[{ssid, rssi, secure}]}` (blocks a few seconds)                                                                           |
| `wifi.set`                                     | admin        | `{ssid, password}` → `{message}` at once; the result follows as a `settings` event                                                     |
| `wifi.forget`                                  | admin        | → `{message}`; the light runs on Bluetooth only                                                                                        |
| `auth.set_admin`                               | admin        | `{password}` → `{message}`; sets or changes the web admin password, web admin logins end                                               |
| `auth.user_get`                                | admin        | → `{text}`: whether a user password is set                                                                                             |
| `auth.set_user`                                | admin        | `{password}` → `{message}`; sets or changes the user password (must differ from the admin password), web user logins end               |
| `auth.clear_user`                              | admin        | → `{message}`; removes the user password, web user logins end                                                                          |
| `device.get`                                   | admin        | → `{text}`: name, host names and addresses                                                                                             |
| `name.set`                                     | admin        | `{name}` → `{message, restart:true, host, host_local}`; 1–32 bytes, no control characters; the light restarts after the answer         |
| `matrix.test`                                  | admin        | → `{message}`; red left, blue right for 10 s; `busy` ("A phone is pairing right now") while pairing pictures are shown               |
| `diag.get`                                     | admin        | → `{text}`: several lines (firmware, uptime, last restart, Wi-Fi, memory, NVS, Bluetooth)                                              |
| `diag.log`                                     | admin        | → `{text}`: the end of the RAM log (about 3 KB, from a line start, control characters except newlines replaced, valid UTF-8)           |
| `reset.accounts`                               | admin        | → `{message, restart:true, forget:true}`; erases passwords, phones, name, certificate and the saved light (Wi-Fi stays), then restarts |
| `fw.status`                                    | admin        | → `{version, seq, unconfirmed, state, progress, error?}`; `state` `idle`, `download` (over Wi-Fi), `receive` (over Bluetooth), `verify`, `done` (restarts in about 2 s) or `failed` (with `error{code, message}`: `download_failed`, `bad_signature`, `no_verify` (cannot check signatures), `not_newer`, `bad_request`, `timeout` after 2 min without a piece, or `internal`); `progress` 0–100 |
| `fw.fetch`                                     | admin        | `{seq}` → `{message}` at once; the light downloads the signed manifest and image over its own Wi-Fi, checks them and restarts; progress as `fw` events. `no_wifi` without a Wi-Fi connection or before HTTPS runs, `not_newer` if `seq` is not above its own |
| `fw.begin`                                     | admin, direct Bluetooth | `{manifest}` (the published manifest object) → `{chunk, offset}`; `chunk` is 2880. The same manifest again from the same phone answers the light's current offset (resume). `bad_signature`, `no_verify`, `not_newer`, `bad_request` (fields, project, size); `ble_only` over a gateway |
| `fw.chunk`                                     | admin, direct Bluetooth | `{off, data}` → `{offset}`; `off` must be the light's offset (`bad_offset` otherwise), `data` 1–`chunk` bytes (base64url); `ble_only` over a gateway |
| `fw.end`                                       | admin, direct Bluetooth | → `{message, restart:true}` once every byte is there (`bad_offset` before) and the written image matches the signed SHA-256 (`bad_signature` otherwise, the boot partition stays); then restarts. `ble_only` over a gateway |
| `fw.cancel`                                    | admin        | → `{message}`; aborts a running transfer or download, nothing changes; a download stops after the piece in flight (up to 15 s) |

Every op except `hello`, `session.start` and `pair.*` (without `pair.open`) is sealed; all ops added
for the settings are admin only. `wifi.set`, `wifi.forget`, `name.set` and `reset.accounts` answer
`busy` while a new firmware is not yet confirmed (nothing may restart it before it is confirmed) and while an
update runs (from the app or the web page). `fw.fetch` and `fw.begin` answer `busy` while a new firmware is not yet
confirmed, while a restart is pending and while another update runs; a transfer belongs to the phone that began it
(another phone gets `busy`) and ends after 2 minutes without a piece. The firmware update is checked only by the op
table's roles (admin).
While a restart is pending (after `name.set`, `reset.accounts`, `fw.end` or a finished `fw.fetch`) every request answers
`busy`.
`auth.set_user` and `auth.clear_user` answer `no_admin` ("Set the admin password first") without an
admin password. `auth.drop` answers `last_admin` ("Set an admin password first, so you can become admin again.")
when no admin password is set and this phone is the only admin phone. The log tail over Bluetooth is cut so the whole sealed answer fits into 4096 bytes;
the full 16 KB log stays on the web page (`/api/log`).

**Gateway and LAN link** (see the [BLE gateway](../devices/gateway/README.md)). The gateway has its own GATT service
`e42c0011-3a56-4cf2-afc4-d02c9b039f77` (RX `…0012…`, TX `…0013…`) with the same packet framing. Message kind
`0x10` + plain JSON is a gateway control message (`gateway.hello` with the gateway's `id`, `gateway.route{dev}` →
`{dev, name}`, `gateway.lan` → `{lights:[{dev, name, olp, fw?, age}], gateways:[{id, name, age}],
near:[{dev, name, rssi, age}], more?}` (from the gateway's own background search over mDNS and Bluetooth
advertisements, `age` in seconds; the gateway never parses OLP1), `gateway.wifi.scan`,
`gateway.wifi.set{ssid, box}`, `gateway.wifi.forget`; see the gateway README), answered by the
gateway and never forwarded; kinds `0x01` and `0x02` go byte for byte to the routed light and back. Errors of the
gateway itself carry `source: "gateway"` in the app and have their own wording (e.g. `busy`: this gateway connection
is already routed; `timeout`: the gateway did not answer). Between gateway and light each message travels over TCP (port 4280, TXT `olp` of
the light's mDNS service) as `[len u16 BE][message]`, len 1–4096. Over a gateway the light's `hello` has no `mtu`
(the client keeps the gateway's packet size from `gateway.hello`), and `pair.start`, `pair.nonce`, `pair.confirm`
and `pair.cancel` answer `ble_only` ("Pairing works only over Bluetooth, next to the light"), as do `fw.begin`,
`fw.chunk` and `fw.end` ("Updating over Bluetooth works only next to the light"); `pair.open`, `auth.elevate` and
every other sealed op work as over Bluetooth.

The event `{"ev":"settings","ids":[...]}` tells the app to read the info items with these ids again.
Ids: `wifi` (Wi-Fi connected, lost, test result, forgotten), `phones` (pairing opened, a phone paired,
a phone became admin, all phones forgotten), `user_pw` (user password set or removed) and `fw` (an update's state
changed or its progress moved by 10 %: read `fw.status`). The light's
web page gets the same ids as a Server-Sent Event `event: settings` with `data: {"ids":[...]}`.

**Settings description** (`settings_schema.json`, under 3.5 KB, so the `settings.schema` answer fits into
one 4096-byte message with its envelope):
`{"settings":1,"groups":[{id, label, role:"admin"|"user", items:[...]}]}`. A group shows only on phones
of exactly that role. Items:

- `{"type":"info", id, op}`: shows `data.text` of `op`; read again on a `settings` event naming `id`.
- `{"type":"action", id, op, label, confirm?}`: a button, `confirm` asks first; shows `data.message`.
- `{"type":"form", id, op, submit, confirm?, inputs:[{name, label, kind, scan?, optional?, repeat?}]}`: sends
  `{name: value}` as args and shows `data.message`; `confirm` asks first. `kind` is `text`, `password` or `network` (a text
  field plus **Search**, which calls the `scan` op and offers the networks found). Empty inputs are
  refused unless `optional`. `repeat: true` adds a second field that must match; it is never sent.
  Password fields are cleared after sending.

Replies of actions and forms: `data.message` shows below the item; `data.text` (e.g. diagnostics, log)
shows in a `<pre class="log">`, always as plain text. A reply with `role` changes the phone's stored
role. A reply with `forget: true` calls `onForget(data)`: the app removes the light from its list and
goes home with the message (it wins over `restart`). Otherwise a reply with `restart: true` calls
`onRestart(data)`: the app waits, reconnects and shows the light's name from `hello` (a rename shows
the new name). Unknown item types are skipped, malformed ones reject the description.
