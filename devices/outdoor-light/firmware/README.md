# Outdoor Light – Firmware

Own firmware for the XIAO ESP32-S3 (ESP-IDF v6.0). After every power-on the light is on, always with the
last brightness, colour and mode set (at least 5 % brightness). Without a saved light: white, brightness 60 %.
It is saved 3 s after the last change; on/off is not saved. A change in the last 3 s before
a power cut is lost; restarts triggered from the website save it first.
The current is limited to 10 A in the firmware (estimated, all channels scaled equally).

## Build

```powershell
. 'C:\Espressif\tools\Microsoft.v6.0.1.PowerShell_profile.ps1'
cd C:\workspace\smarthome\devices\outdoor-light\firmware
idf.py set-target esp32s3   # first time only
idf.py build
```

Settings (GPIO, LED count, colour order, current limit, times, matrix, PBKDF2, pairing window, pairing runs, pairing
RSSI, firmware download address): `idf.py menuconfig` → "Outdoor Light".

**Version:** CI builds with `OUTDOOR_LIGHT_FW_VERSION=r<seq>-<sha7>` (the top-level `CMakeLists.txt` uses it as
`PROJECT_VER` only if it is set). `seq` is `git rev-list --count --full-history HEAD --` over the firmware inputs
(`--full-history` counts every commit that touched them, also on merged side branches, so seq only grows): `firmware/main`,
`firmware/components`, `firmware/CMakeLists.txt`, `sdkconfig`, `sdkconfig.defaults`, `partitions.csv`,
`dependencies.lock`, `shared/components` and `app/ui.js`; `sha7` is the first 7 hex digits of the last commit that
touched them. A local build keeps the `git describe` version and counts as **seq 0**, so the light accepts any
published image after it (see "Update (OTA)"). The image carries no build date or time
(`CONFIG_APP_COMPILE_TIME_DATE` off in `sdkconfig.defaults`): the same inputs give the same image, so a later deploy
of the same seq publishes the same sha256 and a manifest a phone already holds stays valid. CI builds only when the
version changed: if the published manifest (`fw/outdoor-light.json` at the `CONFIG_OUTDOOR_LIGHT_FW_URL` default)
already has this version and it and its image verify against `main/fw_key.c`, the deploy carries them over unchanged
(no build, no signing); otherwise, or if the download or the check fails, it builds and signs.

Generated, do not edit by hand: `build/`, `managed_components/`, `sdkconfig`, `sdkconfig.old`, `dependencies.lock`,
`test_apps/host/build/`. The icons are made by `python tools/make_icons.py` (standard library only).

## Tests

- **Host tests** (logic in `components/lamp_core` and `shared/components/olp_frame`, without a device, MSVC):
  `test_apps\host\build.bat` – builds all `components/lamp_core/*.c`, all `shared/components/olp_frame/*.c` and all
  `test_apps/lamp_core/main/test_*.c`, exit code 0 = all green. Among them:
  BLE framing, LAN framing (`test_lan_frame.c`: round trip in any chunks, length 0 and 4097, two messages in one
  chunk, a split header, end of stream mid-message, reset), pairing gate (window, runs, proximity, roles), phone table, op table and replay counter, the log tail of
  `diag.log` (`test_log_tail.c`: line start, plain text, valid UTF-8, size budget), the comparison
  pictures (`test_pair_matrix.c`), the light modes and their frame current (`test_light_fx.c`) and the OLP1 byte layouts against the app's vectors `app/test/vectors/pair-v1.json`
  (`test_olp1.c`: commitment, SAS, transcript, keys, MACs, session keys, both sealed frames, b64url), and the
  firmware update core (`test_fw.c`: version format, signed message against `app/test/vectors/fw-sign-v1.json`,
  manifest fields, piece offsets, the idle limit), and the user management (`test_um.c`, against
  `app/test/vectors/um-v1.json`: token, directory, certificate and box layouts, the signed inputs, tampered,
  wrong-kid and lower-seq cases, the `session.token` key inputs, the time floor and estimate, roles, the password
  lookup with the failure lock (`shared/components/pw_lock`), web sessions with user id and gen). The host build
  also compiles `shared/components/um_format` and `shared/components/pw_lock`.
- `test_apps/lamp_core`: the same tests on a device (build, flash, result on the console).
- `test_apps/lamp_crypto`: PBKDF2 (RFC 7914 vectors, timing), SHA-256 (one-shot and streaming), certificate, ECDH
  (NIST vectors and the app's keys), HKDF, HMAC, AES-GCM, the full OLP1 chain and tampered frames, ECDSA P-256 verify
  against `fw-sign-v1.json` (valid, tampered signature, tampered message). Writes no NVS.
  **Build only** for the built-in light: its partition table differs, flashing it onto the light could damage the
  settings. Run it only on a spare XIAO.
- The app's own tests: `node --test "app/test/*.test.mjs"` in the repo root (pairing against the same vectors).
- **Firmware manifest** (standard library plus the `openssl` command): `python tools/fw_manifest.py --verify-vectors
  ../../../app/test/vectors/fw-sign-v1.json` checks the vector file (exit code 0 = as expected);
  `python tools/fw_manifest.py --verify main/fw_key.c <manifest> [--bin <image>]` checks a manifest (and its image)
  against the public key compiled into the firmware.
- **LAN link on the running light** (standard library only): `python tools/lan_probe.py <host>` checks that `hello`
  has `proto` 1 and no `mtu`, that `pair.start` answers `ble_only`, that a length of 0 closes the connection, that a
  third connection is not served while 2 are open, that a link without an authenticated session closes after
  about 10 s, that a garbage `session.token`, `session.login`, `um.directory` and `um.join` answer an error and
  change nothing (`hello` shows the same `um` afterwards; 6 garbage login boxes in a row never answer
  `wrong_password` or `locked`, so the failure lock does not move), and that a link holding only a refused
  `session.token` or `session.login` closes after about 10 s.
  Exit code 0 = all passed.

## Flashing (first time only, afterwards by update)

Once the light is built into its housing there is no USB and no serial console any more: updates only over the air
(web page or app, see "Update (OTA)"), recovery only by the automatic rollback, logs only in the app or the admin area ("Diagnostics").


1. **Disconnect the power supply** (pull the mains plug). Never USB to a PC while the power supply is on.
2. XIAO over USB-C to the PC, then `idf.py -p COMx flash monitor` (COMx: port as shown in Device Manager).
   No `erase-flash`: Wi-Fi, passwords and name are kept that way.

## First setup

The light is set up with the app over Bluetooth (Chrome on Android, see [`app/`](../../../app/README.md)). **With a
user management** (see "User management") the app does all of it through a gateway, without standing at the light:
home → **Add a light through a gateway** (signed in as admin, a gateway that hears the light, the light within its
pairing window): pair over the relay after comparing the pattern with the light's matrix, trust and join it, then
optionally its Wi-Fi; steps 4 and 5 below are then not needed (the users of the user management log in on its web
page). Without one:

1. Plug the light in. Without a saved Wi-Fi it runs on **Bluetooth only**: no hotspot, the status LED is on with a
   short dark gap every 3 s.
2. Within 5 minutes open the app, tap **Add a light** and pair (compare the picture). The first phone of a light
   without an admin password and without an admin phone becomes the **admin phone**.
3. In the app: Settings → **Wi-Fi** → **Search**, pick your network (or type the name of a hidden one), enter the
   password, tap **Connect**. The light tests the connection and saves it only if it works; it does not restart.
   The status then reads "Connected to <network> (<IP>)".
4. Settings → **Admin password**: the password for the light's web page. Alternatively set it on the web page
   itself, only while none exists and only within the first **30 minutes** after power-on. After that the page shows
   "Time window expired – unplug the light briefly and plug it back in".
5. On your home Wi-Fi open **https://outdoor-light-xxxx** (or https://IP). If your router does not resolve device names,
   use https://outdoor-light-xxxx.local. The first time, the browser warns about
   the certificate – normal, the light creates it itself: "Advanced" → "Proceed to …".

**Emergency path, only if no Wi-Fi is saved and Bluetooth does not start** (the light is built in without USB): the
light opens the open hotspot **Outdoor-Light-XXXX** (at most 15 minutes). If Bluetooth starts but is not up 60 s
later, the light restarts once by itself into this hotspot; the next power-on tries Bluetooth again. Connect with
the phone, the setup page opens (otherwise http://192.168.4.1). Tap your Wi-Fi network (or type the name of a hidden
one), enter the password, tap "Connect". The light tests the connection, saves it only if it works, and restarts
15 s later.

**Saved Wi-Fi out of reach** (router off, light taken elsewhere): the light keeps working over Bluetooth. It retries
after 2 s, doubling up to 60 s, for 10 minutes after the start or after the Wi-Fi was lost, then every 5 minutes. The
status LED blinks fast only in the first 2 minutes of that (and while a connection test runs), then stays on with a
short dark gap every 3 s.

**Status LED** (on the board): steady = all fine; steady with a short dark gap every 3 s = Bluetooth only; fast
blink = testing a Wi-Fi, or searching for the saved one (first 2 minutes); slow blink = hotspot waiting for setup;
double flash every 2 s = Wi-Fi ok but the web page is not running; short flash every 5 s = hotspot timed out, unplug
the light and plug it in again.

## Use, name and roles

- **A trusted light** (one that belongs to the user management, see "User management") has no passwords and no
  paired phones of its own: the users of the user management sign in on its web page with their own password (an
  admin as admin, a user as user), and in the app with their account. The role comes only from the password a user
  signed in with. The two passwords below exist only on a light that is not trusted; the other rules here apply to
  both (a trusted light's web login also ends when a newer directory changes or removes its user).
- There are no user names, only two passwords (any length from 1 to 128 characters, no further rules):
  - **Admin password**: everything (name, passwords, update, Wi-Fi, reset, matrix test).
  - **User password** (optional, set by the admin): light only. Must differ from the admin password.
- A login stays valid for 30 days, also across a power cut (the clock comes via SNTP from pool.ntp.org or the
  router). **If the light never gets the time** (no internet, router without NTP), logins do not expire;
  logging out or a password change still ends them.
  A password change logs out all devices of that role. From the 5th failed attempt the login is blocked for 60 s,
  then twice as long each time, at most 15 minutes. The block survives a restart (the countdown
  starts again).
- Name: app (admin phone) Settings → "Name", or Admin area → "Light name". It sets the address
  (`Front Door` → https://front-door); the light restarts and creates a new certificate (confirm the warning once).
- If the light gets a different IP while running, the certificate matches the IP again only after the next power-on
  (then confirm the warning once). `https://<name>` and `https://<name>.local` work throughout. Tip: give the light
  a fixed IP in the router.
- Only **https://<name>** (the exact DHCP name), **https://<name>.local** or the **IP** are accepted. Longer router
  names such as `<name>.fritz.box` are rejected (DNS rebinding). http:// redirects to https://.
- After a rename the router may need a moment to learn the new name; `.local` or the IP work right away.
- The light's page shows live changes (Server-Sent Events, at most 2 open pages; others poll every 5 s).

## Bluetooth app and phones

The app in [`app/`](../../../app/README.md) (on GitHub Pages) controls the light over Bluetooth LE, also without Wi-Fi.

**A trusted light has no paired phones** (see "User management"): its phone table is deleted when it joins the user
management (a light that was trusted before this firmware deletes it once at its first start, the log shows only
the count), and `session.start`, `pair.start` (also through a relay), `pair.nonce`, `pair.confirm`, `pair.open`,
`auth.elevate` and `auth.drop` answer `sign_in_required` ("Sign in in the Athena Home app"); a pairing run started
before `um.join` ends at its next step and adds no phone. Everything below about pairing and phones applies to a
light that is not trusted, and to a pending one (so it can be set up). In the app only a signed-in admin pairs a
light, next to it or through a gateway.

- **Pairing**: the light accepts new phones only for **5 minutes after plugging it in** (a restart or crash does not
  count), after an admin pressed **Open pairing** (app on an admin phone: Settings → "Phones"; web page: Admin area →
  "Phones") or **Forget all phones**, and after the restart of a **Reset accounts & settings**.
  Within such a window there are **3 tries**. Hold the phone **close to the light** (signal at least -75 dBm,
  otherwise "too far"), or, through a gateway's Bluetooth relay (signed-in admin), have the gateway close to the
  light: the light measures whoever is connected to it.
  Light and phone show a picture of red, green, blue and white stripes: compare them and tap **Matches** if they
  look the same, otherwise **Does not match**. Each try ends after 2 minutes at the latest.
  If pairing is closed: unplug the light and plug it back in once (not several times quickly: 5 quick power
  cycles are a factory reset) or press **Open pairing**.
- **Phones and roles**: at most 8 phones. The first phone becomes an **admin phone** if the light has neither an
  admin password nor an admin phone yet; every other phone is a **user phone** (light only). A user phone becomes an
  admin phone with the admin password (`auth.elevate`, untrusted lights only; the app no longer offers it, the role
  comes from the sign-in; a wrong one counts toward the login block like a wrong login). An admin phone gives up its admin role when the app signs out of its account (`auth.drop`, at once
  or at the next connection; the settings no longer have a **Sign out as admin** button): it is saved as a user phone
  and its very next request is a user request. Refused (`last_admin`, "Set an admin password first, so you can become
  admin again.") while no admin password is set and this is the only admin phone; the app reports that once.
  A trusted light has no paired phones (see above).
- **Settings in the app**: everything works in the app, the firmware update too (the web page keeps its own upload,
  see "Update (OTA)"). An admin phone sees **Wi-Fi**
  (status, Search, Connect, Forget Wi-Fi), **Name** (name, host names and addresses; Rename), **Phones** (number of
  phones and admin phones, pairing state, Open pairing, Forget all phones), **Admin password** (set or change it,
  without the 30-minute window; web logins as admin end; not on a trusted light), **User password** (whether one is
  set; set, change or remove it; not on a trusted light), **Matrix test**, **Diagnostics** (Show diagnostics, Show log), **Firmware** (version, whether an update
  is available, Install; see "Update (OTA)") and **Reset** (Reset accounts & settings). A user phone sees no settings
  group (the "Become admin" group is gone; an older app's `auth.elevate` item is skipped by the app).
  Wi-Fi changes take effect without a restart. Rename and Reset restart the light after the answer. After a rename
  the app waits, connects again and shows the new name. After Reset the app forgets the light; it restarts with the
  pairing window open: pair again, next to it or through a gateway (see "Reset"). While a new firmware is not yet confirmed (see Rollback), and while an update
  runs (from the app or the web page), the light refuses Wi-Fi changes, Rename, Reset, **Trust this light**
  (`um.trust`) and joining the user management (`um.join`) ("busy"), so nothing restarts an unconfirmed image, cuts
  an update short or makes an image that may still roll back the first to hold the user management. The user
  password needs an admin password first ("Set the admin password first").
  **Forget all phones** forgets this phone too: the app removes the light from its list. Without an admin password
  there is then no admin until the next pairing (the first phone paired again becomes the admin phone).
- Admin area → "Phones" on the web page offers the same: number of phones, **Open pairing** (5 min), **Forget all
  phones**. Forgotten phones must pair again. "Reset accounts & settings" and the factory reset forget all phones as
  well.
- If pairing seems to fail right at the end (Bluetooth dropped just as the light confirmed), the light may have kept
  a half-paired phone the app does not know. "Forget all phones" (app on an admin phone, or the web page) clears it.
- Every message after pairing is encrypted and protected against replay (OLP1, see `components/lamp_core/include/lamp_olp1.h`).
  Settings in menuconfig: pairing window, runs per window, minimum RSSI (-100 switches the proximity check off).

## Gateway link (LAN)

**At home every routine task works through a gateway; direct Bluetooth is only needed away from home and for the
factory reset.**

Where Bluetooth does not reach the light, the app can use it through a [BLE gateway](../../gateway/README.md): the
gateway forwards the app's messages over the home Wi-Fi to the light's LAN link, or, for a light without Wi-Fi, over
its own Bluetooth connection to the light (the relay). The gateway holds no key of the light (no phone key, no session
key) and cannot read a sealed message; the light treats a gateway link like a Bluetooth connection, with the rules
below. **The relay is an ordinary Bluetooth connection** for the light: everything under "Bluetooth app and phones"
applies to it as to a phone next to the light (pairing with the RSSI check, measured on the gateway's connection; the
firmware update over Bluetooth; the confirmation of a new firmware).

To use the LAN link, the light needs the **same Wi-Fi as the gateway** (Settings → Wi-Fi in the app) and a paired
phone or a signed-in user. Setting up the gateway itself: see its README. A light in the setup hotspot cannot be
reached through a gateway.

- **Port and framing:** TCP port **4280**. Each message is `[len u16 big-endian][message]` with len 1–4096; the
  message is exactly an OLP1 message as over Bluetooth (`0x01` plain or `0x02` sealed), with no extra header. A length
  of 0 or above 4096, or the end of the stream in the middle of a message, closes the connection.
- **When:** only in station mode (saved Wi-Fi), and only after HTTPS runs; never in the setup hotspot. The LAN link
  never delays HTTPS, and it never confirms an update (see Rollback). Until HTTPS runs (also in
  Bluetooth-only mode) the LAN link takes no memory.
- **Links:** at most 2 at a time; while 2 are open the light accepts no further connection (it waits unanswered).
- **Authenticated:** a link is authenticated while it has a session whose phone sent a sealed request that passed
  the tag, counter and phone checks (`session.start` alone does not count: a phone id is no secret), or, for a token
  or login session, the tag, counter and user checks (`session.token` and `session.login` alone do not count either). A link that is
  not authenticated for 10 s is closed: 10 s after it was accepted, or 10 s after its session ended (e.g. the phone
  was forgotten).
- **Connection:** TCP_NODELAY, keepalive after 30 s idle (every 10 s, 3 probes). A link that is not authenticated
  must take every answer at once, otherwise it is closed; an authenticated link gets at most 1 s per message, otherwise
  it is closed. So only a paired phone can make the light wait, once per session.
- **Queue:** each link has at most 2 messages waiting for the light (counted per link slot, also for messages of a
  link that already closed), so Bluetooth always keeps its own 6 places; a further one is dropped and answered with a
  plain `busy` (without id), as over Bluetooth when the light is busy. A dropped message is logged once per `busy`.
- **Sessions:** a session belongs to its link (link, connection, generation): it ends and its keys are wiped when the
  link closes, counters are per session, and a late answer never reaches a later link. The light keeps at most 4
  sessions (2 Bluetooth, 2 gateway links).
- **hello** over a gateway link has no `mtu` (the gateway has its own packet size).
- **Pairing only over Bluetooth:** `pair.start`, `pair.nonce`, `pair.confirm` and `pair.cancel` over a gateway link
  answer `ble_only` ("Pairing works only over Bluetooth, next to the light or through a gateway's Bluetooth relay"); the RSSI is checked on the light's Bluetooth connection,
  whether from a phone or a gateway relay (the gateway passes pairing steps only on a relay opened by a signed-in
  admin and only while it hears the light at -75 dBm or better). `pair.open` (admin), `auth.elevate`, `um.trust` and
  every other sealed op, and the plain `session.token`, `session.login`, `um.join` and `um.directory`, work over a
  gateway link with the same roles as over Bluetooth.
- **Update over Bluetooth only:** `fw.begin`, `fw.chunk` and `fw.end` over a gateway link answer `ble_only`
  ("Updating over Bluetooth works only next to the light or through a gateway's Bluetooth relay"). `fw.status`, `fw.fetch` (the light downloads the update
  over its own Wi-Fi) and `fw.cancel` work over a gateway link.
- **Not affected:** boot modes, the hotspot, the 60 s Bluetooth check, the OTA confirmation and the "busy" rules of an
  unconfirmed update stay as they are; a gateway link (LAN) does not count as a Bluetooth request, so it never
  confirms a new firmware (a gateway's Bluetooth relay is Bluetooth and does).
- **mDNS:** the service `_outdoor-light._tcp` carries TXT `olp=4280`; a light without it has no LAN link. The TXT is
  published as soon as the light has an IP, a few seconds before the port listens: a gateway may get `unreachable`
  for a few seconds after the light starts.
- **Sockets:** HTTPS 8 (6 connections, listener, control), redirect 5, LAN 3 (listener, 2 links), firmware download
  1 (only while the light downloads an update, see "Update (OTA)") = 17 of 20 (`CONFIG_LWIP_MAX_SOCKETS`); mDNS and
  SNTP use none.
- **Directory push:** a gateway opens a link of its own for a moment to hand over the newest user directory
  (`um.directory`, see "User management"); it closes it after the answer.
- Check from a PC on the same network: `python tools/lan_probe.py <host>` (see Tests).

## User management

A light can belong to the **user management** of the home (it lives on the authority gateway, see the
[gateway README](../../gateway/README.md#user-management) for the users, tokens, the directory and every byte layout).
Users have no user name, only a password and a role (user or admin); a signed-in phone opens every trusted light with
its **token**, directly or through any gateway, without pairing with the light. A light that is not trusted behaves
exactly as before (its own admin and user passwords, paired phones, the first phone becomes the admin phone).

**States** (NVS namespace `um`): **untrusted** (nothing stored), **pending** (`um.trust` done: `pk_um` and the light's
identity key `S_d` stored, no directory yet) and **trusted** (`um.join` done: also `K_dir` and a directory). `hello`
gains `um: {kid, seq}` while pending (seq 0) or trusted; `hello.ops` lists `session.token`, `um.trust`, `um.join`
and `um.directory` (the app detects the feature by them).

| Op | Role | Args → reply |
| --- | --- | --- |
| `um.trust` | admin, a **paired phone's** session (a token session: `forbidden`); over every link | `{pk_um}` → `{pk_d, kid}`: stores `pk_um`, creates the identity key `S_d` (static P-256) and answers its public key; again while pending: a new `S_d` (a different `pk_um` replaces the old one); trusted with the same kid: the same `pk_d`; trusted with another kid: `um_exists` ("This light belongs to another user management. Reset its accounts first."); `busy` while a new firmware is not yet confirmed or an update runs |
| `um.join` | none (plain) | `{dir, k_dir_box}` → `{seq}`: opens `k_dir_box` with `S_d` (`bad_box`), checks the directory (as `um.directory`) and decrypts it with that `K_dir`; then stores `K_dir` and the directory and the light is **trusted** (see below). Untrusted: `not_trusted`; already trusted with the same kid: as `um.directory` (the box is ignored); `busy` while a new firmware is not yet confirmed or an update runs |
| `um.directory` | none (plain) | `{dir}` → `{seq}`: kid equal to its own (`wrong_um`); a seq not above the stored one answers `{seq: stored}` and changes nothing; else the signature under `pk_um` (`bad_signature`), decryption with `K_dir` and the plaintext rules (`bad_request`); then stored. Untrusted: `not_trusted`; pending: `not_joined` |
| `session.token` | none (plain) | `{token, pk_e, n_p}` → `{pk_de, n_d}`: starts a token session (below); an expired token, or one whose gen is behind, still opens this light with a matching grant (see "Grants"). `not_trusted`, `not_joined`, `wrong_um`, `bad_token` (format or signature), `expired`, `auth_required` (user missing or gen too old), `bad_request` |
| `session.login` | none (plain) | `{pk_e, n_p, box}` → `{pk_de, n_d}`: starts a login session with a user's password (below); who it is comes sealed, from `session.who`. `not_trusted`, `not_joined`, `bad_request`, `bad_box`, `wrong_password`, `locked` (with `retry_after`) |
| `session.who` | user, a **token or login session** (a paired phone's session: `not_um`) | `{}` → `{user, name, role}`: the session's user (16 hex digits), its name from the current directory and the session's role; sealed, so the answer proves the light (`S_d`) and cannot be rewritten on the way |

The contents prove themselves, so `um.join`, `um.directory`, `session.token` and `session.login` need no session: a directory counts
only with the signature of the stored `pk_um`, `K_dir` only if a directory signed by `pk_um` decrypts with it, a token
only with that signature. Garbage changes nothing. A signature is checked only for a higher seq (a lower or equal one
costs nothing).

**Token session.** The phone sends its token (bound to the app's static key `pk_phone`), a fresh key `pk_e` and 16
random bytes `n_p`; the light checks the token (kid, signature, not expired, user present with token.gen ≥ user.gen),
makes a fresh key `e_d` (`pk_de`) and `n_d`, and both derive

- IKM = ECDH(`e_d`, `pk_phone`) ‖ ECDH(`e_d`, `pk_e`) ‖ ECDH(`S_d`, `pk_e`) (96 bytes; the phone computes the same
  from its keys, `pk_de` and `pk_d`),
- salt = `n_p` ‖ `n_d` ‖ SHA-256(token), `k_p2d` / `k_d2p` = HKDF-SHA256(IKM, salt, `OLP1 token p2d` / `OLP1 token d2p`),

then the frames are OLP1's (`[0x02][counter][GCM]`). The first sealed request proves the phone's key; the first
sealed reply proves the light's key (the phone knows `pk_d` from the user management's device list, never from the
light). **Every sealed request** of a token session is checked in this order: tag → counter (committed only after the
tag) → the light still trusts the same kid → not expired → the user is in the current directory with token.gen ≥
user.gen; the role comes from the directory, re-read on every request (a session opened by a grant checks, instead
of the expiry and token.gen, that the user is in the current directory with the grant's gen). Any failure answers
`auth_required` and ends the session. A token session never counts as an admin phone (the `last_admin` rule of untrusted lights ignores it), and
over Bluetooth, directly or through a relay, its sealed request confirms a new firmware like a paired phone's.

**Time.** The light has no clock offline, so it keeps a **time floor** (NVS `um/floor`, u32, Unix time) that only
rises: from the SNTP time while it is valid, the `iat` of a token whose signature checked, and the `issued` of a
directory whose signature checked. The estimate is the larger of the SNTP time (while it is valid) and the floor plus the uptime since the
floor was set (or since the start), so an SNTP time behind the floor never winds it back. A token counts while
estimate < `exp`. The floor is written when nothing is stored yet or when the estimate is at least 6 h ahead of the
stored value: while the time runs on by itself that is at most once per 6 h, a jump from a signed time (a token's
`iat` or a directory's `issued` 6 h or more ahead) is written at once. Offline the estimate may lag (at most 6 h plus
the time the light was off): an expired token may count that much longer.

**Grants: the light remembers a phone.** So that a phone keeps opening a light it used before, also offline for
longer than the 90 days of a token (a light in a kindergarten without a gateway), the light keeps up to 8 grants
(NVS `um/grants`, blob version 1: `ver u8 = 1 | n u8 | n × (pkh 16 | user 8 | gen u32 | used u32)`, pkh =
SHA-256(`pk_phone`)[0..16], `used` = the light's time estimate). A grant is created or refreshed by every successful
`session.token` and every successful `session.login`, one per phone (`pk_phone`), **only once the session's first
sealed request has passed** (it proves `pk_phone`: a sniffed or replayed token, or a login for a key the phone does not
hold, creates and refreshes nothing), and only while the user is still current with that gen: written only
when it is new or its user or gen changed, `used` at most once per 24 h; when all 8 are taken the one used longest
ago is replaced. `session.token` with an **expired** token, or one whose gen is behind, still opens **this** light
when the signature and kid are valid, a grant matches the token's `pk_phone` and user, and the grant's gen equals
the user's gen in the current directory. The role always comes from the directory. A grant has **no time limit**: it
ends only when a newer directory changes (gen) or removes its user (dropped when that directory is stored), at
`reset.accounts` and at the factory reset. The handshake is unchanged: the phone proves `pk_phone` each time. A grant
is local state, not a credential: the light never issues a token (only the authority signs).

**The price** (decided): a lost phone can still open the lights it used before, with no time limit, as long as they
have not heard that something changed. If a phone is lost:

1. Change that user's password, or remove the user (app, **Users**).
2. Make sure every light hears of it. A light that a gateway reaches does so by itself. For a light without a
   gateway, open it once with another signed-in phone that has been near a gateway since the change.

Until step 2 is done for a light, the lost phone still opens that light.

**Login session (`session.login`).** The fallback for a light this phone has never opened while its token is
expired (or behind) and no gateway is in reach: the user types the password once. The phone sends a fresh key `pk_e`,
16 random bytes `n_p` and `box` = base64url(`iv 12 | ct`), ct = AES-256-GCM(K, iv, AAD `session.login`, `pk_phone 65 |
password` (1–128 bytes, no NUL)) ‖ tag, with K = HKDF-SHA256(ECDH(`e_p`, `S_d`), salt `n_p`, `athena-light-login-v1`).
The phone knows `pk_d` from its device list, so a fake light cannot open the box (`bad_box`, nothing counted). The
light checks the password against the directory (one PBKDF2 with the directory's salt and iteration count, compared
with every user in constant time; the light's failure lock counts, `wrong_password`, `locked` with `retry_after`),
makes `e_d` (`pk_de`) and `n_d`, and both derive IKM = ECDH(`e_d`, `pk_phone`) ‖ ECDH(`e_d`, `pk_e`) ‖
ECDH(`S_d`, `pk_e`) (96 bytes, as for `session.token`: the first sealed request proves the phone's static key), salt =
`n_p` ‖ `n_d` ‖ SHA-256(box bytes), `k_p2d` / `k_d2p` = HKDF-SHA256(IKM, salt, `OLP1 login p2d` / `OLP1 login d2p`).
The session holds the user's id and gen: every sealed request is checked tag → counter → the light still trusts the
same kid → the user is in the current directory with that gen; the role comes from the directory; a newer directory
that changes or removes the user ends it. The plain reply is only `{pk_de, n_d}`: it is not authenticated, so it names
nobody. Who the password belongs to the phone asks with its first sealed request, `session.who` → `{user, name, role}`
(16 hex digits; the name from the directory; `admin` / `user`); only that sealed answer proves the light, and only on
it does a phone signed in as another user switch to this one (app README, "Switching user at a light"). The grant
for `pk_phone` is stored after the first sealed request (see "Grants").

**A trusted light has no passwords and no phones of its own:**

- At `um.join` the admin and user passwords of the light are erased, its web logins end, and **its phone table is
  deleted** (sessions of paired phones end). Admin comes only from a token, a grant or a login of an admin of the
  directory. A pending light (`um.trust` done, not joined yet) still has its phones, so it can be set up.
- `session.start`, `pair.start` (also through a relay), `pair.open`, `auth.elevate` and `auth.drop` answer
  `sign_in_required` ("Sign in in the Athena Home app"); `settings.schema` leaves out the Phones group. Recovery when
  no admin can sign in: `reset.accounts` by a signed-in admin, else the factory reset.
- **Web login** checks the directory the same way: an admin's password logs in as admin, a user's as user; the login
  remembers the user's id and gen, so a newer directory that changes or removes the user ends it. The 30-minute
  admin set-up on the web page is gone.
- `auth.set_admin`, `auth.set_user` and `auth.clear_user` (and the web page's password forms) answer `um_managed`
  ("Users are managed in the Athena Home app."); `settings.schema` leaves out the groups Admin password and User
  password.
- **Moving to another user management:** `reset.accounts` (it wipes `um`). **When the authority is lost:**
  `reset.accounts` by an admin whose token is still valid, else the factory reset.

**Directory with verifiers on the light** (decided): the light can check passwords offline (web login,
`session.login`) without a gateway. The price: a stolen light carries `K_dir` and every user's verifier (PBKDF2, one-way; no flash
encryption), so the passwords can be guessed offline; the iteration count is set as high as the light allows (a login
about 1 s). **Offline limit:** a light that no gateway reaches learns of a changed or removed password, or a changed
role, only when a phone with a newer directory connects to it (the app hands over its directory first when
`hello.um.seq` is lower).

**Stored (NVS namespace `um`):** `pk` (`pk_um`, 65), `sd` (`S_d`, 32), `kdir` (32), `dir` (the directory, at most 869
bytes), `floor` (u32) and `grants` (at most 258 bytes). Nothing of it is ever logged (a password, a token, a key or a
grant never; only states, seq numbers, counts and error codes).

## Matrix

Menuconfig: `OUTDOOR_LIGHT_MATRIX_WIDTH`/`HEIGHT` (32 × 8), `OUTDOOR_LIGHT_MATRIX_VERTICAL` (data line runs by columns),
`OUTDOOR_LIGHT_MATRIX_SERPENTINE` (every second column/row reversed). Check: app (admin phone) Settings → "Matrix test", or Admin area →
"Matrix test" on the web page, shows red on the left and blue on the right for 10 s. Not possible while pairing
pictures are shown ("A phone is pairing right now").

## Light modes

The app and the web page offer four modes (pills on top):

- **Colour**: one colour on every LED. Pills: Warm white, Cozy, Red, Orange, Yellow, Green, Turquoise, Blue, Purple,
  Pink; each switches back to this mode. The last pill, **Custom**, opens the colour wheel (it is only a view switch,
  never sent to the light); it opens by itself when the colour matches no pill (after a wheel change or on loading)
  and closes when a pill is tapped. The white slider adds white.
- **Gradient**: colour A on the left (column 0, the red side of the matrix test) runs linearly to colour B on the
  right, along the 32 columns; the white slider adds the same white everywhere. Pills: Sunset, Ocean, Forest, Candy,
  Fire (both colours at once); **Custom** shows both wheels (A, and B "Gradient end"). It moves with the speed
  slider as a wave A → B → A over 62 columns (0 % stands still and shows the plain A → B picture).
- **Rainbow**: red, yellow, green, cyan, blue, magenta across the width, static (no wheel, no white slider).
- **Christmas**: bands of red, gold, green, gold (no white channel, so the colours stay clear behind the diffuser),
  each colour held for about 3 columns with a short blend, one cycle per 16 columns, scrolling; the speed slider sets
  the rate (full speed: about 8 columns per second, 0 % stands still).

**Spread / Fade** (pills under the modes, for Gradient, Rainbow and Christmas): **Spread** shows the picture across
the columns (as above). **Fade** shows the whole matrix in one colour that runs through the same picture over time,
so the change is visible from far away: Gradient A → B → A, Rainbow through all hues, Christmas red → gold → green →
gold. At 50 % speed one cycle takes about 15 s (Gradient), 8 s (Rainbow) and 4 s (Christmas; lower the speed for a
calmer change); 0 % stands still. Rainbow gets its speed slider only in Fade; in Spread it stays static.

Moving pictures are drawn at 25 frames per second on core 1.

The mode is saved like the colour (3 s after the last change, never per frame) and restored after a power cut; the
state (app, web page) carries `mode` (0 colour, 1 gradient, 2 rainbow, 3 christmas), `r2`/`g2`/`b2` (colour B),
`speed` (0..255) and `fade` (0 spread, 1 fade). The current limit covers every frame. Pairing pictures and the
matrix test replace any mode while they run; the mode comes back afterwards. A light saved before the modes comes
back in mode Colour, one saved before Spread / Fade comes back in Spread.
**Rollback note:** the saved light now has 11 bytes. If an update is rolled back (see "Rollback"), the older firmware
cannot read it (it expects another length) and starts with the default light (white, 60 %) until the light is set
again.

## Reset

- **Accounts & settings** (app on an admin phone or as a signed-in admin: Settings → Reset; or Admin area on the web
  page): erases passwords, logins, paired phones, name, certificate, the saved light and the user management (`um`,
  grants included: the light is untrusted afterwards). Wi-Fi stays. The light restarts; the app removes it from its list. The next
  start **opens the pairing window by itself** (5 minutes, as after plugging it in; a flag in NVS `sys/pair_boot`,
  cleared at that start), so it can be paired again through a gateway's relay without touching it; then the first
  phone becomes the admin phone, or set an admin password on the web page within the first 30 minutes. The app
  refuses it while a new firmware is not yet confirmed or while an update runs.
- **Forget all phones** (`phones.forget_all`) opens the pairing window at once (as **Open pairing**).
- **Reset Wi-Fi** (Admin area): erases the Wi-Fi and restarts; the light then runs on Bluetooth only, set a new Wi-Fi
  in the app. An admin phone can do the same without a restart: Settings → Wi-Fi → **Forget Wi-Fi**.
- **Factory reset without the website**: plug in, unplug again within 5 s – do that four times. Leave it plugged in
  the fifth time: Wi-Fi, passwords, logins, paired phones, name, certificate, the saved light and the user management
  (grants included) are erased (the whole NVS). The light starts on Bluetooth only with the pairing window open: set it up again as
  under "First setup", or through a gateway (Add a light through a gateway). This is the one task that needs the
  light's power supply.

## Update (OTA)

**From the PC (web page):** Admin area → "Firmware update" → upload `build/OutdoorLight.bin`. Only images with the
project name `OutdoorLight` are accepted; the checksum is checked before switching. The light restarts afterwards.
If a rejected upload ends with "Connection lost", the file was wrong. A local, unsigned build is accepted.

**From the app** (admin phone: Settings → **Firmware**, between Diagnostics and Reset):

- The card shows the running version (`r<seq>-<sha7>`, with "not confirmed yet" while the light still checks a new
  image, see Rollback) and compares it with the newest published firmware (the manifest `fw/outdoor-light.json` on
  the app's GitHub Pages site): "Update rN available", "Up to date" or "Could not check for updates". Nothing installs by itself:
  only **Install** starts an update (never at boot, never in the background).
- **Signed images only.** CI signs every published image with ECDSA P-256 over SHA-256; the private key exists only
  as the GitHub secret `FW_SIGNING_KEY`, the public key is compiled into the firmware (`main/fw_key.c`). The signed
  message is `"OLFW1\n" + project + "\n" + seq + "\n" + version + "\n" + size + "\n" + sha256hex + "\n"` (decimal
  numbers, `sha256hex` = 64 lowercase hex digits over the exact `.bin`); the manifest is
  `{"fw":1,"project":"OutdoorLight","seq":N,"version":"rN-<sha7>","size":S,"sha256":"…","sig":"<base64url r‖s>"}`
  and the image `fw/OutdoorLight-rN.bin`. The light checks the signature, the project name, that `version` is
  `r<seq>-<sha7>` with the same seq, the size (at most the update slot, 3.75 MB) and installs only a **higher seq**
  than its own (no downgrade, no reinstall of the same seq; a local build counts as seq 0). After writing it reads
  the slot back and compares its SHA-256 with the signed one before it switches; a mismatch leaves the boot partition
  unchanged ("bad_signature"). If this firmware cannot check signatures at all (the built-in key or ECDSA in the
  build is broken), it answers `no_verify` and installs nothing; then only the web upload helps.
- **With Wi-Fi** (directly or through a gateway): the light downloads the manifest and the image itself over HTTPS
  from `CONFIG_OUTDOOR_LIGHT_FW_URL` (menuconfig, default `https://agradinger.github.io/athena-home/fw/`, the server
  certificate checked against the built-in certificate bundle); the address never comes from the request. The light
  does not follow redirects: the address must answer both files with 200 directly (a Pages custom domain that
  redirects from github.io breaks it; then set the final address). Only after
  HTTPS runs, so it never delays HTTPS. The app shows the progress (settings event `fw`, at most every 10 %); the light
  restarts into the new version about 2 s after the image is checked. `fw.cancel` stops the download after the
  piece in flight: up to 15 s (the HTTP timeout) until the status shows it.
- **Without Wi-Fi, or if the download fails** (Bluetooth only: next to the light, or through a gateway's Bluetooth
  relay; with Wi-Fi the app always prefers `fw.fetch`): the app warns that it takes a while and offers
  **Cancel**; on **Update over Bluetooth** it reads the manifest again (`no-store`, never a stale one), downloads the
  image itself and sends it in pieces of 2880 bytes, one at
  a time. About 3 to 5 minutes for 1.5 MB (an estimate, to be measured). If the connection drops, the app connects
  again once and continues where the light stopped (the light keeps the piece offset per phone). Over a gateway's LAN link
  it answers `ble_only`. A transfer without a piece for 2 minutes is aborted. Keep the light plugged in: unplugging it
  aborts the update, and 5 quick power cycles are a factory reset.
- **One update at a time:** while an app update runs, a second one answers `busy` and the web upload 409; while the
  web upload runs, the app's answer `busy`. While a new firmware is not yet confirmed, or a restart is pending, the
  light refuses `fw.fetch` and `fw.begin` ("busy"). While an update runs it refuses Wi-Fi changes, Rename and Reset
  ("busy").
- Nothing of it is saved (RAM only, no new NVS data): a restart ends a running transfer, the old firmware stays.
  Neither the image, op arguments nor keys are logged.

## Rollback

A new firmware confirms itself only if the light started **and**, within 5 minutes, either HTTPS runs (IP and
server; the setup hotspot and Bluetooth-only mode do not count) or a sealed request of a paired phone or of a
signed-in phone (token session) arrives over the light's **own Bluetooth**, directly or through a gateway's Bluetooth
relay (tag, counter and phone or token checked; the app sends one as soon as it connects again after the update). A
gateway's LAN link does not count. Otherwise the old firmware runs again automatically; also after a crash or a
power cut before the confirmation. The light is built in without USB, so an image must prove that a way to install
the next fix still works (the web update over HTTPS, or the app over Bluetooth) before it is kept. A failed Bluetooth
start does not stop Wi-Fi and HTTPS (it is only logged). The light confirms the update as soon as HTTPS runs (usually
within 30 seconds) or the app is connected again next to it, so once its web page or the app's light screen loads
again, the update is kept. Until then the app cannot update again, change or forget the Wi-Fi, rename or reset the
light ("busy").

## Diagnostics

In the app (admin phone): Settings → **Diagnostics**. **Show diagnostics**: firmware version, partition, uptime,
reason of the last restart, clock, Wi-Fi address and signal, name and host names, free internal RAM and largest
block, free PSRAM, saved-settings (NVS) entries, Bluetooth connections, gateway links ("Gateway links: n", open LAN
links, see "Gateway link (LAN)") and the signal strength (RSSI) of the last pairing step. **Show log**: the last part
of the log in RAM (about 3 KB, starting at a line; the newest lines last).

On the web page: Admin area → "Diagnostics" (collapsed) shows the same values (without the gateway links), and **Show log** the last 16 KB of the
log (the full log stays web-only). The log is lost on every restart. Keys, passwords, tokens, op arguments and message
contents are never logged.
