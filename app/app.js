// App shell: views, pairing flow, the light screen and the user management (account, users). Bluetooth details live
// in lib/ble.js, the protocol in lib/client.js, the user management in lib/um.js, the controls in ui.js (window.OLUI).

import { bleReason, bleSupported, chooseGateway, chooseGatewayNamed, chooseLight, chooseLightOrGateway, connect, findLight, forgetLight, rssiOf, rssiSince, waitForAdvertisement, watchAll, watchingWorks } from "./lib/ble.js";
import { fromB64url } from "./lib/bytes.js";
import { UM_SETUP_TEXT, checkGatewayUm, gatewayRequester, gatewaySettings } from "./lib/gateway.js";
import { PAIR_TIMEOUT_MS, PairingRun } from "./lib/pairing.js";
import { layout } from "./lib/patterns.js";
import { GATEWAY_ADVERT_WAIT_MS, Router, SHORT_CONNECT_MS, homeList, lanFresh, orderGateways, routeThrough, routeVia } from "./lib/route.js";
import { LEGACY, adoptGateway, deleteAccount, deleteGateway, deleteLight, deletePendingDrop, gatewaysToDrop, getAccount, listGateways, listLights, listPendingDrops, putAccount, putLight, putPendingDrop } from "./lib/store.js";
import { FLAGS, FLAG_STEPS, SIGNED_OUT_CODES, UmError, accountAfter, accountItems, accountKey, devicesCut, devicesOf, dropPending, finishPending, homeGate, isPending, lockedText, needsRenew, openTrusted, accountSwitch, PendingPassword, pinCheck, relayText, routeAuth, setupUsers, signIn, tokenPassed, tokenRefusal, tokenRole, trustSteps, trustedRowsToClean, tryGateways, umCall, usersSettings, withoutElevate } from "./lib/um.js";
import { ManifestCache, Updater, checkText, fetchManifest, updateHint, versionText } from "./lib/update.js";

const OLUI = window.OLUI;
const $ = (id) => document.getElementById(id);

const MESSAGES = {
  // Same wording as the light's own message (main/pair.c): keep the two in step.
  pairing_closed: "Pairing is closed. Unplug the light and plug it back in once (not several times quickly, that resets it), or press \"Open pairing\" in the app on an admin phone (Settings → Phones).",
  phones_full: "This light cannot take any more phones. An admin phone can clear them with \"Forget all phones\" (Settings → Phones).",
  busy: "The light is busy with another phone. Please try again in a moment.",
  auth_required: "This light no longer knows this phone. An admin can forget it here and add it again.",
  forbidden: "Only an admin phone can do that.",
  unknown_op: "The light does not support this. Its software may be older than the app.",
  bad_request: "The light could not use this request. Please try again.",
  timeout: "The light did not answer in time. Please try again.",
  disconnected: "Connection to the light lost.",
  mismatch: "The pairing check failed. Nothing was saved. Please try again.",
  bad_mac: "The pairing check failed. Nothing was saved. Please try again.",
  cancelled: "Pairing cancelled.",
  unsupported: "This light and the app do not fit together. Update the app or the light.",
  too_far: "Hold the phone close to the light and try again.",
  send_failed: "Sending to the light failed. Please try again.",
  internal: "The light had a problem. Please try again.",
  // Same wording as the light's own message (main/olp_link.c)
  ble_only: "Pairing works only over Bluetooth, next to the light or through a gateway's Bluetooth relay.",
  // user management on the light (the app's wording; it wins over the light's own in main/trust.c)
  um_managed: "Users are managed in the Athena Home app.",
  not_trusted: "This light is not set up for your users yet. An admin can tap \"Trust this light\" on it.",
  not_joined: "Setting up this light was not finished. An admin can tap \"Trust this light\" again.",
  wrong_um: "This light belongs to a different set of users. Reset it, then set it up again.",
  um_exists: "This light belongs to a different set of users. Reset it first (Settings → Reset).",
  bad_token: "The sign-in is not valid for this light. Please sign in again.",
  expired: "The sign-in has expired. Please sign in again.",
  sign_in_required: "This light needs you to sign in. Sign in on the home screen (Account), then open it again.",
  wrong_password: "Wrong password. The light was not opened. Please try again.",
  // firmware update (main/fw.c words its own reasons; these are the fallbacks)
  not_newer: "The light already runs this version or a newer one.",
  bad_signature: "The update's signature is not valid. Nothing was changed.",
  no_verify: "This firmware cannot check update signatures. Update it from the PC.",
  no_wifi: "The light has no Wi-Fi connection. Update it over Bluetooth, next to the light.",
  download_failed: "The update could not be downloaded. Please try again.",
};
// Errors of the gateway itself (gateway.hello, gateway.route, its connection): e.source === "gateway"
const GATEWAY_MESSAGES = {
  no_wifi: "The gateway has no Wi-Fi connection. Tap it under Gateways to set its Wi-Fi.",
  not_found: "The gateway could not find the light on the Wi-Fi. Is the light on and connected to the Wi-Fi?",
  light_old: "The light's software is too old for a gateway. Update the light first.",
  unreachable: "The gateway found the light but could not connect to it. Please try again.",
  busy: "The gateway is busy. Please try again in a moment.",
  bad_request: "The gateway could not use this request. Update the app or the gateway.",
  timeout: "The gateway did not answer in time. Please try again.",
  unsupported: "This gateway and the app do not fit together. Update the app or the gateway.",
  send_failed: "Sending to the gateway failed. Please try again.",
  disconnected: "Connection to the gateway lost.",
  // Same wording as the gateway's own messages (devices/gateway/firmware/main/setup.c)
  locked: "Unplug the gateway, plug it in again, then change Wi-Fi within 10 minutes.",
  too_far: "Hold the phone closer to the gateway.",
  // user management (devices/gateway/firmware/main/um.c, route.c)
  pair_forbidden: "Sign in as admin to add a light through the gateway.",
  no_um: "No users are set up on this gateway. Use the gateway where you set them up.",
  no_time: "The gateway does not know the time yet. Check its Wi-Fi and try again in a minute.",
  bad_nonce: "Please try again.",
  bad_token: "The sign-in is not valid. Please sign in again.",
  bad_mac: "The gateway could not check the request. Please try again.",
  expired: "Please sign in again.",
};
// Errors of the user management: its own words where it has them (UmError, or the gateway's message for um.* and
// relay refusals, which differ by op: "locked" of a sign-in is not the Wi-Fi lock), else the usual texts.
const UM_TEXTS = {
  password_taken: "Another user already has this password.",
  last_admin: "There must always be one admin. Make another user an admin first.",
  um_foreign: "This gateway does not belong to your users. If they were set up again, sign out and sign in.",
};
const umText = (e) =>
  lockedText(e) ||
  (e && UM_TEXTS[e.code]) ||
  (e && (e instanceof UmError || e.source === "gateway") && typeof e.message === "string" && e.message && e.message !== e.code ? e.message : errText(e));
const errText = (e) =>
  (e && e.source === "gateway" && GATEWAY_MESSAGES[e.code]) || (e && MESSAGES[e.code]) || (e && e.message) || (e && e.code) || String(e);
const TRANSPORT_CODES = new Set(["send_failed", "timeout", "disconnected"]);
const RESTART_WAIT_MS = 20000; // a reply with restart: true, then reconnect
const roleName = (light) => (light.role === "admin" ? "Admin" : "User");
const roleText = (role) => (role === "admin" ? "admin" : "user");
// sess: the light screen's session {role, token, relay, gatewayHello} (a token session's role comes from the token)
const roleOf = (light, sess) => (sess && sess.role) || light.role;
const subText = (light, via, sess) =>
  (roleOf(light, sess) === "admin" ? "Admin" : "User") + (via ? (sess && sess.relay ? " · via gateway (Bluetooth)" : " · via gateway") : " · Bluetooth");
const hasOp = (hello, op) => !!hello && Array.isArray(hello.ops) && hello.ops.includes(op);
// direct or via a gateway, by signal strength; remembers for the page session which gateway worked
const router = new Router({ find: findLight, waitForAdvertisement, connect, rssiOf });
const HOME_WATCH_MS = 5000; // the home list watches the advertisements this long
const HOME_REFRESH_MS = 15000; // and looks again at most this often
const SNAPSHOT_TRIES = 2; // gateways asked for gateway.lan, one after the other
// "unknown": the browser does not watch advertisements here, so nothing is known: the role only, as before
const REACH = { ble: "Bluetooth", gateway: "via gateway", near: "near the gateway, no Wi-Fi", none: "not found right now", checking: "…", unknown: "" };

let client = null; // connected Client
let current = null; // the stored light on the light screen
let ui = null;
let settingsUi = null;
let gatewayUi = null; // the gateway card
let sender = null;
let pairRun = null;
let pairTick = null;
let flowId = 0; // increases whenever the user leaves a flow; stale async steps check it
let lan = null; // the last gateway.lan answer of this page session: {at, lights, gateways, near} (lanFresh: 2 min per entry)
let homeAt = 0; // when the home list last looked for the devices
let homeRun = null; // the running home refresh: {flow, ctrl}
let homeLost = false; // devices are stored, but the browser handed out none of them: show Reconnect
let homeLast = null; // the last renderHome() arguments: drawn again once the manifest is there
let fwUi = null; // the Firmware card on the light screen: {updater, destroy}
let fwRun = null; // a running update of the light screen: {kind: "wifi" | "bluetooth"}; a drop does not go home then
let fwPending = null; // {dev_id, version}: the update we wait for; the next hello tells whether it is installed
let account = null; // the user management account of this phone (lib/store.js), or null: signed out
let accountUi = null; // the Account card on the home screen
let usersUi = null; // the Users card
// the published manifest for the home tile hint: at most every 30 minutes, no light is connected for it
const manifests = new ManifestCache(() => fetchManifest());

/* ---------------------------------------------------------------- helpers */

let toastTimer = null;
function toast(text, isErr) {
  const t = $("toast");
  t.textContent = text;
  t.className = "show" + (isErr ? " err" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = ""; }, 3600);
}

function showView(name) {
  for (const s of document.querySelectorAll("section[data-view]")) s.hidden = s.dataset.view !== name;
  window.scrollTo(0, 0);
}

function busy(text, action, label) {
  $("busy_text").textContent = text;
  $("busy_action").textContent = label || "Search for the light";
  $("busy_action").hidden = !action;
  $("busy_action").onclick = action || null;
  showView("busy");
}

function hangUp() {
  current = null;
  if (homeRun) { homeRun.ctrl.abort(); homeRun = null; }
  if (ui) { ui.destroy(); ui = null; }
  if (settingsUi) { settingsUi.destroy(); settingsUi = null; }
  if (gatewayUi) { gatewayUi.destroy(); gatewayUi = null; }
  if (usersUi) { usersUi.destroy(); usersUi = null; }
  destroyFirmware();
  fwRun = null;
  if (sender) { sender.cancel(); sender = null; }
  if (client) {
    const c = client;
    client = null;
    c.onClose = null;
    if (c.disconnect) c.disconnect(); else c.close("closed");
  }
}

// Ends whatever runs (pairing, connection) and shows the list. opts.fresh: the list was looked up just now (no new
// search).
async function goHome(message, isErr, opts = {}) {
  flowId++;
  stopPairing();
  hangUp();
  if (message) toast(message, isErr);
  const flow = flowId;
  $("home_msg").textContent = "";
  showView("home");
  if (opts.fresh) homeAt = Date.now();
  await loadAccount();
  if (flow !== flowId) return;
  await refreshHome(flow);
}

// The home list (lib/route.js homeList): render from the store at once, then, at most every HOME_REFRESH_MS, look
// for every stored light and gateway without the chooser, drop duplicate gateways, watch the advertisements, and ask
// one gateway for the lights and gateways on its Wi-Fi (gateway.lan). That gateway connection is never adopted (it
// never sends the app home) and ends right after; a new flow aborts it all.
async function refreshHome(flow) {
  if (flow !== flowId || (homeRun && homeRun.flow === flow)) return;
  let lights = [];
  let gateways = [];
  try {
    lights = await listLights();
  } catch (e) {
    $("home_msg").textContent = "Your saved lights could not be loaded: " + errText(e);
  }
  try {
    gateways = await listGateways();
  } catch (e) {
    $("home_msg").textContent = "Your saved gateways could not be loaded: " + errText(e);
  }
  if (flow !== flowId) return;
  if (!lights.length && !gateways.length) homeLost = false;
  const look = Date.now() - homeAt >= HOME_REFRESH_MS && (lights.length > 0 || gateways.length > 0);
  renderHome(lights, gateways, look, "");
  if (homeLights(lights).some((l) => l.role === "admin" && l.fw_app === true)) {
    manifests.get().then(() => {
      if (flow === flowId && homeLast && !document.querySelector('section[data-view="home"]').hidden) renderHome(...homeLast);
    });
  }
  if (!look) return;
  const run = { flow, ctrl: new AbortController() };
  homeRun = run;
  const live = () => flow === flowId && homeRun === run;
  try {
    homeAt = Date.now();
    setHomeStatus("Looking for your devices…");
    const found = new Map(); // ble_id -> device
    await Promise.all([...lights.map((l) => l.ble_id), ...gateways.map((g) => g.ble_id)].map(async (id) => {
      const f = id ? await findLight(id) : null;
      if (f) found.set(id, f.device);
    }));
    if (!live()) return;
    homeLost = found.size === 0;
    const drop = gatewaysToDrop(gateways, [...found.keys()]);
    for (const id of drop) await deleteGateway(id).catch(() => {});
    if (drop.length) gateways = gateways.filter((g) => !drop.includes(g.id));
    if (!live()) return;
    if (!found.size) {
      renderHome(lights, gateways, false, ""); // the Reconnect banner shows
      return;
    }
    await watchAll([...found.values()], HOME_WATCH_MS, run.ctrl.signal);
    if (!live()) return;
    renderHome(lights, gateways, true, "");
    const reachable = orderGateways(gateways.filter((g) => found.has(g.ble_id)), rssiOf, null);
    let why = "";
    for (const g of reachable.slice(0, SNAPSHOT_TRIES)) {
      setHomeStatus("Asking " + g.name + " which lights are on its Wi-Fi…");
      try {
        await snapshot(found.get(g.ble_id), g, live);
        why = "";
        break;
      } catch (e) {
        if (!live()) return;
        why = errText(e);
      }
    }
    if (!live()) return;
    try {
      gateways = await listGateways(); // an adopted gateway may have replaced a row
    } catch (e) {
      // keep the list from before
    }
    if (!live()) return;
    renderHome(lights, gateways, false, why ? "The gateway could not tell which lights are on the Wi-Fi: " + why : "");
  } finally {
    if (homeRun === run) homeRun = null;
  }
}

// gateway.hello and gateway.lan through one gateway; the client is never adopted and always ends here.
async function snapshot(device, gw, live) {
  let c = null;
  try {
    c = await connect(device, { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS });
    if (!live()) return;
    const h = await c.gatewayHello();
    if (!live()) return;
    await keepGateway(device, h, gw.name);
    const d = await c.gatewayRequest("gateway.lan", {});
    if (!live()) return;
    keepLan(d);
    if (account && h.um) await syncAccount(c, h).catch(() => {}); // renewal and the device list, never in the way
  } finally {
    if (c) c.disconnect();
  }
}

// A gateway.lan answer, kept for the page session.
function keepLan(d) {
  lan = {
    at: Date.now(),
    lights: d && Array.isArray(d.lights) ? d.lights : [],
    gateways: d && Array.isArray(d.gateways) ? d.gateways : [],
    near: d && Array.isArray(d.near) ? d.near : [],
  };
}

function setHomeStatus(text) {
  $("home_status").textContent = text;
  $("home_status").hidden = !text;
}

// The lights of the home list: the paired ones (a light of the device list shows the account's role) and the lights
// of the user management's device list this phone never paired ({um: true}, kept in the account row). Each row
// carries the object openLight() takes (row): the stored one, never a copy with the account's role.
function homeLights(lights) {
  if (!account) return lights.map((l) => ({ ...l, row: l }));
  const role = tokenRole(account);
  const devs = new Set(account.devices.map((d) => d.dev));
  const out = lights.map((l) => ({ ...l, role: devs.has(l.dev_id) ? role : l.role, row: l }));
  const paired = new Set(lights.map((l) => l.dev_id));
  for (const d of account.devices) {
    if (paired.has(d.dev)) continue;
    const row = { dev_id: d.dev, name: d.name, ble_id: d.ble_id || "", role, fw: d.fw, fw_app: d.fw_app, um: true };
    out.push({ ...row, row });
  }
  return out;
}

// Tiles of the home list, the gateway list and the Reconnect banner. checking: the search still runs.
function renderHome(lights, gateways, checking, status) {
  homeLast = [lights, gateways, checking, status];
  setHomeStatus(checking ? $("home_status").textContent : status);
  renderAccount(gateways);
  const box = $("tiles");
  box.replaceChildren();
  // nothing works without an account; Add a light only for a signed-in admin (lib/um.js homeGate)
  const gate = homeGate(account);
  const rows = gate.lights ? homeList(homeLights(lights), lan, rssiOf, { checking, watching: watchingWorks() }) : [];
  for (const r of rows) {
    const t = document.createElement("button");
    t.type = "button";
    t.className = r.kind === "new" ? "tile new" : "tile";
    const n = document.createElement("div");
    n.className = "t-name";
    const st = document.createElement("div");
    st.className = "t-state";
    if (r.kind === "light") {
      t.dataset.devId = r.light.dev_id;
      n.textContent = r.light.name; // names come from the light: never innerHTML
      const reach = REACH[r.reach] ? " · " + REACH[r.reach] : "";
      const hint = updateHint(r.light, r.lan, manifests.value) ? " · Update available" : "";
      st.textContent = roleName(r.light) + reach + (r.old ? " · update the light to use a gateway" : "") + hint;
      t.onclick = () => openLight(r.light.row);
    } else {
      t.dataset.newDev = r.dev;
      n.textContent = r.name;
      // a signed-in admin adds it through the gateway's relay (no need to stand at the light), or next to it;
      // a user cannot add lights
      const viaGateway = gate.addLight && !r.old;
      st.textContent = (!gate.addLight ? "New · an admin can add it" : viaGateway ? "New · add it through the gateway" : "New · pair it next to the light") +
        (r.old ? " · update the light to use a gateway" : "");
      t.onclick = !gate.addLight ? () => toast("Only an admin can add a light.", true) : viaGateway ? () => addThroughGateway(r.dev, r.name) : addLight;
    }
    t.append(n, st);
    box.append(t);
  }
  $("empty").hidden = rows.length > 0 || !gate.addLight;
  $("add_btn").hidden = !gate.addLight;
  $("reconnect").hidden = !homeLost;
  const list = $("gateway_list");
  list.replaceChildren();
  for (const g of [...gateways].sort((x, y) => x.name.localeCompare(y.name))) {
    const row = document.createElement("div");
    row.className = "gateway-row";
    const n = document.createElement("button");
    n.type = "button";
    n.className = "gw-name";
    n.textContent = g.name; // the name comes from the gateway: never innerHTML
    n.onclick = () => openGateway(g);
    const f = document.createElement("button");
    f.type = "button";
    f.className = "chip";
    f.textContent = "Forget";
    f.onclick = () => forgetGateway(g);
    row.append(n, f);
    list.append(row);
  }
  $("gateways").hidden = gateways.length === 0;
}

// Reconnect (home banner): the browser handed out none of the stored devices. One chooser: a gateway brings back
// every light on its Wi-Fi (gateway.lan on the same link), a paired light gets its new Bluetooth id.
async function reconnect() {
  let device;
  try {
    device = await chooseLightOrGateway();
  } catch (e) {
    if (e.name !== "NotFoundError") $("home_msg").textContent = errText(e); // NotFoundError: chooser closed
    return;
  }
  const flow = ++flowId;
  busy("Connecting…");
  hangUp();
  let c = null;
  let message = "";
  let isErr = false;
  let fresh = false;
  try {
    c = await connect(device, { profile: "auto" });
    if (flow !== flowId) return;
    if (c.profile === "gateway") {
      const h = await c.gatewayHello();
      if (flow !== flowId) return;
      const gw = await keepGateway(device, h);
      homeLost = false;
      try {
        keepLan(await c.gatewayRequest("gateway.lan", {}));
        fresh = true;
        message = "Reconnected to " + gw.name + ".";
      } catch (e) {
        message = gw.name + " is back, but could not tell which lights are on its Wi-Fi: " + errText(e);
        isErr = true;
      }
    } else {
      const h = await c.hello();
      if (flow !== flowId) return;
      const light = (await listLights()).find((l) => h && h.dev && l.dev_id === h.dev.id);
      if (!light) {
        message = "This light is not paired with this phone. An admin can add it with \"Add a light\", with the phone close to it.";
        isErr = true;
      } else {
        if (light.ble_id !== device.id) {
          forgetLight(light.ble_id);
          light.ble_id = device.id;
          await putLight(light);
        }
        homeLost = false;
        message = "Reconnected to " + light.name + ".";
      }
    }
  } catch (e) {
    message = errText(e);
    isErr = true;
  } finally {
    if (c) c.disconnect();
  }
  if (flow === flowId) goHome(message, isErr, { fresh });
}

/* ---------------------------------------------------------------- user management (lib/um.js) */

const nowS = () => Math.floor(Date.now() / 1000);
// admin with a token: a pending account (switched at a light) adds no lights and manages no users until its sign-in
const isAdmin = () => !!account && !isPending(account) && account.user.role === "admin";
// The only password the app keeps: a pending account's, in memory only (app README "Switching user at a light")
const pendingPassword = new PendingPassword();
const userText = (u) => (u.name || "your user") + " · " + roleText(u.role);
const gatewayError = (e) => (e instanceof UmError || (e && e.source === "gateway") ? e : null);

async function loadAccount() {
  try {
    account = (await getAccount()) || null;
  } catch (e) {
    account = null;
  }
  return account;
}

async function saveAccount(next) {
  await putAccount(next);
  account = (await getAccount()) || null;
}

// A write after an await: the account is read again first and written only while it is still `user`'s (a switch at
// a light, a sign-out or a sign-in may have come in between); fn gets the current row. Resolves true if written.
async function updateAccount(user, fn) {
  const cur = await loadAccount();
  if (!cur || !cur.user || cur.user.id !== user) return false;
  await saveAccount(fn(cur));
  return true;
}

// The admin role of this account on paired lights ends (sign-out, a switch to another user at a light): each light
// that is not trusted and where this phone is a paired admin phone gets auth.drop at its next connection (pending_drop).
async function dropPairedAdmin() {
  let lights = [];
  try {
    lights = await listLights();
  } catch (e) {
    lights = [];
  }
  for (const l of lights) if (l.role === "admin" && !l.trusted) await putPendingDrop(l.dev_id).catch(() => {});
}

// Sign-out on this phone: the account (token and key) is deleted, so every role of it ends at once (pending_drop for
// the paired admin lights).
async function signOutHere() {
  await dropPairedAdmin();
  pendingPassword.clear();
  await deleteAccount();
  account = null;
}

// A refusal of the authority or a light that means "sign in again": sign out, and say so.
async function signedOut(e) {
  if (!e || !SIGNED_OUT_CODES.has(e.code) || !account) return false;
  await signOutHere().catch(() => {});
  return true;
}
const signInAgain = () => new UmError("auth_required", "Please sign in again.");

/* A connection to a gateway for the user management: the stored gateways strongest first (none found: the chooser),
 * its gateway.hello kept like every other. Resolves with {c, h, gw}. opts.watch: watch its advertisement first (a
 * fresh RSSI for the sign-in). opts.chooser === false: no chooser (a quiet renewal, a step without a tap): none of the
 * stored gateways answering throws UmError "no_gateway". */
async function gatewayConnection(opts = {}) {
  if (homeRun) { homeRun.ctrl.abort(); homeRun = null; }
  let gateways = [];
  try {
    gateways = await listGateways();
  } catch (e) {
    gateways = [];
  }
  let c = null;
  let device = null;
  let gw = null;
  let last = null;
  let seen = null; // the answer of the last advertisement wait (the sign-in's RSSI proof)
  let since = 0; // when that wait started
  for (const g of orderGateways(gateways, rssiOf, null)) {
    const f = await findLight(g.ble_id);
    if (!f) continue;
    since = Date.now();
    seen = opts.watch || !f.cached ? await waitForAdvertisement(f.device, GATEWAY_ADVERT_WAIT_MS) : null;
    try {
      c = await connect(f.device, { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS });
      device = f.device;
      gw = g;
      break;
    } catch (e) {
      last = e;
    }
  }
  if (!c && opts.chooser === false) {
    throw new UmError("no_gateway", last ? "No gateway answered: " + (bleReason(last) || errText(last)) : "No gateway in reach. Please try again near a gateway.");
  }
  if (!c) {
    try {
      device = await chooseGateway();
    } catch (e) {
      if (e.name === "NotFoundError") throw new Error(last ? "No gateway answered: " + (bleReason(last) || errText(last)) : "No gateway picked.");
      throw new Error("No gateway found nearby. Add a gateway, or try again near one.");
    }
    since = Date.now();
    seen = await waitForAdvertisement(device, GATEWAY_ADVERT_WAIT_MS); // also after the chooser: a fresh RSSI
    c = await connect(device, { profile: "gateway" });
  }
  try {
    const h = await c.gatewayHello();
    try {
      gw = await keepGateway(device, h, gw && gw.name);
    } catch (e) {
      gw = gw || { id: LEGACY + device.id, ble_id: device.id, name: device.name || "Gateway" };
    }
    return { c, h, gw, device, seen, since };
  } catch (e) {
    c.disconnect();
    throw e;
  }
}

// fn(c, hello, gw, {device, seen, since}) on a gateway connection (gatewayConnection) that ends afterwards.
async function withGateway(fn, opts = {}) {
  const { c, h, gw, device, seen, since } = await gatewayConnection(opts);
  try {
    return await fn(c, h, gw, { device, seen, since });
  } finally {
    c.disconnect();
  }
}

// The checked um of a gateway's hello against the pinned pk_um (lib/gateway.js).
const umOf = (h) => checkGatewayUm(h, account.pk_um);

// Renewal whenever the app talks to the authority: a token with less than 30 days left, or a newer directory there.
// A refused renewal signs out (throws "Please sign in again.").
async function freshen(c, um, force = false) {
  if (!account || isPending(account) || (!force && !needsRenew(account, nowS(), um.seq))) return;
  const user = account.user.id;
  try {
    const r = await umCall(c, um, account, "renew");
    await updateAccount(user, (cur) => accountAfter(cur, r)); // accountAfter: X's token never into Y's or a pending row
  } catch (e) {
    if (await signedOut(e)) throw signInAgain();
    if (force) throw e;
  }
}

// Renew now (a light refused the token): on this gateway connection ({c, hello}) or the nearest stored gateway,
// quietly: no chooser, UmError "no_gateway" when none answers (then the light may ask for the password, lib/um.js
// openTrusted).
async function renewNow(on) {
  const run = async (c, h) => freshen(c, await umOf(h), true);
  if (on) await run(on.c, on.hello);
  else await withGateway(run, { chooser: false });
}

// The device list (fetched for `user`) into the account row, keeping what the app learnt of each light (Bluetooth
// id, version).
async function saveDevices(user, list) {
  await updateAccount(user, (cur) => {
    const old = new Map((cur.devices || []).map((d) => [d.dev, d]));
    return { ...cur, devices: list.map((d) => ({ ...(old.get(d.dev) || {}), ...d })) };
  });
}

// A pending account's token from finishPending (lib/um.js) into the current row of that user.
const withToken = (next) => (cur) => accountAfter({ ...cur, token: next.token, user: next.user }, { dir: next.dir });

// Renewal and the device list on a gateway connection the app has anyway (the home list's gateway.lan).
async function syncAccount(c, h) {
  if (isPending(account)) {
    await finishPendingOn(c, h);
    if (!account || isPending(account)) return;
  }
  try {
    const um = await umOf(h);
    await freshen(c, um);
    if (!account || isPending(account)) return; // signed out or switched meanwhile
    const user = account.user.id;
    const list = await umCall(c, um, account, "device.list");
    await saveDevices(user, devicesOf(list));
    if (devicesCut(list)) cutNote();
  } catch (e) {
    if ((await signedOut(e)) || !account) toast("Please sign in again.", true); // freshen signed out already
    throw e;
  }
}

// A pending account at a gateway in reach: um.login with the password kept in memory (no prompt) gets the token. No
// kept password (the app was closed): the Account card asks (Sign in). too_far and other failures: again later; a
// wrong password (changed meanwhile) is forgotten.
async function finishPendingOn(c, h) {
  const user = account.user.id;
  const pw = pendingPassword.get(user);
  if (!pw) return;
  try {
    const next = await finishPending(c, await umOf(h), account, pw);
    if (!(await updateAccount(user, withToken(next)))) return; // switched or signed out meanwhile
    pendingPassword.clear();
    toast("Signed in as " + userText(account.user) + ".");
    accountChanged();
  } catch (e) {
    if (e && (e.code === "wrong_password" || e.code === "locked")) pendingPassword.clear();
  }
}

// device.list did not fit one answer: say it once per page session.
let cutSaid = false;
function cutNote() {
  if (cutSaid) return;
  cutSaid = true;
  toast("Some of your lights are missing here: the list is too long for the gateway to send at once.", true);
}

// The help when the phone cannot measure a gateway's signal (no pin without it): the browser flag with Copy buttons
// and three steps. A web page cannot open chrome:// or edge:// pages itself.
function showFlagHelp(show) {
  const box = $("flag_help");
  box.replaceChildren();
  box.hidden = !show;
  if (!show) return;
  const h = document.createElement("h2");
  h.textContent = "Let the browser measure the signal";
  const why = document.createElement("div");
  why.className = "muted";
  why.textContent = "The first sign-in needs the phone near the gateway, and this browser cannot measure its signal yet. Turn on this setting:";
  box.append(h, why);
  for (const f of FLAGS) {
    const row = document.createElement("div");
    row.className = "flag-row";
    const lab = document.createElement("div");
    lab.className = "muted";
    lab.textContent = f.label;
    const code = document.createElement("input");
    code.type = "text";
    code.readOnly = true;
    code.value = f.address;
    code.setAttribute("aria-label", f.label);
    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "chip";
    copy.textContent = "Copy";
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(f.address);
        toast("Copied. Paste it into the address bar.");
      } catch (e) {
        code.focus();
        code.select(); // no clipboard access: selected, copy it by hand
        toast("Select and copy the address by hand.", true);
      }
    };
    row.append(lab, code, copy);
    box.append(row);
  }
  const steps = document.createElement("ol");
  for (const t of FLAG_STEPS) {
    const li = document.createElement("li");
    li.textContent = t;
    steps.append(li);
  }
  box.append(steps);
}

// The Account card on the home screen (drawn by OLUI.renderSettings): signed out "Sign in" with the password only;
// signed in "Signed in as <name> · <role>", Change password, Users (admins) and Sign out. Shown once a gateway is
// kept or an account exists.
let accountShown = null; // what the card shows: drawn again only when that changes (never while the user types)
function renderAccount(gateways) {
  const box = $("account_box");
  const show = !!account || !!(gateways && gateways.length);
  const key = !show ? "" : account ? [account.user.id, account.user.name, account.user.role, isPending(account) ? "pending" : ""].join("|") : "out";
  if (key === accountShown && (!show || accountUi)) return;
  accountShown = key;
  if (accountUi) { accountUi.destroy(); accountUi = null; }
  box.hidden = !show;
  if (!show) return;
  const items = accountItems(account);
  try {
    accountUi = OLUI.renderSettings(box, { settings: 1, groups: [{ id: "account", label: "Account", role: "admin", items }] }, {
      role: "admin",
      request: accountRequest,
      errText: umText,
    });
  } catch (e) {
    box.hidden = true;
  }
}

// The account card changed (signed in or out): draw home again from what it shows.
const accountChanged = () => setTimeout(() => { if (homeLast && !document.querySelector('section[data-view="home"]').hidden) renderHome(...homeLast); }, 0);

async function accountRequest(op, args) {
  if (op === "account.info") {
    return {
      text: account && isPending(account)
        ? "Signed in as " + userText(account.user) + " at a light. Sign in once near a gateway to finish" +
          (pendingPassword.get(account.user.id) ? " (the app does it by itself while it stays open)." : ".")
        : account
        ? "Signed in as " + account.user.name + " · " + roleText(account.user.role)
        : "Not signed in. Sign in with your password near a gateway: your lights then show on every phone you sign in on.",
    };
  }
  if (op === "account.sign_in" && isPending(account)) {
    // a pending account: the pinned pk_um and the account's own key (the gateway checks the -75 dBm itself)
    const password = args && typeof args.password === "string" ? args.password : "";
    const user = account.user.id;
    const r = await withGateway(async (c, h) => {
      const next = await finishPending(c, await umOf(h), account, password);
      if (!(await updateAccount(user, withToken(next)))) throw signInAgain(); // switched or signed out meanwhile
      pendingPassword.clear();
      return { message: "Signed in as " + userText(account.user) + "." };
    });
    accountChanged();
    return r;
  }
  if (op === "account.sign_in") {
    const password = args && typeof args.password === "string" ? args.password : "";
    const r = await withGateway(async (c, h, gw, m) => {
      // the pin needs proof: the phone itself measured this gateway just now (lib/um.js pinCheck)
      const pin = pinCheck({ seen: m.seen, watching: watchingWorks(), rssi: m.seen === true ? rssiSince(m.device.id, m.since) : null });
      showFlagHelp(!pin.ok && pin.code === "cannot_measure");
      if (!pin.ok) {
        throw new UmError(pin.code, pin.code === "too_far"
          ? "Hold the phone close to " + gw.name + " for the sign-in."
          : pin.code === "no_signal"
            ? "The phone did not hear " + gw.name + " just now. Hold it close to the gateway and try again."
            : "This browser cannot measure the gateway's signal, which the sign-in needs. See below how to turn it on.");
      }
      const um = await checkGatewayUm(h, null); // a new sign-in pins pk_um of this gateway's hello
      const acc = await signIn(c, um, password, await accountKey());
      let devices = [];
      try {
        const list = await umCall(c, um, acc, "device.list");
        devices = devicesOf(list);
        if (devicesCut(list)) cutNote();
      } catch (e) {
        devices = []; // the home list asks again
      }
      await saveAccount({ ...acc, devices });
      return { message: "Signed in as " + account.user.name + " · " + roleText(account.user.role) + "." };
    }, { watch: true });
    accountChanged();
    return r;
  }
  if (!account) throw signInAgain();
  if (isPending(account) && (op === "account.password" || op === "account.users")) {
    throw new UmError("pending", "Sign in once near a gateway first.");
  }
  if (op === "account.password") {
    const password = args && typeof args.password === "string" ? args.password : "";
    return withGateway(async (c, h) => {
      const um = await umOf(h);
      await freshen(c, um);
      try {
        const user = account.user.id;
        const r = await umCall(c, um, account, "user.set_password", { id: user, password });
        await updateAccount(user, (cur) => accountAfter(cur, r));
      } catch (e) {
        if (await signedOut(e)) { accountChanged(); throw signInAgain(); }
        throw e;
      }
      return { message: "Password changed. This phone stays signed in; your other phones are signed out." };
    });
  }
  if (op === "account.users") {
    openUsers();
    return { message: "" };
  }
  if (op === "account.sign_out") {
    await signOutHere();
    accountChanged();
    return { message: "Signed out." };
  }
  throw new Error("Unknown op " + op);
}

// "Set up users" on the gateway card: um.setup makes this gateway the authority and this phone its first admin.
async function setUpUsersHere(c, gw, args) {
  const name = args && typeof args.name === "string" ? args.name : "";
  const password = args && typeof args.password === "string" ? args.password : "";
  let acc;
  try {
    const h = await c.gatewayHello(); // fresh: its idk, and still no user management
    if (h.um) throw new UmError("um_exists", "Users are already set up on this gateway. Sign in instead.");
    acc = await setupUsers(c, h, name, password, await accountKey());
  } catch (e) {
    const g = gatewayError(e);
    throw g ? new UmError(g.code, g.message) : e;
  }
  await saveAccount({ ...acc, devices: [] });
  setTimeout(async () => {
    if (client !== c) return;
    try {
      showGateway(c, gw, await c.gatewayHello()); // the card without Set up users
    } catch (e) {
      // the card stays; the connection's own drop goes home
    }
  }, 1500);
  return { message: "Users are set up. You are signed in as " + account.user.name + " · admin." };
}

/* The Users card (admins): one card per user (Rename, Set password, Make admin / Make user, Remove; demoting and
 * removing ask first) and Add a user. Runs on one gateway connection, which is the app's connection meanwhile. */
async function openUsers() {
  if (!isAdmin()) return;
  const flow = ++flowId;
  busy("Connecting to the gateway…");
  hangUp();
  try {
    const { c, h } = await gatewayConnection();
    if (flow !== flowId) {
      c.disconnect();
      return;
    }
    adopt(c); // the app's connection while the card shows: leaving it (or a drop) goes home and ends it
    const um = await umOf(h);
    await freshen(c, um);
    await showUsers(c, um, flow);
  } catch (e) {
    if (flow === flowId) goHome(umText(e), true);
  }
}

async function showUsers(c, um, flow) {
  const d = await umCall(c, um, account, "user.list");
  if (flow !== flowId || client !== c) return;
  const users = d && Array.isArray(d.users) ? d.users.filter((u) => u && typeof u.id === "string" && typeof u.name === "string") : [];
  if (usersUi) { usersUi.destroy(); usersUi = null; }
  const groups = usersSettings(users, account.user.id).groups;
  const again = () => setTimeout(() => { if (flow === flowId && client === c) showUsers(c, um, flow).catch((e) => toast(umText(e), true)); }, 0);
  const call = async (op, args) => {
    try {
      if (!account || isPending(account)) throw signInAgain();
      const user = account.user.id;
      const r = await umCall(c, um, account, op, args);
      await updateAccount(user, (cur) => accountAfter(cur, r));
      return r;
    } catch (e) {
      if (await signedOut(e)) { goHome("Please sign in again.", true); throw signInAgain(); }
      throw e;
    }
  };
  const request = async (op, args) => {
    const m = /^users\.(rename|password|role|remove)\.([0-9]+)$/.exec(op);
    if (op === "users.add") {
      const role = String((args && args.role) || "").trim().toLowerCase() || "user";
      if (role !== "user" && role !== "admin") throw new Error("Role: user or admin.");
      await call("user.add", { name: args.name, password: args.password, role });
      toast("Added " + args.name + ".");
      again();
      return { message: "" };
    }
    if (!m || !users[Number(m[2])]) throw new Error("Unknown op " + op);
    const u = users[Number(m[2])];
    const self = !!account && u.id === account.user.id;
    if (m[1] === "rename") {
      await call("user.rename", { id: u.id, name: args.name });
      toast("Renamed.");
    } else if (m[1] === "password") {
      await call("user.set_password", { id: u.id, password: args.password });
      toast(self ? "Password changed. This phone stays signed in." : "Password set. " + u.name + " signs in again with it.");
    } else if (m[1] === "role") {
      await call("user.set_role", { id: u.id, role: u.role === "admin" ? "user" : "admin" });
      if (self) await freshen(c, um, true); // the new role at once
      toast(u.name + " is " + (u.role === "admin" ? "a user" : "an admin") + " now.");
      if (self && !isAdmin()) { goHome("You are a user now."); return { message: "" }; }
    } else {
      await call("user.remove", { id: u.id });
      if (self) { await signOutHere(); goHome("You removed yourself and are signed out."); return { message: "" }; }
      toast("Removed " + u.name + ".");
    }
    again();
    return { message: "" };
  };
  $("users_sub").textContent = users.length + (users.length === 1 ? " user" : " users");
  showView("users");
  usersUi = OLUI.renderSettings($("users_box"), { settings: 1, groups }, { role: "admin", request, errText: umText });
}

/* Add a light through a gateway (a signed-in admin; the light in its pairing window and heard by a gateway): a relay
 * with auth (um.nonce, gateway.route {dev, via: "ble", auth}), pairing (compare the picture with the light's matrix),
 * then um.trust, device.add and um.join on the same gateway connection. */
async function addThroughGateway(dev, name) {
  if (!isAdmin()) return;
  const flow = ++flowId;
  busy("Connecting to the gateway…");
  hangUp();
  let gateways = [];
  try {
    gateways = await listGateways();
  } catch (e) {
    gateways = [];
  }
  let last = null; // the last gateway that could not be connected (no other error came)
  let r;
  try {
    // lib/um.js tryGateways: a gateway that does not hear the light (skipGateway) goes on to the next
    r = await tryGateways(orderGateways(gateways, rssiOf, router.memory.get(dev) || null), async (g) => {
      const f = await findLight(g.ble_id);
      if (flow !== flowId) return true;
      if (!f) return false;
      if (!f.cached) await waitForAdvertisement(f.device, GATEWAY_ADVERT_WAIT_MS);
      if (flow !== flowId) return true;
      let c;
      try {
        c = await connectTo(f.device, flow, { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS });
      } catch (e) {
        if (e.code === "cancelled") return true;
        last = e;
        return false;
      }
      try {
        await pairThrough(c, f.device, g, dev, name, flow);
      } catch (e) {
        hangUp(); // this gateway's connection: the next one starts afresh
        throw e;
      }
      return true;
    });
  } catch (e) {
    if (e && e.code === "cancelled") return;
    if (flow === flowId) goHome(relayText(e, true) || umText(e), true); // always over a relay here
    return;
  }
  if (r.done || flow !== flowId) return;
  const why = r.error || last;
  goHome(why ? umText(why) : "No gateway found nearby. Tap the gateway on the home screen once, then try again.", true);
}

// One gateway of addThroughGateway (c: its connection, device: its Bluetooth device): the relay with auth, the light's pairing picture, and on a
// match the session, um.trust, device.add and um.join (trustLight).
async function pairThrough(c, device, g, dev, name, flow) {
  busy("Asking " + g.name + " to reach " + name + " over its Bluetooth…");
  const { hello: gh } = await routeThrough(c, dev, () => flow === flowId, {
    via: "ble",
    auth: async (h) => {
      const um = await umOf(h);
      await freshen(c, um);
      return routeAuth(c, um, account, dev, "ble");
    },
  });
  let gw = g;
  try {
    gw = await keepGateway(device, gh, g.name);
  } catch (e) {
    gw = g;
  }
  if (flow !== flowId) return;
  router.remember(dev, gw.id);
  const hello = await c.hello();
  if (flow !== flowId) return;
  if (!hello.dev || hello.dev.id !== dev) throw new Error("The gateway reached a different light. Please try again.");
  if (!hasOp(hello, "um.trust")) throw new Error("The light's software is too old for this. Update it next to the light first.");
  if (!hello.pairing || !hello.pairing.open) throw Object.assign(new Error(MESSAGES.pairing_closed), { code: "pairing_closed" });
  busy("Preparing the picture…");
  pairRun = new PairingRun(c, dev);
  const sas = await pairRun.start();
  if (flow !== flowId) return;
  showPairing(hello, sas, "", c, async (light) => {
    await c.startSession(light.phone_id, light.key);
    await trustLight(c, light, gw, { relay: true, gatewayHello: gh }, "Added " + light.name + ". Set its Wi-Fi in Settings → Wi-Fi.");
  });
}

// "Trust this light" on the light screen: a light paired the old way, this phone its admin phone, a signed-in admin.
function showTrust(c, light, hello, via, sess) {
  if (!isAdmin() || sess.token || sess.login || light.um || light.role !== "admin" || !hasOp(hello, "um.trust")) return;
  if (hello.um && hello.um.seq > 0) return; // trusted (by ours, or another user management: reset its accounts first)
  const card = document.createElement("div");
  card.className = "card";
  card.dataset.trust = "";
  const h = document.createElement("h2");
  h.textContent = "Users";
  const text = document.createElement("div");
  text.className = "muted";
  text.textContent = "Trust this light: every signed-in user can then open it, admins as admin. " +
    "The light's own admin and user passwords are removed.";
  const b = document.createElement("button");
  b.type = "button";
  b.className = "btn";
  b.textContent = "Trust this light";
  b.onclick = () => trustLight(c, light, via, sess, "Trusted " + light.name + ".");
  card.append(h, text, b);
  const reset = $("settings_box").querySelector('[data-group="reset"]');
  $("settings_box").insertBefore(card, reset);
}

/* um.trust on the light (a sealed admin session), device.add at the authority (this connection's gateway, else the
 * nearest) and um.join on the light; then the light opens again with the token. */
async function trustLight(c, light, via, link, done) {
  const flow = flowId;
  busy("Setting up " + light.name + " for your users…");
  try {
    const addDevice = (pkD) => {
      const add = async (gc, h) => {
        const um = await umOf(h);
        await freshen(gc, um);
        return umCall(gc, um, account, "device.add", { dev: light.dev_id, name: light.name, pk_d: pkD });
      };
      if (link && link.gateway) return add(link.gateway.c, link.gateway.h); // the caller's gateway connection
      return via && link && link.gatewayHello ? add(c, link.gatewayHello) : withGateway(add);
    };
    // lib/um.js trustSteps: um.trust, device.add, um.join; its directory and the light's entry into the current row
    const user = account.user.id;
    const after = await trustSteps({ light, account, request: (op, args) => c.request(op, args), addDevice });
    const entry = (after.devices || []).find((x) => x.dev === light.dev_id);
    await updateAccount(user, (cur) => ({
      ...accountAfter(cur, { dir: after.dir }),
      devices: [...(cur.devices || []).filter((x) => x.dev !== light.dev_id), ...(entry ? [entry] : [])],
    }));
    if (link && link.gateway) link.gateway.c.disconnect(); // done with the caller's gateway before the light opens again
    // um.join emptied the light's phone table: the row keeps no paired key (Lights rows); admin comes from the token
    delete light.phone_id;
    delete light.key;
    light.role = "user";
    light.trusted = true;
    await putLight(light);
    if (flow !== flowId) return;
    hangUp();
    toast(done);
    openLight(light);
  } catch (e) {
    if (await signedOut(e)) { if (flow === flowId) goHome("Please sign in again.", true); return; }
    if (flow === flowId) goHome(umText(e), true);
  }
}

/* ---------------------------------------------------------------- gateways */

// Every gateway.hello goes through here: the gateway is kept once, by its id (old firmware without id: by its
// Bluetooth id), replacing an older row of the same gateway. Resolves with the stored row {id, ble_id, name}.
function keepGateway(device, hello, fallbackName) {
  const name = hello && typeof hello.name === "string" && hello.name ? hello.name : fallbackName || device.name || "Gateway";
  const id = hello && typeof hello.id === "string" && /^[0-9a-f]{12}$/.test(hello.id) ? hello.id : LEGACY + device.id;
  return adoptGateway({ id, ble_id: device.id, name });
}

// A gateway is a route, not a light: the app only keeps its id, Bluetooth id and name (from gateway.hello).
// choose: the chooser to use (a peer's Add offers only that gateway).
async function addGateway(choose = chooseGateway) {
  let device;
  try {
    device = await choose();
  } catch (e) {
    if (e.name !== "NotFoundError") toast(errText(e), true); // NotFoundError: chooser closed
    return;
  }
  const flow = ++flowId;
  busy("Connecting to the gateway…");
  let c = null;
  try {
    c = await connectTo(device, flow, { profile: "gateway" });
    const h = await c.gatewayHello();
    if (flow !== flowId) return;
    const gw = await keepGateway(device, h);
    if (flow !== flowId) return;
    if (h.wifi === "connected") {
      goHome("Added " + gw.name);
      return;
    }
    // no Wi-Fi yet: straight on to its card, on the same connection
    showGateway(c, gw, h);
    toast("Added " + gw.name + ". Now set its Wi-Fi.");
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// Tapping a gateway on the home screen: connect to it and show its card.
async function openGateway(gw) {
  const flow = ++flowId;
  busy("Connecting to " + gw.name + "…");
  hangUp();
  const found = await findLight(gw.ble_id);
  if (flow !== flowId) return;
  if (!found) {
    // the chooser needs a fresh tap
    busy("Could not find " + gw.name + " yet. Tap the button and pick it from the list.", () => chooseAndOpenGateway(gw), "Search for the gateway");
    return;
  }
  // Chrome connects more reliably to a remembered device after it has seen an advertisement
  if (!found.cached) await waitForAdvertisement(found.device, GATEWAY_ADVERT_WAIT_MS);
  if (flow !== flowId) return;
  await connectGateway(found.device, gw, flow);
}

async function chooseAndOpenGateway(gw) {
  let device;
  try {
    device = await chooseGateway();
  } catch (e) {
    if (e.name !== "NotFoundError") toast(errText(e), true);
    return;
  }
  const flow = ++flowId;
  busy("Connecting to " + gw.name + "…");
  await connectGateway(device, gw, flow);
}

async function connectGateway(device, gw, flow) {
  try {
    const c = await connectTo(device, flow, { profile: "gateway" });
    const h = await c.gatewayHello();
    if (flow !== flowId) return;
    let shown = gw;
    try {
      shown = await keepGateway(device, h, gw.name); // picked in the chooser, renamed, or a legacy row merged
    } catch (e) {
      toast("The gateway could not be saved on this phone: " + errText(e), true);
    }
    if (flow !== flowId) return;
    showGateway(c, shown, h);
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// The gateway card (lib/gateway.js) on the connected client c; hello: its first gateway.hello.
function showGateway(c, gw, hello) {
  if (gatewayUi) { gatewayUi.destroy(); gatewayUi = null; }
  $("gateway_title").textContent = gw.name;
  $("gateway_sub").textContent = "Gateway · Bluetooth";
  $("gateway_peers").replaceChildren();
  $("gateway_peers").hidden = true;
  showView("gateway");
  let card = null;
  const base = gatewayRequester(c, { hello, onStatus: () => { if (card) card.refresh(["gw_status"]); } });
  // "Set up users": only while the gateway has no user management (and can take one) and this phone no account
  const withSetup = !!hello && typeof hello.idk === "string" && !hello.um && !account;
  const request = async (op, args) => {
    if (op === "gateway.um.info") return { text: UM_SETUP_TEXT };
    if (op === "gateway.um.setup") return setUpUsersHere(c, gw, args);
    return base(op, args);
  };
  try {
    card = gatewayUi = OLUI.renderSettings($("gateway_box"), gatewaySettings(withSetup), {
      role: "admin",
      request,
      // "busy" and "bad_request" carry the gateway's own reason (scan not possible, password rules); the user
      // management words its own errors
      errText: (e) =>
        e instanceof UmError ? umText(e) : e && (e.code === "busy" || e.code === "bad_request") && e.message && e.message !== e.code ? e.message : errText(e),
      onForget: () => forgetGatewayHere(gw),
    });
  } catch (e) {
    goHome("The gateway card could not be shown. The app may need an update.", true);
    return;
  }
  if (hello && hello.wifi === "connected") showPeers(c, gw, flowId);
}

// "On your Wi-Fi: <name> [Add]" for the other gateways this gateway sees that this phone does not keep.
async function showPeers(c, gw, flow) {
  let d;
  try {
    d = await c.gatewayRequest("gateway.lan", {});
  } catch (e) {
    return; // the card works without it
  }
  if (flow !== flowId || client !== c) return;
  keepLan(d);
  let stored = [];
  try {
    stored = await listGateways();
  } catch (e) {
    return;
  }
  if (flow !== flowId || client !== c) return;
  const known = new Set(stored.map((g) => g.id));
  const box = $("gateway_peers");
  box.replaceChildren();
  for (const p of lanFresh(lan).gateways) {
    if (!p || typeof p.id !== "string" || typeof p.name !== "string" || !p.name || known.has(p.id) || p.id === gw.id) continue;
    const row = document.createElement("div");
    row.className = "gateway-row";
    const n = document.createElement("span");
    n.textContent = "On your Wi-Fi: " + p.name; // from mDNS: never innerHTML
    const add = document.createElement("button");
    add.type = "button";
    add.className = "chip";
    add.textContent = "Add";
    add.onclick = () => addGateway(() => chooseGatewayNamed(p.name));
    row.append(n, add);
    box.append(row);
  }
  box.hidden = box.children.length === 0;
}

// "Forget gateway" on its card (asked there already).
async function forgetGatewayHere(gw) {
  flowId++;
  hangUp();
  try {
    await deleteGateway(gw.id);
    forgetLight(gw.ble_id);
    router.forgetGateway(gw.id);
  } catch (e) {
    goHome(errText(e), true);
    return;
  }
  goHome("Forgot " + gw.name);
}

async function forgetGateway(g) {
  if (!confirm("Forget " + g.name + " on this phone?")) return;
  try {
    await deleteGateway(g.id);
    forgetLight(g.ble_id);
    router.forgetGateway(g.id);
    goHome("Forgot " + g.name);
  } catch (e) {
    toast(errText(e), true);
  }
}

// Makes c the connected client: losing it goes home.
function adopt(c) {
  client = c;
  c.onClose = (reason) => {
    if (client !== c) return;
    client = null;
    if (pairRun) pairRun.abort("disconnected");
    // over Bluetooth the update connects again by itself; a download ends with the light's restart
    if (fwRun && fwRun.kind === "bluetooth") return;
    if (fwRun && fwRun.kind === "wifi" && fwUi && fwUi.updater.downloading()) {
      fwUi.updater.lost({ code: "disconnected" });
      return;
    }
    goHome(reason, true);
  };
}

// Connects for the flow that is running; if the user left meanwhile, hangs up again.
async function connectTo(device, flow, opts) {
  hangUp();
  const c = await connect(device, opts);
  if (flow !== flowId) {
    c.disconnect();
    throw Object.assign(new Error("cancelled"), { code: "cancelled" });
  }
  adopt(c);
  return c;
}

/* ---------------------------------------------------------------- add and pair */

// Direct pairing next to the light: signed-in admins only (app README "Use"). After the pairing the app trusts it at
// once through a stored gateway in reach (trustAfterPairing); with none it stays paired and untrusted.
async function addLight() {
  if (!isAdmin()) {
    toast("Only an admin can add a light.", true);
    return;
  }
  let device;
  try {
    device = await chooseLight();
  } catch (e) {
    if (e.name !== "NotFoundError") $("home_msg").textContent = errText(e); // NotFoundError: chooser closed
    return;
  }
  const flow = ++flowId;
  busy("Connecting…");
  try {
    const c = await connectTo(device, flow);
    const hello = await c.hello();
    if (flow !== flowId) return;
    if (!hello.pairing || !hello.pairing.open) throw Object.assign(new Error(MESSAGES.pairing_closed), { code: "pairing_closed" });
    busy("Preparing the picture…");
    pairRun = new PairingRun(c, hello.dev.id);
    const sas = await pairRun.start();
    if (flow !== flowId) return;
    showPairing(hello, sas, device.id, c, (light) => trustAfterPairing(c, light, hello));
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// After a direct pairing (c: the light's connection): um.trust, device.add and um.join through a stored gateway in
// reach (no chooser), then the light opens with the token. No gateway (or a light that cannot be trusted): it opens
// with the paired key, untrusted; Trust this light finishes it later.
async function trustAfterPairing(c, light, hello) {
  const flow = flowId;
  const canTrust = isAdmin() && hasOp(hello, "um.trust") && !(hello.um && hello.um.seq > 0);
  let g = null;
  if (canTrust) {
    busy("Looking for a gateway to set up " + light.name + " for your users…");
    try {
      g = await gatewayConnection({ chooser: false });
    } catch (e) {
      g = null;
    }
  }
  if (flow !== flowId) {
    if (g) g.c.disconnect();
    return;
  }
  if (!g) {
    if (canTrust) toast("No gateway in reach: " + light.name + " stays paired with this phone. Tap \"Trust this light\" near a gateway later.", true);
    await openSession(c, light);
    return;
  }
  try {
    await c.startSession(light.phone_id, light.key);
    await trustLight(c, light, null, { gateway: g }, "Added " + light.name + ".");
  } finally {
    g.c.disconnect();
  }
}

function drawPicture(a, b) {
  const pic = $("pair_pic");
  pic.replaceChildren();
  for (const row of layout(32, 8, a, b)) {
    for (const ch of row) {
      const i = document.createElement("i");
      i.className = ch;
      pic.append(i);
    }
  }
}

// bleId: the light's Bluetooth id ("" through a gateway's relay); after(light): what follows the stored pairing
// (default: the light screen on the same connection).
function showPairing(hello, sas, bleId, c, after) {
  const flow = flowId;
  const run = pairRun;
  $("pair_name").textContent = hello.dev.name || "light";
  const left = hello.pairing && Number.isInteger(hello.pairing.runs_left) ? hello.pairing.runs_left : null;
  $("pair_sub").textContent = left === null ? "" : left + (left === 1 ? " attempt left" : " attempts left");
  drawPicture(sas.a, sas.b);
  const end = Date.now() + PAIR_TIMEOUT_MS;
  const tick = () => {
    const s = Math.max(0, Math.round((end - Date.now()) / 1000));
    $("pair_timer").textContent = "Time left: " + s + " s";
    if (s === 0 || run.state === "aborted") {
      goHome(run.reason === "timeout" || s === 0 ? "Time is up. Pairing cancelled. Please try again." : relayText({ code: run.reason }, c.overGateway) || errText({ code: run.reason }), true);
    }
  };
  clearInterval(pairTick);
  pairTick = setInterval(tick, 1000);
  tick();
  $("pair_yes").disabled = false;
  $("pair_no").disabled = false;
  $("pair_no").onclick = async () => {
    await run.cancel();
    goHome("Pairing cancelled. Nothing was stored.");
  };
  $("pair_yes").onclick = async () => {
    $("pair_yes").disabled = true;
    $("pair_no").disabled = true;
    clearInterval(pairTick);
    try {
      const r = await run.confirm();
      if (flow !== flowId) return;
      pairRun = null;
      const light = { dev_id: hello.dev.id, name: hello.dev.name || hello.dev.id, ble_id: bleId || "", phone_id: r.phoneId, key: r.key, role: r.role };
      await putLight(light);
      toast("Paired with " + light.name);
      if (after) await after(light);
      else await openSession(c, light);
    } catch (e) {
      // through a gateway its own words (too_far: the gateway is too far from the light, not the phone)
      if (flow === flowId) goHome(c.overGateway ? relayText(e, true) || umText(e) : errText(e), true);
    }
  };
  showView("pair");
}

function stopPairing() {
  clearInterval(pairTick);
  pairTick = null;
  if (pairRun) {
    const r = pairRun;
    pairRun = null;
    if (r.state !== "done" && r.state !== "aborted") r.cancel();
  }
}

/* ---------------------------------------------------------------- one light */

// opts.renewed: the sign-in was just renewed for this light (a second refusal then says "sign in again").
async function openLight(light, opts = {}) {
  const flow = ++flowId;
  busy("Connecting to " + light.name + "…");
  hangUp();
  let gateways = [];
  try {
    gateways = await listGateways();
  } catch (e) {
    gateways = []; // then only directly, as without gateways
  }
  if (flow !== flowId) return;
  // chooser and getDevices() results are kept for the page session, so going back to the list and tapping the
  // light again reconnects without the chooser (lib/route.js: direct, else via each gateway)
  const r = await router.open(light, gateways, () => flow === flowId);
  if (flow !== flowId) {
    if (r.client) r.client.disconnect();
    return;
  }
  if (!r.client) {
    // the chooser needs a fresh tap; with gateways it offers lights and gateways
    const why = r.error ? " " + (bleReason(r.error) || errText(r.error)) : "";
    const pick = gateways.length ? "pick it or a gateway from the list." : "pick it from the list.";
    busy("Could not find " + light.name + " yet." + why + " Tap the button and " + pick, () => chooseAndOpen(light, gateways.length > 0));
    return;
  }
  adopt(r.client);
  await openSession(r.client, light, undefined, r.via, { relay: !!r.relay, gatewayHello: r.gatewayHello || null, renewed: !!opts.renewed });
}

async function chooseAndOpen(light, withGateways) {
  let device;
  try {
    device = withGateways ? await chooseLightOrGateway() : await chooseLight();
  } catch (e) {
    if (e.name !== "NotFoundError") toast(errText(e), true);
    return;
  }
  const flow = ++flowId;
  busy("Connecting to " + light.name + "…");
  try {
    if (!withGateways) {
      const c = await connectTo(device, flow);
      await openSession(c, light, device.id);
      return;
    }
    hangUp();
    const c = await connect(device, { profile: "auto" });
    if (flow !== flowId) {
      c.disconnect();
      return;
    }
    if (c.profile === "light") {
      adopt(c);
      await openSession(c, light, device.id);
      return;
    }
    let hello;
    let route;
    try {
      ({ hello, route } = await routeThrough(c, light.dev_id, () => flow === flowId));
    } catch (e) {
      c.disconnect();
      throw e;
    }
    if (flow !== flowId) {
      c.disconnect();
      return;
    }
    // a gateway picked here is kept like one added with "Add a gateway"
    let gateway = { id: LEGACY + device.id, ble_id: device.id, name: typeof hello.name === "string" && hello.name ? hello.name : device.name || "Gateway" };
    try {
      gateway = await keepGateway(device, hello);
    } catch (e) {
      toast("The gateway could not be saved on this phone: " + errText(e), true);
    }
    router.remember(light.dev_id, gateway.id);
    adopt(c);
    await openSession(c, light, undefined, gateway, { relay: routeVia(route) === "ble", gatewayHello: hello });
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// bleId: the device id picked in the chooser; stored for the light only once hello shows it is this light.
// via: the gateway the client runs through, or undefined/null for a direct connection; link: {relay (through the
// gateway's Bluetooth relay), gatewayHello (its gateway.hello on this connection), renewed (see openLight)}.
// A trusted light of this phone's user management (hello.um.kid, in the device list) is opened with the account's
// token (session.token), after handing it a newer directory (um.directory); else a paired phone uses session.start.
async function openSession(c, light, bleId, via, link = {}) {
  const flow = flowId;
  try {
    busy("Connecting to " + light.name + "…");
    const hello = await c.hello();
    if (hello.dev.id !== light.dev_id) throw new Error("This is a different light (" + (hello.dev.name || hello.dev.id) + "). Pick the right one from the list.");
    let changed = false;
    if (bleId && bleId !== light.ble_id) {
      if (light.ble_id) forgetLight(light.ble_id);
      light.ble_id = bleId;
      changed = true;
    }
    let renamed = false;
    if (hello.dev.name && hello.dev.name !== light.name) {
      light.name = hello.dev.name; // a rename shows here, after the light's restart
      changed = renamed = true;
    }
    // for the home tile hint: the version and whether it can be updated from the app
    const fw = typeof hello.dev.fw === "string" ? hello.dev.fw : undefined;
    const fwApp = hasOp(hello, "fw.status");
    if (light.fw !== fw || light.fw_app !== fwApp) {
      light.fw = fw;
      light.fw_app = fwApp;
      changed = true;
    }
    const trusted = !!(hello.um && Number.isInteger(hello.um.seq) && hello.um.seq > 0);
    if (!light.um && !!light.trusted !== trusted) {
      light.trusted = trusted; // sign-out drops the admin role only of lights that are not trusted
      changed = true;
    }
    const ours = !!account && !!hello.um && hello.um.kid === account.kid;
    // a trusted light of this kid has no paired phones: its row loses phone_id and key (lib/um.js trustedRowsToClean)
    if (ours && trusted && !light.um && trustedRowsToClean([light], account).length) {
      delete light.phone_id;
      delete light.key;
      light.role = "user";
      changed = true;
    }
    if (changed) await saveLight(light);
    let updated = "";
    if (fwPending && fwPending.dev_id === light.dev_id) {
      updated = fw === fwPending.version ? "Updated to " + fw + "." : "The update was not installed. The light runs " + (fw || "its old version") + ". Please try again.";
      fwPending = null;
    }
    const sess = { role: null, token: false, login: false, relay: !!link.relay, gatewayHello: link.gatewayHello || null, renewed: !!link.renewed };
    const dev = account ? account.devices.find((d) => d.dev === light.dev_id) : null;
    if (ours && trusted && account.dir && hello.um.seq < account.seq && hasOp(hello, "um.directory")) {
      try {
        await c.request("um.directory", { dir: account.dir }); // the newer directory first: the light checks against it
      } catch (e) {
        // the light keeps its own directory; the token check decides
      }
    }
    if (ours && trusted && dev && hasOp(hello, "session.token")) {
      await tokenSession(c, light, dev, via, sess, hasOp(hello, "session.login"));
      // a login session too: the light now has a grant for this phone, so the token opens it again; a pending account
      // has no token: its session is a login session only
      sess.token = !isPending(account);
      sess.role = tokenRole(account);
    } else if (light.um || !light.key) {
      throw new Error(light.name + " no longer knows your users (it may have been reset). Add it again through a gateway.");
    } else {
      await c.startSession(light.phone_id, light.key);
      await dropIfPending(c, light);
    }
    const request = guarded(c, light, via, sess);
    const sd = await request("schema.get");
    const schema = sd && sd.controls ? sd : sd && sd.schema;
    const st = await request("state.get");
    let settings = null;
    if (hasOp(hello, "settings.schema")) {
      try {
        settings = withoutElevate(await request("settings.schema")); // the role comes from the sign-in only
      } catch (e) {
        if (e && e.recovering) throw e;
        if (flow === flowId && client === c) toast("Settings could not be loaded: " + errText(e), true);
      }
    }
    if (flow !== flowId || client !== c) return;
    showLight(c, light, hello, schema, valuesOf(st), settings, via, sess);
    if (renamed) toast("The light is now called " + light.name);
    if (updated) toast(updated, updated.startsWith("The update was not"));
  } catch (e) {
    if (e && e.recovering) return; // recoverToken renews and opens the light again, or goes home
    if (flow === flowId) goHome(umText(e), true);
  }
}

// A light row back to where it is kept: a paired light in the lights store, a light of the device list in the
// account row (its Bluetooth id, version and name as learnt).
async function saveLight(light) {
  if (!light.um) {
    await putLight(light);
    return;
  }
  if (!account) return;
  const devices = account.devices.map((d) =>
    d.dev === light.dev_id ? { ...d, name: light.name, ble_id: light.ble_id || undefined, fw: light.fw, fw_app: light.fw_app } : d);
  await saveAccount({ ...account, devices });
}

// session.token with the account's token (lib/um.js openTrusted): a refusal (password changed elsewhere, role
// changed, token expired and no grant) renews once, quietly, through a gateway (this connection's, else a stored one
// in reach) and tries again; a refused renewal signs out. No gateway in reach: the app asks once for the password
// and signs in at the light (session.login, if the light has it). sess.renewed: renewed for this light already (then
// the refusal stands).
async function tokenSession(c, light, dev, via, sess, canLogin) {
  const pkD = fromB64url(dev.pk_d);
  const on = via && sess.gatewayHello ? { c, hello: sess.gatewayHello } : null;
  const pending = isPending(account);
  let renewedNow = false;
  const r = await openTrusted({
    startToken: () => c.startTokenSession(account.token, account.key, pkD),
    renew: async () => {
      await renewNow(on);
      renewedNow = true;
    },
    // a pending account asks on any route (it has no token to renew); else only without a gateway
    askPassword: () => (canLogin && (pending || !on)
      ? askLightPassword(light)
      : Promise.reject(pending
        ? new UmError("pending", "This light's software cannot check your password. Sign in once near a gateway first.")
        : new UmError("no_gateway", "No gateway in reach to renew your sign-in. Please try again near a gateway."))),
    startLogin: (password) => c.startLoginSession(password, account.key, fromB64url(account.pk_phone), pkD),
    renewed: !!sess.renewed,
    pending,
    password: pending ? pendingPassword.get(account.user.id) : null,
  }).catch((e) => {
    // a token refusal is never "pair again": the account signs in again
    throw e && SIGNED_OUT_CODES.has(e.code) && !(e instanceof UmError) ? new UmError(e.code, "Please sign in again.") : e;
  });
  sess.renewed = renewedNow;
  sess.login = r.how === "login";
  if (r.how === "login") await afterLogin(r.login, r.password);
  if (on && isPending(account)) await finishPendingOn(on.c, on.hello); // a gateway is right here: get the token
}

// A login session proved itself (login: the light's sealed session.who, lib/client.js startLoginSession; lib/um.js
// accountSwitch): another user's password switches this phone to that user (the old token dropped, pending_drop for
// the old user's paired admin lights as at sign-out; no token for the new one yet: pending) and keeps the password in
// memory for the next lights and the silent gateway sign-in; a pending account keeps the password it was asked for
// again. The account's own user with a token: nothing changes, nothing is kept.
async function afterLogin(login, password) {
  if (accountSwitch(account, login)) await dropPairedAdmin(); // before the row changes
  const next = accountSwitch(await loadAccount(), login);
  if (next) {
    pendingPassword.clear();
    await saveAccount(next);
    pendingPassword.set(account.user.id, password);
    toast("Signed in as " + account.user.name + ".");
    accountChanged();
  } else if (isPending(account)) {
    pendingPassword.set(account.user.id, password);
  }
}

// "Sign in at the light" (lib/um.js passwordPrompt: a refused token, no gateway in reach, no grant): asked once.
// Resolves with the password, or null (Cancel, or the user left). The field is emptied at once; nothing is kept.
function askLightPassword(light) {
  return new Promise((resolve) => {
    const flow = flowId;
    const form = $("login_form");
    const pw = $("login_pw");
    let watch = 0;
    const done = (v) => {
      clearInterval(watch);
      form.onsubmit = null;
      $("login_cancel").onclick = null;
      pw.value = "";
      resolve(v);
    };
    watch = setInterval(() => { if (flow !== flowId) done(null); }, 500);
    $("login_name").textContent = light.name;
    $("login_msg").textContent = "";
    pw.value = "";
    form.onsubmit = (ev) => {
      ev.preventDefault();
      const v = pw.value;
      if (!v) {
        $("login_msg").textContent = "Enter your password.";
        return;
      }
      busy("Signing in at " + light.name + "…");
      done(v);
    };
    $("login_cancel").onclick = () => done(null);
    showView("login");
    pw.focus();
  });
}

// After a sign-out: auth.drop on a light where this phone was a paired admin phone (pending_drop; lib/um.js
// dropPending): last_admin is reported once and not tried again.
async function dropIfPending(c, light) {
  let pending = [];
  try {
    pending = (await listPendingDrops()).map((p) => p.dev_id);
  } catch (e) {
    return;
  }
  const r = await dropPending({ light, pending, request: (op, args) => c.request(op, args) });
  if (r.role) {
    light.role = r.role;
    await putLight(light).catch(() => {});
  }
  if (r.clear) await deletePendingDrop(light.dev_id).catch(() => {});
  if (r.message) toast(r.message, true);
}

// A token session's requests: a refusal of the sign-in renews once and opens the light again; a second refusal (or
// a refused renewal) says "Please sign in again" (lib/um.js tokenRefusal), never "pair again".
function guarded(c, light, via, sess) {
  return async (op, args) => {
    try {
      const r = await c.request(op, args);
      tokenPassed(sess); // the light took the (renewed) token: a later refusal renews again
      return r;
    } catch (e) {
      const act = tokenRefusal(sess, e);
      if (!act) throw e;
      recoverToken(light, via, sess, act);
      throw Object.assign(new UmError(e.code, act === "renew" ? "Renewing your sign-in…" : "Please sign in again."), { recovering: true });
    }
  };
}

// The light screen after a token refusal (act of tokenRefusal): renew (on this gateway connection, else a stored
// gateway in reach, no chooser) and open the light again, once; no gateway in reach opens it again without a renewal
// (the light may ask for the password there, tokenSession); a refused renewal, or a second refusal, goes home with
// "Please sign in again."
async function recoverToken(light, via, sess, act) {
  if (sess.recovering) return;
  sess.recovering = true;
  if (act === "sign_in") {
    // refused again right after a renewal: the account stays (other lights take it), this light wants a new sign-in
    goHome("The light still refuses your sign-in. Please sign in again.", true);
    return;
  }
  const flow = ++flowId; // the light screen's steps stop here
  if (settingsUi) { settingsUi.destroy(); settingsUi = null; }
  destroyFirmware();
  busy("Renewing your sign-in…");
  const on = via && sess.gatewayHello && client ? { c: client, hello: sess.gatewayHello } : null;
  let renewed = true;
  try {
    await renewNow(on);
  } catch (e) {
    if (!(e && e.code === "no_gateway" && account)) {
      if (flow === flowId) goHome(account ? umText(e) : "Please sign in again.", true);
      return;
    }
    renewed = false;
  }
  if (flow !== flowId) return;
  hangUp();
  openLight(light, { renewed });
}

// state.get / state.set answer with the values, or with {values}.
const valuesOf = (d) => (d && d.values && typeof d.values === "object" ? d.values : d);

function showLight(c, light, hello, schema, values, settings, via, sess = {}) {
  current = light;
  $("light_title").textContent = light.name;
  $("light_sub").textContent = subText(light, via, sess);
  $("light_forget").hidden = !!light.um; // a light of the device list is not this phone's to forget
  showView("light");
  const request = guarded(c, light, via, sess);
  sender = OLUI.sender(async (part) => {
    try {
      const d = await request("state.set", { values: part });
      if (ui) ui.update(valuesOf(d), { response: true });
    } catch (e) {
      if (!e.recovering) toast(errText(e), true);
    }
  }, 150);
  ui = OLUI.render($("light_card"), schema, { onChange: sender.change, busy: sender.busy, switchHost: $("light_header") });
  ui.update(values);
  ui.redraw();
  showSettings(c, light, settings, via, hello, sess);
  c.onEvent = (ev) => {
    if (ev.ev === "state" && ev.values && ui) ui.update(ev.values);
    if (ev.ev === "settings" && Array.isArray(ev.ids) && settingsUi) settingsUi.refresh(ev.ids);
    if (ev.ev === "settings" && fwUi) fwUi.updater.event(ev);
  };
}

// Settings from the light (settings_schema.json, without auth.elevate items); only the groups of this phone's role (a
// token or login session: the account's). Over a gateway wifi.set and wifi.forget work as well: the
// reply comes first, then the light leaves the Wi-Fi and the link drops. Admin phones also get the app's own
// Firmware card (between Diagnostics and Reset) and, on a light not trusted yet, Trust this light.
function showSettings(c, light, settings, via, hello, sess = {}) {
  if (settingsUi) { settingsUi.destroy(); settingsUi = null; }
  destroyFirmware();
  $("settings_box").hidden = !settings;
  if (!settings) return;
  try {
    settingsUi = OLUI.renderSettings($("settings_box"), settings, {
      role: roleOf(light, sess) === "admin" ? "admin" : "user",
      request: guarded(c, light, via, sess),
      // "busy" and "bad_request" of a setting carry the light's own reason (update not confirmed yet, name or
      // password rules)
      // a token refusal under recovery says nothing here: recoverToken shows its own screen
      errText: (e) => (e && e.recovering ? "" : e && (e.code === "busy" || e.code === "bad_request") && e.message && e.message !== e.code ? e.message : errText(e)),
      onRole: (role) => {
        if (role === roleOf(light, sess) || current !== light) return;
        if (sess.token) {
          sess.role = role; // a token session's admin by password lasts for this session only
        } else {
          light.role = role;
          putLight(light).catch((e) => toast("The new role could not be saved on this phone: " + errText(e), true));
        }
        $("light_sub").textContent = subText(light, via, sess);
        toast(role === "admin" ? (sess.token ? "Admin for this connection." : "This phone is an admin phone now.") : sess.token ? "No longer admin on this connection." : "This phone is a user phone now.");
        showSettings(c, light, settings, via, hello, sess);
      },
      onRestart: (data) => waitForRestart(light, data),
      onForget: (data) => forgetHere(light, data && typeof data.message === "string" ? data.message : "This light forgot this phone."),
    });
  } catch (e) {
    $("settings_box").hidden = true;
    toast("Settings could not be shown. The app may need an update.", true);
    return;
  }
  showFirmware(c, light, hello, via, sess);
  showTrust(c, light, hello, via, sess);
}

/* ---------------------------------------------------------------- firmware (lib/update.js) */

function destroyFirmware() {
  if (fwUi) { fwUi.destroy(); fwUi = null; }
}

// The Firmware card: admin phones, lights that list fw.status. Drawn from the Updater's view; all texts as text.
function showFirmware(c, light, hello, via, sess = {}) {
  destroyFirmware();
  if (roleOf(light, sess) !== "admin" || !hasOp(hello, "fw.status")) return;
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text) e.textContent = text;
    return e;
  };
  const button = (cls, text) => Object.assign(el("button", cls, text), { type: "button" });
  const card = el("div", "card");
  card.dataset.fw = "";
  const version = el("div", "stat");
  const check = el("div", "stat");
  const install = button("btn", "Install");
  const ask = el("div", "fw-ask");
  const askText = el("div", "muted");
  const askRow = el("div", "row");
  const askGo = button("btn", "Update over Bluetooth");
  const askNo = button("btn sec", "Cancel");
  askRow.append(askNo, askGo);
  ask.append(askText, askRow);
  const stop = button("btn sec", "Cancel update");
  const msg = el("div", "msg");
  card.append(el("h2", "", "Firmware"), version, check, install, ask, stop, msg);
  const reset = $("settings_box").querySelector('[data-group="reset"]');
  $("settings_box").insertBefore(card, reset);

  const draw = (v) => {
    // a failed or cancelled download no longer holds the connection: a drop goes home again
    if (fwRun && fwRun.kind === "wifi" && v.phase !== "fetching") fwRun = null;
    version.textContent = versionText(v.version, v.unconfirmed);
    check.textContent = v.check === "checking" ? "Checking for updates…" : checkText(v.manifest, v.version, v.check === "failed");
    install.hidden = !(v.check === "newer" && (v.phase === "idle" || v.phase === "failed"));
    if (v.manifest) install.textContent = "Install " + v.manifest.version.split("-")[0];
    ask.hidden = v.phase !== "ask";
    askText.textContent = v.ask;
    stop.hidden = v.phase !== "fetching";
    const p = v.phase === "fetching" ? "The light downloads the update: " + v.progress + " %" : v.phase === "running" ? "An update is running on the light: " + v.progress + " %" : "";
    msg.textContent = [p, v.message].filter(Boolean).join(" · ");
    msg.className = "msg" + (v.phase === "failed" ? " err" : "");
  };
  // the Updater only sends requests: a token refusal of fw.status, fw.fetch or the Bluetooth update recovers
  // (guarded), also on the client of a reconnect
  const guard = (cc) => ({ request: guarded(cc, light, via, sess), raw: cc });
  const updater = new Updater({
    client: guard(c),
    via: via || null,
    relay: !!sess.relay,
    reconnect: async () => guard(await (via && sess.relay ? reconnectRelay(light, via, sess) : reconnectDirect(light, sess))),
    onChange: draw,
    onRestart: (data) => {
      if (updater.view.manifest) fwPending = { dev_id: light.dev_id, version: updater.view.manifest.version };
      fwRun = null;
      waitForRestart(light, data);
    },
  });
  install.onclick = async () => {
    await updater.install();
    if (updater.view.phase === "fetching") fwRun = { kind: "wifi" };
  };
  askNo.onclick = () => updater.dismiss();
  askGo.onclick = () => updateOverBluetooth(light, updater, via, sess);
  stop.onclick = () => updater.cancel();
  fwUi = { updater, destroy: () => card.remove() };
  draw(updater.view);
  updater.load().then((v) => { if (v.manifest) manifests.set(v.manifest); });
}

// Over Bluetooth (directly or through a gateway's relay): a progress screen with Cancel instead of the light screen;
// a drop connects again once (through the relay: one new route).
async function updateOverBluetooth(light, updater, via, sess = {}) {
  const flow = ++flowId;
  fwRun = { kind: "bluetooth" };
  if (ui) { ui.destroy(); ui = null; }
  if (sender) { sender.cancel(); sender = null; }
  if (settingsUi) { settingsUi.destroy(); settingsUi = null; }
  const keep = fwUi;
  fwUi = null; // the card stays out of the light screen's teardown until this ends
  busy("Downloading the update…");
  $("busy_cancel").onclick = () => { $("busy_text").textContent = "Cancelling…"; updater.cancel(); };
  const restoreCancel = () => { $("busy_cancel").onclick = () => goHome(); };
  try {
    await updater.sendBluetooth({
      onProgress: (p) => {
        if (flow === flowId) {
          $("busy_text").textContent = "Updating over Bluetooth: " + p + " %. " +
            (sess.relay ? "Keep the phone near the gateway and the light plugged in." : "Keep the phone next to the light and the light plugged in.");
        }
      },
    });
    restoreCancel(); // onRestart has taken over (waitForRestart)
    if (keep) keep.destroy(); // the light screen after the restart draws a new card
  } catch (e) {
    restoreCancel();
    if (keep) keep.destroy();
    fwRun = null;
    if (flow !== flowId) return;
    const c = updater.client && updater.client.raw;
    // an update error carries the light's or the updater's own reason (still checking, wrong device, out of reach);
    // the client's own transport errors keep the wording of MESSAGES (no raw Web Bluetooth text)
    const text =
      e && e.code === "cancelled"
        ? "Update cancelled. Nothing was changed."
        : e && e.message && e.message !== e.code && !TRANSPORT_CODES.has(e.code)
          ? e.message
          : errText(e);
    if (c && !c.closed && client === c) {
      await openSession(c, light, undefined, via || null, sess); // back to the light screen on the same connection
      toast(text, e && e.code !== "cancelled");
    } else {
      goHome(text, e && e.code !== "cancelled");
    }
  }
}

// A new direct connection with a session (the Bluetooth update's one resume after a drop).
async function reconnectDirect(light, sess = {}) {
  const found = light.ble_id ? await findLight(light.ble_id) : null;
  if (!found) throw Object.assign(new Error("The light is out of reach. Bring the phone next to it and try again."), { code: "disconnected" });
  const c = await connect(found.device);
  adopt(c);
  const hello = await c.hello();
  if (!hello.dev || hello.dev.id !== light.dev_id) throw new Error("This is a different light.");
  await resumeSession(c, light, sess);
  return c;
}

// The same through the gateway's relay: one new route with via "ble".
async function reconnectRelay(light, gw, sess) {
  const found = await findLight(gw.ble_id);
  if (!found) throw Object.assign(new Error("The gateway is out of reach. Please try again near it."), { code: "disconnected" });
  const c = await connect(found.device, { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS });
  adopt(c);
  const { hello: gh } = await routeThrough(c, light.dev_id, () => true, { via: "ble" });
  sess.gatewayHello = gh;
  const hello = await c.hello();
  if (!hello.dev || hello.dev.id !== light.dev_id) throw new Error("This is a different light.");
  await resumeSession(c, light, sess);
  return c;
}

// The session of the light screen again: the token, or the paired key.
async function resumeSession(c, light, sess) {
  if (sess.login && isPending(account)) {
    // a pending account's login session: again with the kept password (never asked here)
    const d = account.devices.find((x) => x.dev === light.dev_id);
    const pw = pendingPassword.get(account.user.id);
    if (!d || !pw) throw new UmError("pending", "Open the light again to sign in.");
    await afterLogin(await c.startLoginSession(pw, account.key, fromB64url(account.pk_phone), fromB64url(d.pk_d)), pw);
    return;
  }
  const dev = sess.token && account ? account.devices.find((d) => d.dev === light.dev_id) : null;
  if (!dev) {
    await c.startSession(light.phone_id, light.key);
    return;
  }
  try {
    await c.startTokenSession(account.token, account.key, fromB64url(dev.pk_d));
  } catch (e) {
    throw e && SIGNED_OUT_CODES.has(e.code) ? new UmError(e.code, "Please sign in again.") : e;
  }
}

// The light restarts: hang up, wait, then connect again (openSession takes the name from hello).
function waitForRestart(light, data) {
  const flow = ++flowId;
  stopPairing();
  hangUp();
  const said = data && typeof data.message === "string" ? data.message + " " : "";
  busy(said + "Connecting again in a moment…");
  setTimeout(() => { if (flow === flowId) openLight(light); }, RESTART_WAIT_MS);
}

// The light no longer knows this phone (all phones forgotten, accounts reset): remove it here as well.
async function forgetHere(light, message) {
  flowId++;
  hangUp();
  try {
    await deleteLight(light.dev_id);
    forgetLight(light.ble_id);
  } catch (e) {
    goHome(message + " Removing it from this phone failed: " + errText(e), true);
    return;
  }
  goHome(message);
}

$("light_back").onclick = () => goHome();
$("gateway_back").onclick = () => goHome();
$("users_back").onclick = () => goHome();
$("light_forget").onclick = async () => {
  const l = current;
  if (!l || !confirm("Forget " + l.name + " on this phone? To control it again you pair once more.")) return;
  try {
    await deleteLight(l.dev_id);
    forgetLight(l.ble_id);
    goHome("Forgot " + l.name);
  } catch (e) {
    toast(errText(e), true);
  }
};
$("add_btn").onclick = addLight;
$("add_gateway_btn").onclick = () => addGateway();
$("reconnect_btn").onclick = reconnect;
// back in front while the home list shows: look again (at most every HOME_REFRESH_MS)
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && !document.querySelector('section[data-view="home"]').hidden) refreshHome(flowId);
});
$("busy_cancel").onclick = () => goHome();

/* ---------------------------------------------------------------- updates (service worker) */

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  let reloadWanted = false;
  const offer = (worker) => {
    $("update_banner").hidden = false;
    $("update_btn").onclick = () => {
      reloadWanted = true;
      worker.postMessage({ type: "skip-waiting" });
    };
  };
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (reloadWanted) location.reload();
  });
  navigator.serviceWorker.register("./sw.js").then((reg) => {
    if (reg.waiting && navigator.serviceWorker.controller) offer(reg.waiting);
    reg.addEventListener("updatefound", () => {
      const w = reg.installing;
      if (!w) return;
      w.addEventListener("statechange", () => {
        if (w.state === "installed" && navigator.serviceWorker.controller) offer(w);
      });
    });
  }).catch(() => { /* no offline mode, the app still works online */ });
}

registerServiceWorker();
if (!bleSupported()) showView("unsupported");
else goHome();
