// App shell: views, pairing flow and the light screen. Bluetooth details live in lib/ble.js,
// the protocol in lib/client.js, the controls in ui.js (window.OLUI).

import { bleReason, bleSupported, chooseGateway, chooseGatewayNamed, chooseLight, chooseLightOrGateway, connect, findLight, forgetLight, rssiOf, waitForAdvertisement, watchAll, watchingWorks } from "./lib/ble.js";
import { GATEWAY_SETTINGS, gatewayRequester } from "./lib/gateway.js";
import { PAIR_TIMEOUT_MS, PairingRun } from "./lib/pairing.js";
import { layout } from "./lib/patterns.js";
import { GATEWAY_ADVERT_WAIT_MS, Router, SHORT_CONNECT_MS, homeList, lanFresh, orderGateways, routeThrough } from "./lib/route.js";
import { LEGACY, adoptGateway, deleteGateway, deleteLight, gatewaysToDrop, listGateways, listLights, putLight } from "./lib/store.js";
import { ManifestCache, Updater, checkText, fetchManifest, updateHint, versionText } from "./lib/update.js";

const OLUI = window.OLUI;
const $ = (id) => document.getElementById(id);

const MESSAGES = {
  // Same wording as the light's own message (main/pair.c): keep the two in step.
  pairing_closed: "Pairing is closed. Unplug the light and plug it back in once (not several times quickly, that resets it), or press \"Open pairing\" in the app on an admin phone (Settings → Phones).",
  phones_full: "This light cannot take any more phones. An admin phone can clear them with \"Forget all phones\" (Settings → Phones).",
  busy: "The light is busy with another phone. Please try again in a moment.",
  auth_required: "This light no longer knows this phone. Forget it here and pair again.",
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
  ble_only: "Pairing works only over Bluetooth, next to the light.",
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
};
const errText = (e) =>
  (e && e.source === "gateway" && GATEWAY_MESSAGES[e.code]) || (e && MESSAGES[e.code]) || (e && e.message) || (e && e.code) || String(e);
const TRANSPORT_CODES = new Set(["send_failed", "timeout", "disconnected"]);
const RESTART_WAIT_MS = 20000; // a reply with restart: true, then reconnect
const roleName = (light) => (light.role === "admin" ? "Admin" : "User");
const subText = (light, via) => roleName(light) + (via ? " · via gateway" : " · Bluetooth");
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
  if (lights.some((l) => l.role === "admin" && l.fw_app === true)) {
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

// Tiles of the home list, the gateway list and the Reconnect banner. checking: the search still runs.
function renderHome(lights, gateways, checking, status) {
  homeLast = [lights, gateways, checking, status];
  setHomeStatus(checking ? $("home_status").textContent : status);
  const box = $("tiles");
  box.replaceChildren();
  const rows = homeList(lights, lan, rssiOf, { checking, watching: watchingWorks() });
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
      t.onclick = () => openLight(r.light);
    } else {
      t.dataset.newDev = r.dev;
      n.textContent = r.name;
      st.textContent = (r.near ? "New · near the gateway · pair it next to the light" : "New · pair it next to the light") +
        (r.old ? " · update the light to use a gateway" : "");
      t.onclick = addLight; // pairing is always direct: the chooser, next to the light
    }
    t.append(n, st);
    box.append(t);
  }
  $("empty").hidden = rows.length > 0;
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
        message = "This light is not paired with this phone. Hold the phone close to it and tap \"Add a light\".";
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
  const request = gatewayRequester(c, { hello, onStatus: () => { if (card) card.refresh(["gw_status"]); } });
  try {
    card = gatewayUi = OLUI.renderSettings($("gateway_box"), GATEWAY_SETTINGS, {
      role: "admin",
      request,
      // "busy" and "bad_request" carry the gateway's own reason (scan not possible, password rules)
      errText: (e) => (e && (e.code === "busy" || e.code === "bad_request") && e.message && e.message !== e.code ? e.message : errText(e)),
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

async function addLight() {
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
    showPairing(hello, sas, device, c);
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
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

function showPairing(hello, sas, device, c) {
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
      goHome(run.reason === "timeout" || s === 0 ? "Time is up. Pairing cancelled. Please try again." : errText({ code: run.reason }), true);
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
      const light = { dev_id: hello.dev.id, name: hello.dev.name || hello.dev.id, ble_id: device.id, phone_id: r.phoneId, key: r.key, role: r.role };
      await putLight(light);
      toast("Paired with " + light.name);
      await openSession(c, light);
    } catch (e) {
      if (flow === flowId) goHome(errText(e), true);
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

async function openLight(light) {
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
  await openSession(r.client, light, undefined, r.via);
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
    try {
      ({ hello } = await routeThrough(c, light.dev_id, () => flow === flowId));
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
    await openSession(c, light, undefined, gateway);
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// bleId: the device id picked in the chooser; stored for the light only once hello shows it is this light.
// via: the gateway the client runs through, or undefined/null for a direct connection.
async function openSession(c, light, bleId, via) {
  const flow = flowId;
  try {
    busy("Connecting to " + light.name + "…");
    const hello = await c.hello();
    if (hello.dev.id !== light.dev_id) throw new Error("This is a different light (" + (hello.dev.name || hello.dev.id) + "). Pick the right one from the list.");
    let changed = false;
    if (bleId && bleId !== light.ble_id) {
      forgetLight(light.ble_id);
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
    const fwApp = Array.isArray(hello.ops) && hello.ops.includes("fw.status");
    if (light.fw !== fw || light.fw_app !== fwApp) {
      light.fw = fw;
      light.fw_app = fwApp;
      changed = true;
    }
    if (changed) await putLight(light);
    let updated = "";
    if (fwPending && fwPending.dev_id === light.dev_id) {
      updated = fw === fwPending.version ? "Updated to " + fw + "." : "The update was not installed. The light runs " + (fw || "its old version") + ". Please try again.";
      fwPending = null;
    }
    await c.startSession(light.phone_id, light.key);
    const sd = await c.request("schema.get");
    const schema = sd && sd.controls ? sd : sd && sd.schema;
    const st = await c.request("state.get");
    let settings = null;
    if (Array.isArray(hello.ops) && hello.ops.includes("settings.schema")) {
      try {
        settings = await c.request("settings.schema");
      } catch (e) {
        if (flow === flowId && client === c) toast("Settings could not be loaded: " + errText(e), true);
      }
    }
    if (flow !== flowId || client !== c) return;
    showLight(c, light, hello, schema, valuesOf(st), settings, via);
    if (renamed) toast("The light is now called " + light.name);
    if (updated) toast(updated, updated.startsWith("The update was not"));
  } catch (e) {
    if (flow === flowId) goHome(errText(e), true);
  }
}

// state.get / state.set answer with the values, or with {values}.
const valuesOf = (d) => (d && d.values && typeof d.values === "object" ? d.values : d);

function showLight(c, light, hello, schema, values, settings, via) {
  current = light;
  $("light_title").textContent = light.name;
  $("light_sub").textContent = subText(light, via);
  showView("light");
  sender = OLUI.sender(async (part) => {
    try {
      const d = await c.request("state.set", { values: part });
      if (ui) ui.update(valuesOf(d), { response: true });
    } catch (e) {
      toast(errText(e), true);
    }
  }, 150);
  ui = OLUI.render($("light_card"), schema, { onChange: sender.change, busy: sender.busy, switchHost: $("light_header") });
  ui.update(values);
  ui.redraw();
  showSettings(c, light, settings, via, hello);
  c.onEvent = (ev) => {
    if (ev.ev === "state" && ev.values && ui) ui.update(ev.values);
    if (ev.ev === "settings" && Array.isArray(ev.ids) && settingsUi) settingsUi.refresh(ev.ids);
    if (ev.ev === "settings" && fwUi) fwUi.updater.event(ev);
  };
}

// Settings from the light (settings_schema.json); only the groups of this phone's role. Over a gateway
// wifi.set and wifi.forget work as well: the reply comes first, then the light leaves the Wi-Fi and the link drops.
// Admin phones also get the app's own Firmware card (between Diagnostics and Reset).
function showSettings(c, light, settings, via, hello) {
  if (settingsUi) { settingsUi.destroy(); settingsUi = null; }
  destroyFirmware();
  $("settings_box").hidden = !settings;
  if (!settings) return;
  try {
    settingsUi = OLUI.renderSettings($("settings_box"), settings, {
      role: light.role === "admin" ? "admin" : "user",
      request: (op, args) => c.request(op, args),
      // "busy" and "bad_request" of a setting carry the light's own reason (update not confirmed yet, name or
      // password rules)
      errText: (e) => (e && (e.code === "busy" || e.code === "bad_request") && e.message && e.message !== e.code ? e.message : errText(e)),
      onRole: (role) => {
        if (role === light.role || current !== light) return;
        light.role = role;
        putLight(light).catch((e) => toast("The new role could not be saved on this phone: " + errText(e), true));
        $("light_sub").textContent = subText(light, via);
        toast(role === "admin" ? "This phone is an admin phone now." : "This phone is a user phone now.");
        showSettings(c, light, settings, via, hello);
      },
      onRestart: (data) => waitForRestart(light, data),
      onForget: (data) => forgetHere(light, data && typeof data.message === "string" ? data.message : "This light forgot this phone."),
    });
  } catch (e) {
    $("settings_box").hidden = true;
    toast("Settings could not be shown. The app may need an update.", true);
    return;
  }
  showFirmware(c, light, hello, via);
}

/* ---------------------------------------------------------------- firmware (lib/update.js) */

function destroyFirmware() {
  if (fwUi) { fwUi.destroy(); fwUi = null; }
}

// The Firmware card: admin phones, lights that list fw.status. Drawn from the Updater's view; all texts as text.
function showFirmware(c, light, hello, via) {
  destroyFirmware();
  if (light.role !== "admin" || !hello || !Array.isArray(hello.ops) || !hello.ops.includes("fw.status")) return;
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
  const updater = new Updater({
    client: c,
    via: via || null,
    reconnect: () => reconnectDirect(light),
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
  askGo.onclick = () => updateOverBluetooth(light, updater);
  stop.onclick = () => updater.cancel();
  fwUi = { updater, destroy: () => card.remove() };
  draw(updater.view);
  updater.load().then((v) => { if (v.manifest) manifests.set(v.manifest); });
}

// Over direct Bluetooth: a progress screen with Cancel instead of the light screen; a drop connects again once.
async function updateOverBluetooth(light, updater) {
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
        if (flow === flowId) $("busy_text").textContent = "Updating over Bluetooth: " + p + " %. Keep the phone next to the light and the light plugged in.";
      },
    });
    restoreCancel(); // onRestart has taken over (waitForRestart)
    if (keep) keep.destroy(); // the light screen after the restart draws a new card
  } catch (e) {
    restoreCancel();
    if (keep) keep.destroy();
    fwRun = null;
    if (flow !== flowId) return;
    const c = updater.client;
    // an update error carries the light's or the updater's own reason (still checking, wrong device, out of reach);
    // the client's own transport errors keep the wording of MESSAGES (no raw Web Bluetooth text)
    const text =
      e && e.code === "cancelled"
        ? "Update cancelled. Nothing was changed."
        : e && e.message && e.message !== e.code && !TRANSPORT_CODES.has(e.code)
          ? e.message
          : errText(e);
    if (c && !c.closed && client === c) {
      await openSession(c, light, undefined, null); // back to the light screen on the same connection
      toast(text, e && e.code !== "cancelled");
    } else {
      goHome(text, e && e.code !== "cancelled");
    }
  }
}

// A new direct connection with a session (the Bluetooth update's one resume after a drop).
async function reconnectDirect(light) {
  const found = await findLight(light.ble_id);
  if (!found) throw Object.assign(new Error("The light is out of reach. Bring the phone next to it and try again."), { code: "disconnected" });
  const c = await connect(found.device);
  adopt(c);
  const hello = await c.hello();
  if (!hello.dev || hello.dev.id !== light.dev_id) throw new Error("This is a different light.");
  await c.startSession(light.phone_id, light.key);
  return c;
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
