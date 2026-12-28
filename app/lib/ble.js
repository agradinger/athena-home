// Thin Web Bluetooth layer: find the light (or a BLE gateway), connect, and hand packets to a Client.
// Everything above this file is plain bytes and can be tested without Bluetooth.

import { Client } from "./client.js";

export const SERVICE = "e42c0001-3a56-4cf2-afc4-d02c9b039f77";
export const RX = "e42c0002-3a56-4cf2-afc4-d02c9b039f77"; // phone -> light (write)
export const TX = "e42c0003-3a56-4cf2-afc4-d02c9b039f77"; // light -> phone (notify)
export const GATEWAY_SERVICE = "e42c0011-3a56-4cf2-afc4-d02c9b039f77";
export const GATEWAY_RX = "e42c0012-3a56-4cf2-afc4-d02c9b039f77"; // phone -> gateway (write)
export const GATEWAY_TX = "e42c0013-3a56-4cf2-afc4-d02c9b039f77"; // gateway -> phone (notify)

// GATT layout per device kind; both use the same packet framing.
export const PROFILES = {
  light: { service: SERVICE, rx: RX, tx: TX, noAnswer: "The light did not answer. Is it switched on and nearby?" },
  gateway: { service: GATEWAY_SERVICE, rx: GATEWAY_RX, tx: GATEWAY_TX, noAnswer: "The gateway did not answer. Is it plugged in and nearby?" },
};

export function isIOS(nav = globalThis.navigator) {
  const ua = (nav && nav.userAgent) || "";
  return /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && nav.maxTouchPoints > 1);
}

export function bleSupported(nav = globalThis.navigator) {
  return !!(nav && nav.bluetooth) && !isIOS(nav);
}

// Devices (lights and gateways) handed out by the chooser or getDevices() during this page session, by device id.
// Such an object reconnects with gatt.connect() without a new chooser, while getDevices() is often
// missing or empty (Android Chrome). Memory only: the browser does not let the object outlive the page.
const devices = new Map();

export function rememberLight(device) {
  if (device && device.id) devices.set(device.id, device);
  return device;
}

export function forgetLight(bleId) {
  devices.delete(bleId);
}

export function cachedLight(bleId) {
  return (bleId && devices.get(bleId)) || null;
}

// Opens the browser's device chooser (needs a user gesture).
export async function chooseLight(nav = globalThis.navigator) {
  return rememberLight(await nav.bluetooth.requestDevice({ filters: [{ services: [SERVICE] }] }));
}

// The chooser for gateways only.
export async function chooseGateway(nav = globalThis.navigator) {
  return rememberLight(await nav.bluetooth.requestDevice({ filters: [{ services: [GATEWAY_SERVICE] }] }));
}

// The chooser for the one gateway with this name (a gateway seen on the Wi-Fi, offered with Add on a gateway card).
export async function chooseGatewayNamed(name, nav = globalThis.navigator) {
  return rememberLight(await nav.bluetooth.requestDevice({ filters: [{ services: [GATEWAY_SERVICE], name }] }));
}

// The chooser offering lights and gateways. Which kind was picked shows on connect(device, { profile: "auto" })
// as client.profile ("light" or "gateway"): the browser does not tell which filter matched.
export async function chooseLightOrGateway(nav = globalThis.navigator) {
  return rememberLight(await nav.bluetooth.requestDevice({
    filters: [{ services: [SERVICE] }, { services: [GATEWAY_SERVICE] }],
    optionalServices: [SERVICE, GATEWAY_SERVICE],
  }));
}

// Previously permitted device with this id, or null if getDevices() is missing or does not know it.
export async function knownLight(bleId, nav = globalThis.navigator) {
  if (!bleId || !nav.bluetooth.getDevices) return null;
  try {
    const list = await nav.bluetooth.getDevices();
    return rememberLight(list.find((d) => d.id === bleId) || null);
  } catch (e) {
    return null;
  }
}

// The device for a stored light without the chooser: first the one kept from this session, else getDevices().
// cached tells whether it came from this session (then it can connect at once, no advertisement needed).
export async function findLight(bleId, nav = globalThis.navigator) {
  const kept = cachedLight(bleId);
  if (kept) return { device: kept, cached: true };
  const device = await knownLight(bleId, nav);
  return device ? { device, cached: false } : null;
}

// The signal strength of every advertisement seen during any watch, by device id (page session only).
export const RSSI_FRESH_MS = 30000;
const signals = new Map(); // ble_id -> { rssi, at }
let advertsSeen = false; // an advertisement came in this page session: watching works here

export function noteRssi(bleId, rssi, at = Date.now()) {
  if (bleId && typeof rssi === "number" && Number.isFinite(rssi)) signals.set(bleId, { rssi, at });
}

// The last RSSI (dBm) of this device if it is at most RSSI_FRESH_MS old, else null.
export function rssiOf(bleId, now = Date.now()) {
  const s = bleId ? signals.get(bleId) : null;
  return s && now - s.at <= RSSI_FRESH_MS ? s.rssi : null;
}

const noteEvent = (device) => (e) => {
  advertsSeen = true;
  noteRssi(device.id, e && e.rssi);
};

// The RSSI of this device's advertisement noted at or after since (ms), else null: "measured just now", e.g. after a
// waitForAdvertisement started at since (an event without rssi leaves only older values, which do not count).
export function rssiSince(bleId, since) {
  const s = bleId ? signals.get(bleId) : null;
  return s && s.at >= since ? s.rssi : null;
}

// True once any advertisement came in this page session. Until then a missing RSSI says nothing: the browser may
// not watch at all (no watchAdvertisements), or deliver nothing (Android, scan permission).
export function watchingWorks() {
  return advertsSeen;
}

// Chrome connects more reliably to a remembered device after it has seen an advertisement.
// Waits up to ms for one. Returns true when one came, false when none came in time,
// null when the browser cannot watch advertisements (then nothing is known). Its RSSI is noted (rssiOf).
export async function waitForAdvertisement(device, ms) {
  if (!device.watchAdvertisements) return null;
  const ctrl = new AbortController();
  const note = noteEvent(device);
  try {
    return await new Promise((resolve) => {
      const t = setTimeout(() => resolve(false), ms);
      device.addEventListener("advertisementreceived", (e) => { note(e); clearTimeout(t); resolve(true); }, { once: true });
      device.watchAdvertisements({ signal: ctrl.signal }).catch(() => { clearTimeout(t); resolve(null); });
    });
  } finally {
    ctrl.abort();
  }
}

// Watches the advertisements of all these devices for ms and notes every RSSI (the home list). Resolves after ms,
// or at once when the browser cannot watch; signal (an AbortSignal) ends it early.
export async function watchAll(devices, ms, signal) {
  const watching = devices.filter((d) => d && d.watchAdvertisements);
  if (!watching.length) return;
  const ctrl = new AbortController();
  const stops = [];
  try {
    for (const d of watching) {
      const note = noteEvent(d);
      d.addEventListener("advertisementreceived", note);
      stops.push(() => d.removeEventListener("advertisementreceived", note));
      d.watchAdvertisements({ signal: ctrl.signal }).catch(() => {});
    }
    await new Promise((resolve) => {
      const t = setTimeout(resolve, ms);
      if (signal) signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
    });
  } finally {
    ctrl.abort();
    for (const stop of stops) stop();
  }
}

function withTimeout(promise, ms, text) {
  let t;
  return Promise.race([promise, new Promise((_, reject) => { t = setTimeout(() => reject(new Error(text)), ms); })])
    .finally(() => clearTimeout(t));
}

// The newest connect() per device. All connects on one BluetoothDevice share its single gatt link, so only
// the newest may call gatt.disconnect(): a stale one (user left and came back) would end the fresh one's link.
const newestConnect = new WeakMap();
// The live client per device: a gateway connect ends it first (see connect()).
const liveClient = new WeakMap();

export const CONNECT_TIMEOUT_MS = 20000;
// Windows: gatt.connect() may resolve on a link that is still going down (after our own disconnect, or a stale one);
// the service lookup then fails with "GATT Server is disconnected". Wait this long, then try once more.
export const RELINK_WAIT_MS = 1000;
// After our own gatt.disconnect() of a live link: wait for its gattserverdisconnected at most this long.
export const DROP_WAIT_MS = 1000;

const cancelledError = () => Object.assign(new Error("cancelled"), { code: "cancelled" });

// A short reason for a Web Bluetooth error (a DOMException), or null for any other error: the raw texts
// ("GATT Server is disconnected. Cannot retrieve services. ...") mean nothing to a user.
const BLE_REASONS = {
  InvalidStateError: "The connection dropped.",
  NotSupportedError: "This browser cannot do that.",
  SecurityError: "Bluetooth is not allowed here.",
  NotAllowedError: "Bluetooth is not allowed here.",
  AbortError: "The connection was stopped.",
  TimeoutError: "It did not answer.",
};
export function bleReason(e) {
  if (!e || typeof DOMException === "undefined" || !(e instanceof DOMException)) return null;
  if (e.name === "NetworkError") {
    return /disconnect/i.test(e.message || "") ? "The connection dropped." : "It did not answer.";
  }
  return BLE_REASONS[e.name] || "It did not answer.";
}

// The link went down under the setup (not our timeout or a missing service).
function linkDropped(device, e) {
  return !device.gatt.connected || (!!e && e.name === "NetworkError" && /disconnect/i.test(e.message || ""));
}

// Resolves on the device's next gattserverdisconnected, or after ms; never leaves its listener behind.
function waitForDrop(device, ms) {
  return new Promise((resolve) => {
    let t = null;
    const done = () => {
      clearTimeout(t);
      device.removeEventListener("gattserverdisconnected", done);
      resolve();
    };
    t = setTimeout(done, ms);
    device.addEventListener("gattserverdisconnected", done);
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The primary service of the profile; "auto" takes the light's service, else the gateway's.
async function serviceFor(server, profile) {
  if (profile !== "auto") return { name: profile, svc: await server.getPrimaryService(PROFILES[profile].service) };
  try {
    return { name: "light", svc: await server.getPrimaryService(SERVICE) };
  } catch (e) {
    return { name: "gateway", svc: await server.getPrimaryService(GATEWAY_SERVICE) };
  }
}

// Connects and returns a Client wired to the RX/TX characteristics; client.profile tells the kind.
// opts.profile: "light" (default), "gateway" or "auto" (after chooseLightOrGateway()).
// opts.connectTimeoutMs limits the whole connect, a retry included (default CONNECT_TIMEOUT_MS); opts.isCurrent()
// (optional) false stops it with code "cancelled", as a newer connect() on the same device does; opts also goes to
// the Client. A setup that fails because the link went down is tried once more after RELINK_WAIT_MS.
export async function connect(device, opts = {}) {
  const profile = opts.profile || "light";
  if (profile !== "auto" && !PROFILES[profile]) throw new TypeError("unknown profile " + profile);
  const token = {};
  newestConnect.set(device, token);
  const newest = () => newestConnect.get(device) === token;
  const current = () => newest() && (!opts.isCurrent || opts.isCurrent());
  const budget = opts.connectTimeoutMs || CONNECT_TIMEOUT_MS;
  const deadline = Date.now() + budget;
  if (profile === "gateway" || profile === "auto") {
    // A gateway keeps its route per Bluetooth connection, and gatt.connect() on a connected device hands out the same
    // link: a stale flow's route and replies would land in this one. So a gateway always starts on a fresh link: the
    // old client closes, the old link ends (this connect is the newest now, so it may end it), and the next
    // gatt.connect() waits until that link is really down (Windows would hand out the dying one).
    const old = liveClient.get(device);
    if (old) old.disconnect();
    if (device.gatt.connected) {
      const dropped = waitForDrop(device, DROP_WAIT_MS);
      device.gatt.disconnect();
      await dropped;
      if (!current()) throw cancelledError();
    }
  }
  const noAnswer =
    profile === "auto" ? "The device did not answer. Is it switched on and nearby?" : PROFILES[profile].noAnswer;
  for (let attempt = 1; ; attempt++) {
    try {
      return await connectOnce(device, opts, profile, newest, Math.max(1, deadline - Date.now()), noAnswer);
    } catch (e) {
      const again = attempt === 1 && e && e.setupFailed && e.dropped && current() &&
        deadline - Date.now() > RELINK_WAIT_MS;
      if (!again) throw e && e.setupFailed ? e.cause : e;
      await sleep(RELINK_WAIT_MS);
      if (!current()) throw cancelledError();
    }
  }
}

// One gatt.connect() and the service setup. A failed setup comes back as {setupFailed, dropped, cause}; dropped
// tells whether the link was already down when it failed (checked before this setup ends the link itself).
async function connectOnce(device, opts, profile, newest, timeoutMs, noAnswer) {
  let server;
  try {
    server = await withTimeout(device.gatt.connect(), timeoutMs, noAnswer);
  } catch (e) {
    // also when not connected: per the Web Bluetooth spec, disconnect() aborts a connect() still pending,
    // which could otherwise connect later in the background (not verified in Chrome)
    if (newest()) device.gatt.disconnect();
    throw e;
  }
  let client = null;
  let tx = null;
  let onValue = null;
  let onDisconnected = null;
  // removes this connection's listeners, so reconnects on the same device object do not pile them up
  const unwire = () => {
    if (tx && onValue) tx.removeEventListener("characteristicvaluechanged", onValue);
    if (onDisconnected) device.removeEventListener("gattserverdisconnected", onDisconnected);
  };
  try {
    const { name, svc } = await serviceFor(server, profile);
    const rx = await svc.getCharacteristic(PROFILES[name].rx);
    tx = await svc.getCharacteristic(PROFILES[name].tx);
    const c = new Client(
      {
        write: (p) => (rx.writeValueWithResponse ? rx.writeValueWithResponse(p) : rx.writeValue(p)),
      },
      opts,
    );
    client = c;
    c.profile = name;
    onValue = (e) => {
      const v = e.target.value;
      c.receivePacket(new Uint8Array(v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength)));
    };
    const onGone = () => {
      unwire();
      c.close(name === "gateway" ? "Connection to the gateway lost" : "Connection to the light lost");
    };
    // a late event from an earlier connection must not end this one
    onDisconnected = () => {
      if (!device.gatt.connected) onGone();
    };
    tx.addEventListener("characteristicvaluechanged", onValue);
    device.addEventListener("gattserverdisconnected", onDisconnected);
    await tx.startNotifications();
    liveClient.set(device, c);
    c.disconnect = () => {
      if (liveClient.get(device) === c) liveClient.delete(device);
      onGone();
      if (newest() && device.gatt.connected) device.gatt.disconnect();
    };
    return c;
  } catch (e) {
    const dropped = linkDropped(device, e);
    unwire();
    if (client) client.close("Connection failed");
    if (newest() && device.gatt.connected) device.gatt.disconnect();
    throw { setupFailed: true, dropped, cause: e };
  }
}
