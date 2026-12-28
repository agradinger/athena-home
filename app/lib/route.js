// Direct or via a gateway: how the app reaches a stored light, and the home list.
//
// Without gateways the light is connected directly, as always. With gateways the order follows the signal strength
// (RSSI of the last advertisements, rssiOf): a light at DIRECT_MIN_RSSI or better is tried directly first, a weaker
// one after the gateways; gateways go strongest first. Without a known signal of the light: the gateway that worked
// last for it, then directly unless its advertisement stayed away for ADVERT_WAIT_MS, then the other gateways. A
// gateway that fails is disconnected and the next one is tried (gateway.hello, gateway.route). The gateway that
// worked is tried first for that light for the rest of the page session. The Bluetooth calls are injected (find,
// waitForAdvertisement, connect, rssiOf), so this file runs without Web Bluetooth (test/route.test.mjs).

export const ADVERT_WAIT_MS = 6000;
export const SHORT_CONNECT_MS = 8000;
export const GATEWAY_ADVERT_WAIT_MS = 3000;
export const DIRECT_MIN_RSSI = -85; // dBm: a weaker light goes through a gateway first
export const LAN_MAX_AGE_MS = 120000; // a gateway.lan entry the gateway saw longer ago is no longer shown
// ... for a light only heard over Bluetooth (near): the gateway keeps those 160 s (scans miss), plus one 30 s round
// as for the others (90 s + 30 s)
export const LAN_NEAR_MAX_AGE_MS = 190000;

// Gateways in the order to try: a known RSSI first, strongest first; then those without one, the one in
// preferredId first, then in the given order.
export function orderGateways(gateways, rssiOf, preferredId) {
  const known = [];
  const unknown = [];
  gateways.forEach((g, i) => {
    const r = rssiOf(g.ble_id);
    if (r === null || r === undefined) unknown.push({ g, i });
    else known.push({ g, i, r });
  });
  known.sort((a, b) => b.r - a.r || a.i - b.i);
  unknown.sort((a, b) => (a.g.id === preferredId ? -1 : 0) - (b.g.id === preferredId ? -1 : 0) || a.i - b.i);
  return [...known, ...unknown].map((x) => x.g);
}

// The fresh entries of a gateway.lan answer lan = {at, lights, gateways, near}: an entry was seen by the gateway at
// lan.at - age * 1000 (age missing or not a number >= 0: 0, as from an older gateway) and counts while now minus that
// is at most LAN_MAX_AGE_MS (near: LAN_NEAR_MAX_AGE_MS). Without a numeric lan.at nothing is fresh. Returns
// {lights, gateways, near} (arrays).
export function lanFresh(lan, now = Date.now()) {
  const out = { lights: [], gateways: [], near: [] };
  if (!lan || typeof lan.at !== "number") return out;
  const fresh = (maxAge) => (e) => {
    if (!e || typeof e !== "object") return false;
    const age = typeof e.age === "number" && Number.isFinite(e.age) && e.age >= 0 ? e.age : 0;
    return now - (lan.at - age * 1000) <= maxAge;
  };
  for (const k of Object.keys(out)) {
    if (Array.isArray(lan[k])) out[k] = lan[k].filter(fresh(k === "near" ? LAN_NEAR_MAX_AGE_MS : LAN_MAX_AGE_MS));
  }
  return out;
}

/* The home list (pure): one row per stored light, then the lights a gateway saw on the Wi-Fi or heard over Bluetooth
 * that are not stored.
 *   lights   the stored lights; lan: null (no gateway answer yet) or {at, lights:[{dev, name, olp, fw?, age?}],
 *            near:[{dev, name, rssi, age?}]}; only its fresh entries count (lanFresh)
 *   rssiOf   ble_id -> dBm or null
 *   opts     checking: the search still runs (unknown lights read "checking"); watching: advertisements came in this
 *            session, so a light without a signal is really not in range; now: the time (ms)
 * Rows: {kind:"light", light, reach, old, lan} with reach "ble" (signal at DIRECT_MIN_RSSI or better), "gateway" (on
 * the gateway's Wi-Fi with a LAN link), "ble" (a weaker signal, not on the Wi-Fi), "near" (no signal here, not on the
 * Wi-Fi, but the gateway hears it over Bluetooth), "checking", "none" (watching works and nothing came) or "unknown"
 * (watching does not work here: nothing is known); old: on the Wi-Fi without a LAN link (firmware too old for a
 * gateway); lan: its fresh gateway.lan light entry or null. And {kind:"new", dev, name, old, near} for an unpaired
 * light (near: the gateway only hears it over Bluetooth). */
export function homeList(lights, lan, rssiOf, { checking = false, watching = false, now = Date.now() } = {}) {
  const fresh = lanFresh(lan, now);
  const byDev = (list) => {
    const m = new Map();
    for (const l of list) if (typeof l.dev === "string" && l.dev && !m.has(l.dev)) m.set(l.dev, l);
    return m;
  };
  const seen = byDev(fresh.lights);
  const near = byDev(fresh.near);
  const stored = new Set();
  const rows = [];
  for (const light of [...lights].sort((a, b) => a.name.localeCompare(b.name))) {
    stored.add(light.dev_id);
    const r = rssiOf(light.ble_id);
    const onLan = seen.get(light.dev_id);
    let reach;
    if (r !== null && r !== undefined && r >= DIRECT_MIN_RSSI) reach = "ble";
    else if (onLan && onLan.olp === true) reach = "gateway";
    else if (r !== null && r !== undefined) reach = "ble";
    else if (near.has(light.dev_id) && !onLan) reach = "near"; // "near" means not on the Wi-Fi
    else reach = checking ? "checking" : watching ? "none" : "unknown";
    rows.push({ kind: "light", light, reach, old: !!onLan && onLan.olp === false, lan: onLan || null });
  }
  const unpaired = [...seen.values()].filter((l) => !stored.has(l.dev)).map((l) => ({ l, near: false }));
  for (const l of near.values()) if (!stored.has(l.dev) && !seen.has(l.dev)) unpaired.push({ l, near: true });
  const label = (l) => (typeof l.name === "string" && l.name ? l.name : l.dev);
  unpaired.sort((a, b) => String(label(a.l)).localeCompare(String(label(b.l))));
  for (const { l, near: isNear } of unpaired) {
    rows.push({ kind: "new", dev: l.dev, name: label(l), old: !isNear && l.olp === false, near: isNear });
  }
  return rows;
}

const cancelled = () => Object.assign(new Error("cancelled"), { code: "cancelled" });
const isCancel = (e) => !!e && e.code === "cancelled";

// gateway.hello (sets the packet size), then gateway.route to the light with id devId. Throws the gateway's error
// (no_wifi, not_found, light_old, unreachable, busy, too_far, pair_forbidden, bad_token, bad_request, ...) as a
// LightError, and "cancelled" when isCurrent() turns false between the two (the user left: no route is asked for).
// opts.via: "lan" or "ble" (default: the gateway picks Wi-Fi first, then its relay); opts.auth(hello): resolves with
// {token, mac} for a route that may pair (lib/um.js routeAuth; it asks for its nonce on the same client). The route
// reply {dev, name, via} tells "lan" or "ble"; from here on the light's hello.mtu is ignored.
export async function routeThrough(client, devId, isCurrent = () => true, opts = {}) {
  const hello = await client.gatewayHello();
  if (!isCurrent()) throw cancelled();
  const args = { dev: devId };
  if (opts.via) args.via = opts.via;
  if (opts.auth) {
    args.auth = await opts.auth(hello);
    if (!isCurrent()) throw cancelled();
  }
  client.overGateway = true;
  const route = await client.gatewayRequest("gateway.route", args);
  return { hello, route };
}

// "lan" or "ble" from a gateway.route reply (an older gateway answers without via: its Wi-Fi).
export const routeVia = (route) => (route && route.via === "ble" ? "ble" : "lan");

export class Router {
  // find(bleId) -> {device, cached} | null; waitForAdvertisement(device, ms) -> true | false | null;
  // connect(device, opts) -> client (opts.profile "gateway" for a gateway, opts.connectTimeoutMs);
  // rssiOf(bleId) -> the fresh RSSI in dBm or null (default: nothing known, the order without signals).
  constructor({ find, waitForAdvertisement, connect, rssiOf = () => null }) {
    this.find = find;
    this.waitForAdvertisement = waitForAdvertisement;
    this.connect = connect;
    this.rssiOf = rssiOf;
    this.memory = new Map(); // dev_id -> id of the gateway that worked last (page session only)
  }

  remember(devId, gatewayId) {
    this.memory.set(devId, gatewayId);
  }

  // A forgotten gateway is no longer tried first.
  forgetGateway(gatewayId) {
    for (const [dev, id] of [...this.memory]) if (id === gatewayId) this.memory.delete(dev);
  }

  // Returns { client, via } (via: null for direct, else the gateway; then also relay: true over the gateway's
  // Bluetooth, and gatewayHello), or { client: null, error } when nothing
  // worked (error: the last gateway's error, if any), or { client: null, cancelled: true } once isCurrent() is false.
  async open(light, gateways = [], isCurrent = () => true) {
    if (!gateways.length) {
      const r = await this.direct(light, false, isCurrent, "wait");
      return r.client || r.cancelled ? r : { client: null, error: null };
    }
    const memId = this.memory.get(light.dev_id);
    const d = this.rssiOf(light.ble_id);
    const ordered = orderGateways(gateways, this.rssiOf, memId);
    let error = null;
    const tryAll = async (list) => {
      for (const g of list) {
        const r = await this.tryGateway(g, light, isCurrent);
        if (r.client || r.cancelled) return r;
        error = r.error || error;
      }
      return null;
    };
    if (d !== null && d !== undefined) {
      if (d >= DIRECT_MIN_RSSI) {
        const r = await this.direct(light, true, isCurrent, "now");
        if (r.client || r.cancelled) return r;
        return (await tryAll(ordered)) || { client: null, error };
      }
      const g = await tryAll(ordered);
      if (g) return g;
      const r = await this.direct(light, true, isCurrent, "short");
      return r.client || r.cancelled ? r : { client: null, error };
    }
    // no signal known: today's order, the gateway that worked last first
    const first = gateways.find((g) => g.id === memId) || null;
    if (first) {
      const r = await this.tryGateway(first, light, isCurrent);
      if (r.client || r.cancelled) return r;
      error = r.error || error;
    }
    const rest = ordered.filter((g) => g !== first);
    const r = await this.direct(light, true, isCurrent, "wait");
    if (r.client || r.cancelled) return r;
    const g = await tryAll(rest);
    if (g) return g;
    if (r.deferred) {
      // the wait showed a weak signal: directly only after the gateways
      const late = await this.direct(light, true, isCurrent, "short");
      if (late.client || late.cancelled) return late;
    }
    return { client: null, error };
  }

  // mode "wait": wait for the advertisement first (the rules without a known signal); with gateways a weak signal
  // seen in that wait defers the try ({deferred: true}). "now": the signal is good, connect at once. "short": a weak
  // signal, connect at once with the short timeout.
  async direct(light, haveGateways, isCurrent, mode) {
    const found = light.ble_id ? await this.find(light.ble_id) : null; // a light of the device list: no Bluetooth id yet
    if (!isCurrent()) return { client: null, cancelled: true };
    if (!found) return { client: null };
    if (mode !== "wait") return this.connectDirect(found, light, isCurrent, mode === "short" ? { connectTimeoutMs: SHORT_CONNECT_MS } : undefined);
    // wait to see the light first where the browser can watch advertisements. Without gateways a device from this
    // session that stayed silent is still tried, but only briefly: watching may deliver nothing (Android, scan
    // permission), and an out-of-range light should not hold the user for the full timeout. With gateways a silent
    // light is skipped (a gateway reaches it); when nothing is known (null) it is tried briefly.
    const seen = await this.waitForAdvertisement(found.device, ADVERT_WAIT_MS);
    if (!isCurrent()) return { client: null, cancelled: true };
    let opts;
    if (haveGateways) {
      if (seen === false) return { client: null };
      const r = this.rssiOf(light.ble_id);
      if (seen === true && r !== null && r !== undefined && r < DIRECT_MIN_RSSI) return { client: null, deferred: true };
      opts = seen === null ? { connectTimeoutMs: SHORT_CONNECT_MS } : undefined;
    } else {
      opts = found.cached && seen === false ? { connectTimeoutMs: SHORT_CONNECT_MS } : undefined;
    }
    return this.connectDirect(found, light, isCurrent, opts);
  }

  async connectDirect(found, light, isCurrent, opts) {
    let c;
    try {
      c = await this.connect(found.device, opts);
    } catch (e) {
      return isCancel(e) ? { client: null, cancelled: true } : { client: null };
    }
    if (!isCurrent()) {
      c.disconnect();
      return { client: null, cancelled: true };
    }
    this.memory.delete(light.dev_id); // direct works again: no gateway first next time
    return { client: c, via: null };
  }

  async tryGateway(gateway, light, isCurrent) {
    const found = await this.find(gateway.ble_id);
    if (!isCurrent()) return { client: null, cancelled: true };
    if (!found) return { client: null, error: null };
    // Chrome connects more reliably to a remembered device after it has seen an advertisement
    if (!found.cached) await this.waitForAdvertisement(found.device, GATEWAY_ADVERT_WAIT_MS);
    if (!isCurrent()) return { client: null, cancelled: true };
    let c;
    try {
      c = await this.connect(found.device, { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS });
    } catch (e) {
      return isCancel(e) ? { client: null, cancelled: true } : { client: null, error: e };
    }
    let r;
    try {
      r = await routeThrough(c, light.dev_id, isCurrent);
    } catch (e) {
      c.disconnect();
      return isCurrent() ? { client: null, error: e } : { client: null, cancelled: true };
    }
    if (!isCurrent()) {
      c.disconnect();
      return { client: null, cancelled: true };
    }
    this.remember(light.dev_id, gateway.id);
    return { client: c, via: gateway, relay: routeVia(r.route) === "ble", gatewayHello: r.hello };
  }
}
