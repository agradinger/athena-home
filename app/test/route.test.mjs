// Direct or via a gateway (lib/route.js) against injected fake connectors: the order of the tries, the 6 s
// advertisement rule, the order by signal strength, errors moving on to the next gateway, the page-session memory,
// and the home list.

import test from "node:test";
import assert from "node:assert/strict";
import { LightError } from "../lib/client.js";
import { ADVERT_WAIT_MS, DIRECT_MIN_RSSI, LAN_MAX_AGE_MS, LAN_NEAR_MAX_AGE_MS, Router, SHORT_CONNECT_MS, homeList, lanFresh, orderGateways, routeThrough } from "../lib/route.js";

const LIGHT = { dev_id: "3c84279a1f60", name: "Balcony", ble_id: "light-ble" };
const B1 = { id: "gw-id-1", ble_id: "gateway-1", name: "Athena Gateway 0A1B" };
const B2 = { id: "gw-id-2", ble_id: "gateway-2", name: "Athena Gateway 2C3D" };
const B3 = { id: "gw-id-3", ble_id: "gateway-3", name: "Athena Gateway 4E5F" };

// devices: ble_id -> { cached, seen (true/false/null), fail (connect error), route (gateway.route error code),
// rssi (known signal from the start), rssiAfterWait (a signal noted by the advertisement wait) }
function world(devices) {
  const rssi = new Map(Object.entries(devices).filter(([, d]) => typeof d.rssi === "number").map(([k, d]) => [k, d.rssi]));
  const log = [];
  const clients = [];
  const find = async (bleId) => {
    const d = devices[bleId];
    return d ? { device: { id: bleId }, cached: d.cached !== false } : null;
  };
  const waitForAdvertisement = async (device, ms) => {
    log.push(["wait", device.id, ms]);
    const d = devices[device.id];
    if (typeof d.rssiAfterWait === "number") rssi.set(device.id, d.rssiAfterWait);
    return d.seen === undefined ? true : d.seen;
  };
  const connect = async (device, opts) => {
    log.push(["connect", device.id, opts]);
    const d = devices[device.id];
    if (d.fail) throw d.fail;
    const c = {
      id: device.id,
      profile: opts && opts.profile === "gateway" ? "gateway" : "light",
      disconnected: false,
      requests: [],
      disconnect() { this.disconnected = true; },
      async gatewayHello() {
        this.requests.push(["gateway.hello"]);
        return { proto: 1, mtu: 247, name: device.id, fw: "0.1", wifi: "connected" };
      },
      async gatewayRequest(op, args) {
        this.requests.push([op, args]);
        if (d.route) throw new LightError(d.route, d.route);
        return { dev: args.dev, name: LIGHT.name };
      },
    };
    clients.push(c);
    return c;
  };
  const rssiOf = (bleId) => (rssi.has(bleId) ? rssi.get(bleId) : null);
  return { router: new Router({ find, waitForAdvertisement, connect, rssiOf }), log, clients };
}

const connects = (log) => log.filter((e) => e[0] === "connect").map((e) => e[1]);

test("route: without gateways exactly the direct flow (no chooser change, today's timeouts)", async () => {
  const w = world({ "light-ble": { seen: true } });
  const r = await w.router.open(LIGHT, []);
  assert.equal(r.client.id, "light-ble");
  assert.equal(r.via, null);
  assert.deepEqual(w.log, [["wait", "light-ble", ADVERT_WAIT_MS], ["connect", "light-ble", undefined]]);

  // a silent device from this session is still tried, briefly
  const s = world({ "light-ble": { seen: false } });
  const q = await s.router.open(LIGHT, []);
  assert.equal(q.client.id, "light-ble");
  assert.deepEqual(s.log.at(-1), ["connect", "light-ble", { connectTimeoutMs: SHORT_CONNECT_MS }]);

  // nothing found: no route, no error, the app shows the chooser prompt
  const n = world({});
  assert.deepEqual(await n.router.open(LIGHT, []), { client: null, error: null });
});

test("route: direct works first, the gateways stay untouched", async () => {
  const w = world({ "light-ble": { seen: true }, "gateway-1": {} });
  const r = await w.router.open(LIGHT, [B1]);
  assert.equal(r.client.id, "light-ble");
  assert.equal(r.via, null);
  assert.deepEqual(connects(w.log), ["light-ble"]);
});

test("route: direct fails, then the gateway (gateway.hello, gateway.route with the light's id)", async () => {
  const w = world({ "light-ble": { seen: true, fail: new Error("The light did not answer.") }, "gateway-1": {} });
  const r = await w.router.open(LIGHT, [B1]);
  assert.equal(r.client.id, "gateway-1");
  assert.equal(r.via, B1);
  assert.deepEqual(connects(w.log), ["light-ble", "gateway-1"]);
  assert.deepEqual(w.log.at(-1), ["connect", "gateway-1", { profile: "gateway", connectTimeoutMs: SHORT_CONNECT_MS }]);
  assert.deepEqual(r.client.requests, [["gateway.hello"], ["gateway.route", { dev: LIGHT.dev_id }]]);
  assert.equal(r.client.disconnected, false);
});

test("route: with gateways a light not seen within 6 s is skipped; unknown (null) is tried briefly", async () => {
  const w = world({ "light-ble": { seen: false }, "gateway-1": {} });
  const r = await w.router.open(LIGHT, [B1]);
  assert.equal(r.via, B1);
  assert.deepEqual(connects(w.log), ["gateway-1"], "no direct connect");
  assert.deepEqual(w.log[0], ["wait", "light-ble", ADVERT_WAIT_MS]);

  const u = world({ "light-ble": { seen: null }, "gateway-1": {} });
  const q = await u.router.open(LIGHT, [B1]);
  assert.equal(q.via, null);
  assert.deepEqual(u.log.at(-1), ["connect", "light-ble", { connectTimeoutMs: SHORT_CONNECT_MS }]);
});

test("route: not_found on the first gateway disconnects it and tries the next", async () => {
  const w = world({ "light-ble": { seen: false }, "gateway-1": { route: "not_found" }, "gateway-2": {} });
  const r = await w.router.open(LIGHT, [B1, B2]);
  assert.equal(r.via, B2);
  assert.deepEqual(connects(w.log), ["gateway-1", "gateway-2"]);
  assert.equal(w.clients[0].disconnected, true, "failed gateway disconnected");
  assert.equal(r.client.disconnected, false);
});

test("route: a gateway from getDevices() waits briefly for an advertisement first; a missing one is skipped", async () => {
  const w = world({ "light-ble": { seen: false }, "gateway-2": { cached: false } });
  const r = await w.router.open(LIGHT, [B1, B2]); // gateway-1 is not known to the browser
  assert.equal(r.via, B2);
  assert.ok(w.log.some((e) => e[0] === "wait" && e[1] === "gateway-2"));
});

test("route: everything fails, the last gateway error comes back for the chooser prompt", async () => {
  const w = world({
    "light-ble": { seen: true, fail: new Error("gone") },
    "gateway-1": { route: "no_wifi" },
    "gateway-2": { route: "unreachable" },
  });
  const r = await w.router.open(LIGHT, [B1, B2]);
  assert.equal(r.client, null);
  assert.equal(r.error.code, "unreachable");
  assert.ok(w.clients.every((c) => c.disconnected), "every client disconnected");

  const c = world({ "light-ble": { seen: false }, "gateway-1": { fail: new Error("The gateway did not answer.") } });
  const q = await c.router.open(LIGHT, [B1]);
  assert.equal(q.client, null);
  assert.match(q.error.message, /gateway did not answer/);
});

test("route: page-session memory tries the gateway that worked first, until direct works again", async () => {
  const devices = { "light-ble": { seen: true, fail: new Error("gone") }, "gateway-1": { route: "not_found" }, "gateway-2": {} };
  const w = world(devices);
  assert.equal((await w.router.open(LIGHT, [B1, B2])).via, B2);
  w.log.length = 0;
  assert.equal((await w.router.open(LIGHT, [B1, B2])).via, B2);
  assert.deepEqual(connects(w.log), ["gateway-2"], "gateway-2 first, nothing else");

  // gateway-2 fails now: direct, then the other gateways
  devices["gateway-2"].route = "unreachable";
  devices["light-ble"].fail = null;
  w.log.length = 0;
  const r = await w.router.open(LIGHT, [B1, B2]);
  assert.equal(r.via, null);
  assert.deepEqual(connects(w.log), ["gateway-2", "light-ble"]);
  w.log.length = 0;
  await w.router.open(LIGHT, [B1, B2]);
  assert.deepEqual(connects(w.log), ["light-ble"], "direct worked: no gateway first any more");

  // a forgotten gateway is not tried first any more
  w.router.remember(LIGHT.dev_id, "gw-id-1");
  w.router.forgetGateway("gw-id-1");
  assert.equal(w.router.memory.size, 0);
});

test("route: leaving the flow disconnects a fresh client and stops", async () => {
  let current = true;
  const w = world({ "light-ble": { seen: false }, "gateway-1": {}, "gateway-2": {} });
  const realConnect = w.router.connect;
  w.router.connect = async (device, opts) => {
    const c = await realConnect(device, opts);
    current = false; // the user tapped back while connecting
    return c;
  };
  const r = await w.router.open(LIGHT, [B1, B2], () => current);
  assert.deepEqual(r, { client: null, cancelled: true });
  assert.deepEqual(connects(w.log), ["gateway-1"], "no further tries");
  assert.equal(w.clients[0].disconnected, true);

  const x = world({ "light-ble": { seen: true, fail: Object.assign(new Error("cancelled"), { code: "cancelled" }) }, "gateway-1": {} });
  assert.deepEqual(await x.router.open(LIGHT, [B1]), { client: null, cancelled: true });
});

test("routeThrough: hello first, then route; an error is thrown as is", async () => {
  const calls = [];
  const client = {
    gatewayHello: async () => { calls.push("hello"); return { proto: 1, mtu: 247 }; },
    gatewayRequest: async (op, args) => { calls.push(op); throw new LightError("light_old", "old"); },
  };
  await assert.rejects(routeThrough(client, "abc"), { code: "light_old" });
  assert.deepEqual(calls, ["hello", "gateway.route"]);
});

test("route: without gateways the connect options match the old direct flow for every cached/seen case", async () => {
  // the formula before the gateways: found.cached && seen === false ? { connectTimeoutMs: 8000 } : undefined
  for (const cached of [true, false]) {
    for (const seen of [true, false, null]) {
      const w = world({ "light-ble": { cached, seen } });
      const r = await w.router.open(LIGHT, []);
      assert.equal(r.client.id, "light-ble", `cached ${cached}, seen ${seen}`);
      const want = cached && seen === false ? { connectTimeoutMs: SHORT_CONNECT_MS } : undefined;
      assert.deepEqual(w.log, [["wait", "light-ble", ADVERT_WAIT_MS], ["connect", "light-ble", want]], `cached ${cached}, seen ${seen}`);
    }
  }
  assert.equal(SHORT_CONNECT_MS, 8000);
  assert.equal(ADVERT_WAIT_MS, 6000);
});

test("route: a failed direct connect without gateways gives no error, so the old chooser prompt shows", async () => {
  const w = world({ "light-ble": { seen: true, fail: new Error("The light did not answer.") } });
  assert.deepEqual(await w.router.open(LIGHT, []), { client: null, error: null });
});

test("route: leaving the flow while gateway.route runs disconnects the routed gateway client", async () => {
  let current = true;
  const w = world({ "light-ble": { seen: false }, "gateway-1": {}, "gateway-2": {} });
  const realConnect = w.router.connect;
  w.router.connect = async (device, opts) => {
    const c = await realConnect(device, opts);
    const route = c.gatewayRequest.bind(c);
    c.gatewayRequest = async (op, args) => { const r = await route(op, args); current = false; return r; };
    return c;
  };
  assert.deepEqual(await w.router.open(LIGHT, [B1, B2], () => current), { client: null, cancelled: true });
  assert.deepEqual(connects(w.log), ["gateway-1"]);
  assert.equal(w.clients[0].disconnected, true);
  assert.equal(w.router.memory.size, 0, "a cancelled route is not remembered");
});

test("route: leaving between gateway.hello and gateway.route asks for no route", async () => {
  let current = true;
  const w = world({ "light-ble": { seen: false }, "gateway-1": {} });
  const realConnect = w.router.connect;
  w.router.connect = async (device, opts) => {
    const c = await realConnect(device, opts);
    const hello = c.gatewayHello.bind(c);
    c.gatewayHello = async () => { const h = await hello(); current = false; return h; };
    return c;
  };
  const r = await w.router.open(LIGHT, [B1], () => current);
  assert.deepEqual(r, { client: null, cancelled: true });
  assert.deepEqual(w.clients[0].requests, [["gateway.hello"]], "no gateway.route");
  assert.equal(w.clients[0].disconnected, true);
});

test("routeThrough: a flow left after gateway.hello asks for no route and ends as cancelled", async () => {
  let current = true;
  const calls = [];
  const client = {
    gatewayHello: async () => { calls.push("hello"); current = false; return { proto: 1, mtu: 247 }; },
    gatewayRequest: async (op) => { calls.push(op); return {}; },
  };
  await assert.rejects(routeThrough(client, "abc", () => current), { code: "cancelled" });
  assert.deepEqual(calls, ["hello"], "no gateway.route for a flow that is gone");
});

/* ---- order by signal strength */

test("route: a strong direct signal goes first, without waiting for an advertisement", async () => {
  const w = world({ "light-ble": { rssi: DIRECT_MIN_RSSI }, "gateway-1": { rssi: -40 } });
  const r = await w.router.open(LIGHT, [B1]);
  assert.equal(r.via, null);
  assert.deepEqual(w.log, [["connect", "light-ble", undefined]], "no wait, normal timeout");

  // strong but failing: then the gateways
  const f = world({ "light-ble": { rssi: -60, fail: new Error("gone") }, "gateway-1": {} });
  assert.equal((await f.router.open(LIGHT, [B1])).via, B1);
  assert.deepEqual(connects(f.log), ["light-ble", "gateway-1"]);
});

test("route: a weak direct signal goes after the gateways (short timeout)", async () => {
  const w = world({ "light-ble": { rssi: DIRECT_MIN_RSSI - 1 }, "gateway-1": {} });
  assert.equal((await w.router.open(LIGHT, [B1])).via, B1);
  assert.deepEqual(connects(w.log), ["gateway-1"]);

  const f = world({ "light-ble": { rssi: -95 }, "gateway-1": { route: "not_found" } });
  const r = await f.router.open(LIGHT, [B1]);
  assert.equal(r.via, null);
  assert.deepEqual(connects(f.log), ["gateway-1", "light-ble"]);
  assert.deepEqual(f.log.at(-1), ["connect", "light-ble", { connectTimeoutMs: SHORT_CONNECT_MS }]);
  assert.ok(!f.log.some((e) => e[0] === "wait" && e[1] === "light-ble"), "no advertisement wait");
});

test("route: gateways go strongest first, unknown ones after (the remembered one first, then stored order)", async () => {
  assert.deepEqual(orderGateways([B1, B2, B3], (b) => ({ "gateway-2": -70, "gateway-3": -50 })[b] ?? null, null), [B3, B2, B1]);
  assert.deepEqual(orderGateways([B1, B2, B3], () => null, "gw-id-3"), [B3, B1, B2]);
  assert.deepEqual(orderGateways([B1, B2, B3], (b) => (b === "gateway-2" ? -90 : null), "gw-id-3"), [B2, B3, B1]);
  assert.deepEqual(orderGateways([B1, B2], (b) => -60, null), [B1, B2], "equal signals keep the stored order");

  const w = world({ "light-ble": { rssi: -99 }, "gateway-1": { rssi: -80, route: "not_found" }, "gateway-2": { rssi: -50, route: "not_found" }, "gateway-3": {} });
  const r = await w.router.open(LIGHT, [B1, B2, B3]);
  assert.equal(r.via, B3);
  assert.deepEqual(connects(w.log), ["gateway-2", "gateway-1", "gateway-3"]);
});

test("route: without a known signal the order is exactly today's", async () => {
  // memory gateway, then direct with the advertisement wait, then the other gateways in stored order
  const devices = { "light-ble": { seen: true, fail: new Error("gone") }, "gateway-1": {}, "gateway-2": { route: "not_found" } };
  const w = world(devices);
  w.router.remember(LIGHT.dev_id, "gw-id-2");
  const r = await w.router.open(LIGHT, [B1, B2]);
  assert.equal(r.via, B1);
  assert.deepEqual(w.log.map((e) => e.slice(0, 2)), [["connect", "gateway-2"], ["wait", "light-ble"], ["connect", "light-ble"], ["connect", "gateway-1"]]);
});

test("route: a weak signal seen in the advertisement wait moves direct behind the gateways", async () => {
  const w = world({ "light-ble": { seen: true, rssiAfterWait: -92 }, "gateway-1": {} });
  assert.equal((await w.router.open(LIGHT, [B1])).via, B1);
  assert.deepEqual(connects(w.log), ["gateway-1"]);

  const f = world({ "light-ble": { seen: true, rssiAfterWait: -92 }, "gateway-1": { route: "unreachable" } });
  const r = await f.router.open(LIGHT, [B1]);
  assert.equal(r.via, null);
  assert.deepEqual(connects(f.log), ["gateway-1", "light-ble"]);
  assert.deepEqual(f.log.at(-1), ["connect", "light-ble", { connectTimeoutMs: SHORT_CONNECT_MS }]);

  // without gateways the signal changes nothing
  const n = world({ "light-ble": { seen: true, rssi: -99 } });
  assert.deepEqual((await n.router.open(LIGHT, [])).via, null);
  assert.deepEqual(n.log, [["wait", "light-ble", ADVERT_WAIT_MS], ["connect", "light-ble", undefined]]);
});

test("route: the memory keeps the gateway id, not its Bluetooth id", async () => {
  const w = world({ "light-ble": { seen: false }, "gateway-1": {} });
  await w.router.open(LIGHT, [B1]);
  assert.equal(w.router.memory.get(LIGHT.dev_id), "gw-id-1");
  // the same gateway under a new Bluetooth id (a new browser permission) is still the remembered one
  const moved = { ...B1, ble_id: "gateway-1b" };
  const v = world({ "light-ble": { seen: false }, "gateway-1b": {}, "gateway-2": {} });
  v.router.remember(LIGHT.dev_id, "gw-id-1");
  assert.equal((await v.router.open(LIGHT, [B2, moved])).via, moved);
  assert.deepEqual(connects(v.log), ["gateway-1b"]);
});

/* ---- the home list */

const L = (dev_id, name, ble_id) => ({ dev_id, name, ble_id, role: "admin" });

test("homeList: ble, gateway, weak ble, checking, none, old; then the new lights (never a stored one)", () => {
  const lights = [L("d1", "Alpha", "b1"), L("d2", "Bravo", "b2"), L("d3", "Charlie", "b3"), L("d4", "Delta", "b4"), L("d5", "Echo", "b5")];
  const rssi = { b1: -60, b2: -95, b3: -95 };
  const rssiOf = (b) => (b in rssi ? rssi[b] : null);
  const NOW = 1000000;
  const lan = {
    at: NOW - 1000,
    lights: [
      { dev: "d2", name: "Bravo", olp: true },
      { dev: "d5", name: "Echo", olp: false },
      { dev: "n1", name: "Zulu", olp: true },
      { dev: "n2", olp: false },
      { dev: "d1", name: "Alpha", olp: true },
      { dev: "n1", name: "Zulu again", olp: true },
    ],
  };
  const rows = homeList(lights, lan, rssiOf, { watching: true, now: NOW });
  assert.deepEqual(rows.map((r) => [r.kind, r.kind === "light" ? r.light.dev_id : r.dev, r.reach, r.old]), [
    ["light", "d1", "ble", false],      // strong signal wins over the gateway
    ["light", "d2", "gateway", false],  // weak, but on the Wi-Fi
    ["light", "d3", "ble", false],      // weak and not on the Wi-Fi
    ["light", "d4", "none", false],     // watching works and nothing came
    ["light", "d5", "none", true],      // on the Wi-Fi without a LAN link
    ["new", "n2", undefined, true],
    ["new", "n1", undefined, false],
  ]);
  assert.equal(rows.find((r) => r.dev === "n2").name, "n2", "no name: the id");
  assert.equal(rows.find((r) => r.dev === "n1").name, "Zulu", "the first answer");
  assert.ok(!rows.some((r) => r.kind === "new" && lights.some((l) => l.dev_id === r.dev)));

  const checking = homeList(lights, null, rssiOf, { checking: true, watching: true, now: NOW });
  assert.deepEqual(checking.map((r) => r.reach), ["ble", "ble", "ble", "checking", "checking"]);
  assert.deepEqual(homeList([], { at: NOW, lights: "bad" }, rssiOf, { now: NOW }), []);
});

test("homeList: where watching does not work, a light without a signal is unknown, never 'not found'", () => {
  const lights = [L("d1", "Alpha", "b1"), L("d2", "Bravo", "b2")];
  const none = () => null;
  // no gateways, a browser without watchAdvertisements (or Android delivering nothing): the role only, as before
  assert.deepEqual(homeList(lights, null, none).map((r) => r.reach), ["unknown", "unknown"]);
  assert.deepEqual(homeList(lights, null, none, { watching: false }).map((r) => r.reach), ["unknown", "unknown"]);
  // the gateway's answer still counts
  const lan = { at: 5000, lights: [{ dev: "d2", name: "Bravo", olp: true }] };
  assert.deepEqual(homeList(lights, lan, none, { now: 6000 }).map((r) => r.reach), ["unknown", "gateway"]);
  // once advertisements came, a silent light is not found right now
  assert.deepEqual(homeList(lights, null, none, { watching: true }).map((r) => r.reach), ["none", "none"]);
});

test("homeList: a gateway.lan answer older than 2 minutes is ignored", () => {
  const lights = [L("d1", "Alpha", "b1")];
  const lan = { at: 0, lights: [{ dev: "d1", name: "Alpha", olp: true }, { dev: "n1", name: "New", olp: true }] };
  const at = (now) => homeList(lights, lan, () => null, { watching: true, now }).map((r) => [r.kind, r.reach]);
  assert.deepEqual(at(LAN_MAX_AGE_MS), [["light", "gateway"], ["new", undefined]]);
  assert.deepEqual(at(LAN_MAX_AGE_MS + 1), [["light", "none"]], "stale: no gateway state, no new lights");
  assert.equal(LAN_MAX_AGE_MS, 120000);
  assert.deepEqual(homeList(lights, { lights: lan.lights }, () => null, { watching: true }).map((r) => r.reach), ["none"], "an answer without at is ignored");
});

/* ---- the gateway's background search: near and age */

const reachOf = (rows) => rows.filter((r) => r.kind === "light").map((r) => [r.light.dev_id, r.reach]);
const newOf = (rows) => rows.filter((r) => r.kind === "new").map((r) => [r.dev, r.name, r.near, r.old]);

test("homeList near: a stored light only heard by the gateway reads near", () => {
  const NOW = 1000000;
  const lights = [L("d1", "Alpha", "b1")];
  const lan = { at: NOW, lights: [], near: [{ dev: "d1", name: "Alpha", rssi: -70, age: 3 }] };
  assert.deepEqual(reachOf(homeList(lights, lan, () => null, { watching: true, now: NOW })), [["d1", "near"]]);
  assert.deepEqual(reachOf(homeList(lights, lan, () => null, { checking: true, now: NOW })), [["d1", "near"]], "near beats checking");
  assert.deepEqual(reachOf(homeList(lights, lan, () => null, { now: NOW })), [["d1", "near"]], "near beats unknown");
});

test("homeList near: the Wi-Fi with a LAN link beats near, a phone signal beats both", () => {
  const NOW = 1000000;
  const lights = [L("d1", "Alpha", "b1")];
  const lan = { at: NOW, lights: [{ dev: "d1", name: "Alpha", olp: true }], near: [{ dev: "d1", name: "Alpha", rssi: -60 }] };
  assert.deepEqual(reachOf(homeList(lights, lan, () => null, { watching: true, now: NOW })), [["d1", "gateway"]]);
  assert.deepEqual(reachOf(homeList(lights, lan, () => -60, { watching: true, now: NOW })), [["d1", "ble"]], "strong phone signal");
  const nearOnly = { at: NOW, lights: [], near: lan.near };
  assert.deepEqual(reachOf(homeList(lights, nearOnly, () => -95, { watching: true, now: NOW })), [["d1", "ble"]], "weak phone signal beats near");
  // on the Wi-Fi without a LAN link and near: not "near" (that means no Wi-Fi), still old
  const old = { at: NOW, lights: [{ dev: "d1", name: "Alpha", olp: false }], near: lan.near };
  const rows = homeList(lights, old, () => null, { watching: true, now: NOW });
  assert.deepEqual(reachOf(rows), [["d1", "none"]]);
  assert.equal(rows[0].old, true);
});

test("homeList near: new rows say whether the light is only near the gateway", () => {
  const NOW = 1000000;
  const lan = {
    at: NOW,
    lights: [{ dev: "n1", name: "Wifi", olp: true }, { dev: "n3", name: "Both", olp: false }],
    near: [{ dev: "n2", name: "Bt", rssi: -80 }, { dev: "n3", name: "Both", rssi: -70 }, { dev: "n4", rssi: -90 }, { dev: "d1", name: "Alpha" }],
  };
  const rows = homeList([L("d1", "Alpha", "b1")], lan, () => null, { watching: true, now: NOW });
  assert.deepEqual(newOf(rows), [
    ["n3", "Both", false, true], // on the Wi-Fi and near: a Wi-Fi row
    ["n2", "Bt", true, false],
    ["n4", "n4", true, false], // no name: the id
    ["n1", "Wifi", false, false],
  ]);
  assert.ok(!rows.some((r) => r.kind === "new" && r.dev === "d1"), "a stored light is never new");
});

test("homeList age: an entry counts 2 minutes after the gateway saw it, without age from the answer", () => {
  const AT = 1000000;
  const lights = [L("d1", "Alpha", "b1"), L("d2", "Bravo", "b2")];
  const lan = {
    at: AT,
    lights: [{ dev: "d1", name: "Alpha", olp: true, age: 100 }, { dev: "d2", name: "Bravo", olp: true }],
    near: [{ dev: "n1", name: "Old", age: 165 }, { dev: "n2", name: "Fresh", age: 100 }],
  };
  const rows = homeList(lights, lan, () => null, { watching: true, now: AT + 30000 });
  assert.deepEqual(reachOf(rows), [["d1", "none"], ["d2", "gateway"]], "age 100 s, answered 30 s ago: stale");
  assert.deepEqual(newOf(rows), [["n2", "Fresh", true, false]], "near: 190 s, age 100 + 30 s still counts, 165 + 30 not");
  assert.equal(rows[0].lan, null);
  assert.equal(rows[1].lan, lan.lights[1], "the row carries its fresh entry (update hint)");
  // without age: as before, the answer's time
  const plain = { at: AT, lights: [{ dev: "d1", name: "Alpha", olp: true }] };
  assert.deepEqual(reachOf(homeList(lights, plain, () => null, { watching: true, now: AT + LAN_MAX_AGE_MS })), [["d1", "gateway"], ["d2", "none"]]);
  assert.deepEqual(reachOf(homeList(lights, plain, () => null, { watching: true, now: AT + LAN_MAX_AGE_MS + 1 })), [["d1", "none"], ["d2", "none"]]);
  // a bad age counts as 0
  const bad = { at: AT, lights: [{ dev: "d1", olp: true, age: -5 }, { dev: "d2", olp: true, age: "9" }] };
  assert.deepEqual(reachOf(homeList(lights, bad, () => null, { watching: true, now: AT + 1000 })), [["d1", "gateway"], ["d2", "gateway"]]);
});

test("lanFresh: stale gateways are dropped, an answer without at has nothing fresh", () => {
  const AT = 1000000;
  const lan = { at: AT, lights: [], gateways: [{ id: "g1", name: "Old", age: 100 }, { id: "g2", name: "New", age: 1 }, { id: "g3", name: "Plain" }, null] };
  assert.deepEqual(lanFresh(lan, AT + 30000).gateways.map((g) => g.id), ["g2", "g3"]);
  assert.deepEqual(lanFresh(lan, AT + LAN_MAX_AGE_MS + 1).gateways, []);
  assert.deepEqual(lanFresh({ gateways: lan.gateways }, AT), { lights: [], gateways: [], near: [] });
  assert.deepEqual(lanFresh(null, AT), { lights: [], gateways: [], near: [] });
  assert.deepEqual(lanFresh({ at: AT, near: "bad" }, AT).near, []);
});

test("lanFresh: a light near the gateway counts 190 s, longer than the gateway keeps it (160 s)", () => {
  const AT = 1000000;
  assert.equal(LAN_NEAR_MAX_AGE_MS, 190000);
  const lan = { at: AT, lights: [{ dev: "d1", olp: true }], gateways: [{ id: "g1", name: "G" }], near: [{ dev: "d1", name: "Alpha" }] };
  const at = (now) => Object.entries(lanFresh(lan, now)).map(([k, v]) => [k, v.length]);
  assert.deepEqual(at(AT + LAN_MAX_AGE_MS + 1), [["lights", 0], ["gateways", 0], ["near", 1]]);
  assert.deepEqual(at(AT + LAN_NEAR_MAX_AGE_MS), [["lights", 0], ["gateways", 0], ["near", 1]]);
  assert.deepEqual(at(AT + LAN_NEAR_MAX_AGE_MS + 1), [["lights", 0], ["gateways", 0], ["near", 0]]);
  // a stored light last heard 155 s ago (gateway age) in an answer of 10 s ago still reads near
  const old = { at: AT, near: [{ dev: "d1", name: "Alpha", age: 155 }] };
  assert.deepEqual(homeList([L("d1", "Alpha", "b1")], old, () => null, { watching: true, now: AT + 10000 }).map((r) => r.reach), ["near"]);
});

test("routeThrough: via and auth go into gateway.route; overGateway is set; routeVia reads the reply", async () => {
  const { routeVia } = await import("../lib/route.js");
  const calls = [];
  const client = {
    gatewayHello: async () => ({ proto: 1, mtu: 247, id: "001aff09a07b" }),
    gatewayRequest: async (op, args) => { calls.push([op, args]); return { dev: args.dev, name: "Balcony", via: "ble" }; },
  };
  const { hello, route } = await routeThrough(client, "abc", () => true, { via: "ble", auth: async (h) => ({ token: "t", mac: h.id }) });
  assert.equal(hello.id, "001aff09a07b");
  assert.deepEqual(calls, [["gateway.route", { dev: "abc", via: "ble", auth: { token: "t", mac: "001aff09a07b" } }]]);
  assert.equal(client.overGateway, true);
  assert.equal(routeVia(route), "ble");
  assert.equal(routeVia({ dev: "abc" }), "lan");
  assert.equal(routeVia(null), "lan");
  const plain = { gatewayHello: client.gatewayHello, gatewayRequest: async (op, args) => { calls.push([op, args]); return {}; } };
  await routeThrough(plain, "abc");
  assert.deepEqual(calls.at(-1), ["gateway.route", { dev: "abc" }]);
});

test("Router: a light without a Bluetooth id (device list) is never looked up directly; the relay is reported", async () => {
  const finds = [];
  const gw = { id: "g1", ble_id: "gb1", name: "G" };
  const fakeClient = {
    gatewayHello: async () => ({ proto: 1, mtu: 247 }),
    gatewayRequest: async () => ({ dev: "abc", name: "L", via: "ble" }),
    disconnect() {},
  };
  const r = new Router({
    find: async (id) => { finds.push(id); return id === "gb1" ? { device: { id }, cached: true } : null; },
    waitForAdvertisement: async () => null,
    connect: async () => fakeClient,
  });
  const out = await r.open({ dev_id: "abc", ble_id: "", name: "L" }, [gw]);
  assert.equal(out.client, fakeClient);
  assert.equal(out.via, gw);
  assert.equal(out.relay, true);
  assert.ok(!finds.includes(""), "no lookup without a Bluetooth id");
});
