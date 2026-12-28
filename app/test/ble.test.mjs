// Web Bluetooth layer against fake devices: the per-session device cache (no chooser on reconnect)
// and connect/disconnect/reconnect on the same device object.

import test from "node:test";
import assert from "node:assert/strict";
import { DROP_WAIT_MS, GATEWAY_RX, GATEWAY_SERVICE, GATEWAY_TX, RELINK_WAIT_MS, RX, SERVICE, TX, bleReason, cachedLight, chooseGateway, chooseLight, chooseGatewayNamed, chooseLightOrGateway, connect, findLight, forgetLight, knownLight, noteRssi, rememberLight, rssiOf, rssiSince, RSSI_FRESH_MS, waitForAdvertisement, watchAll, watchingWorks } from "../lib/ble.js";

// Counts its registered listeners per event type, to see whether reconnects pile them up.
class Target extends EventTarget {
  constructor() {
    super();
    this.registered = {};
    this.listeners = {};
  }
  addEventListener(type, fn, opts) {
    (this.registered[type] ||= new Set()).add(fn);
    this.listeners[type] = this.registered[type].size;
    super.addEventListener(type, fn, opts);
  }
  removeEventListener(type, fn, opts) {
    if (this.registered[type]) this.registered[type].delete(fn);
    this.listeners[type] = this.registered[type] ? this.registered[type].size : 0;
    super.removeEventListener(type, fn, opts);
  }
}

class FakeDevice extends Target {
  constructor(id, { failNotify = false, hang = false } = {}) {
    super();
    this.id = id;
    this.connects = 0;
    this.disconnects = 0;
    this.tx = new Target();
    this.tx.startNotifications = async () => {
      if (failNotify) throw new Error("notify failed");
    };
    const rx = { writeValueWithResponse: async () => {} };
    const svc = { getCharacteristic: async (uuid) => (uuid.endsWith("0002-3a56-4cf2-afc4-d02c9b039f77") ? rx : this.tx) };
    const server = { getPrimaryService: async () => svc };
    const dev = this;
    this.gatt = {
      connected: false,
      connect() {
        dev.connects++;
        if (hang) return new Promise(() => {});
        this.connected = true;
        return Promise.resolve(server);
      },
      disconnect() {
        dev.disconnects++;
        const was = this.connected;
        this.connected = false;
        // like Chrome: the event comes later, as a task
        if (was) setTimeout(() => dev.dispatchEvent(new Event("gattserverdisconnected")), 0);
      },
    };
  }
  // the light goes away (out of range, switched off)
  drop() {
    this.gatt.connected = false;
    this.dispatchEvent(new Event("gattserverdisconnected"));
  }
}

const nextTask = () => new Promise((r) => setTimeout(r, 0));

function fakeNav({ chosen = null, known = [], getDevices = true, throws = false } = {}) {
  const calls = { requestDevice: 0, getDevices: 0 };
  const bluetooth = {
    requestDevice: async () => {
      calls.requestDevice++;
      if (!chosen) throw Object.assign(new Error("chooser closed"), { name: "NotFoundError" });
      return chosen;
    },
  };
  if (getDevices) {
    bluetooth.getDevices = async () => {
      calls.getDevices++;
      if (throws) throw new Error("not allowed");
      return known;
    };
  }
  return { nav: { bluetooth }, calls };
}

test("ble: a device from the chooser is kept for the session, findLight needs no getDevices", async () => {
  const dev = new FakeDevice("chosen-1");
  const { nav, calls } = fakeNav({ chosen: dev, getDevices: false }); // Android Chrome: no getDevices()
  assert.equal(await chooseLight(nav), dev);
  assert.equal(cachedLight("chosen-1"), dev);
  const found = await findLight("chosen-1", nav);
  assert.deepEqual(found, { device: dev, cached: true });
  assert.equal(calls.requestDevice, 1, "no second chooser");
});

test("ble: a closed chooser keeps nothing", async () => {
  const { nav } = fakeNav();
  await assert.rejects(chooseLight(nav), { name: "NotFoundError" });
  assert.equal(await findLight("nothing-here", nav), null);
});

test("ble: findLight falls back to getDevices() and keeps that device too", async () => {
  const dev = new FakeDevice("known-1");
  const { nav, calls } = fakeNav({ known: [new FakeDevice("other"), dev] });
  assert.deepEqual(await findLight("known-1", nav), { device: dev, cached: false });
  assert.equal(calls.getDevices, 1);
  assert.deepEqual(await findLight("known-1", nav), { device: dev, cached: true });
  assert.equal(calls.getDevices, 1, "second time from the cache");
  assert.equal(cachedLight("other"), null, "only the asked-for device is kept");
});

test("ble: no device when getDevices() is missing, empty or fails, or the id is empty", async () => {
  assert.equal(await findLight("x-1", fakeNav({ getDevices: false }).nav), null);
  assert.equal(await findLight("x-1", fakeNav({ known: [] }).nav), null);
  assert.equal(await findLight("x-1", fakeNav({ throws: true }).nav), null);
  assert.equal(await knownLight("", fakeNav({ known: [new FakeDevice("")] }).nav), null);
  assert.equal(cachedLight(""), null);
  assert.equal(cachedLight(undefined), null);
});

test("ble: forgetLight drops the kept device (ble_id changed)", async () => {
  const dev = rememberLight(new FakeDevice("old-id"));
  assert.equal(cachedLight("old-id"), dev);
  forgetLight("old-id");
  assert.equal(cachedLight("old-id"), null);
  assert.equal(rememberLight(null), null, "nothing to keep");
});

test("ble: disconnect and reconnect on the same device object, listeners do not pile up", async () => {
  const dev = new FakeDevice("re-1");
  for (let i = 0; i < 3; i++) {
    const c = await connect(dev);
    assert.equal(dev.gatt.connected, true);
    assert.equal(dev.listeners.gattserverdisconnected, 1);
    assert.equal(dev.tx.listeners.characteristicvaluechanged, 1);
    let closed = null;
    c.onClose = (r) => { closed = r; };
    c.disconnect();
    assert.equal(dev.gatt.connected, false);
    assert.equal(dev.listeners.gattserverdisconnected, 0);
    assert.equal(dev.tx.listeners.characteristicvaluechanged, 0);
    assert.ok(closed, "client closed");
    await assert.rejects(c.request("state.get"), { code: "disconnected" });
    c.disconnect(); // twice is harmless
    await nextTask(); // the browser's late disconnect event
  }
  assert.equal(dev.connects, 3);
});

test("ble: the light going away closes the client and removes its listeners", async () => {
  const dev = new FakeDevice("drop-1");
  const c = await connect(dev);
  let closed = null;
  c.onClose = (r) => { closed = r; };
  dev.drop();
  assert.equal(closed, "Connection to the light lost");
  assert.equal(dev.listeners.gattserverdisconnected, 0);
  assert.equal(dev.tx.listeners.characteristicvaluechanged, 0);
  const again = await connect(dev);
  assert.equal(dev.listeners.gattserverdisconnected, 1);
  again.disconnect();
});

test("ble: a late disconnect event from the old connection does not end the new one", async () => {
  const dev = new FakeDevice("late-1");
  const first = await connect(dev);
  first.disconnect(); // its event is still queued ...
  const second = await connect(dev); // ... when the reconnect is already up
  let closed = null;
  second.onClose = (r) => { closed = r; };
  await nextTask();
  assert.equal(closed, null);
  assert.equal(dev.gatt.connected, true);
  assert.equal(dev.listeners.gattserverdisconnected, 1);
  second.disconnect();
  assert.ok(closed);
});

test("ble: a failed setup removes its listeners and disconnects", async () => {
  const dev = new FakeDevice("fail-1", { failNotify: true });
  await assert.rejects(connect(dev), /notify failed/);
  assert.equal(dev.gatt.connected, false);
  assert.equal(dev.listeners.gattserverdisconnected, 0);
  assert.equal(dev.tx.listeners.characteristicvaluechanged, 0);
});

test("ble: a connect timeout cancels the pending connect", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const dev = new FakeDevice("hang-1", { hang: true });
  const p = connect(dev);
  t.mock.timers.tick(20000);
  await assert.rejects(p, /did not answer/);
  assert.equal(dev.disconnects, 1, "disconnect() also when not connected yet");
});

// openLight: user taps the light, taps back while it connects and taps it again. Both flows connect the
// same cached BluetoothDevice (Chrome resolves both connect() calls with the same server); the stale
// flow then hangs up its client (connectTo: flow !== flowId). That must not end the fresh flow's link.
test("ble: hanging up a stale client does not end a newer connection on the same device", async () => {
  const dev = new FakeDevice("race-1");
  const [stale, fresh] = await Promise.all([connect(dev), connect(dev)]);
  let closed = null;
  fresh.onClose = (r) => { closed = r; };
  stale.disconnect();
  await nextTask();
  assert.equal(closed, null, "fresh client was closed");
  assert.equal(dev.gatt.connected, true);
  fresh.disconnect();
  assert.equal(dev.gatt.connected, false);
});

// openLight sends a silent cached device to the chooser prompt (false), but connects when nothing is known (null).
test("ble: waitForAdvertisement tells seen, silent and unknown apart", async () => {
  assert.equal(await waitForAdvertisement(new FakeDevice("adv-none"), 10), null, "no watchAdvertisements");
  const seen = new FakeDevice("adv-seen");
  seen.watchAdvertisements = async () => { setTimeout(() => seen.dispatchEvent(new Event("advertisementreceived")), 0); };
  assert.equal(await waitForAdvertisement(seen, 1000), true);
  const silent = new FakeDevice("adv-silent");
  let aborted = false;
  silent.watchAdvertisements = async ({ signal }) => { signal.addEventListener("abort", () => { aborted = true; }); };
  assert.equal(await waitForAdvertisement(silent, 10), false);
  assert.ok(aborted, "watching stops again");
  const refused = new FakeDevice("adv-refused");
  refused.watchAdvertisements = async () => { throw new Error("not allowed"); };
  assert.equal(await waitForAdvertisement(refused, 1000), null);
});

test("ble: connect takes a shorter connect timeout, the default stays 20 s", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const short = new FakeDevice("hang-short", { hang: true });
  let settled = false;
  const p = connect(short, { connectTimeoutMs: 8000 }).finally(() => { settled = true; });
  t.mock.timers.tick(7999);
  await new Promise((r) => setImmediate(r)); // all pending promise steps
  assert.equal(settled, false, "not before 8 s");
  t.mock.timers.tick(1);
  await assert.rejects(p, /did not answer/);
  assert.equal(short.disconnects, 1);

  const long = new FakeDevice("hang-default", { hang: true });
  let done = false;
  const q = connect(long).finally(() => { done = true; });
  t.mock.timers.tick(8000);
  await new Promise((r) => setImmediate(r)); // all pending promise steps
  assert.equal(done, false, "default does not end at 8 s");
  t.mock.timers.tick(12000);
  await assert.rejects(q, /did not answer/);
});

// A device offering only the given services; records which characteristics were taken.
class ServiceDevice extends FakeDevice {
  constructor(id, services) {
    super(id);
    const dev = this;
    this.used = [];
    const svcFor = (uuid) => ({
      getCharacteristic: async (c) => {
        dev.used.push(c);
        return c === RX || c === GATEWAY_RX ? { writeValueWithResponse: async () => {} } : dev.tx;
      },
      uuid,
    });
    const server = {
      getPrimaryService: async (uuid) => {
        if (!services.includes(uuid)) throw Object.assign(new Error("no such service"), { name: "NotFoundError" });
        return svcFor(uuid);
      },
    };
    const connectOrig = this.gatt.connect.bind(this.gatt);
    this.gatt.connect = function () {
      return connectOrig().then(() => server);
    };
  }
}

test("ble: the choosers ask for the light, the gateway, or both", async () => {
  const filters = [];
  const dev = new FakeDevice("pick-1");
  const nav = { bluetooth: { requestDevice: async (o) => { filters.push(o); return dev; } } };
  assert.equal(await chooseLight(nav), dev);
  assert.equal(await chooseGateway(nav), dev);
  assert.equal(await chooseLightOrGateway(nav), dev);
  assert.deepEqual(filters[0], { filters: [{ services: [SERVICE] }] });
  assert.deepEqual(filters[1], { filters: [{ services: [GATEWAY_SERVICE] }] });
  assert.deepEqual(filters[2].filters, [{ services: [SERVICE] }, { services: [GATEWAY_SERVICE] }]);
  assert.deepEqual(filters[2].optionalServices.sort(), [SERVICE, GATEWAY_SERVICE].sort());
  assert.equal(cachedLight("pick-1"), dev, "kept for the session like a light");
});

test("ble: connect with the gateway profile uses the gateway characteristics", async () => {
  const dev = new ServiceDevice("gateway-p", [GATEWAY_SERVICE]);
  const c = await connect(dev, { profile: "gateway" });
  assert.equal(c.profile, "gateway");
  assert.deepEqual(dev.used, [GATEWAY_RX, GATEWAY_TX]);
  c.disconnect();
  await assert.rejects(connect(new ServiceDevice("light-only", [SERVICE]), { profile: "gateway" }), /no such service/);
});

test("ble: the default profile is the light; auto reports which kind was picked", async () => {
  const light = new ServiceDevice("light-p", [SERVICE]);
  const a = await connect(light);
  assert.equal(a.profile, "light");
  assert.deepEqual(light.used, [RX, TX]);
  a.disconnect();
  await nextTask();

  const l2 = new ServiceDevice("light-auto", [SERVICE]);
  const b = await connect(l2, { profile: "auto" });
  assert.equal(b.profile, "light");
  b.disconnect();

  const br = new ServiceDevice("gateway-auto", [GATEWAY_SERVICE]);
  const c = await connect(br, { profile: "auto" });
  assert.equal(c.profile, "gateway");
  assert.deepEqual(br.used, [GATEWAY_RX, GATEWAY_TX]);
  c.disconnect();

  const none = new ServiceDevice("nothing", []);
  await assert.rejects(connect(none, { profile: "auto" }), /no such service/);
  assert.equal(none.gatt.connected, false, "a failed setup disconnects");
  await assert.rejects(connect(new FakeDevice("x"), { profile: "hub" }), TypeError);
});

test("ble: a gateway connect timeout names the gateway", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const dev = new FakeDevice("hang-gateway", { hang: true });
  const p = connect(dev, { profile: "gateway", connectTimeoutMs: 8000 });
  t.mock.timers.tick(8000);
  await assert.rejects(p, /The gateway did not answer/);
});

// A stale flow's gateway link must not be shared with the next flow: the gateway keeps its route per connection.
test("ble: a gateway connect always starts on a fresh link and closes the old client", async () => {
  const dev = new ServiceDevice("gateway-fresh", [GATEWAY_SERVICE]);
  const stale = await connect(dev, { profile: "gateway" });
  let staleClosed = null;
  stale.onClose = (r) => { staleClosed = r; };
  const pending = assert.rejects(stale.gatewayRequest("gateway.route", { dev: "x" }), { code: "disconnected" });
  const fresh = await connect(dev, { profile: "gateway" });
  assert.equal(dev.disconnects, 1, "the old link was ended");
  assert.equal(dev.connects, 2);
  assert.ok(staleClosed, "the old client is closed");
  await pending;
  await nextTask(); // the late disconnect event of the old link
  assert.equal(fresh.closed, null, "the fresh client stays open");
  assert.equal(dev.gatt.connected, true);
  stale.disconnect(); // the stale flow hangs up: must not end the fresh link
  assert.equal(dev.gatt.connected, true);
  fresh.disconnect();
  assert.equal(dev.gatt.connected, false);

  // the light profile keeps sharing the link (newestConnect guarantee unchanged)
  const light = new ServiceDevice("light-share", [SERVICE]);
  await connect(light);
  await connect(light);
  assert.equal(light.disconnects, 0);
});

const advert = (rssi) => Object.assign(new Event("advertisementreceived"), { rssi });

test("ble: every advertisement's RSSI is noted for 30 s (rssiOf), in waitForAdvertisement and watchAll", async () => {
  // a fresh page session (own module instance): nothing came yet, a browser without watching proves nothing
  const fresh = await import("../lib/ble.js?watching");
  await fresh.watchAll([new FakeDevice("rssi-mute")], 10); // no watchAdvertisements: returns at once
  assert.equal(fresh.watchingWorks(), false, "no advertisement yet: watching unproven");
  const quiet = new FakeDevice("rssi-quiet");
  quiet.watchAdvertisements = async () => {};
  await fresh.watchAll([quiet], 10);
  assert.equal(fresh.watchingWorks(), false, "watching started but nothing came (Android without scan permission)");
  const d = new FakeDevice("rssi-1");
  d.watchAdvertisements = async () => { setTimeout(() => d.dispatchEvent(advert(-71)), 0); };
  assert.equal(rssiOf("rssi-1"), null);
  assert.equal(await waitForAdvertisement(d, 1000), true);
  assert.equal(rssiOf("rssi-1"), -71);
  assert.equal(watchingWorks(), true, "an advertisement came: watching works");
  assert.equal(rssiOf("rssi-1", Date.now() + RSSI_FRESH_MS + 1), null, "stale after 30 s");

  const a = new FakeDevice("rssi-a");
  const b = new FakeDevice("rssi-b");
  let stopped = 0;
  for (const [dev, values] of [[a, [-80, -60]], [b, [-90]]]) {
    dev.watchAdvertisements = async ({ signal }) => {
      signal.addEventListener("abort", () => stopped++);
      values.forEach((v, i) => setTimeout(() => dev.dispatchEvent(advert(v)), i));
    };
  }
  const none = new FakeDevice("rssi-none"); // cannot watch: skipped
  await watchAll([a, b, none], 30);
  assert.equal(rssiOf("rssi-a"), -60, "the last one counts");
  assert.equal(rssiOf("rssi-b"), -90);
  assert.equal(stopped, 2, "watching stops after the time");
  assert.equal(a.listeners.advertisementreceived, 0, "listeners removed");
  noteRssi("rssi-x", undefined);
  assert.equal(rssiOf("rssi-x"), null, "an event without rssi notes nothing");

  const ctrl = new AbortController();
  const c = new FakeDevice("rssi-c");
  c.watchAdvertisements = async () => {};
  const t0 = Date.now();
  const p = watchAll([c], 10000, ctrl.signal);
  ctrl.abort();
  await p;
  assert.ok(Date.now() - t0 < 1000, "abort ends the watch early");
});

test("ble: chooseGatewayNamed offers only the gateway with that name", async () => {
  let asked = null;
  const nav = { bluetooth: { requestDevice: async (o) => { asked = o; return new FakeDevice("named"); } } };
  const d = await chooseGatewayNamed("Athena Gateway A07C", nav);
  assert.deepEqual(asked, { filters: [{ services: [GATEWAY_SERVICE], name: "Athena Gateway A07C" }] });
  assert.equal(cachedLight("named"), d);
});

// Windows: gatt.connect() resolves on a link that is going down; the service lookup then fails like this.
const GONE = "GATT Server is disconnected. Cannot retrieve services. (Re)connect first with `device.gatt.connect`.";
const goneError = () => new DOMException(GONE, "NetworkError");

// A light whose first `fails` service lookups hit a link that just went down.
class DyingLinkDevice extends FakeDevice {
  constructor(id, fails) {
    super(id);
    const dev = this;
    this.fails = fails;
    this.connectedAt = [];
    const connectOrig = this.gatt.connect.bind(this.gatt);
    this.gatt.connect = function () {
      dev.connectedAt.push(Date.now());
      return connectOrig().then((server) => ({
        getPrimaryService: async (uuid) => {
          if (dev.fails > 0) {
            dev.fails--;
            dev.gatt.connected = false;
            throw goneError();
          }
          return server.getPrimaryService(uuid);
        },
      }));
    };
  }
}

test("ble: a setup on a link that just went down is tried once more after RELINK_WAIT_MS", async () => {
  const dev = new DyingLinkDevice("dying-once", 1);
  const t0 = Date.now();
  const c = await connect(dev);
  assert.equal(dev.connects, 2, "one retry");
  assert.ok(dev.connectedAt[1] - dev.connectedAt[0] >= RELINK_WAIT_MS - 20, "the retry waited");
  assert.ok(Date.now() - t0 < RELINK_WAIT_MS + 500);
  assert.equal(c.profile, "light");
  assert.equal(dev.listeners.gattserverdisconnected, 1, "the failed try left no listener");
  assert.equal(dev.tx.listeners.characteristicvaluechanged, 1);
  c.disconnect();
  assert.equal(dev.listeners.gattserverdisconnected, 0);
});

test("ble: a second dropped setup gives up with the browser's error (shown as a short reason)", async () => {
  const dev = new DyingLinkDevice("dying-twice", 2);
  const err = await connect(dev).then(() => null, (e) => e);
  assert.ok(err instanceof DOMException && err.name === "NetworkError");
  assert.equal(dev.connects, 2, "only one retry");
  assert.equal(dev.listeners.gattserverdisconnected || 0, 0);
  assert.equal(dev.tx.listeners.characteristicvaluechanged || 0, 0);
  assert.equal(bleReason(err), "The connection dropped.");
  assert.equal(bleReason(new DOMException("x", "NotFoundError")), "It did not answer.");
  const own = Object.assign(new Error("Gateway busy"), { code: "busy" });
  assert.equal(bleReason(own), null, "our own errors keep their text");

  // a setup that fails on a live link (a missing service) is not retried
  const none = new ServiceDevice("no-service", []);
  await assert.rejects(connect(none), /no such service/);
  assert.equal(none.connects, 1);

  // no retry when the wait would not fit into the budget
  const short = new DyingLinkDevice("dying-short", 1);
  await assert.rejects(connect(short, { connectTimeoutMs: RELINK_WAIT_MS }), { name: "NetworkError" });
  assert.equal(short.connects, 1);
});

test("ble: a newer connect or isCurrent() false during the retry wait cancels the older connect", async () => {
  const dev = new DyingLinkDevice("dying-newer", 1);
  const older = connect(dev).then(() => null, (e) => e);
  await new Promise((r) => setTimeout(r, 50)); // in the retry wait
  const newer = await connect(dev);
  const err = await older;
  assert.equal(err && err.code, "cancelled");
  assert.equal(dev.connects, 2, "the older connect did not try again");
  assert.equal(newer.closed, null, "the newer connection stays open");
  assert.equal(dev.gatt.connected, true);
  assert.equal(dev.listeners.gattserverdisconnected, 1);
  newer.disconnect();

  let current = true;
  const left = new DyingLinkDevice("dying-left", 1);
  const p = connect(left, { isCurrent: () => current }).then(() => null, (e) => e);
  await new Promise((r) => setTimeout(r, 50));
  current = false; // the user left the screen
  assert.equal((await p).code, "cancelled");
  assert.equal(left.connects, 1);
  assert.equal(left.gatt.connected, false);
});

test("ble: after ending its old link a gateway connect waits for the disconnect event (at most DROP_WAIT_MS)", async () => {
  // the event comes late (Windows): gatt.connect() only after it
  const slow = new ServiceDevice("gateway-slow-drop", [GATEWAY_SERVICE]);
  const first = await connect(slow, { profile: "gateway" });
  let droppedAt = 0;
  let connectedAt = 0;
  const connectOrig = slow.gatt.connect.bind(slow.gatt);
  slow.gatt.connect = () => { connectedAt = Date.now(); return connectOrig(); };
  slow.gatt.disconnect = function () {
    slow.disconnects++;
    this.connected = false;
    setTimeout(() => { droppedAt = Date.now(); slow.dispatchEvent(new Event("gattserverdisconnected")); }, 200);
  };
  const second = await connect(slow, { profile: "gateway" });
  assert.ok(droppedAt > 0 && connectedAt >= droppedAt, "connect waited for the old link to go down");
  assert.equal(first.closed !== null, true);
  assert.equal(second.closed, null, "the old link's event does not end the new one");
  assert.equal(slow.listeners.gattserverdisconnected, 1, "the wait left no listener");
  second.disconnect();

  // the event never comes: connect goes on after DROP_WAIT_MS
  const mute = new ServiceDevice("gateway-no-event", [GATEWAY_SERVICE]);
  await connect(mute, { profile: "gateway" });
  mute.gatt.disconnect = function () { mute.disconnects++; this.connected = false; };
  const t0 = Date.now();
  const c = await connect(mute, { profile: "gateway" });
  const waited = Date.now() - t0;
  assert.ok(waited >= DROP_WAIT_MS - 20 && waited < DROP_WAIT_MS + 500, "waited about DROP_WAIT_MS: " + waited);
  assert.equal(c.closed, null);
  assert.equal(mute.listeners.gattserverdisconnected, 1);

  // no live link: no wait
  const idle = new ServiceDevice("gateway-idle", [GATEWAY_SERVICE]);
  const t1 = Date.now();
  await connect(idle, { profile: "gateway" });
  assert.ok(Date.now() - t1 < 100);
});

test("ble: rssiSince only takes an advertisement noted at or after the wait began", () => {
  noteRssi("since-1", -60, 1000);
  assert.equal(rssiSince("since-1", 1000), -60);
  assert.equal(rssiSince("since-1", 999), -60);
  assert.equal(rssiSince("since-1", 1001), null, "older than the wait: no proof");
  assert.equal(rssiSince("since-none", 0), null);
  assert.equal(rssiSince(null, 0), null);
});
