// The firmware update from the app (lib/update.js) against a fake light: the version comparison against dev.fw, the
// install path (Wi-Fi, the Bluetooth warning, a gateway without a Bluetooth offer), the chunk loop with its offsets and
// sealed sizes, Cancel sending fw.cancel, the resume from the light's offset, progress from the "fw" settings event,
// and the home tile hint.

import test from "node:test";
import assert from "node:assert/strict";
import { LightError } from "../lib/client.js";
import {
  CHUNK_MAX, ManifestCache, Updater, bluetoothWarning, checkManifest, checkText, choosePath, compare, fetchImage, imageUrl,
  sendImage, updateHint, versionSeq,
} from "../lib/update.js";

const BLE_MSG_MAX = 4096;
const OLP1_OVERHEAD = 9 + 16; // header and tag of a sealed message
const WORST_ID = Number.MAX_SAFE_INTEGER; // Client ids count up from 1

const SIZE = 3 * CHUNK_MAX + 1000;
const MANIFEST = Object.freeze({
  fw: 1,
  project: "OutdoorLight",
  seq: 12,
  version: "r12-0a1b2c3",
  size: SIZE,
  sha256: "ab".repeat(32),
  sig: "A".repeat(86),
});
const IMAGE = Uint8Array.from({ length: SIZE }, (_, i) => (i * 7) & 0xff);

// A fake light: handlers answer per op (a function of args, or a value; a LightError is thrown), every request is
// logged. fw.begin/fw.chunk/fw.end keep the light's offset as main/fw.c does.
function fakeLight({ wifi = { state: "connected" }, status = { state: "idle" }, failChunkAt = null, failCode = "disconnected", startOffset = 0 } = {}) {
  const light = { log: [], offset: startOffset, received: [], status, cancelled: 0, failChunkAt, failCode };
  light.client = (name = "c1") => ({
    name,
    closed: null,
    async request(op, args) {
      light.log.push([name, op, args]);
      const sealed = Buffer.byteLength(JSON.stringify({ id: WORST_ID, op, args })) + OLP1_OVERHEAD;
      assert.ok(sealed <= BLE_MSG_MAX, op + " fits one sealed message (" + sealed + " B)");
      switch (op) {
        case "wifi.get":
          if (wifi instanceof Error) throw wifi;
          return wifi;
        case "fw.status":
          if (light.status instanceof Error) throw light.status;
          return light.status;
        case "fw.fetch":
          if (light.fetchError) throw light.fetchError;
          return {};
        case "fw.begin":
          return { offset: light.offset, chunk: CHUNK_MAX };
        case "fw.chunk": {
          if (light.failChunkAt !== null && args.off === light.failChunkAt) {
            light.failChunkAt = null;
            throw new LightError(light.failCode, light.failCode);
          }
          if (args.off !== light.offset) throw new LightError("bad_offset", "bad_offset");
          const b = Buffer.from(args.data, "base64url");
          assert.ok(b.length >= 1 && b.length <= CHUNK_MAX, "chunk size " + b.length);
          light.received.push([args.off, b.length]);
          light.offset += b.length;
          if (light.onChunk) light.onChunk(light.offset);
          return { offset: light.offset };
        }
        case "fw.end":
          return { restart: true, message: "Update installed. The light restarts." };
        case "fw.cancel":
          light.cancelled++;
          return { message: "Update cancelled." };
        default:
          throw new LightError("unknown_op", op);
      }
    },
  });
  return light;
}

const ops = (light) => light.log.map(([, op]) => op);

/* ---- versions */

test("versionSeq reads r<seq>-<sha7> and gives 0 for anything else", () => {
  assert.equal(versionSeq("r12-0a1b2c3"), 12);
  assert.equal(versionSeq("r4294967295-0a1b2c3"), 4294967295);
  assert.equal(versionSeq("r4294967296-0a1b2c3"), 0);
  for (const v of ["", "dev", "v1.0", "r12-0A1B2C3", "r12-0a1b2c", "r-0a1b2c3", "12-0a1b2c3", "r12-0a1b2c3-dirty", null, 12]) {
    assert.equal(versionSeq(v), 0, String(v));
  }
});

test("the manifest is compared against the light's dev.fw", () => {
  assert.equal(compare(MANIFEST, "r11-1234567"), "newer");
  assert.equal(compare(MANIFEST, "r12-1234567"), "same");
  assert.equal(compare(MANIFEST, "r13-1234567"), "older");
  assert.equal(compare(MANIFEST, "a1b2c3d-dirty"), "newer"); // a local build is seq 0
  assert.equal(compare(null, "r11-1234567"), "unknown");
  assert.equal(checkText(MANIFEST, "r11-1234567"), "Update r12 available.");
  assert.equal(checkText(MANIFEST, "r12-1234567"), "Up to date.");
  assert.equal(checkText(MANIFEST, "r13-1234567"), "Up to date.");
  assert.equal(checkText(null, "r11-1234567"), "Could not check for updates.");
  assert.equal(checkText(MANIFEST, "r11-1234567", true), "Could not check for updates.");
});

test("checkManifest keeps the known fields and refuses a broken manifest", () => {
  assert.deepEqual(checkManifest({ ...MANIFEST, extra: 1 }), { ...MANIFEST });
  const bad = [
    null, "x", { ...MANIFEST, fw: 2 }, { ...MANIFEST, project: "" }, { ...MANIFEST, seq: 0 }, { ...MANIFEST, seq: 1.5 },
    { ...MANIFEST, seq: 13 }, { ...MANIFEST, version: "dev" }, { ...MANIFEST, size: 0 }, { ...MANIFEST, sha256: "AB".repeat(32) },
    { ...MANIFEST, sha256: "ab" }, { ...MANIFEST, sig: "A".repeat(85) }, { ...MANIFEST, sig: "A".repeat(85) + "=" },
  ];
  for (const m of bad) assert.throws(() => checkManifest(m), TypeError, JSON.stringify(m));
});

test("fetchImage loads fw/<project>-r<seq>.bin and refuses a wrong size", async () => {
  assert.equal(imageUrl(MANIFEST), "./fw/OutdoorLight-r12.bin");
  const urls = [];
  const ok = async (url) => { urls.push(url); return { ok: true, arrayBuffer: async () => IMAGE.buffer.slice(0) }; };
  assert.deepEqual(await fetchImage(MANIFEST, ok), IMAGE);
  assert.deepEqual(urls, ["./fw/OutdoorLight-r12.bin"]);
  const short = async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(10) });
  await assert.rejects(fetchImage(MANIFEST, short), (e) => e.code === "download_failed");
  const missing = async () => ({ ok: false, status: 404 });
  await assert.rejects(fetchImage(MANIFEST, missing), (e) => e.code === "download_failed");
});

/* ---- install path */

test("choosePath: Wi-Fi first, Bluetooth directly or over a relay, nothing through a gateway's Wi-Fi without Wi-Fi", () => {
  assert.equal(choosePath({ state: "connected" }, { id: "gw" }, true), "wifi");
  assert.equal(choosePath({ state: "setup" }, { id: "gw" }, true), "bluetooth");
  assert.equal(choosePath(null, { id: "gw" }, true), "bluetooth");
  assert.equal(choosePath(null, null, true), "bluetooth");
  assert.equal(choosePath({ state: "connected" }, null), "wifi");
  assert.equal(choosePath({ state: "connected" }, { id: "gw" }), "wifi");
  assert.equal(choosePath({ state: "setup" }, null), "bluetooth");
  assert.equal(choosePath(null, null), "bluetooth");
  assert.equal(choosePath({ state: "connecting" }, { id: "gw" }), "none");
  assert.equal(choosePath(null, { id: "gw" }), "none");
});

async function loaded(light, opts = {}) {
  const u = new Updater({ client: light.client(), getManifest: async () => MANIFEST, ...opts });
  light.status = opts.status || { state: "idle", version: "r11-1234567" };
  await u.load();
  return u;
}

test("load reads fw.status and the manifest; a failed check says so", async () => {
  const light = fakeLight();
  const u = await loaded(light);
  assert.equal(u.view.version, "r11-1234567");
  assert.equal(u.view.check, "newer");
  assert.ok(u.available());
  const up = await loaded(fakeLight(), { status: { state: "idle", version: "r12-1234567", unconfirmed: true } });
  assert.equal(up.view.check, "same");
  assert.equal(up.view.unconfirmed, true);
  assert.ok(!up.available());
  const failed = new Updater({ client: fakeLight().client(), getManifest: async () => { throw new Error("offline"); } });
  await failed.load();
  assert.equal(failed.view.check, "failed");
  assert.ok(!failed.available());
});

test("Install with Wi-Fi asks the light to download the manifest's seq", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const u = await loaded(light);
  await u.install();
  assert.deepEqual(light.log.filter(([, op]) => op === "fw.fetch").map(([, , a]) => a), [{ seq: 12 }]);
  assert.equal(u.view.phase, "fetching");
  await u.install(); // a second tap does nothing while it runs
  assert.equal(ops(light).filter((o) => o === "fw.fetch").length, 1);
});

test("Install without Wi-Fi on a direct connection shows the Bluetooth warning and sends nothing", async () => {
  const light = fakeLight({ wifi: { state: "setup" } });
  const u = await loaded(light);
  await u.install();
  assert.equal(u.view.phase, "ask");
  assert.equal(u.view.ask, bluetoothWarning(SIZE));
  assert.match(u.view.ask, /about 1 minute;/);
  assert.ok(!ops(light).some((o) => o.startsWith("fw.") && o !== "fw.status"));
  u.dismiss();
  assert.equal(u.view.phase, "idle");
  assert.equal(u.view.ask, "");
});

test("Install through a gateway without Wi-Fi offers no Bluetooth", async () => {
  const light = fakeLight({ wifi: { state: "setup" } });
  const u = await loaded(light, { via: { id: "gw-id-1" } });
  await u.install();
  assert.equal(u.view.phase, "failed");
  assert.equal(u.view.ask, "");
  assert.match(u.view.message, /next to the light/);
  assert.ok(!ops(light).includes("fw.fetch"));
  await assert.rejects(u.sendBluetooth(), (e) => e.code === "ble_only");
  assert.ok(!ops(light).includes("fw.begin"));
});

test("fw.fetch answering no_wifi falls back to the warning directly, not through a gateway", async () => {
  const direct = fakeLight({ wifi: { state: "connected" } });
  direct.fetchError = new LightError("no_wifi", "The light is not on the Wi-Fi.");
  const u = await loaded(direct);
  await u.install();
  assert.equal(u.view.phase, "ask");
  const gw = fakeLight({ wifi: { state: "connected" } });
  gw.fetchError = new LightError("no_wifi", "The light is not on the Wi-Fi.");
  const g = await loaded(gw, { via: { id: "gw-id-1" } });
  await g.install();
  assert.equal(g.view.phase, "failed");
  assert.equal(g.view.message, "The light is not on the Wi-Fi.");
});

test("through a gateway's relay: Wi-Fi first, else the Bluetooth warning for the relay, and the transfer runs", async () => {
  const wifi = fakeLight({ wifi: { state: "connected" } });
  const w = await loaded(wifi, { via: { id: "gw1" }, relay: true });
  await w.install();
  assert.equal(w.view.phase, "fetching", "fw.fetch is preferred over the relay too");
  assert.ok(ops(wifi).includes("fw.fetch"));

  const light = fakeLight({ wifi: { state: "setup" } });
  let restarted = null;
  const u = await loaded(light, { via: { id: "gw1" }, relay: true, getImage: async () => IMAGE, onRestart: (d) => { restarted = d; } });
  await u.install();
  assert.equal(u.view.phase, "ask");
  assert.equal(u.view.ask, bluetoothWarning(SIZE, undefined, true));
  assert.match(u.view.ask, /near the gateway/);
  await u.sendBluetooth();
  assert.ok(ops(light).includes("fw.begin") && ops(light).includes("fw.end"));
  assert.ok(restarted);

  const nf = fakeLight({ wifi: { state: "connected" } });
  nf.fetchError = new LightError("no_wifi", "The light is not on the Wi-Fi.");
  const g = await loaded(nf, { via: { id: "gw1" }, relay: true });
  await g.install();
  assert.equal(g.view.phase, "ask", "a failed fetch falls back to the relay");

  const off = fakeLight({ wifi: new LightError("timeout", "x") });
  const o = await loaded(off, { via: { id: "gw1" }, relay: true });
  await o.install();
  assert.equal(o.view.phase, "ask");
  assert.ok(!new Updater({ client: off.client(), relay: true }).relay, "relay needs a gateway");
});

/* ---- the chunk loop */

test("sendImage sends fw.begin, every piece at the light's offset (at most 2880 B, sealed at most 4096 B), fw.end", async () => {
  const light = fakeLight();
  const seen = [];
  const r = await sendImage({ client: light.client(), manifest: MANIFEST, image: IMAGE, onProgress: (p) => seen.push(p) });
  assert.deepEqual(ops(light), ["fw.begin", "fw.chunk", "fw.chunk", "fw.chunk", "fw.chunk", "fw.end"]);
  assert.deepEqual(light.log[0][2], { manifest: MANIFEST });
  assert.deepEqual(light.received, [[0, CHUNK_MAX], [CHUNK_MAX, CHUNK_MAX], [2 * CHUNK_MAX, CHUNK_MAX], [3 * CHUNK_MAX, 1000]]);
  assert.equal(light.offset, SIZE);
  assert.deepEqual(r.data, { restart: true, message: "Update installed. The light restarts." });
  assert.deepEqual(seen, [0, 1, 2, 3].map((n) => Math.floor((n * CHUNK_MAX * 100) / SIZE)).concat(100));
  // the received bytes are the image
  const got = Buffer.concat(light.log.filter(([, op]) => op === "fw.chunk").map(([, , a]) => Buffer.from(a.data, "base64url")));
  assert.deepEqual(new Uint8Array(got), IMAGE);
});

test("the largest piece at the largest offset still fits one sealed message", () => {
  const data = Buffer.alloc(CHUNK_MAX, 0xff).toString("base64url");
  const sealed = Buffer.byteLength(JSON.stringify({ id: WORST_ID, op: "fw.chunk", args: { off: 4294967295, data } })) + OLP1_OVERHEAD;
  assert.ok(sealed <= BLE_MSG_MAX, sealed + " B");
});

test("sendImage starts at the offset fw.begin answers and refuses an image that does not match", async () => {
  const light = fakeLight({ startOffset: 2 * CHUNK_MAX });
  await sendImage({ client: light.client(), manifest: MANIFEST, image: IMAGE });
  assert.deepEqual(light.received, [[2 * CHUNK_MAX, CHUNK_MAX], [3 * CHUNK_MAX, 1000]]);
  await assert.rejects(sendImage({ client: light.client(), manifest: MANIFEST, image: IMAGE.subarray(1) }), TypeError);
});

test("a dropped connection connects again once and resumes from the light's offset", async () => {
  const light = fakeLight({ failChunkAt: 2 * CHUNK_MAX, failCode: "disconnected" });
  let reconnects = 0;
  const r = await sendImage({
    client: light.client("c1"),
    manifest: MANIFEST,
    image: IMAGE,
    reconnect: async () => { reconnects++; return light.client("c2"); },
  });
  assert.equal(reconnects, 1);
  assert.equal(r.client.name, "c2");
  assert.deepEqual(light.log.map(([n, op]) => n + ":" + op), [
    "c1:fw.begin", "c1:fw.chunk", "c1:fw.chunk", "c1:fw.chunk", "c2:fw.begin", "c2:fw.chunk", "c2:fw.chunk", "c2:fw.end",
  ]);
  assert.deepEqual(light.received, [[0, CHUNK_MAX], [CHUNK_MAX, CHUNK_MAX], [2 * CHUNK_MAX, CHUNK_MAX], [3 * CHUNK_MAX, 1000]]);
});

test("a timeout resumes on the same connection from the offset the light reports", async () => {
  const light = fakeLight();
  // the piece at 2880 arrives but its answer is lost: the light is already at 5760
  const c = light.client();
  const inner = c.request.bind(c);
  let lost = false;
  c.request = async (op, args) => {
    const a = await inner(op, args);
    if (op === "fw.chunk" && args.off === CHUNK_MAX && !lost) {
      lost = true;
      throw new LightError("timeout", "The light did not answer in time");
    }
    return a;
  };
  await sendImage({ client: c, manifest: MANIFEST, image: IMAGE });
  assert.deepEqual(ops(light), ["fw.begin", "fw.chunk", "fw.chunk", "fw.begin", "fw.chunk", "fw.chunk", "fw.end"]);
  assert.deepEqual(light.received.map(([o]) => o), [0, CHUNK_MAX, 2 * CHUNK_MAX, 3 * CHUNK_MAX]);
});

test("only one resume; other errors end the transfer at once", async () => {
  const twice = fakeLight({ failChunkAt: CHUNK_MAX, failCode: "timeout" });
  twice.onChunk = (off) => { if (off === 2 * CHUNK_MAX) twice.failChunkAt = 2 * CHUNK_MAX; };
  await assert.rejects(sendImage({ client: twice.client(), manifest: MANIFEST, image: IMAGE }), (e) => e.code === "timeout");
  assert.ok(!ops(twice).includes("fw.end"));
  const noReconnect = fakeLight({ failChunkAt: CHUNK_MAX, failCode: "disconnected" });
  await assert.rejects(sendImage({ client: noReconnect.client(), manifest: MANIFEST, image: IMAGE }), (e) => e.code === "disconnected");
  const other = fakeLight({ failChunkAt: 0, failCode: "write_failed" });
  await assert.rejects(sendImage({ client: other.client(), manifest: MANIFEST, image: IMAGE }), (e) => e.code === "write_failed");
  assert.deepEqual(ops(other), ["fw.begin", "fw.chunk"]);
});

/* ---- Cancel */

test("Cancel during the Bluetooth transfer sends fw.cancel and changes nothing", async () => {
  const light = fakeLight({ wifi: { state: "setup" } });
  const restarts = [];
  const u = await loaded(light, { getImage: async () => IMAGE, onRestart: (d) => restarts.push(d) });
  await u.install();
  assert.equal(u.view.phase, "ask");
  light.onChunk = (off) => { if (off === CHUNK_MAX) u.cancel(); };
  await assert.rejects(u.sendBluetooth(), (e) => e.code === "cancelled");
  assert.equal(light.cancelled, 1);
  assert.deepEqual(ops(light).slice(-3), ["fw.begin", "fw.chunk", "fw.cancel"]);
  assert.ok(!ops(light).includes("fw.end"));
  assert.equal(u.view.phase, "idle");
  assert.equal(u.view.message, "Update cancelled. Nothing was changed.");
  assert.deepEqual(restarts, []);
});

test("Cancel during the light's download sends fw.cancel; its status event ends the run", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const u = await loaded(light);
  await u.install();
  assert.equal(u.view.phase, "fetching");
  await u.cancel();
  assert.equal(light.cancelled, 1);
  light.status = { state: "idle", version: "r11-1234567" };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.view.phase, "idle");
  assert.equal(u.view.message, "Download cancelled. Nothing was changed.");
});

test("a finished Bluetooth transfer calls onRestart with the fw.end reply", async () => {
  const light = fakeLight({ wifi: { state: "setup" } });
  const restarts = [];
  const progress = [];
  const u = await loaded(light, { getImage: async () => IMAGE, onRestart: (d) => restarts.push(d) });
  await u.install();
  const data = await u.sendBluetooth({ onProgress: (p) => progress.push(p) });
  assert.deepEqual(data, { restart: true, message: "Update installed. The light restarts." });
  assert.deepEqual(restarts, [data]);
  assert.equal(u.view.phase, "done");
  assert.equal(progress.at(-1), 100);
});

/* ---- progress from the "fw" event */

test("the settings event \"fw\" reads fw.status: progress, the check, done, and a failure", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const restarts = [];
  const u = await loaded(light, { onRestart: (d) => restarts.push(d) });
  await u.install();
  const reads = () => ops(light).filter((o) => o === "fw.status").length;
  const before = reads();
  await u.event({ ev: "settings", ids: ["name"] });
  await u.event({ ev: "state" });
  assert.equal(reads(), before, "other events do not read fw.status");
  light.status = { state: "download", progress: 40 };
  await u.event({ ev: "settings", ids: ["wifi", "fw"] });
  assert.equal(u.view.phase, "fetching");
  assert.equal(u.view.progress, 40);
  light.status = { state: "verify", progress: 100 };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.match(u.view.message, /checks the update/);
  light.status = { state: "done", progress: 100 };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.view.phase, "done");
  assert.equal(restarts.length, 1);

  const f = fakeLight({ wifi: { state: "connected" } });
  const v = await loaded(f, { via: { id: "gw-id-1" } });
  await v.install();
  f.status = { state: "failed", error: { code: "bad_signature", message: "The update is not signed by the maker" } };
  await v.event({ ev: "settings", ids: ["fw"] });
  assert.equal(v.view.phase, "failed");
  assert.equal(v.view.message, "The update is not signed by the maker");
});

test("a failed download on a direct connection offers Bluetooth", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const u = await loaded(light);
  await u.install();
  light.status = { state: "failed", error: { code: "download_failed", message: "The light could not download the update" } };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.view.phase, "ask");
  assert.match(u.view.ask, /^The light could not download the update\. Updating over Bluetooth/);
});

test("a failed download through a gateway offers no Bluetooth, and sendBluetooth refuses there", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const u = await loaded(light, { via: { id: "gw1" } });
  await u.install();
  assert.equal(u.view.phase, "fetching");
  light.status = { state: "failed", error: { code: "download_failed", message: "The light could not download the update" } };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.view.phase, "failed");
  assert.equal(u.view.ask, "");
  await assert.rejects(u.sendBluetooth(), (e) => e.code === "ble_only");
  assert.ok(!ops(light).some((op) => op.startsWith("fw.begin") || op === "fw.chunk"), "nothing sent over a gateway");
});

test("fw.fetch answering download_failed through a gateway fails without a Bluetooth offer", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  light.fetchError = new LightError("download_failed", "The light could not download the update");
  const u = await loaded(light, { via: { id: "gw1" } });
  await u.install();
  assert.equal(u.view.phase, "failed");
  assert.equal(u.view.ask, "");
});

test("downloading() holds only while the light downloads: a failure or a cancel releases it", async () => {
  const light = fakeLight({ wifi: { state: "connected" } });
  const u = await loaded(light);
  assert.equal(u.downloading(), false);
  await u.install();
  assert.equal(u.downloading(), true);
  light.status = { state: "failed", error: { code: "bad_signature", message: "x" } };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.downloading(), false);
  // a drop afterwards is a plain drop (app.js goes home), not a restart
  const restarts = [];
  u.onRestart = (d) => restarts.push(d);
  u.lost({ code: "disconnected" });
  assert.equal(u.view.phase, "failed");
  assert.deepEqual(restarts, []);

  const c = fakeLight({ wifi: { state: "connected" } });
  const v = await loaded(c);
  await v.install();
  await v.cancel();
  c.status = { state: "idle" };
  await v.event({ ev: "settings", ids: ["fw"] });
  assert.equal(v.downloading(), false);
});

test("a failed wifi.get does not claim the light has no Wi-Fi; through a gateway there is no Bluetooth offer", async () => {
  const gw = fakeLight({ wifi: new LightError("timeout", "The light did not answer in time") });
  const g = await loaded(gw, { via: { id: "gw1" } });
  await g.install();
  assert.equal(g.view.phase, "failed");
  assert.equal(g.view.ask, "");
  assert.equal(g.view.message, "Could not read the light's Wi-Fi status. Please try again.");
  assert.ok(!ops(gw).includes("fw.fetch"));
  const direct = fakeLight({ wifi: new LightError("timeout", "The light did not answer in time") });
  const d = await loaded(direct);
  await d.install();
  assert.equal(d.view.phase, "ask");
  assert.match(d.view.ask, /^The light's Wi-Fi status could not be read\. Updating over Bluetooth/);
  assert.doesNotMatch(d.view.ask, /has no Wi-Fi/);
});

test("Update over Bluetooth reads the manifest again and sends the fresh one", async () => {
  const fresh = { ...MANIFEST, sha256: "cd".repeat(32), sig: "B".repeat(86) };
  let calls = 0;
  const light = fakeLight({ wifi: { state: "setup" } });
  const images = [];
  const u = await loaded(light, {
    getManifest: async () => (++calls === 1 ? MANIFEST : fresh),
    getImage: async (m) => { images.push(m); return IMAGE; },
  });
  await u.install();
  await u.sendBluetooth();
  assert.equal(calls, 2);
  assert.deepEqual(images, [fresh]);
  assert.deepEqual(light.log.find(([, op]) => op === "fw.begin")[2], { manifest: fresh });
  assert.deepEqual(u.view.manifest, fresh);
});

test("Update over Bluetooth stops before sending when the fresh manifest is not newer or cannot be read", async () => {
  const old = fakeLight({ wifi: { state: "setup" } });
  let n = 0;
  const u = await loaded(old, { getManifest: async () => (++n === 1 ? MANIFEST : { ...MANIFEST, seq: 11, version: "r11-0a1b2c3" }), getImage: async () => IMAGE });
  await u.install();
  await assert.rejects(u.sendBluetooth(), (e) => e.code === "not_newer");
  assert.equal(u.view.phase, "failed");
  assert.equal(u.view.check, "same");
  assert.ok(!ops(old).includes("fw.begin"));
  const off = fakeLight({ wifi: { state: "setup" } });
  let k = 0;
  const v = await loaded(off, { getManifest: async () => { if (++k === 1) return MANIFEST; throw new Error("offline"); }, getImage: async () => IMAGE });
  await v.install();
  await assert.rejects(v.sendBluetooth(), (e) => e.code === "download_failed");
  assert.equal(v.view.phase, "failed");
  assert.ok(!ops(off).includes("fw.begin"));
});

test("another phone's update shows as running and ends with its status", async () => {
  const light = fakeLight();
  const u = await loaded(light, { status: { state: "receive", progress: 30, version: "r11-1234567" } });
  assert.equal(u.view.phase, "running");
  assert.equal(u.view.progress, 30);
  await u.install();
  assert.ok(!ops(light).includes("wifi.get"), "Install does nothing while another update runs");
  light.status = { state: "idle" };
  await u.event({ ev: "settings", ids: ["fw"] });
  assert.equal(u.view.phase, "idle");
});

test("no fw.status reads during the own Bluetooth transfer; a lost light while downloading means it restarts", async () => {
  const light = fakeLight({ wifi: { state: "setup" } });
  const u = await loaded(light, { getImage: async () => IMAGE });
  await u.install();
  let reads = 0;
  light.onChunk = () => { u.event({ ev: "settings", ids: ["fw"] }); };
  const count = () => ops(light).filter((o) => o === "fw.status").length;
  const before = count();
  await u.sendBluetooth();
  reads = count() - before;
  assert.equal(reads, 0);

  const w = fakeLight({ wifi: { state: "connected" } });
  const restarts = [];
  const v = await loaded(w, { onRestart: (d) => restarts.push(d) });
  v.lost({ code: "disconnected" });
  assert.equal(restarts.length, 0, "not while idle");
  await v.install();
  v.lost({ code: "disconnected" });
  assert.equal(v.view.phase, "done");
  assert.equal(restarts.length, 1);
});

/* ---- the home tile */

test("updateHint: admin phones, lights with the update ops, a newer manifest than the last known version", () => {
  const light = { role: "admin", fw_app: true, fw: "r11-1234567" };
  assert.equal(updateHint(light, null, MANIFEST), true);
  assert.equal(updateHint({ ...light, fw: "r12-1234567" }, null, MANIFEST), false);
  assert.equal(updateHint({ ...light, role: "user" }, null, MANIFEST), false);
  assert.equal(updateHint({ ...light, fw_app: false }, null, MANIFEST), false);
  assert.equal(updateHint({ ...light, fw_app: undefined }, null, MANIFEST), false);
  assert.equal(updateHint({ ...light, fw: undefined }, null, MANIFEST), false);
  assert.equal(updateHint(light, null, null), false);
  // a fresh gateway.lan entry knows the newer version
  assert.equal(updateHint(light, { dev: "x", fw: "r12-1234567" }, MANIFEST), false);
  assert.equal(updateHint({ ...light, fw: "r12-1234567" }, { dev: "x", fw: "r11-1234567" }, MANIFEST), true);
  assert.equal(updateHint(light, { dev: "x" }, MANIFEST), true);
});

test("ManifestCache fetches at most once per 30 minutes, a failure counts too", async () => {
  let t = 0;
  let calls = 0;
  let fail = false;
  const cache = new ManifestCache(async () => { calls++; if (fail) throw new Error("offline"); return MANIFEST; }, { now: () => t });
  const [a, b] = await Promise.all([cache.get(), cache.get()]);
  assert.equal(a, MANIFEST);
  assert.equal(b, MANIFEST);
  assert.equal(calls, 1, "one fetch at a time");
  t = 29 * 60 * 1000;
  assert.equal(await cache.get(), MANIFEST);
  assert.equal(calls, 1);
  t = 30 * 60 * 1000;
  fail = true;
  assert.equal(await cache.get(), null);
  assert.equal(calls, 2);
  t += 60 * 1000;
  assert.equal(await cache.get(), null);
  assert.equal(calls, 2, "a failure waits too");
  cache.set(MANIFEST); // the Firmware card's fresh manifest
  assert.equal(await cache.get(), MANIFEST);
  assert.equal(calls, 2);
});
