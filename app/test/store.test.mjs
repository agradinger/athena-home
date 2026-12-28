// IndexedDB upgrades to DB_VERSION 4 (lib/store.js) against a small in-memory IndexedDB: the saved lights survive,
// gateways move to the store by id (old rows become legacy rows), a fresh install gets both stores; adoptGateway and
// gatewaysToDrop merge duplicates; version 3 rows survive the upgrade to 4 (account, pending_drop).

import test from "node:test";
import assert from "node:assert/strict";

// Just enough of IndexedDB for store.js: open with versions and onupgradeneeded (with its versionchange transaction,
// open succeeds only after it completed), object stores with a keyPath, create and delete of stores, transactions
// with getAll/get/put/delete, request onsuccess, and oncomplete once every request has settled.
class FakeIndexedDB {
  constructor() {
    this.dbs = new Map(); // name -> { version, stores: Map(name -> { keyPath, data: Map }) }
    this.conns = []; // every connection handed out by open()
  }

  // Another tab opens a newer version: every open connection gets versionchange.
  versionChange() {
    for (const c of this.conns) if (!c.closed && c.onversionchange) c.onversionchange();
  }

  seed(name, version, stores) {
    const db = { version, stores: new Map() };
    for (const [s, { keyPath, rows }] of Object.entries(stores)) {
      db.stores.set(s, { keyPath, data: new Map(rows.map((r) => [r[keyPath], structuredClone(r)])) });
    }
    this.dbs.set(name, db);
  }

  open(name, version) {
    const req = {};
    setTimeout(() => {
      let db = this.dbs.get(name);
      if (!db) {
        db = { version: 0, stores: new Map() };
        this.dbs.set(name, db);
      }
      if (version < db.version) {
        req.error = new Error("VersionError");
        if (req.onerror) req.onerror();
        return;
      }
      req.result = this.connection(db);
      const success = () => { req.transaction = null; if (req.onsuccess) req.onsuccess(); };
      if (version > db.version) {
        const oldVersion = db.version;
        db.version = version;
        const tx = this.transaction(db, null);
        req.transaction = tx;
        tx.oncomplete = success;
        if (req.onupgradeneeded) req.onupgradeneeded({ oldVersion, newVersion: version });
        tx.start();
      } else {
        success();
      }
    }, 0);
    return req;
  }

  // A transaction on the given store names (null: every store, the versionchange transaction).
  transaction(db, names) {
    let pending = 0;
    let started = false;
    const tx = { oncomplete: null };
    const settle = () => { if (started && pending === 0) setTimeout(() => { if (pending === 0 && tx.oncomplete) { const f = tx.oncomplete; tx.oncomplete = null; f(); } }, 0); };
    const request = (fn) => {
      const r = { result: undefined, onsuccess: null };
      pending++;
      setTimeout(() => {
        r.result = fn();
        if (r.onsuccess) r.onsuccess();
        pending--;
        settle();
      }, 0);
      return r;
    };
    tx.start = () => { started = true; settle(); };
    tx.storeOps = (n) => {
      if (names && !names.includes(n)) throw new Error("NotFoundError: not in this transaction: " + n);
      const st = () => {
        const x = db.stores.get(n);
        if (!x) throw new Error("NotFoundError: " + n);
        return x;
      };
      st();
      return {
        getAll: () => request(() => [...st().data.values()].map((v) => structuredClone(v))),
        get: (k) => request(() => (st().data.has(k) ? structuredClone(st().data.get(k)) : undefined)),
        put: (v) => { const c = structuredClone(v); return request(() => { st().data.set(c[st().keyPath], c); return c[st().keyPath]; }); },
        delete: (k) => request(() => { st().data.delete(k); }),
      };
    };
    tx.objectStore = tx.storeOps;
    return tx;
  }

  connection(db) {
    const conn = {
      closed: false,
      onversionchange: null,
      close: () => { conn.closed = true; },
      objectStoreNames: { contains: (n) => db.stores.has(n) },
      createObjectStore: (n, { keyPath }) => {
        if (db.stores.has(n)) throw new Error("ConstraintError");
        db.stores.set(n, { keyPath, data: new Map() });
        const tx = this.transaction(db, null);
        tx.start();
        return tx.storeOps(n);
      },
      deleteObjectStore: (n) => {
        if (!db.stores.has(n)) throw new Error("NotFoundError: " + n);
        db.stores.delete(n);
      },
      transaction: (n) => {
        if (conn.closed) throw new Error("InvalidStateError: connection closed");
        const names = Array.isArray(n) ? n : [n];
        for (const x of names) if (!db.stores.has(x)) throw new Error("NotFoundError: " + x);
        const tx = this.transaction(db, names);
        setTimeout(() => tx.start(), 0); // requests are made synchronously after transaction()
        return tx;
      },
    };
    this.conns.push(conn);
    return conn;
  }
}

// structuredClone cannot copy a real CryptoKey into the fake; a stand-in with extractable: false is enough here.
const LIGHT = { dev_id: "3c84279a1f60", name: "Balcony", ble_id: "light-ble", phone_id: "0011223344556677", key: { extractable: false }, role: "admin" };

const GW = (id, ble_id, name) => ({ id, ble_id, name });
const byId = (rows) => [...rows].sort((a, b) => (a.id < b.id ? -1 : 1));

test("store: an upgrade from version 1 keeps the lights and adds the gateways by id", async () => {
  const idb = new FakeIndexedDB();
  idb.seed("outdoor-light-app", 1, { lights: { keyPath: "dev_id", rows: [LIGHT] } });
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?upgrade1");
  assert.deepEqual(await store.listLights(), [LIGHT]);
  assert.deepEqual(await store.listGateways(), []);
  assert.equal(idb.dbs.get("outdoor-light-app").version, 4);
  assert.equal(idb.dbs.get("outdoor-light-app").stores.get("gateways").keyPath, "id");
});

test("store: an upgrade from version 2 turns each gateway into a legacy row (same names stay two rows)", async () => {
  const idb = new FakeIndexedDB();
  idb.seed("outdoor-light-app", 2, {
    lights: { keyPath: "dev_id", rows: [LIGHT] },
    gateways: { keyPath: "ble_id", rows: [{ ble_id: "ble-a", name: "Athena Gateway 0A1B" }, { ble_id: "ble-b", name: "Athena Gateway 0A1B" }] },
  });
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?upgrade2");
  assert.deepEqual(byId(await store.listGateways()), [
    GW("legacy:ble-a", "ble-a", "Athena Gateway 0A1B"),
    GW("legacy:ble-b", "ble-b", "Athena Gateway 0A1B"),
  ]);
  assert.deepEqual(await store.listLights(), [LIGHT], "lights untouched");
  assert.equal(idb.dbs.get("outdoor-light-app").stores.get("gateways").keyPath, "id");
});

test("store: a fresh install gets both stores; put, list and delete gateways by id", async () => {
  const idb = new FakeIndexedDB();
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?fresh");
  assert.deepEqual(await store.listLights(), []);
  assert.deepEqual(await store.listGateways(), []);
  assert.deepEqual([...idb.dbs.get("outdoor-light-app").stores.keys()].sort(), ["account", "gateways", "lights", "pending_drop"]);
  await store.putGateway({ id: "001aff09a07b", ble_id: "ble-1", name: "Athena Gateway A07B", extra: "dropped" });
  assert.deepEqual(await store.listGateways(), [GW("001aff09a07b", "ble-1", "Athena Gateway A07B")]);
  assert.throws(() => store.putGateway({ ble_id: "ble-2", name: "x" }), TypeError);
  assert.throws(() => store.putGateway({ id: "x", ble_id: "", name: "x" }), TypeError);
  await store.deleteGateway("001aff09a07b");
  assert.deepEqual(await store.listGateways(), []);
});

test("store: putLight needs phone_id and key, except on a trusted light without both (Lights rows)", async () => {
  globalThis.indexedDB = new FakeIndexedDB();
  const store = await import("../lib/store.js?keyless");
  await store.putLight(LIGHT);
  const { phone_id, key, ...bare } = LIGHT;
  await store.putLight({ ...bare, role: "user", trusted: true });
  assert.deepEqual(await store.listLights(), [{ ...bare, role: "user", trusted: true }]);
  assert.throws(() => store.putLight(bare), TypeError, "not trusted: the paired key is needed");
  assert.throws(() => store.putLight({ ...bare, trusted: true, phone_id }), TypeError, "half a pairing");
  assert.throws(() => store.putLight({ ...bare, trusted: true, key }), TypeError);
  assert.throws(() => store.putLight({ ...LIGHT, key: { extractable: true } }), TypeError);
  assert.throws(() => store.putLight({ ...bare, trusted: true, role: "" }), TypeError);
});

test("store: adoptGateway replaces the same id and legacy rows of the same name or ble_id, keeps others", async () => {
  const idb = new FakeIndexedDB();
  idb.seed("outdoor-light-app", 3, {
    lights: { keyPath: "dev_id", rows: [LIGHT] },
    gateways: {
      keyPath: "id",
      rows: [
        GW("legacy:ble-a", "ble-a", "Athena Gateway A07B"),
        GW("legacy:ble-b", "ble-b", "Athena Gateway A07B"),
        GW("legacy:ble-old", "ble-new", "Renamed"),
        GW("legacy:ble-c", "ble-c", "Athena Gateway 0C0C"),
        GW("aabbccddeeff", "ble-d", "Athena Gateway EEFF"),
      ],
    },
  });
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?adopt");
  const row = await store.adoptGateway({ id: "001aff09a07b", ble_id: "ble-new", name: "Athena Gateway A07B" });
  assert.deepEqual(row, GW("001aff09a07b", "ble-new", "Athena Gateway A07B"));
  assert.deepEqual(byId(await store.listGateways()), [
    GW("001aff09a07b", "ble-new", "Athena Gateway A07B"),
    GW("aabbccddeeff", "ble-d", "Athena Gateway EEFF"),
    GW("legacy:ble-c", "ble-c", "Athena Gateway 0C0C"),
  ]);
  // a new permission (new ble_id) for a known id: still one row
  await store.adoptGateway({ id: "aabbccddeeff", ble_id: "ble-e", name: "Athena Gateway EEFF" });
  assert.equal((await store.listGateways()).filter((g) => g.id === "aabbccddeeff").length, 1);
  assert.equal((await store.listGateways()).find((g) => g.id === "aabbccddeeff").ble_id, "ble-e");
  // old firmware without id: a legacy id; a real row of the same name is not touched
  await store.adoptGateway({ id: "legacy:ble-x", ble_id: "ble-x", name: "Athena Gateway EEFF" });
  assert.equal((await store.listGateways()).length, 4);
  await assert.rejects(() => store.adoptGateway({ id: "", ble_id: "b", name: "n" }), TypeError);
  assert.deepEqual(await store.listLights(), [LIGHT], "lights untouched");
});

test("gatewaysReplacedBy and gatewaysToDrop (pure)", async () => {
  const { gatewaysReplacedBy, gatewaysToDrop } = await import("../lib/store.js?pure");
  const rows = [
    GW("legacy:b2", "b2", "Athena Gateway 0A1B"),
    GW("legacy:b1", "b1", "Athena Gateway 0A1B"),
    GW("legacy:b3", "b3", "Athena Gateway 0A1B"),
    GW("legacy:c1", "c1", "Athena Gateway 0C0C"),
    GW("legacy:d1", "d1", "Athena Gateway EEFF"),
    GW("aabbccddeeff", "d2", "Athena Gateway EEFF"),
  ];
  // the found one stays among same-named legacy rows; a legacy row next to a real one of its name goes
  assert.deepEqual(gatewaysToDrop(rows, ["b3"]).sort(), ["legacy:b1", "legacy:b2", "legacy:d1"]);
  // none found: the first by ble_id stays
  assert.deepEqual(gatewaysToDrop(rows, []).sort(), ["legacy:b2", "legacy:b3", "legacy:d1"]);
  assert.deepEqual(gatewaysToDrop([GW("legacy:x", "x", "A"), GW("y1", "y", "A")], []), ["legacy:x"]);
  assert.deepEqual(gatewaysToDrop([GW("r1", "x", "A"), GW("r2", "y", "A")], []), [], "real ids are never dropped");
  assert.deepEqual(gatewaysReplacedBy(rows, GW("aabbccddeeff", "zz", "Athena Gateway EEFF")).sort(), ["aabbccddeeff", "legacy:d1"]);
});

test("store: a newer version in another tab closes this connection; the next call opens again", async () => {
  const idb = new FakeIndexedDB();
  idb.seed("outdoor-light-app", 3, { lights: { keyPath: "dev_id", rows: [LIGHT] }, gateways: { keyPath: "id", rows: [] } });
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?versionchange");
  assert.deepEqual(await store.listLights(), [LIGHT]);
  assert.equal(idb.conns.length, 1);
  idb.versionChange();
  assert.equal(idb.conns[0].closed, true, "closed, so the other tab's upgrade is not blocked");
  assert.deepEqual(await store.listLights(), [LIGHT], "a fresh connection serves the next call");
  assert.equal(idb.conns.length, 2);
});

test("store: an upgrade from version 3 keeps every light and gateway and adds account and pending_drop", async () => {
  const idb = new FakeIndexedDB();
  const gws = [GW("001aff09a07b", "ble-1", "Athena Gateway A07B"), GW("legacy:ble-c", "ble-c", "Athena Gateway 0C0C")];
  idb.seed("outdoor-light-app", 3, { lights: { keyPath: "dev_id", rows: [LIGHT] }, gateways: { keyPath: "id", rows: gws } });
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?upgrade3");
  assert.deepEqual(await store.listLights(), [LIGHT]);
  assert.deepEqual(byId(await store.listGateways()), byId(gws));
  assert.equal(await store.getAccount(), undefined);
  assert.deepEqual(await store.listPendingDrops(), []);
  const db = idb.dbs.get("outdoor-light-app");
  assert.equal(db.version, 4);
  assert.equal(db.stores.get("account").keyPath, "id");
  assert.equal(db.stores.get("pending_drop").keyPath, "dev_id");
});

test("store: account (one row, non-extractable key) and pending_drop", async () => {
  const idb = new FakeIndexedDB();
  globalThis.indexedDB = idb;
  const store = await import("../lib/store.js?account");
  const acc = {
    token: "tok", user: { id: "b2b2b2b2b2b2b2b2", name: "B", role: "user", extra: 1 }, key: { extractable: false },
    pk_phone: "pk", pk_um: "pkum", kid: "9abce8d1de545e47", dir: "d", seq: 5, password: "never stored",
    devices: [{ dev: "3c84279a1f60", name: "Balcony", pk_d: "pkd", ble_id: "b1", fw: "r5-abcdef0", fw_app: true, x: 1 }, { dev: "", name: "bad", pk_d: "p" }],
  };
  await store.putAccount(acc);
  const row = await store.getAccount();
  assert.deepEqual(row, {
    id: "me", token: "tok", user: { id: "b2b2b2b2b2b2b2b2", name: "B", role: "user" }, key: { extractable: false },
    pk_phone: "pk", pk_um: "pkum", kid: "9abce8d1de545e47", dir: "d", seq: 5,
    devices: [{ dev: "3c84279a1f60", name: "Balcony", pk_d: "pkd", ble_id: "b1", fw: "r5-abcdef0", fw_app: true }],
  });
  assert.ok(!("password" in row));
  await store.putAccount({ ...acc, token: "tok2", dir: undefined, seq: -1 });
  assert.equal((await store.getAccount()).token, "tok2");
  assert.equal((await store.getAccount()).seq, 0);
  assert.throws(() => store.putAccount({ ...acc, key: { extractable: true } }), TypeError);
  assert.throws(() => store.putAccount({ ...acc, user: { id: "x", name: "y", role: "boss" } }), TypeError);
  assert.throws(() => store.putAccount({ ...acc, token: "" }), TypeError);
  assert.throws(() => store.putAccount({ ...acc, token: undefined }), TypeError);
  await store.putAccount({ ...acc, token: null, user: { id: "c3c3c3c3c3c3c3c3", name: "", role: "admin" } }); // pending: switched at a light
  assert.equal((await store.getAccount()).token, null);
  assert.deepEqual((await store.getAccount()).user, { id: "c3c3c3c3c3c3c3c3", name: "", role: "admin" });
  assert.ok(!("password" in (await store.getAccount())), "a pending account's password is never stored");
  await store.deleteAccount();
  assert.equal(await store.getAccount(), undefined);

  await store.putPendingDrop("3c84279a1f60");
  await store.putPendingDrop("3c84279a1f60");
  await store.putPendingDrop("aabbccddeeff");
  assert.deepEqual((await store.listPendingDrops()).map((r) => r.dev_id).sort(), ["3c84279a1f60", "aabbccddeeff"]);
  await store.deletePendingDrop("3c84279a1f60");
  assert.deepEqual(await store.listPendingDrops(), [{ dev_id: "aabbccddeeff" }]);
  assert.throws(() => store.putPendingDrop(""), TypeError);
});
