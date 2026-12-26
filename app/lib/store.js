// IndexedDB store of paired lights:
//   { dev_id, name, ble_id, phone_id, key: CryptoKey (HKDF, non-extractable), role }
// The CryptoKey is stored as is (structured clone); its bytes never leave Web Crypto.
// And of BLE gateways (DB_VERSION 3): { id, ble_id, name } by id, the gateway's own id from gateway.hello (its
// Bluetooth address), so a new browser permission (a new ble_id) never adds a second entry. A gateway holds no keys,
// it is only a route to a light. Rows of version 2 ({ble_id, name}) become { id: "legacy:" + ble_id, ... } and are
// merged with the real one at the gateway's first gateway.hello (adoptGateway).

const DB_NAME = "outdoor-light-app";
const DB_VERSION = 3;
const STORE = "lights";
const GATEWAYS = "gateways";
export const LEGACY = "legacy:";

const isLegacy = (id) => typeof id === "string" && id.startsWith(LEGACY);

let dbPromise = null;

// Version 1 had only "lights", version 2 "gateways" by ble_id: the upgrade keeps the lights and turns each old
// gateway row into a legacy row of the new store (in the upgrade transaction, so nothing is lost on a failure).
function upgrade(db, tx, oldVersion) {
  if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "dev_id" });
  if (oldVersion >= 3 && db.objectStoreNames.contains(GATEWAYS)) return;
  if (!db.objectStoreNames.contains(GATEWAYS)) {
    db.createObjectStore(GATEWAYS, { keyPath: "id" });
    return;
  }
  const read = tx.objectStore(GATEWAYS).getAll();
  read.onsuccess = () => {
    const rows = read.result || [];
    db.deleteObjectStore(GATEWAYS);
    const s = db.createObjectStore(GATEWAYS, { keyPath: "id" });
    for (const r of rows) {
      if (r && typeof r.ble_id === "string" && r.ble_id && typeof r.name === "string" && r.name) {
        s.put({ id: LEGACY + r.ble_id, ble_id: r.ble_id, name: r.name });
      }
    }
  };
}

function open() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (ev) => upgrade(req.result, req.transaction, (ev && ev.oldVersion) || 0);
      req.onsuccess = () => {
        const db = req.result;
        // a newer app version in another tab wants to upgrade: let it, and open again on the next call
        db.onversionchange = () => {
          db.close();
          dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        dbPromise = null;
        reject(req.error);
      };
    });
  }
  return dbPromise;
}

async function run(mode, fn, store = STORE) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, mode);
    const req = fn(tx.objectStore(store));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

export const listLights = () => run("readonly", (s) => s.getAll());
export const getLight = (devId) => run("readonly", (s) => s.get(devId));
export const deleteLight = (devId) => run("readwrite", (s) => s.delete(devId));

export function putLight(light) {
  for (const k of ["dev_id", "name", "phone_id", "role"]) {
    if (typeof light[k] !== "string" || !light[k]) throw new TypeError("light." + k + " missing");
  }
  if (!light.key || light.key.extractable !== false) throw new TypeError("light.key must be a non-extractable CryptoKey");
  return run("readwrite", (s) => s.put(light));
}

function checkGateway(g) {
  for (const k of ["id", "ble_id", "name"]) {
    if (!g || typeof g[k] !== "string" || !g[k]) throw new TypeError("gateway." + k + " missing");
  }
  return { id: g.id, ble_id: g.ble_id, name: g.name };
}

export const listGateways = () => run("readonly", (s) => s.getAll(), GATEWAYS);
export const deleteGateway = (id) => run("readwrite", (s) => s.delete(id), GATEWAYS);

export function putGateway(gateway) {
  const row = checkGateway(gateway);
  return run("readwrite", (s) => s.put(row), GATEWAYS);
}

// The rows adoptGateway(row) replaces: the same id, and legacy rows with the same name or the same ble_id.
export function gatewaysReplacedBy(rows, row) {
  return rows
    .filter((r) => r.id === row.id || (isLegacy(r.id) && (r.name === row.name || r.ble_id === row.ble_id)))
    .map((r) => r.id);
}

// After a gateway.hello: one transaction that deletes the rows this gateway replaces (gatewaysReplacedBy) and puts
// {id, ble_id, name}. A gateway without id (old firmware) comes with id "legacy:" + ble_id. Resolves with the row.
export async function adoptGateway(gateway) {
  const row = checkGateway(gateway);
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(GATEWAYS, "readwrite");
    const s = tx.objectStore(GATEWAYS);
    const read = s.getAll();
    read.onsuccess = () => {
      for (const id of gatewaysReplacedBy(read.result || [], row)) if (id !== row.id) s.delete(id);
      s.put(row);
    };
    tx.oncomplete = () => resolve(row);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

// Ids of legacy rows that are duplicates (pure; foundBleIds: the ble_ids the browser still hands out):
// - among legacy rows with the same name, the one whose ble_id was found stays (else the first by ble_id);
// - a legacy row whose name is also the name of a row with a real id goes.
export function gatewaysToDrop(rows, foundBleIds = []) {
  const found = new Set(foundBleIds);
  const realNames = new Set(rows.filter((r) => !isLegacy(r.id)).map((r) => r.name));
  const byName = new Map();
  const drop = [];
  for (const r of rows) {
    if (!isLegacy(r.id)) continue;
    if (realNames.has(r.name)) {
      drop.push(r.id);
      continue;
    }
    if (!byName.has(r.name)) byName.set(r.name, []);
    byName.get(r.name).push(r);
  }
  for (const group of byName.values()) {
    if (group.length < 2) continue;
    const sorted = [...group].sort((a, b) => (a.ble_id < b.ble_id ? -1 : a.ble_id > b.ble_id ? 1 : 0));
    const keep = sorted.find((r) => found.has(r.ble_id)) || sorted[0];
    for (const r of sorted) if (r !== keep) drop.push(r.id);
  }
  return drop;
}
