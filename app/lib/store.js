// IndexedDB store of paired lights:
//   { dev_id, name, ble_id, phone_id, key: CryptoKey (HKDF, non-extractable), role, trusted? }
// A trusted light (trusted: true) has no paired phones: its row may come without phone_id and key (app README
// "Lights rows"; the same DB version).
// The CryptoKey is stored as is (structured clone); its bytes never leave Web Crypto.
// And of BLE gateways (DB_VERSION 3): { id, ble_id, name } by id, the gateway's own id from gateway.hello (its
// Bluetooth address), so a new browser permission (a new ble_id) never adds a second entry. A gateway holds no keys,
// it is only a route to a light. Rows of version 2 ({ble_id, name}) become { id: "legacy:" + ble_id, ... } and are
// merged with the real one at the gateway's first gateway.hello (adoptGateway).
// DB_VERSION 4 adds the user management account (one row, id "me"): { id, token, user {id, name, role}, key
// (the account's static ECDH key, a non-extractable CryptoKey), pk_phone (base64url), pk_um (the pinned key,
// base64url), kid, dir (the newest directory, opaque), seq, devices [{dev, name, pk_d, ble_id?, fw?, fw_app?}] (the
// device list of the user management, with what the app learnt of each light; token null: a pending account, switched
// to another user at a light, no token yet; its password is never stored) } and pending_drop: { dev_id } of lights still to get
// auth.drop after a sign-out. Every version-3 row stays.

const DB_NAME = "outdoor-light-app";
const DB_VERSION = 4;
const STORE = "lights";
const GATEWAYS = "gateways";
const ACCOUNT = "account";
const PENDING_DROP = "pending_drop";
const ME = "me";
export const LEGACY = "legacy:";

const isLegacy = (id) => typeof id === "string" && id.startsWith(LEGACY);

let dbPromise = null;

// Version 1 had only "lights", version 2 "gateways" by ble_id: the upgrade keeps the lights and turns each old
// gateway row into a legacy row of the new store (in the upgrade transaction, so nothing is lost on a failure).
// Version 4 only adds the account and pending_drop stores.
function upgrade(db, tx, oldVersion) {
  if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "dev_id" });
  if (!db.objectStoreNames.contains(ACCOUNT)) db.createObjectStore(ACCOUNT, { keyPath: "id" });
  if (!db.objectStoreNames.contains(PENDING_DROP)) db.createObjectStore(PENDING_DROP, { keyPath: "dev_id" });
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
  for (const k of ["dev_id", "name", "role"]) {
    if (typeof light[k] !== "string" || !light[k]) throw new TypeError("light." + k + " missing");
  }
  const keyless = light.trusted === true && light.phone_id === undefined && light.key === undefined;
  if (!keyless) {
    if (typeof light.phone_id !== "string" || !light.phone_id) throw new TypeError("light.phone_id missing");
    if (!light.key || light.key.extractable !== false) throw new TypeError("light.key must be a non-extractable CryptoKey");
  }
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

// The account of this phone, or undefined (signed out).
export const getAccount = () => run("readonly", (s) => s.get(ME), ACCOUNT);
export const deleteAccount = () => run("readwrite", (s) => s.delete(ME), ACCOUNT);

export function putAccount(account) {
  for (const k of ["pk_phone", "pk_um", "kid"]) {
    if (!account || typeof account[k] !== "string" || !account[k]) throw new TypeError("account." + k + " missing");
  }
  // token null: a pending account (switched to another user at a light, no token for it yet; app README)
  if (account.token !== null && (typeof account.token !== "string" || !account.token)) throw new TypeError("account.token missing");
  const u = account.user;
  if (!u || typeof u.id !== "string" || typeof u.name !== "string" || (u.role !== "admin" && u.role !== "user")) {
    throw new TypeError("account.user missing");
  }
  if (!account.key || account.key.extractable !== false) throw new TypeError("account.key must be a non-extractable CryptoKey");
  const row = {
    id: ME,
    token: account.token,
    user: { id: u.id, name: u.name, role: u.role },
    key: account.key,
    pk_phone: account.pk_phone,
    pk_um: account.pk_um,
    kid: account.kid,
    dir: typeof account.dir === "string" ? account.dir : "",
    seq: Number.isInteger(account.seq) && account.seq >= 0 ? account.seq : 0,
    devices: (Array.isArray(account.devices) ? account.devices : [])
      .filter((d) => d && typeof d.dev === "string" && d.dev && typeof d.name === "string" && typeof d.pk_d === "string")
      .map((d) => {
        const o = { dev: d.dev, name: d.name, pk_d: d.pk_d };
        if (typeof d.ble_id === "string" && d.ble_id) o.ble_id = d.ble_id;
        if (typeof d.fw === "string") o.fw = d.fw;
        if (typeof d.fw_app === "boolean") o.fw_app = d.fw_app;
        return o;
      }),
  };
  return run("readwrite", (s) => s.put(row), ACCOUNT);
}

// Lights still to get auth.drop (a sign-out while they were not connected).
export const listPendingDrops = () => run("readonly", (s) => s.getAll(), PENDING_DROP);
export const deletePendingDrop = (devId) => run("readwrite", (s) => s.delete(devId), PENDING_DROP);

export function putPendingDrop(devId) {
  if (typeof devId !== "string" || !devId) throw new TypeError("dev_id missing");
  return run("readwrite", (s) => s.put({ dev_id: devId }), PENDING_DROP);
}
