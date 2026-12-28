// User management on the phone (devices/gateway/README.md "User management", app README "Users"): the account key,
// the um.setup / um.login / um.call boxes to the authority's identity key, the token and directory read as far as the
// app needs them (who, until when, which seq), the certificate check of a gateway against the pinned pk_um, the
// route MAC of gateway.route auth and the session.token keys. Web Crypto only; no DOM, so it runs in Node
// (test/um.test.mjs against test/vectors/um-v1.json). The app never stores or logs a password.

import { b64url, concat, field, fromB64url, fromUtf8, hex, randomBytes, utf8, wipe } from "./bytes.js";
import { checkPublicKey, generateKeyPair, hkdf, hmac, sha256, sharedSecret } from "./pairing.js";

const subtle = () => globalThis.crypto.subtle;

export const L = {
  token: "athena-token-v1\n",
  dir: "athena-dir-v1\n",
  cert: "athena-gwcert-v1\n",
  boxP2g: "athena-um-box-v1 p2g",
  boxG2p: "athena-um-box-v1 g2p",
  callP2g: "athena-um-call-v1 p2g",
  callG2p: "athena-um-call-v1 g2p",
  route: "athena-gw-route-v1",
  routeMsg: "athena-gw-route-v1\n",
  tokP2d: "OLP1 token p2d",
  tokD2p: "OLP1 token d2p",
  login: "athena-light-login-v1",
  loginP2d: "OLP1 login p2d",
  loginD2p: "OLP1 login d2p",
  loginAad: "session.login",
};
export const TOKEN_LEN = 167;
export const TOKEN_BODY_LEN = 103;
export const CERT_LEN = 148;
export const CERT_BODY_LEN = 84;
export const DIR_HDR_LEN = 51;
export const DIR_MAX = 869; // 8 users with 32-byte names, 8 gateways
export const NONCE_LEN = 16;
export const TOKEN_TTL_S = 90 * 24 * 3600;
export const RENEW_BEFORE_S = 30 * 24 * 3600; // a token with less than 30 days left is renewed
export const PIN_MIN_RSSI = -75; // the first sign-in pins pk_um only from a gateway this close
const ROLE_NAMES = { 1: "user", 3: "admin" };

const be32 = (b, o) => b[o] * 0x1000000 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);

export class UmError extends Error {
  constructor(code, message) {
    super(message || code);
    this.code = code;
    this.source = "gateway";
  }
}

/* The account key: a static P-256 key of this account, non-extractable (its private key never leaves Web Crypto);
 * pk_phone is its public key. */
export const accountKey = () => generateKeyPair();

/* A token ATK1 (base64url) as far as the app reads it; the signature is the authority's and the light's to check.
 * Returns {raw, kid, user, gen, role, iat, exp, pk_phone} (kid and user hex). Throws TypeError otherwise. */
export function parseToken(s) {
  const raw = fromB64url(s);
  if (raw.length !== TOKEN_LEN || raw[0] !== 1) throw new TypeError("not a token");
  const role = ROLE_NAMES[raw[21]];
  const iat = be32(raw, 22);
  const exp = be32(raw, 26);
  if (!role || exp <= iat || exp - iat > TOKEN_TTL_S || raw[38] !== 0x04) throw new TypeError("not a token");
  return {
    raw,
    kid: hex(raw.subarray(1, 9)),
    user: hex(raw.subarray(9, 17)),
    gen: be32(raw, 17),
    role,
    iat,
    exp,
    pk_phone: raw.slice(38, 103),
  };
}

/* The header of a directory AUD1 (base64url): {kid, seq, issued}. Throws TypeError if it is not one. */
export function parseDir(s) {
  const raw = fromB64url(s);
  if (raw.length < DIR_HDR_LEN + 64 || raw.length > DIR_MAX || raw[0] !== 1) throw new TypeError("not a directory");
  const ctLen = (raw[49] << 8) | raw[50];
  if (DIR_HDR_LEN + ctLen + 64 !== raw.length) throw new TypeError("not a directory");
  const seq = be32(raw, 9);
  if (seq < 1) throw new TypeError("not a directory");
  return { kid: hex(raw.subarray(1, 9)), seq, issued: be32(raw, 13) };
}

/* A certificate GWC1 (base64url): {kid, gw_id (12 hex digits), pk, iat, body, sig}. Throws TypeError otherwise. */
export function parseCert(s) {
  const raw = fromB64url(s);
  if (raw.length !== CERT_LEN || raw[0] !== 1 || raw[15] !== 0x04) throw new TypeError("not a certificate");
  return {
    kid: hex(raw.subarray(1, 9)),
    gw_id: hex(raw.subarray(9, 15)),
    pk: raw.slice(15, 80),
    iat: be32(raw, 80),
    body: raw.slice(0, CERT_BODY_LEN),
    sig: raw.slice(CERT_BODY_LEN),
  };
}

export async function kidOf(pk) {
  return hex((await sha256(pk)).subarray(0, 8));
}

/* ECDSA P-256 of pk over SHA-256(label || body); sig r || s (64 bytes). */
export async function verifySigned(pk, label, body, sig) {
  checkPublicKey(pk);
  const key = await subtle().importKey("raw", pk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, concat(utf8(label), body));
}

async function aesKey(raw, use) {
  return subtle().importKey("raw", raw, "AES-GCM", false, [use]);
}

// Seals obj (JSON) with k_p2g; returns {iv, ct (base64url), kG2p (raw, the reply key)}.
async function seal(ikm, salt, lP2g, lG2p, aad, obj, iv) {
  const kP2g = await hkdf(ikm, salt, lP2g);
  const kG2p = await hkdf(ikm, salt, lG2p);
  const key = await aesKey(kP2g, "encrypt");
  wipe(kP2g);
  const v = iv || randomBytes(12);
  const pt = utf8(JSON.stringify(obj));
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: v, additionalData: utf8(aad), tagLength: 128 }, key, pt));
  wipe(pt);
  return { iv: b64url(v), ct: b64url(ct), kG2p };
}

/* um.setup / um.login (op): box {pk_e, iv, ct} to idk with the nonce; obj the plaintext ({name, password, pk_phone}
 * or {password, pk_phone}). opts.keyPair, opts.iv: test vectors only. Returns {box, key} (key: the reply key). */
export async function loginBox(op, idk, nonce, obj, opts = {}) {
  const e = opts.keyPair || (await generateKeyPair());
  const Z = await sharedSecret(e.privateKey, idk);
  const s = await seal(Z, concat(nonce, e.pk, idk), L.boxP2g, L.boxG2p, op, obj, opts.iv);
  wipe(Z);
  return { box: { pk_e: b64url(e.pk), iv: s.iv, ct: s.ct }, key: s.kG2p };
}

/* um.call: box {pk_e, iv, ct}; IKM ECDH(sk_phone, idk) || ECDH(e, idk), salt nonce || pk_e || idk || SHA-256(token).
 * privateKey: the account key; obj {op, args}. Returns {box, key}. */
export async function callBox(privateKey, idk, nonce, token, obj, opts = {}) {
  const e = opts.keyPair || (await generateKeyPair());
  const z1 = await sharedSecret(privateKey, idk);
  const z2 = await sharedSecret(e.privateKey, idk);
  const ikm = concat(z1, z2);
  wipe(z1);
  wipe(z2);
  const th = await sha256(fromB64url(token));
  const s = await seal(ikm, concat(nonce, e.pk, idk, th), L.callP2g, L.callG2p, "um.call", obj, opts.iv);
  wipe(ikm);
  return { box: { pk_e: b64url(e.pk), iv: s.iv, ct: s.ct }, key: s.kG2p };
}

/* Opens a reply box {iv, ct} with the reply key (wiped) and aad (the op name). Throws UmError "bad_box". */
export async function openReply(key, aad, box) {
  try {
    const k = await aesKey(key, "decrypt");
    const iv = fromB64url(box && box.iv);
    const ct = fromB64url(box && box.ct);
    const pt = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv, additionalData: utf8(aad), tagLength: 128 }, k, ct));
    const obj = JSON.parse(fromUtf8(pt));
    wipe(pt);
    return obj;
  } catch (e) {
    throw new UmError("bad_box", "The gateway's answer could not be read. Please try again.");
  } finally {
    wipe(key);
  }
}

/* gateway.route auth.mac: HKDF(ECDH(sk_phone, idk), salt nonce, L.route), HMAC over L.routeMsg || len(dev) || dev ||
 * len(via) || via || SHA-256(token). via "", "lan" or "ble". */
export async function routeMac(privateKey, idk, nonce, dev, via, token) {
  const d = utf8(dev);
  const v = utf8(via || "");
  if (d.length < 1 || d.length > 32) throw new RangeError("dev must be 1..32 bytes");
  const Z = await sharedSecret(privateKey, idk);
  const k = await hkdf(Z, nonce, L.route);
  wipe(Z);
  const mac = await hmac(k, utf8(L.routeMsg), Uint8Array.of(d.length), d, Uint8Array.of(v.length), v, await sha256(fromB64url(token)));
  wipe(k);
  return mac;
}

/* session.token keys: IKM ECDH(sk_phone, pk_de) || ECDH(e, pk_de) || ECDH(e, pk_d), salt n_p || n_d || SHA-256(token).
 * Returns {p2d, d2p} (raw 32 bytes each; the caller wipes them). */
export async function tokenKeys(privateKey, ePrivateKey, pkDe, pkD, nP, nD, token) {
  const z1 = await sharedSecret(privateKey, pkDe);
  const z2 = await sharedSecret(ePrivateKey, pkDe);
  const z3 = await sharedSecret(ePrivateKey, pkD);
  const ikm = concat(z1, z2, z3);
  [z1, z2, z3].forEach(wipe);
  const salt = concat(nP, nD, await sha256(fromB64url(token)));
  const out = { p2d: await hkdf(ikm, salt, L.tokP2d), d2p: await hkdf(ikm, salt, L.tokD2p) };
  wipe(ikm);
  return out;
}

/* session.login box (the light checks the password): K = HKDF(ECDH(e, pk_d), salt n_p, L.login), box = iv ||
 * AES-GCM(K, iv, AAD L.loginAad, pk_phone || password). Returns the box bytes (the caller sends base64url). The
 * password must be 1..128 bytes of UTF-8 without NUL. opts.iv: test vectors only. */
export async function lightLoginBox(ePrivateKey, pkD, nP, pkPhone, password, opts = {}) {
  const pw = utf8(String(password));
  if (pw.length < 1 || pw.length > 128 || pw.includes(0)) {
    wipe(pw);
    throw new UmError("bad_request", "The password needs 1 to 128 characters.");
  }
  const Z = await sharedSecret(ePrivateKey, pkD);
  const k = await hkdf(Z, nP, L.login);
  wipe(Z);
  const key = await aesKey(k, "encrypt");
  wipe(k);
  const iv = opts.iv || randomBytes(12);
  const pt = concat(pkPhone, pw);
  wipe(pw);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: utf8(L.loginAad), tagLength: 128 }, key, pt));
  wipe(pt);
  return concat(iv, ct);
}

/* session.login keys: IKM ECDH(phone, pk_de) || ECDH(e, pk_de) || ECDH(e, pk_d), salt n_p || n_d || SHA-256(box):
 * bound to the account's static key (the first sealed request proves it, as for session.token).
 * Returns {p2d, d2p} (raw 32 bytes each; the caller wipes them). */
export async function loginKeys(privateKey, ePrivateKey, pkDe, pkD, nP, nD, box) {
  const z1 = await sharedSecret(privateKey, pkDe);
  const z2 = await sharedSecret(ePrivateKey, pkDe);
  const z3 = await sharedSecret(ePrivateKey, pkD);
  const ikm = concat(z1, z2, z3);
  [z1, z2, z3].forEach(wipe);
  const salt = concat(nP, nD, await sha256(box));
  const out = { p2d: await hkdf(ikm, salt, L.loginP2d), d2p: await hkdf(ikm, salt, L.loginD2p) };
  wipe(ikm);
  return out;
}

/* ---------------------------------------------------------------- switching user at a light (session.login) */

/* A pending account: switched to another user at a light (session.login), no token for that user yet. */
export const isPending = (account) => !!account && account.token === null;

/* A login session's sealed session.who {user, name, role} (lib/client.js startLoginSession; never the plain
 * session.login reply): the account's own user gives null (nothing changes); another user switches the account to
 * it: that user's id, name and role (from the light's directory), the token dropped (the old user signed out on this
 * phone; the app schedules pending_drop for its paired admin lights), pk_um, kid, dir, seq, devices and the static
 * key kept. Pure. */
export function accountSwitch(account, reply) {
  if (!account || !account.user || !reply || typeof reply.user !== "string" || reply.user === account.user.id) return null;
  return { ...account, token: null, user: { id: reply.user, name: typeof reply.name === "string" ? reply.name : "", role: reply.role === "admin" ? "admin" : "user" } };
}

/* The one password the app ever keeps (app README "Switching user at a light"): the password of a pending account's
 * user, in memory only (never IndexedDB), until the app closes or a token for that user arrives. Bound to the user. */
export class PendingPassword {
  constructor() {
    this.user = null;
    this.value = null;
  }
  set(user, password) {
    this.user = typeof user === "string" ? user : null;
    this.value = this.user && typeof password === "string" && password ? password : null;
  }
  get(user) {
    return this.value !== null && user === this.user ? this.value : null;
  }
  clear() {
    this.user = null;
    this.value = null;
  }
}

/* A pending account gets its token: um.login with the kept password and the account's own static key, against the
 * pinned pk_um (um: the checked um of this gateway's hello; the gateway still needs the phone at -75 dBm, else
 * too_far: try again later). Resolves with the account row: token and user (with its name) from the authority, the
 * newest directory; pk_um, kid, devices and the key kept. */
export async function finishPending(client, um, account, password) {
  const acc = await signIn(client, um, password, { privateKey: account.key, pk: fromB64url(account.pk_phone) });
  return accountAfter({ ...account, token: acc.token, user: acc.user }, { dir: acc.dir });
}

const tokenUser = (s) => {
  try {
    return parseToken(s).user;
  } catch (e) {
    return null;
  }
};

/* Renew now? A token with less than RENEW_BEFORE_S left, or a gateway with a newer directory (gatewaySeq). */
export function needsRenew(account, nowS, gatewaySeq = 0) {
  if (!account || typeof account.token !== "string") return false;
  let t;
  try {
    t = parseToken(account.token);
  } catch (e) {
    return true;
  }
  return t.exp - nowS < RENEW_BEFORE_S || (Number.isInteger(gatewaySeq) && gatewaySeq > (account.seq || 0));
}

/* The account row after a reply with token, user and/or dir (sign-in, renewal, a user op). Keeps the newest
 * directory only. A token only of the account's own user and never into a pending account (a renewal of the old user
 * that lands after a switch at a light changes nothing). Pure. */
export function accountAfter(account, data) {
  const next = { ...account };
  if (data && typeof data.token === "string" && !isPending(account) && account.user && tokenUser(data.token) === account.user.id) {
    next.token = data.token;
  }
  if (data && data.user && typeof data.user.id === "string" && account.user && data.user.id === account.user.id) {
    next.user = { id: data.user.id, name: String(data.user.name || ""), role: data.user.role === "admin" ? "admin" : "user" };
  }
  if (data && typeof data.dir === "string") {
    try {
      const d = parseDir(data.dir);
      if (d.kid === account.kid && d.seq >= (account.seq || 0)) {
        next.dir = data.dir;
        next.seq = d.seq;
      }
    } catch (e) {
      /* not a directory: keep ours */
    }
  }
  return next;
}

/* The role of this phone on a trusted light opened with the token: the token's role (a pending account: its user's
 * role from the light's answer). */
export function tokenRole(account) {
  if (isPending(account)) return account.user.role === "admin" ? "admin" : "user";
  try {
    return parseToken(account.token).role;
  } catch (e) {
    return "user";
  }
}

/* ---------------------------------------------------------------- talking to the authority (end to end) */

// A nonce of um.nonce on this gateway connection (single use, 60 s, bound to this connection).
async function nonceOf(client) {
  const d = await client.gatewayRequest("um.nonce", {});
  try {
    return field(d, "nonce", NONCE_LEN);
  } catch (e) {
    throw new UmError("bad_request", "The gateway's answer could not be read. Please try again.");
  }
}

// The inner reply {ok, data | error} of a um.call: data, or a UmError with the authority's code and message.
function innerData(r) {
  if (r && r.ok === true) return r.data && typeof r.data === "object" ? r.data : {};
  const e = (r && r.error) || {};
  throw new UmError(String(e.code || "error"), typeof e.message === "string" && e.message ? e.message : undefined);
}

/* um.call op with args on a gateway connection: um = the checked um of its hello (gateway.js checkGatewayUm, idk);
 * account = {token, key}. Resolves with the reply's data; throws UmError (the authority's code) or the gateway's
 * LightError. */
export async function umCall(client, um, account, op, args = {}) {
  const nonce = await nonceOf(client);
  const { box, key } = await callBox(account.key, um.idk, nonce, account.token, { op, args });
  let d;
  try {
    d = await client.gatewayRequest("um.call", { token: account.token, box });
  } catch (e) {
    wipe(key);
    throw e;
  }
  return innerData(await openReply(key, "um.call", d && d.box));
}

// um.setup or um.login: the sealed request and its sealed reply.
async function loginOp(client, op, idk, obj) {
  const nonce = await nonceOf(client);
  const { box, key } = await loginBox(op, idk, nonce, obj);
  let d;
  try {
    d = await client.gatewayRequest(op, { box });
  } catch (e) {
    wipe(key);
    throw e;
  }
  return openReply(key, op, d && d.box);
}

// A sign-in or set-up reply: {token, user {id, name, role}} that fit each other and the key pk_phone.
function checkSignedIn(r, pkPhone) {
  let t;
  try {
    t = parseToken(r && r.token);
  } catch (e) {
    throw new UmError("bad_box", "The gateway's answer could not be read. Please try again.");
  }
  const u = r.user;
  if (!u || u.id !== t.user || typeof u.name !== "string" || u.role !== t.role || hex(t.pk_phone) !== hex(pkPhone)) {
    throw new UmError("bad_box", "The gateway's answer could not be read. Please try again.");
  }
  return t;
}

/* Sign in with the password only: um = checked um of the gateway's hello; keyPair = the new account key
 * ({privateKey, pk}). Resolves with the new account row (without key handling by the store). */
export async function signIn(client, um, password, keyPair) {
  const r = await loginOp(client, "um.login", um.idk, { password, pk_phone: b64url(keyPair.pk) });
  const t = checkSignedIn(r, keyPair.pk);
  if (t.kid !== um.kid) throw new UmError("um_foreign", "This gateway does not belong to your users.");
  return accountAfter(
    { token: r.token, user: { id: r.user.id, name: r.user.name, role: r.user.role }, key: keyPair.privateKey, pk_phone: b64url(keyPair.pk), pk_um: um.pk_um, kid: um.kid, dir: "", seq: 0, devices: [] },
    r,
  );
}

/* um.setup: the gateway of this hello (idk, inside its setup window) becomes the authority, the caller its first
 * admin. Resolves with the account row; pk_um comes from the sealed reply and must give its kid. */
export async function setupUsers(client, hello, name, password, keyPair) {
  const idk = fromB64url(hello && hello.idk);
  const r = await loginOp(client, "um.setup", idk, { name, password, pk_phone: b64url(keyPair.pk) });
  const t = checkSignedIn(r, keyPair.pk);
  let pk;
  try {
    pk = fromB64url(r.pk);
    if (pk.length !== 65 || pk[0] !== 4 || (await kidOf(pk)) !== t.kid || r.kid !== t.kid) throw new TypeError("kid");
  } catch (e) {
    throw new UmError("bad_box", "The gateway's answer could not be read. Please try again.");
  }
  return accountAfter(
    { token: r.token, user: { id: r.user.id, name: r.user.name, role: r.user.role }, key: keyPair.privateKey, pk_phone: b64url(keyPair.pk), pk_um: b64url(pk), kid: t.kid, dir: "", seq: 0, devices: [] },
    r,
  );
}

/* auth {token, mac} of gateway.route for a route that may pair (signed-in admin): the nonce of this connection. */
export async function routeAuth(client, um, account, dev, via) {
  const nonce = await nonceOf(client);
  const mac = await routeMac(account.key, um.idk, nonce, dev, via, account.token);
  return { token: account.token, mac: b64url(mac) };
}

/* The device list of the user management: [{dev, name, pk_d (base64url)}], valid entries only. */
export function devicesOf(data) {
  const list = data && Array.isArray(data.devices) ? data.devices : [];
  const out = [];
  for (const d of list) {
    if (!d || typeof d.dev !== "string" || !d.dev || typeof d.name !== "string" || typeof d.pk_d !== "string") continue;
    try {
      const pk = fromB64url(d.pk_d);
      if (pk.length !== 65 || pk[0] !== 4) continue;
    } catch (e) {
      continue;
    }
    out.push({ dev: d.dev, name: d.name || d.dev, pk_d: d.pk_d });
  }
  return out;
}

// Codes of the authority or a light that mean: this sign-in no longer counts (sign in again).
export const SIGNED_OUT_CODES = new Set(["auth_required", "bad_token", "expired"]);

// device.list cut to fit one reply (more: true): the app shows what came and says that some lights are missing.
export const devicesCut = (data) => !!data && data.more === true;

/* ---------------------------------------------------------------- the app's rules (pure, tested) */

/* The first-sign-in pin (pk_um of this gateway's hello): only when the phone itself measured the gateway from a fresh
 * advertisement at PIN_MIN_RSSI or better. seen: waitForAdvertisement's answer (true: one came now; false: none in
 * time; null: the browser cannot watch); watching: advertisements came in this page session; rssi: from that
 * advertisement. Returns {ok: true} or {ok: false, code}: "cannot_measure" (the browser does not watch: the Chrome
 * flag), "no_signal" (watching works, but the gateway was not heard just now) or "too_far". Never a pin without proof. */
export function pinCheck({ seen, watching, rssi, min = PIN_MIN_RSSI }) {
  if (seen === true && typeof rssi === "number" && Number.isFinite(rssi)) {
    return rssi >= min ? { ok: true } : { ok: false, code: "too_far" };
  }
  if (seen === false && watching) return { ok: false, code: "no_signal" };
  return { ok: false, code: "cannot_measure" };
}

// The browser flag that makes Chrome and Edge watch advertisements (BluetoothDevice.watchAdvertisements()). Its own
// description in chrome://flags names watchAdvertisements() and getDevices(); "Experimental Web Platform features" is
// not needed.
export const FLAG_NAME = "Use the new permissions backend for Web Bluetooth";
export const FLAGS = [
  { label: "Chrome on Android", address: "chrome://flags/#enable-web-bluetooth-new-permissions-backend" },
  { label: "Chrome on Windows", address: "chrome://flags/#enable-web-bluetooth-new-permissions-backend" },
  { label: "Edge on Windows", address: "edge://flags/#enable-web-bluetooth-new-permissions-backend" },
];
export const FLAG_STEPS = [
  "Copy the address and paste it into the browser's address bar (a web page cannot open it for you).",
  "Set \"" + FLAG_NAME + "\" to Enabled.",
  "Restart the browser (Relaunch), then sign in again near the gateway.",
];

/* What to do when a light refuses a request of a token session (sess = {token, renewed}): "renew" once (then open the
 * light again), "sign_in" when it refuses again after a renewal, or null (not a token refusal: the usual error). */
export function tokenRefusal(sess, e) {
  if (!sess || !sess.token || !e || !SIGNED_OUT_CODES.has(e.code)) return null;
  return sess.renewed ? "sign_in" : "renew";
}

/* A sealed request of a token session passed: the renewal is used up, so a later refusal (a role change, a changed
 * password elsewhere) renews again. */
export function tokenPassed(sess) {
  if (sess && sess.token) sess.renewed = false;
}

/* Open a trusted light with the account (app README "When the app asks for the password"):
 *   startToken()     session.token with the account's token (a light with a grant for this phone takes an expired one)
 *   renew()          renew at the authority without a chooser: throws UmError "no_gateway" when none is in reach;
 *                    a refusal (SIGNED_OUT_CODES) means the account is signed out
 *   askPassword()    asks once ("Sign in at the light"); resolves with the password, or null (cancelled)
 *   startLogin(pw)   session.login with it; resolves with the light's {user, name, role} of its sealed session.who
 * renewed: a renewal for this light just happened (then a refusal stands: no second renewal, no prompt).
 * pending: the account has no token (switched at a light): session.login at once, with password (the one kept in
 * memory, PendingPassword) or else asked once.
 * Resolves with {how: "token" | "renewed" | "login", login?: {user, name, role}, password?} (password only after a login:
 * the caller keeps it only for a pending account); throws the refusal, the renewal's error, or UmError "cancelled". */
export async function openTrusted({ startToken, renew, askPassword, startLogin, renewed = false, pending = false, password = null }) {
  const login = async () => {
    let pw = password;
    if (!pw) {
      pw = await askPassword();
      if (pw === null || pw === undefined) throw new UmError("cancelled", "Not signed in at the light.");
    }
    return { how: "login", login: await startLogin(pw), password: pw };
  };
  if (pending) {
    if (passwordPrompt({ signedIn: true, pending: true, password: !!password, where: "light" }) === "light") password = null;
    return login();
  }
  try {
    await startToken();
    return { how: "token" };
  } catch (e) {
    if (renewed || !e || !SIGNED_OUT_CODES.has(e.code)) throw e;
  }
  try {
    await renew();
  } catch (e) {
    if (!e || e.code !== "no_gateway") throw e; // refused (signed out) or another failure: the caller says so
    // the table's row: a refused token (no grant took it), no gateway in reach
    if (passwordPrompt({ signedIn: true, lightRefused: true, gateway: false, grant: false }) !== "light") throw e;
    password = null; // an account with a token never has a kept password
    return login();
  }
  await startToken();
  return { how: "renewed" };
}

/* When the app asks for the password (the table in the app README). state: {signedIn} the phone has an account;
 * renew: the answer code of a renewal ("auth_required" etc., null: none or fine); lightRefused: a trusted light
 * refused the token; gateway: a gateway of the user management is in reach; grant: the light took the token anyway;
 * pending: the account has no token yet (switched at a light); password: its password is kept in memory; where:
 * "light" (opening a light) or "gateway" (a gateway in reach).
 * Returns "sign_in" (the Account card: first sign-in, after a sign-out, after a refused renewal, a pending account at a
 * gateway after a restart), "light" (once: Sign in at the light, then session.login) or null (never asks: app start,
 * silent renewal, a grant, a pending account with its kept password). */
export function passwordPrompt({ signedIn, renew = null, lightRefused = false, gateway = false, grant = false, pending = false, password = false, where = "light" }) {
  if (!signedIn) return "sign_in";
  if (pending) return password ? null : where === "gateway" ? "sign_in" : "light";
  if (renew && SIGNED_OUT_CODES.has(renew)) return "sign_in";
  if (lightRefused && !grant && !gateway) return "light";
  return null;
}

/* The home screen without and with an account: nothing works without one (Add a gateway, the gateway card, Set up
 * users and Sign in only); direct pairing (Add a light) only for a signed-in admin with a token (a pending account
 * opens lights, but adds none until its gateway sign-in). */
export function homeGate(account) {
  const signedIn = !!account && !!account.user;
  return { lights: signedIn, addLight: signedIn && !isPending(account) && account.user.role === "admin" };
}

/* The lights rows of trusted lights of this kid lose their paired-phone fields (a trusted light has no paired phones;
 * no DB version change). Returns the rows to write (copies without phone_id and key). */
export function trustedRowsToClean(lights, account) {
  if (!account || !Array.isArray(lights)) return [];
  const devs = new Set((account.devices || []).map((d) => d.dev));
  return lights
    .filter((l) => l && devs.has(l.dev_id) && l.trusted && (l.phone_id !== undefined || l.key !== undefined))
    .map((l) => {
      const { phone_id, key, ...rest } = l;
      return { ...rest, role: "user" };
    });
}

/* Settings of older lights: the app never offers auth.elevate ("Become admin"): the role comes from the sign-in. */
export function withoutElevate(settings) {
  if (!settings || !Array.isArray(settings.groups)) return settings;
  const groups = settings.groups
    .map((g) => ({ ...g, items: Array.isArray(g.items) ? g.items.filter((it) => !it || it.op !== "auth.elevate") : g.items }))
    .filter((g) => !Array.isArray(g.items) || g.items.length > 0);
  return { ...settings, groups };
}

/* After a sign-out: auth.drop on a light that is not trusted, where this phone is a paired admin phone and the light is
 * in pending (dev_ids). request(op, args) of the open session. Returns {role?: "user", clear, message?}: clear = take
 * it out of pending_drop; last_admin is reported once and not tried again; other errors stay pending. */
export async function dropPending({ light, pending, request }) {
  if (!light || light.role !== "admin" || light.trusted || !pending.includes(light.dev_id)) return { clear: false };
  try {
    await request("auth.drop", {});
    return { role: "user", clear: true };
  } catch (e) {
    if (e && e.code === "last_admin") return { clear: true, message: light.name + " keeps this phone as admin: set an admin password first." };
    if (e && e.code === "um_managed") return { clear: true }; // trusted meanwhile: nothing to drop
    return { clear: false };
  }
}

/* Trust a light: um.trust on its open admin session (request), addDevice(pk_d) = device.add at the authority
 * ({k_dir_box, dir}), um.join on the light. Resolves with the account row after it (the directory, the light in the
 * device list). Throws the light's, the gateway's or UmError "bad_reply". */
export async function trustSteps({ light, account, request, addDevice }) {
  const t = await request("um.trust", { pk_um: account.pk_um });
  if (!t || t.kid !== account.kid || typeof t.pk_d !== "string") throw new UmError("bad_reply", "The light's answer did not fit. Please try again.");
  const d = await addDevice(t.pk_d);
  if (!d || typeof d.dir !== "string" || typeof d.k_dir_box !== "string") {
    throw new UmError("bad_reply", "The gateway's answer did not fit. Please try again.");
  }
  await request("um.join", { dir: d.dir, k_dir_box: d.k_dir_box });
  const next = accountAfter(account, d);
  const entry = { dev: light.dev_id, name: light.name, pk_d: t.pk_d };
  if (light.ble_id) entry.ble_id = light.ble_id;
  if (typeof light.fw === "string") entry.fw = light.fw;
  if (typeof light.fw_app === "boolean") entry.fw_app = light.fw_app;
  return { ...next, devices: [...(next.devices || []).filter((x) => x.dev !== light.dev_id), entry] };
}

// A gateway error after which the next gateway may still reach the light (it does not hear it, or could not connect).
export const skipGateway = (e) => !!e && e.source === "gateway" && (e.code === "not_found" || e.code === "unreachable");

/* One gateway after the other: tryOne(g) resolves true (done), or throws. An error of skipGateway, or a gateway that
 * could not be found or connected (tryOne resolves false), goes on to the next; any other error is thrown. Resolves
 * with {done, error} (error: the last skipped one). */
export async function tryGateways(gateways, tryOne) {
  let error = null;
  for (const g of gateways) {
    try {
      if (await tryOne(g)) return { done: true, error: null };
    } catch (e) {
      if (!skipGateway(e)) throw e;
      error = e;
    }
  }
  return { done: false, error };
}

/* ---------------------------------------------------------------- texts */

// The light's own too_far over a gateway's Bluetooth relay: the light measured the gateway, not the phone.
export const RELAY_TOO_FAR = "The gateway is too far from the light. Move the gateway closer to the light while setting it up.";
export const relayText = (e, overGateway) =>
  overGateway && e && e.code === "too_far" && e.source !== "gateway" ? RELAY_TOO_FAR : null;

// "in 3 min" / "in 45 s" for retry_s whole seconds (minutes rounded up).
export const retryIn = (s) => (s >= 60 ? "in " + Math.ceil(s / 60) + " min" : "in " + s + " s");

// A failure lock with retry_s ("locked"): the time left instead of "up to 15 minutes"; else null.
export const lockedText = (e) =>
  e && e.code === "locked" && Number.isInteger(e.retry_s) && e.retry_s > 0
    ? "Too many wrong passwords. Try again " + retryIn(e.retry_s) + "."
    : null;

/* ---------------------------------------------------------------- cards (settings format of ui.js) */

// The Account card's items (group "account", role admin): signed out "Sign in" with the password only; signed in
// the status line, Change password, Users (admins) and Sign out.
export function accountItems(account) {
  if (!account) {
    return [
      { type: "info", id: "acct_info", op: "account.info" },
      { type: "form", id: "acct_sign_in", op: "account.sign_in", submit: "Sign in", inputs: [{ name: "password", label: "Password", kind: "password" }] },
    ];
  }
  if (isPending(account)) {
    // switched at a light, no token yet: Sign in near a gateway finishes it (the kept password does it by itself)
    return [
      { type: "info", id: "acct_info", op: "account.info" },
      { type: "form", id: "acct_sign_in", op: "account.sign_in", submit: "Sign in", inputs: [{ name: "password", label: "Password", kind: "password" }] },
      { type: "action", id: "acct_sign_out", op: "account.sign_out", label: "Sign out", confirm: "Sign out on this phone? To sign in again you need your password, near a gateway." },
    ];
  }
  return [
    { type: "info", id: "acct_info", op: "account.info" },
    { type: "form", id: "acct_password", op: "account.password", submit: "Change password", inputs: [{ name: "password", label: "New password", kind: "password", repeat: true }] },
    ...(account.user && account.user.role === "admin" ? [{ type: "action", id: "acct_users", op: "account.users", label: "Users" }] : []),
    { type: "action", id: "acct_sign_out", op: "account.sign_out", label: "Sign out", confirm: "Sign out on this phone? To sign in again you need your password, near a gateway." },
  ];
}

const roleWord = (role) => (role === "admin" ? "admin" : "user");

/* The Users card: one group per user of user.list (Rename, Set password, Make admin / Make user, Remove; demoting and
 * removing ask first; ops users.<what>.<index>) and "Add a user" (users.add {name, password, role}). selfId: this
 * account's user id ("(you)"). */
export function usersSettings(users, selfId) {
  const groups = users.map((u, i) => ({
    id: "u-" + i,
    label: u.name + " · " + roleWord(u.role) + (u.id === selfId ? " (you)" : ""),
    role: "admin",
    items: [
      { type: "form", id: "u" + i + "-rename", op: "users.rename." + i, submit: "Rename", inputs: [{ name: "name", label: "Name (a label only)", kind: "text" }] },
      { type: "form", id: "u" + i + "-password", op: "users.password." + i, submit: "Set password", inputs: [{ name: "password", label: "New password", kind: "password", repeat: true }] },
      u.role === "admin"
        ? { type: "action", id: "u" + i + "-role", op: "users.role." + i, label: "Make user", confirm: "Make " + u.name + " a user? They can then no longer manage users or lights." }
        : { type: "action", id: "u" + i + "-role", op: "users.role." + i, label: "Make admin" },
      { type: "action", id: "u" + i + "-remove", op: "users.remove." + i, label: "Remove", confirm: "Remove " + u.name + "? Their password then stops working. A light that no gateway reaches learns this only when another signed-in phone opens it." },
    ],
  }));
  groups.push({
    id: "u-add",
    label: "Add a user",
    role: "admin",
    items: [{
      type: "form",
      id: "u-add-form",
      op: "users.add",
      submit: "Add",
      inputs: [
        { name: "name", label: "Name (a label only)", kind: "text" },
        { name: "password", label: "Password (each user has their own)", kind: "password", repeat: true },
        { name: "role", label: "Role: user or admin (empty: user)", kind: "text", optional: true },
      ],
    }],
  });
  return { settings: 1, groups };
}
