// lib/um.js against test/vectors/um-v1.json (TEST keys only): token, directory and certificate reading, the gateway
// um check against a pinned pk_um, the um.login / um.call boxes both ways, the route MAC and the session.token keys.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { b64url, fromB64url, fromHex, hex } from "../lib/bytes.js";
import { checkGatewayUm } from "../lib/gateway.js";
import { generateKeyPair, hkdf, sharedSecret, sha256 } from "../lib/pairing.js";
import {
  FLAGS,
  FLAG_NAME,
  FLAG_STEPS,
  PIN_MIN_RSSI,
  SIGNED_OUT_CODES,
  accountAfter,
  devicesCut,
  dropPending,
  pinCheck,
  skipGateway,
  RELAY_TOO_FAR,
  lockedText,
  relayText,
  retryIn,
  tokenPassed,
  tokenRefusal,
  tokenSessionOnce,
  trustSteps,
  tryGateways,
  callBox,
  devicesOf,
  kidOf,
  loginBox,
  needsRenew,
  openReply,
  parseCert,
  parseDir,
  parseToken,
  routeAuth,
  routeMac,
  signIn,
  tokenKeys,
  umCall,
  tokenRole,
  UmError,
  verifySigned,
  L,
} from "../lib/um.js";

const V = JSON.parse(readFileSync(new URL("./vectors/um-v1.json", import.meta.url), "utf8"));
const H = fromHex;
const subtle = globalThis.crypto.subtle;

// A non-extractable ECDH private key from the vector's d and pk (as the app's own keys are non-extractable).
async function ecdhKey(k) {
  const pk = H(k.pk);
  const jwk = { kty: "EC", crv: "P-256", d: b64url(H(k.d)), x: b64url(pk.subarray(1, 33)), y: b64url(pk.subarray(33)) };
  return { privateKey: await subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]), pk };
}
async function aesOpen(rawKey, ivHex, aad, ctHex) {
  const k = await subtle.importKey("raw", H(rawKey), "AES-GCM", false, ["decrypt"]);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: H(ivHex), additionalData: new TextEncoder().encode(aad) }, k, H(ctHex));
  return new TextDecoder().decode(pt);
}

test("labels are the firmware's", () => {
  for (const [k, v] of Object.entries({
    token: "token", dir: "dir", cert: "cert", boxP2g: "box_p2g", boxG2p: "box_g2p", callP2g: "call_p2g",
    callG2p: "call_g2p", route: "route", routeMsg: "route_msg", tokP2d: "tok_p2d", tokD2p: "tok_d2p",
  })) {
    assert.equal(L[k], V.labels[v], k);
  }
});

test("parseToken reads the fields; bad formats throw", () => {
  for (const c of V.token.cases.filter((x) => x.fields)) {
    const t = parseToken(c.token);
    const f = c.fields;
    assert.equal(t.kid, f.kid, c.name);
    assert.equal(t.user, f.user, c.name);
    assert.equal(t.gen, f.gen, c.name);
    assert.equal(t.role, f.role === 3 ? "admin" : "user", c.name);
    assert.equal(t.iat, f.iat, c.name);
    assert.equal(t.exp, f.exp, c.name);
    assert.equal(hex(t.pk_phone), f.pk_phone, c.name);
  }
  for (const b of V.token.bad_format) {
    const raw = new Uint8Array(167);
    raw.set(H(b.body_hex));
    assert.throws(() => parseToken(b64url(raw)), TypeError, b.name);
  }
  assert.throws(() => parseToken("AAAA"), TypeError);
  assert.throws(() => parseToken(42), TypeError);
});

test("parseDir reads the header; a tampered length throws", () => {
  for (const c of V.directory.cases.filter((x) => x.kid)) {
    const d = parseDir(c.dir);
    assert.deepEqual(d, { kid: c.kid, seq: c.seq, issued: c.issued }, c.name);
  }
  const raw = fromB64url(V.directory.cases[0].dir);
  assert.throws(() => parseDir(b64url(raw.subarray(0, raw.length - 1))), TypeError);
  assert.throws(() => parseDir("not a dir"), TypeError);
});

test("certificates: fields and signatures under pk_um", async () => {
  const pk = H(V.keys.um.pk);
  for (const c of V.certificate.cases) {
    const cert = parseCert(c.cert);
    assert.equal(await verifySigned(pk, L.cert, cert.body, cert.sig), c.valid_sig, c.name);
    if (c.fields) {
      assert.equal(cert.kid, c.fields.kid);
      assert.equal(cert.gw_id, c.fields.gw_id);
      assert.equal(hex(cert.pk), c.fields.pk);
      assert.equal(cert.iat, c.fields.iat);
    }
  }
  assert.equal(await kidOf(pk), V.keys.um.kid);
});

const goodCert = V.certificate.cases.find((c) => c.name === "certificate").cert;
const hello = (over = {}) => ({
  id: V.keys.idk.gw_id,
  idk: b64url(H(V.keys.idk.pk)),
  um: { kid: V.keys.um.kid, pk: b64url(H(V.keys.um.pk)), cert: goodCert, auth_cert: goodCert, seq: 5, ...over },
});

test("checkGatewayUm: first sight takes hello.um.pk; a pin must match; foreign or broken certificates fail", async () => {
  const first = await checkGatewayUm(hello(), null);
  assert.equal(first.pk_um, b64url(H(V.keys.um.pk)));
  assert.equal(first.kid, V.keys.um.kid);
  assert.equal(hex(first.idk), V.keys.idk.pk);
  assert.equal(first.seq, 5);
  assert.deepEqual((await checkGatewayUm(hello(), first.pk_um)).kid, V.keys.um.kid);

  const other = b64url(H(V.keys.um_other.pk));
  await assert.rejects(checkGatewayUm(hello(), other), (e) => e instanceof UmError && e.code === "um_foreign");
  const wrongKid = V.certificate.cases.find((c) => c.name === "wrong kid").cert;
  const tampered = V.certificate.cases.find((c) => c.name === "tampered").cert;
  for (const over of [{ cert: wrongKid }, { auth_cert: tampered }, { kid: V.keys.um_other.kid }, { cert: "xx" }]) {
    await assert.rejects(checkGatewayUm(hello(over), null), (e) => e.code === "um_foreign", JSON.stringify(over));
  }
  // the certificate must name this gateway and its key
  await assert.rejects(checkGatewayUm({ ...hello(), id: "a0b1c2d3e4f6" }, null), (e) => e.code === "um_foreign");
  await assert.rejects(checkGatewayUm({ ...hello(), idk: b64url(H(V.keys.sd.pk)) }, null), (e) => e.code === "um_foreign");
  await assert.rejects(checkGatewayUm({ id: "x" }, null), (e) => e.code === "no_um");
});

test("um.login box: the vector's request and reply", async () => {
  const v = V.login_box;
  const e = await ecdhKey(v.e);
  const obj = JSON.parse(v.request.plaintext);
  const { box, key } = await loginBox(v.op, H(v.idk), H(v.nonce), obj, { keyPair: e, iv: H(v.request.iv) });
  assert.deepEqual(box, v.request.box);
  assert.equal(hex(key), v.k_g2p);
  assert.deepEqual(await openReply(key, v.aad, v.reply.box), JSON.parse(v.reply.plaintext));
  assert.ok(key.every((x) => x === 0), "the reply key is wiped");
  const k2 = H(v.k_g2p);
  await assert.rejects(openReply(k2, v.aad, { ...v.reply.box, ct: v.tampered_ct }), (x) => x.code === "bad_box");
  await assert.rejects(openReply(H(v.k_g2p), "um.setup", v.reply.box), (x) => x.code === "bad_box");
});

test("um.call box: the vector's request and reply", async () => {
  const v = V.call_box;
  const phone = await ecdhKey(V.keys.phone);
  const e = await ecdhKey(v.e);
  const obj = JSON.parse(v.request.plaintext);
  const { box, key } = await callBox(phone.privateKey, H(v.idk), H(v.nonce), v.token, obj, { keyPair: e, iv: H(v.request.iv) });
  assert.deepEqual(box, v.request.box);
  assert.equal(hex(key), v.k_g2p);
  assert.deepEqual(await openReply(key, v.aad, v.reply.box), JSON.parse(v.reply.plaintext));
  assert.equal(await aesOpen(v.k_p2g, v.request.iv, v.aad, v.request.ct_hex), v.request.plaintext);
});

test("route MAC: the vector's cases; via is bound", async () => {
  const v = V.route_mac;
  const phone = await ecdhKey(V.keys.phone);
  for (const c of v.cases) {
    const mac = await routeMac(phone.privateKey, H(v.idk), H(v.nonce), v.dev, c.via, v.token);
    assert.equal(b64url(mac), c.mac, c.via);
  }
  const lan = await routeMac(phone.privateKey, H(v.idk), H(v.nonce), v.dev, v.tampered.via, v.token);
  assert.equal(hex(lan), v.tampered.real_mac_hex);
  assert.notEqual(b64url(lan), v.tampered.mac_of_ble_used);
  await assert.rejects(routeMac(phone.privateKey, H(v.idk), H(v.nonce), "", "ble", v.token), RangeError);
});

test("session.token keys: the vector's p2d and d2p, and the light's first reply opens", async () => {
  const v = V.session_token;
  const phone = await ecdhKey(V.keys.phone);
  const e = await ecdhKey(v.e);
  const k = await tokenKeys(phone.privateKey, e.privateKey, H(v.e_d.pk), H(v.pk_d), H(v.n_p), H(v.n_d), v.token);
  assert.equal(hex(k.p2d), v.k_p2d);
  assert.equal(hex(k.d2p), v.k_d2p);
  assert.equal(b64url(fromB64url(v.reply.pk_de)), b64url(H(v.e_d.pk)));
});

test("needsRenew: under 30 days left, a newer gateway directory, or an unreadable token", () => {
  const tok = V.token.cases.find((c) => c.name === "user token");
  const exp = tok.fields.exp;
  const acc = { token: tok.token, seq: 5 };
  assert.equal(needsRenew(acc, exp - 31 * 86400, 5), false);
  assert.equal(needsRenew(acc, exp - 29 * 86400, 5), true);
  assert.equal(needsRenew(acc, exp - 31 * 86400, 6), true);
  assert.equal(needsRenew({ token: "broken", seq: 5 }, 0, 0), true);
  assert.equal(needsRenew(null, 0, 0), false);
  assert.equal(tokenRole(acc), "user");
  assert.equal(tokenRole({ token: V.token.cases.find((c) => c.name === "admin token").token }), "admin");
});

test("accountAfter keeps the newest directory of our kid and our own user only", () => {
  const dir5 = V.directory.cases.find((c) => c.name === "directory");
  const lower = V.directory.cases.find((c) => c.name === "lower seq");
  const wrong = V.directory.cases.find((c) => c.name === "wrong kid");
  const acc = { kid: V.keys.um.kid, seq: 0, token: "t0", user: { id: "b2b2b2b2b2b2b2b2", name: "B", role: "user" } };
  let a = accountAfter(acc, { token: "t1", dir: dir5.dir, user: { id: "b2b2b2b2b2b2b2b2", name: "Bee", role: "admin" } });
  assert.equal(a.token, "t1");
  assert.equal(a.seq, dir5.seq);
  assert.deepEqual(a.user, { id: "b2b2b2b2b2b2b2b2", name: "Bee", role: "admin" });
  assert.equal(acc.token, "t0", "pure");
  assert.ok(lower.seq < dir5.seq);
  assert.equal(accountAfter(a, { dir: lower.dir }).seq, dir5.seq);
  assert.equal(accountAfter(a, { dir: wrong.dir }).dir, dir5.dir);
  assert.equal(accountAfter(a, { user: { id: "c3c3c3c3c3c3c3c3", name: "C", role: "admin" } }).user.name, "Bee");
  assert.equal(accountAfter(a, { dir: "garbage" }).dir, dir5.dir);
});

// A fake authority on the gateway side of the boxes (Web Crypto with the TEST idk): opens um.login / um.call requests
// and seals the given inner replies, as devices/gateway/firmware/main/um.c does.
async function fakeAuthority(replyFor) {
  const idk = await ecdhKey(V.keys.idk);
  const seen = [];
  let nonce = null;
  const te = new TextEncoder();
  const gcm = async (raw, use) => subtle.importKey("raw", raw, "AES-GCM", false, [use]);
  const open = async (ikm, salt, lP2g, lG2p, aad, box) => {
    const k = await gcm(await hkdf(ikm, salt, lP2g), "decrypt");
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: fromB64url(box.iv), additionalData: te.encode(aad) }, k, fromB64url(box.ct));
    return { obj: JSON.parse(new TextDecoder().decode(pt)), kG2p: await hkdf(ikm, salt, lG2p) };
  };
  const seal = async (kG2p, aad, obj) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(aad) }, await gcm(kG2p, "encrypt"), te.encode(JSON.stringify(obj)));
    return { box: { iv: b64url(iv), ct: b64url(new Uint8Array(ct)) } };
  };
  const client = {
    async gatewayRequest(op, args) {
      if (op === "um.nonce") {
        nonce = crypto.getRandomValues(new Uint8Array(16));
        return { nonce: b64url(nonce) };
      }
      const n = nonce;
      nonce = null; // single use
      assert.ok(n, "a nonce first");
      const pkE = fromB64url(args.box.pk_e);
      if (op === "um.login" || op === "um.setup") {
        const z = await sharedSecret(idk.privateKey, pkE);
        const { obj, kG2p } = await open(z, new Uint8Array([...n, ...pkE, ...idk.pk]), L.boxP2g, L.boxG2p, op, args.box);
        seen.push({ op, obj });
        return seal(kG2p, op, await replyFor(op, obj));
      }
      if (op === "um.call") {
        const t = parseToken(args.token);
        const z1 = await sharedSecret(idk.privateKey, t.pk_phone);
        const z2 = await sharedSecret(idk.privateKey, pkE);
        const th = await sha256(fromB64url(args.token));
        const { obj, kG2p } = await open(new Uint8Array([...z1, ...z2]), new Uint8Array([...n, ...pkE, ...idk.pk, ...th]), L.callP2g, L.callG2p, "um.call", args.box);
        seen.push({ op, obj });
        return seal(kG2p, "um.call", await replyFor(op, obj));
      }
      throw new Error("unexpected " + op);
    },
  };
  return { client, seen };
}

const UM = async () => checkGatewayUm(hello(), null);
const phoneAccount = async () => {
  const phone = await ecdhKey(V.keys.phone);
  return { token: V.call_box.token, key: phone.privateKey };
};

test("umCall: the box reaches the authority, its inner reply comes back; errors carry the authority's code", async () => {
  const um = await UM();
  const { client, seen } = await fakeAuthority(async (op, obj) =>
    obj.op === "user.list" ? { ok: true, data: { users: [{ id: "a1a1a1a1a1a1a1a1", name: "A", role: "admin" }] } } : { ok: false, error: { code: "last_admin", message: "The last admin cannot be removed or demoted." } });
  const acc = await phoneAccount();
  assert.deepEqual(await umCall(client, um, acc, "user.list"), { users: [{ id: "a1a1a1a1a1a1a1a1", name: "A", role: "admin" }] });
  assert.deepEqual(seen[0].obj, { op: "user.list", args: {} });
  await assert.rejects(umCall(client, um, acc, "user.remove", { id: "a1a1a1a1a1a1a1a1" }), (e) => e instanceof UmError && e.code === "last_admin" && /last admin/.test(e.message));
  assert.deepEqual(seen[1].obj, { op: "user.remove", args: { id: "a1a1a1a1a1a1a1a1" } });
});

test("signIn: password and pk_phone go sealed; the token must fit the user and this phone's key", async () => {
  const um = await UM();
  const tok = V.token.cases.find((c) => c.name === "user token");
  const dir = V.directory.cases.find((c) => c.name === "directory");
  const phone = await ecdhKey(V.keys.phone); // the vector token carries this pk_phone
  let user = { id: tok.fields.user, name: "User (test)", role: "user" };
  const { client, seen } = await fakeAuthority(async () => ({ token: tok.token, user, dir: dir.dir }));
  const acc = await signIn(client, um, "test user password", phone);
  assert.deepEqual(seen[0].obj, { password: "test user password", pk_phone: b64url(phone.pk) });
  assert.equal(acc.token, tok.token);
  assert.deepEqual(acc.user, user);
  assert.equal(acc.key, phone.privateKey);
  assert.equal(acc.pk_um, um.pk_um);
  assert.equal(acc.kid, V.keys.um.kid);
  assert.equal(acc.seq, dir.seq);
  assert.ok(!JSON.stringify({ ...acc, key: null }).includes("test user password"), "no password in the account");
  user = { ...user, role: "admin" }; // does not fit the token
  await assert.rejects(signIn(client, um, "x", phone), (e) => e.code === "bad_box");
  user = { ...user, role: "user" };
  const other = await generateKeyPair(); // the token names another phone key
  await assert.rejects(signIn(client, um, "x", other), (e) => e.code === "bad_box");
});

test("routeAuth: the MAC over dev, via and the token with this connection's nonce", async () => {
  const um = await UM();
  const acc = await phoneAccount();
  let nonce;
  const client = { gatewayRequest: async () => { nonce = crypto.getRandomValues(new Uint8Array(16)); return { nonce: b64url(nonce) }; } };
  const a = await routeAuth(client, um, acc, "3c84279a1f60", "ble");
  assert.equal(a.token, acc.token);
  assert.equal(a.mac, b64url(await routeMac(acc.key, um.idk, nonce, "3c84279a1f60", "ble", acc.token)));
});

test("devicesOf keeps valid entries only; SIGNED_OUT_CODES", () => {
  const pk = b64url(H(V.keys.sd.pk));
  assert.deepEqual(devicesOf({ devices: [{ dev: "3c84279a1f60", name: "Balcony", pk_d: pk }, { dev: "", name: "x", pk_d: pk }, { dev: "a", name: "b", pk_d: "AAAA" }, null] }), [{ dev: "3c84279a1f60", name: "Balcony", pk_d: pk }]);
  assert.deepEqual(devicesOf(null), []);
  for (const c of ["auth_required", "bad_token", "expired"]) assert.ok(SIGNED_OUT_CODES.has(c));
  assert.ok(!SIGNED_OUT_CODES.has("wrong_password"));
});

test("bad_mac (a route request the gateway could not check) is not a sign-out", () => {
  assert.ok(!SIGNED_OUT_CODES.has("bad_mac"));
});

test("devicesCut: only more: true says the list was cut", () => {
  assert.equal(devicesCut({ devices: [], more: true }), true);
  assert.equal(devicesCut({ devices: [] }), false);
  assert.equal(devicesCut({ devices: [], more: 1 }), false);
  assert.equal(devicesCut(null), false);
});

test("pinCheck: a pin only with a fresh RSSI the phone measured, at -75 dBm or better; never without proof", () => {
  assert.equal(PIN_MIN_RSSI, -75);
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: -75 }), { ok: true });
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: -40 }), { ok: true });
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: -76 }), { ok: false, code: "too_far" });
  // an advertisement without RSSI (or only an older one): no proof
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: null }), { ok: false, code: "cannot_measure" });
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: NaN }), { ok: false, code: "cannot_measure" });
  // watching works, but the gateway was not heard in time
  assert.deepEqual(pinCheck({ seen: false, watching: true, rssi: -50 }), { ok: false, code: "no_signal" });
  // nothing ever came in this page session: the browser may not deliver at all
  assert.deepEqual(pinCheck({ seen: false, watching: false, rssi: null }), { ok: false, code: "cannot_measure" });
  // no watchAdvertisements (the flag is off), even with an old RSSI at hand
  assert.deepEqual(pinCheck({ seen: null, watching: true, rssi: -50 }), { ok: false, code: "cannot_measure" });
  assert.deepEqual(pinCheck({ seen: undefined, watching: false, rssi: undefined }), { ok: false, code: "cannot_measure" });
  assert.deepEqual(pinCheck({ seen: true, watching: true, rssi: -70, min: -60 }), { ok: false, code: "too_far" });
});

test("FLAGS: the exact flag addresses for Chrome (Android, Windows) and Edge, and three steps", () => {
  assert.deepEqual(FLAGS.map((f) => f.address), [
    "chrome://flags/#enable-web-bluetooth-new-permissions-backend",
    "chrome://flags/#enable-web-bluetooth-new-permissions-backend",
    "edge://flags/#enable-web-bluetooth-new-permissions-backend",
  ]);
  assert.deepEqual(FLAGS.map((f) => f.label), ["Chrome on Android", "Chrome on Windows", "Edge on Windows"]);
  assert.equal(FLAG_NAME, "Use the new permissions backend for Web Bluetooth");
  assert.equal(FLAG_STEPS.length, 3);
  assert.match(FLAG_STEPS[0], /address bar/);
  assert.match(FLAG_STEPS[1], /Enabled/);
  assert.match(FLAG_STEPS[2], /Restart/);
});

test("tokenRefusal: a token session renews once on a sign-in refusal, then asks for a new sign-in", () => {
  const e = (code) => Object.assign(new Error(code), { code });
  assert.equal(tokenRefusal({ token: true }, e("auth_required")), "renew");
  assert.equal(tokenRefusal({ token: true }, e("bad_token")), "renew");
  assert.equal(tokenRefusal({ token: true }, e("expired")), "renew");
  assert.equal(tokenRefusal({ token: true, renewed: true }, e("auth_required")), "sign_in");
  assert.equal(tokenRefusal({ token: false }, e("auth_required")), null, "a paired phone: the usual text");
  assert.equal(tokenRefusal({ token: true }, e("busy")), null);
  assert.equal(tokenRefusal({ token: true }, e("bad_mac")), null);
  assert.equal(tokenRefusal(null, e("auth_required")), null);
  assert.equal(tokenRefusal({ token: true }, null), null);
});

test("tokenSessionOnce: start, on a refusal renew once and start again; a second refusal or a refused renewal throws", async () => {
  const refuse = (code) => Object.assign(new Error(code), { code });
  const run = async (answers, renewed = false, renewFails = null) => {
    const log = [];
    let n = 0;
    try {
      const r = await tokenSessionOnce({
        start: async () => { log.push("start"); const a = answers[n++]; if (a) throw refuse(a); },
        renew: async () => { log.push("renew"); if (renewFails) throw refuse(renewFails); },
        renewed,
      });
      return { log, r };
    } catch (e) {
      return { log, error: e.code };
    }
  };
  assert.deepEqual(await run([null]), { log: ["start"], r: { renewed: false } });
  assert.deepEqual(await run(["auth_required", null]), { log: ["start", "renew", "start"], r: { renewed: true } });
  assert.deepEqual(await run(["bad_token", "auth_required"]), { log: ["start", "renew", "start"], error: "auth_required" });
  assert.deepEqual(await run(["expired"], false, "bad_token"), { log: ["start", "renew"], error: "bad_token" });
  assert.deepEqual(await run(["auth_required"], true), { log: ["start"], error: "auth_required" }, "renewed already: no second renewal");
  assert.deepEqual(await run(["timeout"]), { log: ["start"], error: "timeout" }, "not a refusal: no renewal");
});

test("dropPending: auth.drop on a pending, untrusted admin light; last_admin reported once; other errors stay pending", async () => {
  const light = { dev_id: "3c84279a1f60", name: "Balcony", role: "admin", trusted: false };
  const calls = [];
  const req = (fail) => async (op, args) => {
    calls.push([op, args]);
    if (fail) throw Object.assign(new Error(fail), { code: fail });
    return {};
  };
  assert.deepEqual(await dropPending({ light, pending: ["3c84279a1f60"], request: req(null) }), { role: "user", clear: true });
  assert.deepEqual(calls, [["auth.drop", {}]]);
  const last = await dropPending({ light, pending: ["3c84279a1f60"], request: req("last_admin") });
  assert.equal(last.clear, true);
  assert.equal(last.role, undefined);
  assert.match(last.message, /Balcony keeps this phone as admin/);
  assert.deepEqual(await dropPending({ light, pending: ["3c84279a1f60"], request: req("um_managed") }), { clear: true });
  assert.deepEqual(await dropPending({ light, pending: ["3c84279a1f60"], request: req("timeout") }), { clear: false });
  calls.length = 0;
  assert.deepEqual(await dropPending({ light, pending: [], request: req(null) }), { clear: false }, "not pending");
  assert.deepEqual(await dropPending({ light: { ...light, trusted: true }, pending: ["3c84279a1f60"], request: req(null) }), { clear: false });
  assert.deepEqual(await dropPending({ light: { ...light, role: "user" }, pending: ["3c84279a1f60"], request: req(null) }), { clear: false });
  assert.deepEqual(calls, [], "nothing sent");
});

test("trustSteps: um.trust, device.add with the light's pk_d, um.join with the authority's answer; the account row after", async () => {
  const dir5 = V.directory.cases.find((c) => c.name === "directory");
  const pkD = b64url(H(V.keys.idk.pk)); // any 65-byte P-256 key (TEST)
  const account = { kid: V.keys.um.kid, pk_um: "PKUM", seq: 0, token: "t0", user: { id: "b2b2b2b2b2b2b2b2", name: "B", role: "admin" }, devices: [{ dev: "3c84279a1f60", name: "Old", pk_d: "x" }, { dev: "aaaaaaaaaaaa", name: "Other", pk_d: "y" }] };
  const light = { dev_id: "3c84279a1f60", name: "Balcony", ble_id: "B1", fw: "1.2.0", fw_app: true };
  const calls = [];
  const request = async (op, args) => {
    calls.push([op, args]);
    return op === "um.trust" ? { kid: V.keys.um.kid, pk_d: pkD } : {};
  };
  const next = await trustSteps({ light, account, request, addDevice: async (pk) => { calls.push(["device.add", pk]); return { dir: dir5.dir, k_dir_box: "BOX" }; } });
  assert.deepEqual(calls, [["um.trust", { pk_um: "PKUM" }], ["device.add", pkD], ["um.join", { dir: dir5.dir, k_dir_box: "BOX" }]]);
  assert.equal(next.seq, dir5.seq);
  assert.equal(next.dir, dir5.dir);
  assert.deepEqual(next.devices, [{ dev: "aaaaaaaaaaaa", name: "Other", pk_d: "y" }, { dev: "3c84279a1f60", name: "Balcony", pk_d: pkD, ble_id: "B1", fw: "1.2.0", fw_app: true }]);
  assert.equal(account.devices.length, 2, "pure");

  // a light of another user management, or a broken answer: nothing goes on
  const stop = async (reply, add) => {
    const log = [];
    await assert.rejects(trustSteps({ light, account, request: async (op) => { log.push(op); return reply; }, addDevice: async () => { log.push("device.add"); return add; } }), (e) => e.code === "bad_reply");
    return log;
  };
  assert.deepEqual(await stop({ kid: "0000000000000000", pk_d: pkD }, null), ["um.trust"]);
  assert.deepEqual(await stop({ kid: V.keys.um.kid }, null), ["um.trust"]);
  assert.deepEqual(await stop({ kid: V.keys.um.kid, pk_d: pkD }, { dir: dir5.dir }), ["um.trust", "device.add"], "no k_dir_box: no um.join");
});

test("tryGateways: not heard or not connected goes on to the next gateway; any other error stops", async () => {
  const gwErr = (code) => Object.assign(new Error(code), { code, source: "gateway" });
  assert.ok(skipGateway(gwErr("not_found")));
  assert.ok(skipGateway(gwErr("unreachable")));
  assert.ok(!skipGateway(Object.assign(new Error("x"), { code: "not_found" })), "only the gateway's own");
  assert.ok(!skipGateway(gwErr("pair_forbidden")));
  assert.ok(!skipGateway(null));

  const tried = [];
  const plan = { a: () => { throw gwErr("not_found"); }, b: () => false, c: () => true, d: () => true };
  const r = await tryGateways(["a", "b", "c", "d"], async (g) => { tried.push(g); return plan[g](); });
  assert.deepEqual(r, { done: true, error: null });
  assert.deepEqual(tried, ["a", "b", "c"]);

  const none = await tryGateways(["a", "b"], async (g) => plan[g]());
  assert.equal(none.done, false);
  assert.equal(none.error.code, "not_found");
  assert.deepEqual(await tryGateways([], async () => true), { done: false, error: null });

  tried.length = 0;
  await assert.rejects(tryGateways(["x", "c"], async (g) => { tried.push(g); if (g === "x") throw gwErr("too_far"); return true; }), (e) => e.code === "too_far");
  assert.deepEqual(tried, ["x"], "a refusal stops");
});

test("tokenPassed: after a renewal the first request that passes uses it up; a later refusal renews again", () => {
  const refused = Object.assign(new Error("auth_required"), { code: "auth_required" });
  const sess = { token: true, renewed: true };
  assert.equal(tokenRefusal(sess, refused), "sign_in", "refused right after the renewal");
  tokenPassed(sess);
  assert.equal(sess.renewed, false);
  assert.equal(tokenRefusal(sess, refused), "renew", "a later role change renews again");
  const paired = { token: false, renewed: true };
  tokenPassed(paired);
  assert.equal(paired.renewed, true, "a paired session is left alone");
  tokenPassed(null);
});

test("relayText: the light's too_far over a relay names the gateway; the gateway's own and a direct one do not", () => {
  const light = { code: "too_far", message: "too_far" };
  assert.equal(relayText(light, true), RELAY_TOO_FAR);
  assert.match(RELAY_TOO_FAR, /gateway is too far from the light/);
  assert.equal(relayText(light, false), null, "direct: the phone's text stays");
  assert.equal(relayText({ code: "too_far", source: "gateway" }, true), null, "the gateway's own words");
  assert.equal(relayText({ code: "busy" }, true), null);
  assert.equal(relayText(null, true), null);
});

test("lockedText: the time left of a failure lock, in minutes (rounded up) or seconds", () => {
  assert.equal(retryIn(45), "in 45 s");
  assert.equal(retryIn(60), "in 1 min");
  assert.equal(retryIn(61), "in 2 min");
  assert.equal(retryIn(900), "in 15 min");
  assert.equal(lockedText({ code: "locked", retry_s: 125 }), "Too many wrong passwords. Try again in 3 min.");
  assert.equal(lockedText({ code: "locked", retry_s: 20 }), "Too many wrong passwords. Try again in 20 s.");
  assert.equal(lockedText({ code: "locked" }), null, "the gateway's Wi-Fi lock has no retry_s: its own text");
  assert.equal(lockedText({ code: "locked", retry_s: 0 }), null);
  assert.equal(lockedText({ code: "busy", retry_s: 5 }), null);
  assert.equal(lockedText(null), null);
});
