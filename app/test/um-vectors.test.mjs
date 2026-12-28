// Checks app/test/vectors/um-v1.json with node:crypto only (independent of the generator's own checks): the
// generator writes exactly this file, every signature verifies or fails as stated, kids, verifiers, boxes, MACs and
// session.token keys recompute, and the time floor cases follow the rules of the light's README ("Time").
// The firmware (shared/components/um_format, lamp_core um_core, gw_core) tests the same layouts on the host.

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createDecipheriv, createECDH, createHash, createHmac, createPublicKey, hkdfSync, pbkdf2Sync, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const FILE = new URL("./vectors/um-v1.json", import.meta.url);
const V = JSON.parse(readFileSync(FILE, "utf8"));
const H = (s) => Buffer.from(s, "hex");
const B = (s) => Buffer.from(s, "base64url");
const sha256 = (b) => createHash("sha256").update(b).digest();
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from(info, "ascii"), 32));
const ecdh = (dHex, pk) => { const e = createECDH("prime256v1"); e.setPrivateKey(H(dHex)); return e.computeSecret(pk); };
const pubOf = (dHex) => { const e = createECDH("prime256v1"); e.setPrivateKey(H(dHex)); return e.getPublicKey(null, "uncompressed"); };
const keyObj = (pk) => createPublicKey({ key: { kty: "EC", crv: "P-256", x: pk.subarray(1, 33).toString("base64url"), y: pk.subarray(33).toString("base64url") }, format: "jwk" });
const verifies = (pk, msg, sig) => verify("sha256", msg, { key: keyObj(pk), dsaEncoding: "ieee-p1363" }, sig);
function open(key, iv, aad, ctTag) {
  const d = createDecipheriv("aes-256-gcm", key, iv);
  d.setAAD(aad);
  d.setAuthTag(ctTag.subarray(ctTag.length - 16));
  return Buffer.concat([d.update(ctTag.subarray(0, ctTag.length - 16)), d.final()]);
}
const PK_UM = H(V.keys.um.pk);

test("the generator writes exactly this file (deterministic signatures)", () => {
  const gen = fileURLToPath(new URL("./gen-um-vectors.mjs", import.meta.url));
  assert.equal(execFileSync(process.execPath, [gen], { encoding: "utf8" }), readFileSync(FILE, "utf8"));
});

test("keys: public keys, kids and the gateway's key hash", () => {
  for (const k of ["um", "um_other", "idk", "phone", "sd"]) assert.equal(pubOf(V.keys[k].d).toString("hex"), V.keys[k].pk);
  assert.equal(sha256(PK_UM).subarray(0, 8).toString("hex"), V.keys.um.kid);
  assert.equal(sha256(H(V.keys.um_other.pk)).subarray(0, 8).toString("hex"), V.keys.um_other.kid);
  assert.equal(sha256(H(V.keys.idk.pk)).subarray(0, 8).toString("hex"), V.keys.idk.pkh);
});

test("verifiers are PBKDF2-HMAC-SHA256 of the TEST passwords", () => {
  for (const u of V.users) {
    assert.equal(pbkdf2Sync(Buffer.from(u.password, "utf8"), H(V.salt), V.iter, 32, "sha256").toString("hex"), u.verifier);
  }
  assert.ok(V.users.every((u) => u.verifier !== V.wrong_verifier));
  assert.equal(new Set(V.users.map((u) => u.verifier)).size, V.users.length, "passwords are unique");
});

test("tokens: layout, signature under pk_um, tampered and wrong kid fail", () => {
  for (const c of V.token.cases) {
    const raw = B(c.token);
    assert.equal(raw.length, 167, c.name);
    assert.equal(raw.subarray(0, 103).toString("hex"), c.body_hex, c.name);
    assert.equal(Buffer.concat([Buffer.from(V.labels.token), raw.subarray(0, 103)]).toString("hex"), c.signed_hex, c.name);
    assert.equal(raw.subarray(103).toString("hex"), c.sig_hex, c.name);
    assert.equal(verifies(PK_UM, H(c.signed_hex), H(c.sig_hex)), c.valid_sig, c.name);
    if (c.fields) {
      const f = c.fields;
      assert.equal(raw[0], 1);
      assert.equal(raw.subarray(1, 9).toString("hex"), f.kid);
      assert.equal(raw.subarray(9, 17).toString("hex"), f.user);
      assert.equal(raw.readUInt32BE(17), f.gen);
      assert.equal(raw[21], f.role);
      assert.equal(raw.readUInt32BE(22), f.iat);
      assert.equal(raw.readUInt32BE(26), f.exp);
      assert.equal(raw.subarray(30, 38).toString("hex"), f.jti);
      assert.equal(raw.subarray(38, 103).toString("hex"), f.pk_phone);
    }
  }
  const wrong = V.token.cases.find((c) => c.name === "wrong kid");
  assert.ok(verifies(H(V.keys.um_other.pk), H(wrong.signed_hex), H(wrong.sig_hex)), "signed by the other user management");
  assert.notEqual(wrong.fields.kid, V.keys.um.kid);
  assert.equal(V.token.bad_format.length, 6);
  for (const b of V.token.bad_format) assert.equal(H(b.body_hex).length, 103, b.name);
});

test("directories: header, GCM under K_dir, signature, lower seq, wrong kid, tampered", () => {
  const K = H(V.keys.k_dir);
  for (const c of V.directory.cases) {
    const raw = B(c.dir);
    const body = raw.subarray(0, raw.length - 64);
    assert.equal(Buffer.concat([Buffer.from(V.labels.dir), body]).toString("hex"), c.signed_hex, c.name);
    assert.equal(raw.subarray(raw.length - 64).toString("hex"), c.sig_hex, c.name);
    assert.equal(verifies(PK_UM, H(c.signed_hex), H(c.sig_hex)), c.valid_sig, c.name);
    if (!c.header_hex) continue;
    const hdr = raw.subarray(0, 51);
    assert.equal(hdr.toString("hex"), c.header_hex);
    assert.equal(hdr[0], 1);
    assert.equal(hdr.subarray(1, 9).toString("hex"), c.kid);
    assert.equal(hdr.readUInt32BE(9), c.seq);
    assert.equal(hdr.readUInt32BE(13), c.issued);
    assert.equal(hdr.subarray(17, 33).toString("hex"), c.salt);
    assert.equal(hdr.readUInt32BE(33), c.iter);
    assert.equal(hdr.subarray(37, 49).toString("hex"), c.iv);
    assert.equal(hdr.readUInt16BE(49), c.ct_len);
    assert.equal(raw.length, 51 + c.ct_len + 64);
    assert.equal(open(K, H(c.iv), hdr, raw.subarray(51, 51 + c.ct_len)).toString("hex"), c.plaintext_hex, c.name);
  }
  const [main, lower] = V.directory.cases;
  assert.ok(lower.seq < main.seq);
  const tampered = V.directory.cases.find((c) => c.name === "tampered");
  assert.throws(() => open(K, H(main.iv), B(tampered.dir).subarray(0, 51), B(tampered.dir).subarray(51, 51 + main.ct_len)));
  // the largest: 8 users with 32-byte names and 8 gateways; as base64url inside one 4096-byte message
  const largest = V.directory.cases.find((c) => c.name === "largest");
  assert.equal(largest.len, 869);
  assert.equal(largest.dir.length, 1159);
  assert.ok(JSON.stringify({ id: 4294967295, op: "um.join", args: { dir: largest.dir, k_dir_box: "x".repeat(167) } }).length < 4096);
  // the directory's users are the TEST users, with their names
  const users = (plain) => {
    const out = [];
    let o = 1;
    for (let i = 0; i < plain[0]; i++) {
      const nl = plain[o + 13];
      out.push({ id: plain.subarray(o, o + 8).toString("hex"), gen: plain.readUInt32BE(o + 8), role: plain[o + 12],
        name: plain.subarray(o + 14, o + 14 + nl).toString("utf8"), verifier: plain.subarray(o + 14 + nl, o + 46 + nl).toString("hex") });
      o += 46 + nl;
    }
    return { out, rest: plain.subarray(o) };
  };
  const plain = H(main.plaintext_hex);
  assert.equal(plain[0], V.users.length);
  const got = users(plain);
  assert.deepEqual(got.out, V.users.map((u) => ({ id: u.id, gen: u.gen, role: u.role, name: u.name, verifier: u.verifier })));
  assert.equal(got.rest[0], 1, "then one gateway");
  const big = users(H(largest.plaintext_hex));
  assert.ok(big.out.every((u) => Buffer.byteLength(u.name, "utf8") === 32));
  assert.equal(big.out.length, 8);
  assert.equal(big.rest.length, 1 + 8 * 14);
});

test("certificates: signature over the label and the first 84 bytes", () => {
  for (const c of V.certificate.cases) {
    const raw = B(c.cert);
    assert.equal(raw.length, 148, c.name);
    assert.equal(Buffer.concat([Buffer.from(V.labels.cert), raw.subarray(0, 84)]).toString("hex"), c.signed_hex, c.name);
    assert.equal(verifies(PK_UM, H(c.signed_hex), raw.subarray(84)), c.valid_sig, c.name);
  }
  const c = V.certificate.cases[0];
  const raw = B(c.cert);
  assert.equal(raw.subarray(9, 15).toString("hex"), V.keys.idk.gw_id);
  assert.equal(raw.subarray(15, 80).toString("hex"), V.keys.idk.pk);
});

test("k_dir_box opens with the light's S_d only", () => {
  const k = V.k_dir_box;
  const box = B(k.box);
  assert.equal(box.length, 125);
  const pkE = box.subarray(0, 65);
  const Z = ecdh(V.keys.sd.d, pkE);
  assert.equal(Z.toString("hex"), k.Z);
  const K = hkdf(Z, Buffer.concat([pkE, H(V.keys.sd.pk)]), V.labels.kdir);
  assert.equal(K.toString("hex"), k.K);
  assert.equal(open(K, box.subarray(65, 77), H(V.keys.um.kid), box.subarray(77)).toString("hex"), V.keys.k_dir);
  const bad = B(k.tampered);
  assert.throws(() => open(K, bad.subarray(65, 77), H(V.keys.um.kid), bad.subarray(77)));
  assert.throws(() => open(K, box.subarray(65, 77), H(V.keys.um_other.kid), box.subarray(77)), "bound to the kid");
});

test("um.login box: the gateway's side opens the request, the phone's side the reply", () => {
  const b = V.login_box;
  const pkE = B(b.request.box.pk_e);
  const Z = ecdh(V.keys.idk.d, pkE);
  assert.equal(Z.toString("hex"), b.Z);
  const salt = Buffer.concat([H(b.nonce), pkE, H(V.keys.idk.pk)]);
  assert.equal(salt.toString("hex"), b.salt_hex);
  const p2g = hkdf(Z, salt, V.labels.box_p2g), g2p = hkdf(Z, salt, V.labels.box_g2p);
  assert.equal(p2g.toString("hex"), b.k_p2g);
  assert.equal(g2p.toString("hex"), b.k_g2p);
  assert.equal(open(p2g, B(b.request.box.iv), Buffer.from("um.login"), B(b.request.box.ct)).toString("utf8"), b.request.plaintext);
  assert.equal(open(g2p, B(b.reply.box.iv), Buffer.from("um.login"), B(b.reply.box.ct)).toString("utf8"), b.reply.plaintext);
  assert.throws(() => open(p2g, B(b.request.box.iv), Buffer.from("um.login"), B(b.tampered_ct)));
  assert.throws(() => open(p2g, B(b.request.box.iv), Buffer.from("um.setup"), B(b.request.box.ct)), "AAD is the op name");
  assert.equal(JSON.parse(b.request.plaintext).pk_phone, Buffer.from(V.keys.phone.pk, "hex").toString("base64url"));
});

test("um.call box: needs the phone's static key and the token", () => {
  const b = V.call_box;
  const pkE = B(b.request.box.pk_e);
  const z1 = ecdh(V.keys.idk.d, H(V.keys.phone.pk)), z2 = ecdh(V.keys.idk.d, pkE);
  assert.equal(z1.toString("hex"), b.Z1);
  assert.equal(z2.toString("hex"), b.Z2);
  assert.equal(sha256(B(b.token)).toString("hex"), b.token_sha256);
  const salt = Buffer.concat([H(b.nonce), pkE, H(V.keys.idk.pk), sha256(B(b.token))]);
  assert.equal(salt.toString("hex"), b.salt_hex);
  const ikm = Buffer.concat([z1, z2]);
  const p2g = hkdf(ikm, salt, V.labels.call_p2g), g2p = hkdf(ikm, salt, V.labels.call_g2p);
  assert.equal(p2g.toString("hex"), b.k_p2g);
  assert.equal(g2p.toString("hex"), b.k_g2p);
  assert.equal(open(p2g, B(b.request.box.iv), Buffer.from("um.call"), B(b.request.box.ct)).toString("utf8"), b.request.plaintext);
  assert.equal(open(g2p, B(b.reply.box.iv), Buffer.from("um.call"), B(b.reply.box.ct)).toString("utf8"), b.reply.plaintext);
  assert.throws(() => open(p2g, B(b.request.box.iv), Buffer.from("um.call"), B(b.tampered_ct)));
  const otherTokenSalt = Buffer.concat([H(b.nonce), pkE, H(V.keys.idk.pk), sha256(B(V.token.cases[1].token))]);
  assert.throws(() => open(hkdf(ikm, otherTokenSalt, V.labels.call_p2g), B(b.request.box.iv), Buffer.from("um.call"), B(b.request.box.ct)), "bound to the token");
});

test("route MAC: key from ECDH(sk_phone, idk) and the nonce, input names dev, via and the token", () => {
  const r = V.route_mac;
  const Z = ecdh(V.keys.idk.d, H(V.keys.phone.pk));
  assert.equal(Z.toString("hex"), r.Z);
  const k = hkdf(Z, H(r.nonce), V.labels.route);
  assert.equal(k.toString("hex"), r.k);
  for (const c of r.cases) {
    const input = Buffer.concat([Buffer.from(V.labels.route_msg), Buffer.from([r.dev.length]), Buffer.from(r.dev), Buffer.from([c.via.length]), Buffer.from(c.via), sha256(B(r.token))]);
    assert.equal(input.toString("hex"), c.input_hex, c.via);
    const mac = createHmac("sha256", k).update(input).digest();
    assert.equal(mac.toString("hex"), c.mac_hex);
    assert.equal(mac.toString("base64url"), c.mac);
  }
  assert.notEqual(r.tampered.real_mac_hex, B(r.tampered.mac_of_ble_used).toString("hex"));
});

test("session.token: both sides derive the same keys; the sealed frames open", () => {
  const s = V.session_token;
  const pkE = H(s.e.pk), pkDe = H(s.e_d.pk);
  // the light's side
  const z1 = ecdh(s.e_d.d, H(s.pk_phone)), z2 = ecdh(s.e_d.d, pkE), z3 = ecdh(V.keys.sd.d, pkE);
  // the phone's side
  assert.ok(z1.equals(ecdh(V.keys.phone.d, pkDe)) && z2.equals(ecdh(s.e.d, pkDe)) && z3.equals(ecdh(s.e.d, H(s.pk_d))));
  assert.equal(Buffer.concat([z1, z2, z3]).toString("hex"), s.ikm_hex);
  assert.equal(sha256(B(s.token)).toString("hex"), s.token_sha256);
  const salt = Buffer.concat([H(s.n_p), H(s.n_d), sha256(B(s.token))]);
  assert.equal(salt.toString("hex"), s.salt_hex);
  const p2d = hkdf(H(s.ikm_hex), salt, V.labels.tok_p2d), d2p = hkdf(H(s.ikm_hex), salt, V.labels.tok_d2p);
  assert.equal(p2d.toString("hex"), s.k_p2d);
  assert.equal(d2p.toString("hex"), s.k_d2p);
  for (const [frame, key, text] of [[s.request.frame_hex, p2d, s.request.plaintext], [s.response.frame_hex, d2p, s.response.plaintext]]) {
    const f = H(frame);
    assert.equal(f[0], 2);
    const nonce = Buffer.concat([Buffer.alloc(4), f.subarray(1, 9)]);
    assert.equal(open(key, nonce, f.subarray(0, 9), f.subarray(9)).toString("utf8"), text);
  }
  assert.equal(B(s.args.pk_e).toString("hex"), s.e.pk);
  assert.equal(B(s.reply.pk_de).toString("hex"), s.e_d.pk);
});

test("session.login: only the light's S_d opens the box; both sides derive the same keys; wrong and tampered boxes", () => {
  const L = V.session_login;
  const pkD = H(L.pk_d);
  const pkE = pubOf(L.e.d);
  assert.equal(pkE.toString("hex"), L.e.pk);
  assert.equal(pubOf(V.keys.sd.d).toString("hex"), L.pk_d);
  const zPhone = ecdh(L.e.d, pkD);
  const zLight = ecdh(V.keys.sd.d, pkE);
  assert.ok(zPhone.equals(zLight));
  const K = hkdf(zLight, H(L.n_p), V.labels.login);
  assert.equal(K.toString("hex"), L.K);
  const openBox = (b64) => { const raw = B(b64); return open(K, raw.subarray(0, 12), Buffer.from(V.labels.login_aad), raw.subarray(12)); };
  for (const c of [L.user, L.admin, L.wrong_password]) {
    const pt = openBox(c.box);
    assert.equal(pt.toString("hex"), c.pt_hex);
    assert.equal(pt.subarray(0, 65).toString("hex"), V.keys.phone.pk);
    assert.equal(pt.subarray(65).toString("utf8"), c.password);
    assert.equal(sha256(B(c.box)).toString("hex"), c.box_sha256);
  }
  const verifierOf = (pw) => pbkdf2Sync(Buffer.from(pw, "utf8"), H(V.salt), V.iter, 32, "sha256").toString("hex");
  assert.equal(verifierOf(L.user.password), V.users.find((u) => u.id === L.user.user).verifier);
  assert.equal(verifierOf(L.admin.password), V.users.find((u) => u.id === L.admin.user).verifier);
  assert.ok(V.users.every((u) => u.verifier !== verifierOf(L.wrong_password.password)));
  assert.throws(() => openBox(L.tampered.box));
  assert.throws(() => openBox(L.other_light.box));
  // session keys: the phone from its static key and e with pk_de, pk_d; the light from e_d (with pk_phone of the box
  // and pk_e) and S_d
  const pkDe = pubOf(L.e_d.d);
  assert.equal(pkDe.toString("hex"), L.e_d.pk);
  const phoneIkm = Buffer.concat([ecdh(V.keys.phone.d, pkDe), ecdh(L.e.d, pkDe), ecdh(L.e.d, pkD)]);
  const lightIkm = Buffer.concat([ecdh(L.e_d.d, H(L.pk_phone)), ecdh(L.e_d.d, pkE), ecdh(V.keys.sd.d, pkE)]);
  assert.equal(Buffer.concat([H(L.Z1), H(L.Z2), H(L.Z3)]).toString("hex"), L.ikm_hex);
  assert.deepEqual(Object.keys(L.reply).sort(), ["n_d", "pk_de"], "the plain reply says nothing about the user");
  assert.equal(L.who.user, L.user.user, "session.who (sealed) names the user of the password");
  assert.equal(L.who.role, L.user.role === 3 ? "admin" : "user", "its role");
  assert.equal(L.who.name, V.users.find((u) => u.id === L.user.user).name, "and its name, from the directory");
  assert.ok(phoneIkm.equals(lightIkm));
  assert.equal(lightIkm.toString("hex"), L.ikm_hex);
  const salt = Buffer.concat([H(L.n_p), H(L.n_d), sha256(B(L.args.box))]);
  assert.equal(salt.toString("hex"), L.salt_hex);
  assert.equal(hkdf(lightIkm, salt, V.labels.login_p2d).toString("hex"), L.k_p2d);
  assert.equal(hkdf(lightIkm, salt, V.labels.login_d2p).toString("hex"), L.k_d2p);
  assert.equal(L.args.box, L.user.box);
});

test("grants: pkh is SHA-256(pk_phone)[0..16]; the blob layout; the cases follow the README rules", () => {
  const G = V.grants;
  assert.equal(sha256(H(V.keys.phone.pk)).subarray(0, 16).toString("hex"), G.pkh);
  assert.equal(sha256(H(G.phone_other.pk)).subarray(0, 16).toString("hex"), G.pkh_other);
  const blob = H(G.blob.hex);
  assert.equal(blob[0], 1);
  assert.equal(blob[1], G.blob.grants.length);
  assert.equal(blob.length, 2 + 32 * G.blob.grants.length);
  G.blob.grants.forEach((g, i) => {
    const e = blob.subarray(2 + 32 * i, 34 + 32 * i);
    assert.equal(e.subarray(0, 16).toString("hex"), g.pkh);
    assert.equal(e.subarray(16, 24).toString("hex"), g.user);
    assert.equal(e.readUInt32BE(24), g.gen);
    assert.equal(e.readUInt32BE(28), g.used);
  });
  assert.equal(G.empty_hex, "0100");
  // the rule, independently: a valid token counts; else (expired or gen behind) a grant of this phone and user with
  // the user's current gen; else the token's own error
  const dir = V.users; // the directory "directory" holds these users with these gens
  for (const c of G.cases) {
    const tok = V.token.cases.find((t) => t.name === c.token).fields;
    const user = dir.find((u) => u.id === tok.user);
    const expired = c.now >= tok.exp;
    const behind = tok.gen < user.gen;
    let got = expired ? "expired" : behind ? "auth_required" : "ok";
    if (got !== "ok" && c.grants.some((g) => g.pkh === G.pkh && g.user === tok.user && g.gen === user.gen)) got = "ok";
    assert.equal(got, c.expect, c.name);
  }
});

test("time floor cases follow the README rules", () => {
  const T = V.time;
  for (const c of T.cases) {
    let stored = 0, floor = 0, floorUp = 0;
    const offline = (up) => floor + (up - floorUp);
    for (const st of c.steps) {
      if (st.do === "boot") { stored = st.stored; floor = st.stored; floorUp = 0; }
      if (st.do === "raise" && st.v >= T.time_min && st.v > offline(st.up)) { floor = st.v; floorUp = st.up; }
      if (st.do === "est") assert.equal(st.sntp !== null ? Math.max(st.sntp, offline(st.up)) : offline(st.up), st.expect, c.name);
      if (st.do === "save") {
        const e = offline(st.up);
        const due = e >= T.time_min && (stored === 0 || e >= stored + T.save_step_s);
        assert.equal(due, st.expect, c.name + " save at " + st.up);
        if (due) stored = e;
        assert.equal(stored, st.stored_after, c.name);
      }
      if (st.do === "valid") assert.equal(offline(st.up) < st.exp, st.expect, c.name);
    }
  }
});
