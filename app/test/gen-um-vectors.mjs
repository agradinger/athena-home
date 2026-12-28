// Generates app/test/vectors/um-v1.json: the user management formats (devices/gateway/README.md, "User management":
// token ATK1, directory AUD1, certificate GWC1, k_dir_box, the um.setup/um.login and um.call boxes, the route MAC;
// devices/outdoor-light/firmware/README.md, "User management": session.token and session.login keys, grants and the
// time floor), each with
// tampered, wrong-kid and lower-seq variants. Deliberately independent of app/lib: node:crypto only, plus a small
// RFC 6979 signer (deterministic ECDSA, so --write always writes the same file; every signature is checked with
// node:crypto's verify here and in um-vectors.test.mjs).
//
// EVERY KEY AND PASSWORD HERE IS A TEST VALUE. None of them is ever used by a real gateway, light or phone.
//
//   node app/test/gen-um-vectors.mjs           print the vectors
//   node app/test/gen-um-vectors.mjs --write   (re)write the vector file
//
// Not a *.test.mjs file, so `node --test "app/test/*.test.mjs"` does not run it.

import { createCipheriv, createECDH, createHash, createHmac, createPublicKey, hkdfSync, pbkdf2Sync, verify } from "node:crypto";
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const H = (s) => Buffer.from(s, "hex");
const hex = (b) => Buffer.from(b).toString("hex");
const b64u = (b) => Buffer.from(b).toString("base64url");
const sha256 = (b) => createHash("sha256").update(b).digest();
const u8 = (v) => Buffer.from([v]);
const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16BE(v); return b; };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const cat = (...parts) => Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p, "utf8") : p)));
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from(info, "ascii"), 32));
const hmac = (k, m) => createHmac("sha256", k).update(m).digest();

// ---------------------------------------------------------------- deterministic ECDSA P-256 (RFC 6979, SHA-256)

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G = [0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n];
const mod = (a, m) => ((a % m) + m) % m;
function inv(a, m) {
  let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return mod(s0, m);
}
function add(A, B) {
  if (A === null) return B;
  if (B === null) return A;
  if (A[0] === B[0] && mod(A[1] + B[1], P) === 0n) return null;
  const l = A[0] === B[0] ? mod((3n * A[0] * A[0] - 3n) * inv(2n * A[1], P), P) : mod((B[1] - A[1]) * inv(B[0] - A[0], P), P);
  const x = mod(l * l - A[0] - B[0], P);
  return [x, mod(l * (A[0] - x) - A[1], P)];
}
function mul(k, A) {
  let R = null;
  for (let i = 255n; i >= 0n; i--) { R = add(R, R); if ((k >> i) & 1n) R = add(R, A); }
  return R;
}
const big = (b) => BigInt("0x" + (hex(b) || "0"));
const be32 = (v) => H(v.toString(16).padStart(64, "0"));
function signDet(dHex, msg) {
  const d = big(H(dHex));
  const h = sha256(msg);
  const e = mod(big(h), N);
  const x = be32(d), h1 = be32(e);
  let V = Buffer.alloc(32, 1), K = Buffer.alloc(32, 0);
  K = hmac(K, cat(V, u8(0), x, h1)); V = hmac(K, V);
  K = hmac(K, cat(V, u8(1), x, h1)); V = hmac(K, V);
  for (;;) {
    V = hmac(K, V);
    const k = big(V);
    if (k >= 1n && k < N) {
      const r = mod(mul(k, G)[0], N);
      const s = mod(inv(k, N) * (e + r * d), N);
      if (r !== 0n && s !== 0n) return cat(be32(r), be32(s));
    }
    K = hmac(K, cat(V, u8(0))); V = hmac(K, V);
  }
}
// RFC 6979 A.2.5, P-256 / SHA-256, message "sample": proves the signer before it signs anything here
if (hex(signDet("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", Buffer.from("sample"))) !==
  "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" +
  "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8") throw new Error("RFC 6979 self-check failed");

const ecdh = (dHex) => { const e = createECDH("prime256v1"); e.setPrivateKey(H(dHex)); return e; };
const pub = (dHex) => ecdh(dHex).getPublicKey(null, "uncompressed");
const shared = (dHex, pk) => ecdh(dHex).computeSecret(pk);
const pubKeyObj = (pk) => createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64u(pk.subarray(1, 33)), y: b64u(pk.subarray(33)) }, format: "jwk" });
const verifies = (pk, msg, sig) => verify("sha256", msg, { key: pubKeyObj(pk), dsaEncoding: "ieee-p1363" }, sig);
const kidOf = (pk) => sha256(pk).subarray(0, 8);
function gcm(key, iv, aad, pt) {
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(aad);
  return cat(c.update(pt), c.final(), c.getAuthTag());
}
const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 0x01; return c; };

// ---------------------------------------------------------------- fixed TEST inputs

const KEYS = {
  um: "3a7c1e9f05b2d84c6e1a9f3b7d250c8e4f6a1b3c5d7e9f0a2b4c6d8e0f1a3b5c", // TEST signing key of the user management
  um_other: "6b0d2f4a8c1e3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a4c6e8b1d3f5a7c9e0b2d", // TEST key of another user management
  idk: "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff1", // TEST identity key of the gateway
  phone: "2b4d6f8a1c3e5b7d9f0a2c4e6b8d1f3a5c7e9b0d2f4a6c8e1b3d5f7a9c0e2b4d", // TEST static key of the app (pk_phone)
  e_login: "4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b", // TEST ephemeral keys
  e_call: "5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c",
  e_tok: "6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d",
  e_box: "7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e",
  sd: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809", // TEST identity key S_d of the light
  e_d: "8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f", // TEST ephemeral key of the light
  e_lp: "91a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80", // TEST ephemeral key of a session.login
  e_dl: "a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091", // TEST ephemeral key of the light (login)
  phone_other: "b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2", // TEST static key of another phone
};
const K_DIR = H("d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2"); // TEST directory key
const SALT = H("5a17c0ffee0123456789abcdef012345");
const ITER = 1000; // TEST value; real verifiers use 12000 (ATHENA_GW_UM_ITER, um_bench)
const GW_ID = H("a0b1c2d3e4f5");
const T0 = 1767225600; // 2026-01-01T00:00:00Z
const DAY = 86400;
const TTL = 90 * DAY;

const L = {
  token: "athena-token-v1\n",
  dir: "athena-dir-v1\n",
  cert: "athena-gwcert-v1\n",
  kdir: "athena-kdir-v1",
  box_p2g: "athena-um-box-v1 p2g",
  box_g2p: "athena-um-box-v1 g2p",
  call_p2g: "athena-um-call-v1 p2g",
  call_g2p: "athena-um-call-v1 g2p",
  route: "athena-gw-route-v1",
  route_msg: "athena-gw-route-v1\n",
  tok_p2d: "OLP1 token p2d",
  tok_d2p: "OLP1 token d2p",
  login: "athena-light-login-v1",
  login_p2d: "OLP1 login p2d",
  login_d2p: "OLP1 login d2p",
  login_aad: "session.login",
};

const pkUm = pub(KEYS.um);
const pkOther = pub(KEYS.um_other);
const kid = kidOf(pkUm);
const kidOther = kidOf(pkOther);
const idk = pub(KEYS.idk);
const pkPhone = pub(KEYS.phone);
const pkD = pub(KEYS.sd);

// TEST passwords, never real ones
const USERS = [
  { id: "a1a1a1a1a1a1a1a1", name: "Admin (test)", role: 3, gen: 1, pw_gen: 1, password: "test admin password" },
  { id: "b2b2b2b2b2b2b2b2", name: "User (test)", role: 1, gen: 4, pw_gen: 3, password: "test user password" },
  { id: "c3c3c3c3c3c3c3c3", name: "Second user (test)", role: 1, gen: 2, pw_gen: 1, password: "another test password \u00fc" },
];
for (const u of USERS) u.verifier = hex(pbkdf2Sync(Buffer.from(u.password, "utf8"), SALT, ITER, 32, "sha256"));
const wrongVerifier = hex(pbkdf2Sync(Buffer.from("not a password of anyone", "utf8"), SALT, ITER, 32, "sha256"));

// ---------------------------------------------------------------- token ATK1

function tokenBody(t) {
  return cat(u8(1), H(t.kid), H(t.user), u32(t.gen), u8(t.role), u32(t.iat), u32(t.exp), H(t.jti), H(t.pk_phone));
}
function tokenCase(name, t, signKey, valid, why) {
  const body = tokenBody(t);
  const signed = cat(L.token, body);
  const sig = signDet(signKey, signed);
  return { name, fields: t, body_hex: hex(body), signed_hex: hex(signed), sig_hex: hex(sig), token: b64u(cat(body, sig)), valid_sig: valid, note: why };
}
const tokUser = { kid: hex(kid), user: USERS[1].id, gen: 4, role: 1, iat: T0 + DAY, exp: T0 + DAY + TTL, jti: "0102030405060708", pk_phone: hex(pkPhone) };
const tokAdmin = { ...tokUser, user: USERS[0].id, gen: 1, role: 3, jti: "1112131415161718" };
const token = tokenCase("user token", tokUser, KEYS.um, true, "valid: user b2.., gen 4 = the user's gen");
const tokenAdmin = tokenCase("admin token", tokAdmin, KEYS.um, true, "valid: admin a1..");
const tokenOldGen = tokenCase("old gen", { ...tokUser, gen: 3, jti: "2122232425262728" }, KEYS.um, true,
  "signature valid, gen 3 < user gen 4: refused by sessions; renew works (pw_gen 3)");
const tokenOlderPw = tokenCase("older than the password", { ...tokUser, gen: 2, jti: "3132333435363738" }, KEYS.um, true,
  "signature valid, gen 2 < pw_gen 3: refused, renew refused too");
const tokenWrongKid = tokenCase("wrong kid", { ...tokUser, kid: hex(kidOther) }, KEYS.um_other, false,
  "another user management: kid differs, signature fails under pk_um");
const tamperedTok = (() => {
  const raw = Buffer.from(token.token, "base64url");
  const bad = flip(raw, 17 + 3); // the lowest byte of gen: 4 -> 5
  return { name: "tampered", token: b64u(bad), body_hex: hex(bad.subarray(0, 103)), signed_hex: hex(cat(L.token, bad.subarray(0, 103))), sig_hex: hex(bad.subarray(103)), valid_sig: false, note: "gen changed after signing" };
})();
const badFormat = [
  { name: "role 2 alone", body_hex: hex(tokenBody({ ...tokUser, role: 2 })), reason: "role must be 1 or 3" },
  { name: "role 0", body_hex: hex(tokenBody({ ...tokUser, role: 0 })), reason: "role must be 1 or 3" },
  { name: "exp = iat", body_hex: hex(tokenBody({ ...tokUser, exp: tokUser.iat })), reason: "exp must be above iat" },
  { name: "exp too far", body_hex: hex(tokenBody({ ...tokUser, exp: tokUser.iat + TTL + 1 })), reason: "at most 90 days" },
  { name: "version 2", body_hex: hex(cat(u8(2), tokenBody(tokUser).subarray(1))), reason: "unknown version" },
  { name: "pk not uncompressed", body_hex: hex(cat(tokenBody(tokUser).subarray(0, 38), u8(0x02), tokenBody(tokUser).subarray(39))), reason: "pk_phone must start with 0x04" },
];

// ---------------------------------------------------------------- directory AUD1

const GWS = [{ gw_id: hex(GW_ID), pkh: hex(sha256(idk).subarray(0, 8)) }];
// a user: id 8 | gen u32 | role u8 | name_len u8 | name (1..32 bytes of UTF-8) | verifier 32
const userBytes = (u) => {
  const name = Buffer.from(u.name, "utf8");
  return cat(H(u.id), u32(u.gen), u8(u.role), u8(name.length), name, H(u.verifier));
};
function dirPlain(users, gws) {
  return cat(u8(users.length), ...users.map(userBytes), u8(gws.length), ...gws.map((g) => cat(H(g.gw_id), H(g.pkh))));
}
function dirCase(name, d, signKey, validSig, why) {
  const plain = dirPlain(d.users, d.gws);
  const header = cat(u8(1), H(d.kid), u32(d.seq), u32(d.issued), SALT, u32(ITER), H(d.iv), u16(plain.length + 16));
  const ct = gcm(K_DIR, H(d.iv), header, plain);
  const body = cat(header, ct);
  const signed = cat(L.dir, body);
  const sig = signDet(signKey, signed);
  return {
    name, kid: d.kid, seq: d.seq, issued: d.issued, salt: hex(SALT), iter: ITER, iv: d.iv, ct_len: plain.length + 16,
    plaintext_hex: hex(plain), header_hex: hex(header), ct_hex: hex(ct), signed_hex: hex(signed), sig_hex: hex(sig),
    dir: b64u(cat(body, sig)), len: body.length + 64, valid_sig: validSig, note: why,
  };
}
const dirUsers = USERS.map(({ id, gen, role, name, verifier }) => ({ id, gen, role, name, verifier }));
const dirBase = { kid: hex(kid), seq: 5, issued: T0 + 2 * DAY, iv: "a1a2a3a4a5a6a7a8a9aaabac", users: dirUsers, gws: GWS };
const dir = dirCase("directory", dirBase, KEYS.um, true, "seq 5, three users, one gateway");
const dirLower = dirCase("lower seq", { ...dirBase, seq: 4, issued: T0 + DAY, iv: "b1b2b3b4b5b6b7b8b9babbbc", users: dirUsers.map((u) => (u.id === USERS[1].id ? { ...u, gen: 3 } : u)) },
  KEYS.um, true, "valid but older (seq 4): a light holding seq 5 answers {seq: 5} and changes nothing");
const dirWrongKid = dirCase("wrong kid", { ...dirBase, kid: hex(kidOther), seq: 9 }, KEYS.um_other, false, "another user management");
const dirTampered = (() => {
  const raw = Buffer.from(dir.dir, "base64url");
  const bad = flip(raw, 51 + 5); // a byte of ct
  return { name: "tampered", dir: b64u(bad), signed_hex: hex(cat(L.dir, bad.subarray(0, bad.length - 64))), sig_hex: hex(bad.subarray(bad.length - 64)), valid_sig: false, note: "ciphertext changed after signing" };
})();
// 32-byte names (the longest), one of them two-byte characters only
const maxName = (i) => (i === 1 ? "\u00fc".repeat(16) : ("Largest user " + i + " ").padEnd(32, "x"));
const dirMaxUsers = Array.from({ length: 8 }, (_, i) => ({ id: hex(Buffer.alloc(8, 0x10 + i)), gen: 1, role: i === 0 ? 3 : 1, name: maxName(i), verifier: hex(Buffer.alloc(32, 0x20 + i)) }));
if (dirMaxUsers.some((u) => Buffer.byteLength(u.name, "utf8") !== 32)) throw new Error("largest names must be 32 bytes");
const dirMaxGws = Array.from({ length: 8 }, (_, i) => ({ gw_id: hex(Buffer.alloc(6, 0x30 + i)), pkh: hex(Buffer.alloc(8, 0x40 + i)) }));
const dirMax = dirCase("largest", { ...dirBase, seq: 6, iv: "c1c2c3c4c5c6c7c8c9cacbcc", users: dirMaxUsers, gws: dirMaxGws }, KEYS.um, true, "8 users, 8 gateways: the largest directory");
const badPlain = [
  { name: "no users", hex: hex(cat(u8(0), u8(0))), reason: "1..8 users" },
  { name: "9 users", hex: hex(cat(u8(9), ...Array.from({ length: 9 }, (_, i) => userBytes({ id: hex(Buffer.alloc(8, i + 1)), gen: 1, role: 1, name: "u", verifier: hex(Buffer.alloc(32)) })), u8(0))), reason: "1..8 users" },
  { name: "id twice", hex: hex(dirPlain([dirUsers[0], dirUsers[0]], [])), reason: "no id twice" },
  { name: "role 2", hex: hex(dirPlain([{ ...dirUsers[0], role: 2 }], [])), reason: "role 1 or 3" },
  { name: "byte after", hex: hex(cat(dirPlain(dirUsers, GWS), u8(0))), reason: "nothing after" },
  { name: "cut", hex: hex(dirPlain(dirUsers, GWS).subarray(0, 50)), reason: "too short" },
  { name: "9 gateways", hex: hex(cat(dirPlain(dirUsers, []).subarray(0, dirPlain(dirUsers, []).length - 1), u8(9), ...Array.from({ length: 9 }, () => Buffer.alloc(14)))), reason: "0..8 gateways" },
  { name: "empty name", hex: hex(cat(u8(1), H(dirUsers[0].id), u32(1), u8(3), u8(0), H(dirUsers[0].verifier), u8(0))), reason: "a name has 1..32 bytes" },
  { name: "name of 33 bytes", hex: hex(dirPlain([{ ...dirUsers[0], name: "x".repeat(33) }], [])), reason: "a name has 1..32 bytes" },
  { name: "name not UTF-8", hex: hex(cat(u8(1), H(dirUsers[0].id), u32(1), u8(3), u8(2), Buffer.from([0xc3, 0x28]), H(dirUsers[0].verifier), u8(0))), reason: "a name is valid UTF-8" },
  { name: "name with a control character", hex: hex(dirPlain([{ ...dirUsers[0], name: "a\nb" }], [])), reason: "no control characters" },
];

// ---------------------------------------------------------------- certificate GWC1

function certCase(name, c, signKey, validSig, why) {
  const body = cat(u8(1), H(c.kid), H(c.gw_id), H(c.pk), u32(c.iat));
  const signed = cat(L.cert, body);
  const sig = signDet(signKey, signed);
  return { name, fields: c, body_hex: hex(body), signed_hex: hex(signed), sig_hex: hex(sig), cert: b64u(cat(body, sig)), valid_sig: validSig, note: why };
}
const certFields = { kid: hex(kid), gw_id: hex(GW_ID), pk: hex(idk), iat: T0 };
const cert = certCase("certificate", certFields, KEYS.um, true, "the authority certifies its own idk");
const certWrongKid = certCase("wrong kid", { ...certFields, kid: hex(kidOther) }, KEYS.um_other, false, "another user management");
const certTampered = (() => {
  const raw = Buffer.from(cert.cert, "base64url");
  const bad = flip(raw, 9); // first byte of gw_id
  return { name: "tampered", cert: b64u(bad), signed_hex: hex(cat(L.cert, bad.subarray(0, 84))), sig_hex: hex(bad.subarray(84)), valid_sig: false, note: "gw_id changed after signing" };
})();

// ---------------------------------------------------------------- k_dir_box (K_dir sealed to the light's pk_d)

const kboxE = pub(KEYS.e_box);
const kboxZ = shared(KEYS.e_box, pkD);
if (!kboxZ.equals(shared(KEYS.sd, kboxE))) throw new Error("k_dir_box ECDH");
const kboxSalt = cat(kboxE, pkD);
const kboxK = hkdf(kboxZ, kboxSalt, L.kdir);
const kboxIv = H("d1d2d3d4d5d6d7d8d9dadbdc");
const kboxCt = gcm(kboxK, kboxIv, kid, K_DIR);
const kbox = cat(kboxE, kboxIv, kboxCt);

// ---------------------------------------------------------------- um.login box

const NONCE_LOGIN = H("e0e1e2e3e4e5e6e7e8e9eaebecedeeef");
const eLogin = pub(KEYS.e_login);
const loginZ = shared(KEYS.e_login, idk);
if (!loginZ.equals(shared(KEYS.idk, eLogin))) throw new Error("login ECDH");
const loginSalt = cat(NONCE_LOGIN, eLogin, idk);
const loginP2g = hkdf(loginZ, loginSalt, L.box_p2g);
const loginG2p = hkdf(loginZ, loginSalt, L.box_g2p);
const loginReq = JSON.stringify({ password: USERS[1].password, pk_phone: b64u(pkPhone) });
const loginIv = H("f0f1f2f3f4f5f6f7f8f9fafb");
const loginCt = gcm(loginP2g, loginIv, Buffer.from("um.login"), Buffer.from(loginReq, "utf8"));
const loginReply = JSON.stringify({ user: { id: USERS[1].id, name: USERS[1].name, role: "user" } }); // a sample reply
const loginReplyIv = H("0a0b0c0d0e0f101112131415");
const loginReplyCt = gcm(loginG2p, loginReplyIv, Buffer.from("um.login"), Buffer.from(loginReply, "utf8"));

// ---------------------------------------------------------------- um.call box

const NONCE_CALL = H("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
const tokenRaw = Buffer.from(token.token, "base64url");
const eCall = pub(KEYS.e_call);
const callZ1 = shared(KEYS.phone, idk);
const callZ2 = shared(KEYS.e_call, idk);
if (!callZ1.equals(shared(KEYS.idk, pkPhone)) || !callZ2.equals(shared(KEYS.idk, eCall))) throw new Error("call ECDH");
const callIkm = cat(callZ1, callZ2);
const callSalt = cat(NONCE_CALL, eCall, idk, sha256(tokenRaw));
const callP2g = hkdf(callIkm, callSalt, L.call_p2g);
const callG2p = hkdf(callIkm, callSalt, L.call_g2p);
const callReq = JSON.stringify({ op: "user.set_password", args: { id: USERS[1].id, password: "a new test password" } });
const callIv = H("101112131415161718191a1b");
const callCt = gcm(callP2g, callIv, Buffer.from("um.call"), Buffer.from(callReq, "utf8"));
const callReply = JSON.stringify({ ok: false, error: { code: "password_taken", message: "Another user already has this password." } });
const callReplyIv = H("202122232425262728292a2b");
const callReplyCt = gcm(callG2p, callReplyIv, Buffer.from("um.call"), Buffer.from(callReply, "utf8"));

// ---------------------------------------------------------------- route MAC

const NONCE_ROUTE = H("909192939495969798999a9b9c9d9e9f");
const tokenAdminRaw = Buffer.from(tokenAdmin.token, "base64url");
const routeZ = shared(KEYS.phone, idk);
const routeK = hkdf(routeZ, NONCE_ROUTE, L.route);
const routeDev = "3c84279a1f60";
const routeMsg = (dev, via, tok) => cat(L.route_msg, u8(Buffer.byteLength(dev)), dev, u8(Buffer.byteLength(via)), via, sha256(tok));
const routeInput = routeMsg(routeDev, "ble", tokenAdminRaw);
const routeMac = hmac(routeK, routeInput);
const routeInputNoVia = routeMsg(routeDev, "", tokenAdminRaw);
const routeMacNoVia = hmac(routeK, routeInputNoVia);
const routeMacOtherVia = hmac(routeK, routeMsg(routeDev, "lan", tokenAdminRaw));

// ---------------------------------------------------------------- session.token keys

const N_P = H("000102030405060708090a0b0c0d0e0f");
const N_D = H("f0e0d0c0b0a090807060504030201000");
const pkE = pub(KEYS.e_tok);
const pkDe = pub(KEYS.e_d);
const z1 = shared(KEYS.e_d, pkPhone);
const z2 = shared(KEYS.e_d, pkE);
const z3 = shared(KEYS.sd, pkE);
if (!z1.equals(shared(KEYS.phone, pkDe)) || !z2.equals(shared(KEYS.e_tok, pkDe)) || !z3.equals(shared(KEYS.e_tok, pkD))) throw new Error("session.token ECDH");
const tokIkm = cat(z1, z2, z3);
const tokSalt = cat(N_P, N_D, sha256(tokenRaw));
const kP2d = hkdf(tokIkm, tokSalt, L.tok_p2d);
const kD2p = hkdf(tokIkm, tokSalt, L.tok_d2p);
function sealed(key, ctr, text) {
  const hdr = cat(u8(2), H(BigInt(ctr).toString(16).padStart(16, "0")));
  const nonce = cat(Buffer.alloc(4), hdr.subarray(1));
  return cat(hdr, gcm(key, nonce, hdr, Buffer.from(text, "utf8")));
}
const reqText = JSON.stringify({ id: 1, op: "state.get" });
const repText = JSON.stringify({ id: 1, ok: true, data: { on: true } });

// ---------------------------------------------------------------- session.login (the light checks a password)

const N_PL = H("101112131415161718191a1b1c1d1e1f");
const N_DL = H("2f2e2d2c2b2a29282726252423222120");
const pkEl = pub(KEYS.e_lp);
const pkDel = pub(KEYS.e_dl);
const loginLZ = shared(KEYS.e_lp, pkD);
if (!loginLZ.equals(shared(KEYS.sd, pkEl))) throw new Error("session.login ECDH");
const loginLK = hkdf(loginLZ, N_PL, L.login);
function loginBoxOf(password, ivHex) {
  const pt = cat(pkPhone, Buffer.from(password, "utf8"));
  const iv = H(ivHex);
  const ct = gcm(loginLK, iv, Buffer.from(L.login_aad), pt);
  const box = cat(iv, ct);
  return { password, pt_hex: hex(pt), iv: ivHex, ct_hex: hex(ct), box: b64u(box), box_sha256: hex(sha256(box)), len: box.length };
}
const loginUser = loginBoxOf(USERS[1].password, "3a3b3c3d3e3f404142434445");
const loginAdmin = loginBoxOf(USERS[0].password, "4a4b4c4d4e4f505152535455");
const loginWrong = loginBoxOf("not a password of anyone", "5a5b5c5d5e5f606162636465");
const loginUserBox = Buffer.from(loginUser.box, "base64url");
// IKM ECDH(e_d, pk_phone) || ECDH(e_d, pk_e) || ECDH(S_d, pk_e): bound to the phone's static key, as session.token
const lz1 = shared(KEYS.e_dl, pkPhone);
const lz2 = shared(KEYS.e_dl, pkEl);
const lz3 = shared(KEYS.sd, pkEl);
if (!lz1.equals(shared(KEYS.phone, pkDel)) || !lz2.equals(shared(KEYS.e_lp, pkDel)) || !lz3.equals(loginLZ)) throw new Error("session.login key ECDH");
const loginIkm = cat(lz1, lz2, lz3);
const loginSaltL = cat(N_PL, N_DL, sha256(loginUserBox));
const lkP2d = hkdf(loginIkm, loginSaltL, L.login_p2d);
const lkD2p = hkdf(loginIkm, loginSaltL, L.login_d2p);
const SESSION_LOGIN = {
  pk_d: hex(pkD), pk_phone: hex(pkPhone), e: { d: KEYS.e_lp, pk: hex(pkEl) }, e_d: { d: KEYS.e_dl, pk: hex(pkDel) },
  n_p: hex(N_PL), n_d: hex(N_DL), Z: hex(loginLZ), K: hex(loginLK), aad: L.login_aad,
  user: { ...loginUser, user: USERS[1].id, gen: USERS[1].gen, role: USERS[1].role },
  admin: { ...loginAdmin, user: USERS[0].id, gen: USERS[0].gen, role: USERS[0].role },
  wrong_password: { ...loginWrong, note: "opens, but no user has this password: wrong_password, counted" },
  tampered: { box: b64u(flip(loginUserBox, 12 + 3)), note: "a ciphertext byte changed: bad_box, nothing counted" },
  other_light: { box: b64u(cat(H("6a6b6c6d6e6f707172737475"), gcm(hkdf(shared(KEYS.e_lp, pub(KEYS.idk)), N_PL, L.login), H("6a6b6c6d6e6f707172737475"), Buffer.from(L.login_aad), H(loginUser.pt_hex)))),
    note: "sealed to another key (the gateway's idk, standing in for a fake light): bad_box" },
  Z1: hex(lz1), Z2: hex(lz2), Z3: hex(lz3), ikm_hex: hex(loginIkm), salt_hex: hex(loginSaltL), k_p2d: hex(lkP2d), k_d2p: hex(lkD2p),
  args: { pk_e: b64u(pkEl), n_p: b64u(N_PL), box: loginUser.box }, reply: { pk_de: b64u(pkDel), n_d: b64u(N_DL) },
  // session.who, the first sealed request: who the session is, sealed with k_d2p (never in the plain reply)
  who: { user: USERS[1].id, name: USERS[1].name, role: "user" },
};

// ---------------------------------------------------------------- grants (the light remembers a phone)

// blob v1: ver u8 | n u8 | n x (pkh 16 | user 8 | gen u32 | used u32); pkh = SHA-256(pk_phone)[0..16]
const pkhOf = (pk) => sha256(pk).subarray(0, 16);
const pkh = pkhOf(pkPhone);
const pkhOther = pkhOf(pub(KEYS.phone_other));
const grantBytes = (g) => cat(H(g.pkh), H(g.user), u32(g.gen), u32(g.used));
const grantBlob = (gs) => cat(u8(1), u8(gs.length), ...gs.map(grantBytes));
const G_USED = T0 + 3 * DAY;
const grantMine = { pkh: hex(pkh), user: USERS[1].id, gen: 4, used: G_USED };
const grantOtherPhone = { pkh: hex(pkhOther), user: USERS[0].id, gen: 1, used: G_USED - DAY };
const EXP = tokUser.exp;
const GRANTS = {
  pkh: hex(pkh), pkh_other: hex(pkhOther), phone_other: { d: KEYS.phone_other, pk: hex(pub(KEYS.phone_other)) },
  blob: { grants: [grantMine, grantOtherPhone], hex: hex(grantBlob([grantMine, grantOtherPhone])) },
  empty_hex: hex(grantBlob([])),
  bad_blobs: [
    { name: "version 2", hex: hex(cat(u8(2), grantBlob([grantMine]).subarray(1))), reason: "unknown version" },
    { name: "9 grants", hex: hex(cat(u8(1), u8(9), ...Array.from({ length: 9 }, () => grantBytes(grantMine)))), reason: "at most 8" },
    { name: "cut", hex: hex(grantBlob([grantMine]).subarray(0, 20)), reason: "length must be 2 + 32 n" },
    { name: "byte after", hex: hex(cat(grantBlob([grantMine]), u8(0))), reason: "length must be 2 + 32 n" },
  ],
  // session.token on a light holding the directory "directory" (seq 5: b2.. gen 4, a1.. gen 1, c3.. gen 2)
  cases: [
    { name: "valid token, no grant", token: "user token", now: EXP - 1, grants: [], expect: "ok", by_grant: false, role: 1 },
    { name: "expired, grant matches", token: "user token", now: EXP, grants: [grantMine], expect: "ok", by_grant: true, role: 1 },
    { name: "expired long ago, grant matches", token: "user token", now: EXP + 400 * DAY, grants: [grantMine], expect: "ok", by_grant: true, role: 1 },
    { name: "expired, no grant", token: "user token", now: EXP, grants: [], expect: "expired" },
    { name: "expired, grant of another phone", token: "user token", now: EXP, grants: [{ ...grantMine, pkh: hex(pkhOther) }], expect: "expired" },
    { name: "expired, grant of another user", token: "user token", now: EXP, grants: [{ ...grantMine, user: USERS[2].id, gen: 2 }], expect: "expired" },
    { name: "expired, grant with an old gen", token: "user token", now: EXP, grants: [{ ...grantMine, gen: 3 }], expect: "expired" },
    { name: "gen behind, grant current", token: "old gen", now: EXP - 1, grants: [grantMine], expect: "ok", by_grant: true, role: 1 },
    { name: "gen behind, no grant", token: "old gen", now: EXP - 1, grants: [], expect: "auth_required" },
    { name: "gen behind, grant with the old gen", token: "old gen", now: EXP - 1, grants: [{ ...grantMine, gen: 3 }], expect: "auth_required" },
  ],
};

// ---------------------------------------------------------------- time floor (devices/outdoor-light/firmware/README.md, "Time")

// Steps on one light: boot {stored} (0 = nothing stored), raise {v, up}, est {up, sntp|null, expect},
// save {up, expect, stored_after}, valid {up, exp, expect} (offline estimate < exp). up: uptime in seconds.
const S = T0 + 3 * DAY;
const TIME_MIN = 1735689600; // 2025-01-01
const TIME = {
  time_min: TIME_MIN,
  save_step_s: 6 * 3600,
  cases: [
    { name: "never set", steps: [{ do: "boot", stored: 0 }, { do: "est", up: 100, sntp: null, expect: 100 }, { do: "save", up: 100, expect: false, stored_after: 0 }] },
    { name: "token iat raises, first save at once", steps: [{ do: "boot", stored: 0 }, { do: "raise", v: S, up: 50 }, { do: "est", up: 150, sntp: null, expect: S + 100 },
      { do: "save", up: 150, expect: true, stored_after: S + 100 }, { do: "save", up: 160, expect: false, stored_after: S + 100 }] },
    { name: "after a restart, 6 h step", steps: [{ do: "boot", stored: S }, { do: "est", up: 3600, sntp: null, expect: S + 3600 },
      { do: "save", up: 3600, expect: false, stored_after: S }, { do: "save", up: 21599, expect: false, stored_after: S },
      { do: "save", up: 21600, expect: true, stored_after: S + 21600 }] },
    { name: "lower value ignored", steps: [{ do: "boot", stored: S }, { do: "raise", v: S - 100, up: 10 }, { do: "est", up: 10, sntp: null, expect: S + 10 }] },
    { name: "value before 2025 ignored", steps: [{ do: "boot", stored: 0 }, { do: "raise", v: TIME_MIN - 1, up: 10 }, { do: "est", up: 10, sntp: null, expect: 10 }] },
    { name: "SNTP wins while valid", steps: [{ do: "boot", stored: S }, { do: "est", up: 5, sntp: S + 30000, expect: S + 30000 },
      { do: "raise", v: S + 30000, up: 5 }, { do: "est", up: 65, sntp: null, expect: S + 30060 }, { do: "save", up: 65, expect: true, stored_after: S + 30060 }] },
    { name: "SNTP behind the floor never winds back", steps: [{ do: "boot", stored: S }, { do: "est", up: 5, sntp: S - 1000, expect: S + 5 },
      { do: "est", up: 5, sntp: S + 100, expect: S + 100 }] },
    { name: "directory issued jumps ahead", steps: [{ do: "boot", stored: S }, { do: "raise", v: S + 30 * DAY, up: 100 }, { do: "est", up: 200, sntp: null, expect: S + 30 * DAY + 100 }] },
    { name: "token validity", steps: [{ do: "boot", stored: S }, { do: "valid", up: 10, exp: S + 10, expect: false }, { do: "valid", up: 10, exp: S + 11, expect: true },
      { do: "valid", up: 0, exp: S, expect: false }] },
  ],
};

// ---------------------------------------------------------------- self-checks and output

for (const c of [token, tokenAdmin, tokenOldGen, tokenOlderPw, tokenWrongKid, tamperedTok]) {
  if (verifies(pkUm, H(c.signed_hex), H(c.sig_hex)) !== c.valid_sig) throw new Error("token case " + c.name);
}
if (!verifies(pkOther, H(tokenWrongKid.signed_hex), H(tokenWrongKid.sig_hex))) throw new Error("wrong-kid token under its own key");
for (const c of [dir, dirLower, dirWrongKid, dirTampered, dirMax]) {
  if (verifies(pkUm, H(c.signed_hex), H(c.sig_hex)) !== c.valid_sig) throw new Error("directory case " + c.name);
}
for (const c of [cert, certWrongKid, certTampered]) {
  if (verifies(pkUm, H(c.signed_hex), H(c.sig_hex)) !== c.valid_sig) throw new Error("certificate case " + c.name);
}
if (dirMax.len !== 869) throw new Error("largest directory is " + dirMax.len + " bytes");

const out = {
  about: "User management v1 (devices/gateway/README.md 'User management', devices/outdoor-light/firmware/README.md 'User management'); generated by app/test/gen-um-vectors.mjs",
  warning: "TEST KEYS AND TEST PASSWORDS ONLY. Never used by a real gateway, light or phone.",
  labels: L,
  keys: {
    um: { d: KEYS.um, pk: hex(pkUm), kid: hex(kid) },
    um_other: { d: KEYS.um_other, pk: hex(pkOther), kid: hex(kidOther) },
    idk: { d: KEYS.idk, pk: hex(idk), gw_id: hex(GW_ID), pkh: GWS[0].pkh },
    phone: { d: KEYS.phone, pk: hex(pkPhone) },
    sd: { d: KEYS.sd, pk: hex(pkD) },
    k_dir: hex(K_DIR),
  },
  users: USERS,
  salt: hex(SALT),
  iter: ITER,
  wrong_verifier: wrongVerifier,
  token: { cases: [token, tokenAdmin, tokenOldGen, tokenOlderPw, tokenWrongKid, tamperedTok], bad_format: badFormat },
  directory: { cases: [dir, dirLower, dirWrongKid, dirTampered, dirMax], bad_plaintext: badPlain },
  certificate: { cases: [cert, certWrongKid, certTampered] },
  k_dir_box: {
    to_pk: hex(pkD), e: { d: KEYS.e_box, pk: hex(kboxE) }, Z: hex(kboxZ), salt_hex: hex(kboxSalt), K: hex(kboxK), aad_hex: hex(kid),
    iv: hex(kboxIv), ct_hex: hex(kboxCt), box: b64u(kbox), tampered: b64u(flip(kbox, 65 + 12 + 3)),
  },
  login_box: {
    op: "um.login", nonce: hex(NONCE_LOGIN), idk: hex(idk), e: { d: KEYS.e_login, pk: hex(eLogin) }, Z: hex(loginZ), salt_hex: hex(loginSalt),
    k_p2g: hex(loginP2g), k_g2p: hex(loginG2p), aad: "um.login",
    request: { plaintext: loginReq, iv: hex(loginIv), ct_hex: hex(loginCt), box: { pk_e: b64u(eLogin), iv: b64u(loginIv), ct: b64u(loginCt) } },
    reply: { plaintext: loginReply, iv: hex(loginReplyIv), ct_hex: hex(loginReplyCt), box: { iv: b64u(loginReplyIv), ct: b64u(loginReplyCt) } },
    tampered_ct: b64u(flip(loginCt, 0)),
  },
  call_box: {
    op: "um.call", nonce: hex(NONCE_CALL), idk: hex(idk), token: token.token, token_sha256: hex(sha256(tokenRaw)), e: { d: KEYS.e_call, pk: hex(eCall) },
    Z1: hex(callZ1), Z2: hex(callZ2), ikm_hex: hex(callIkm), salt_hex: hex(callSalt), k_p2g: hex(callP2g), k_g2p: hex(callG2p), aad: "um.call",
    request: { plaintext: callReq, iv: hex(callIv), ct_hex: hex(callCt), box: { pk_e: b64u(eCall), iv: b64u(callIv), ct: b64u(callCt) } },
    reply: { plaintext: callReply, iv: hex(callReplyIv), ct_hex: hex(callReplyCt), box: { iv: b64u(callReplyIv), ct: b64u(callReplyCt) } },
    tampered_ct: b64u(flip(callCt, 4)),
  },
  route_mac: {
    nonce: hex(NONCE_ROUTE), idk: hex(idk), token: tokenAdmin.token, Z: hex(routeZ), k: hex(routeK), dev: routeDev,
    cases: [
      { via: "ble", input_hex: hex(routeInput), mac: b64u(routeMac), mac_hex: hex(routeMac) },
      { via: "", input_hex: hex(routeInputNoVia), mac: b64u(routeMacNoVia), mac_hex: hex(routeMacNoVia) },
    ],
    tampered: { via: "lan", mac_of_ble_used: b64u(routeMac), real_mac_hex: hex(routeMacOtherVia), note: "the MAC of via ble does not fit via lan" },
  },
  session_token: {
    token: token.token, token_sha256: hex(sha256(tokenRaw)), pk_phone: hex(pkPhone), e: { d: KEYS.e_tok, pk: hex(pkE) },
    e_d: { d: KEYS.e_d, pk: hex(pkDe) }, pk_d: hex(pkD), n_p: hex(N_P), n_d: hex(N_D),
    Z1: hex(z1), Z2: hex(z2), Z3: hex(z3), ikm_hex: hex(tokIkm), salt_hex: hex(tokSalt), k_p2d: hex(kP2d), k_d2p: hex(kD2p),
    args: { token: token.token, pk_e: b64u(pkE), n_p: b64u(N_P) }, reply: { pk_de: b64u(pkDe), n_d: b64u(N_D) },
    request: { ctr: 1, plaintext: reqText, frame_hex: hex(sealed(kP2d, 1, reqText)) },
    response: { ctr: 1, plaintext: repText, frame_hex: hex(sealed(kD2p, 1, repText)) },
  },
  session_login: SESSION_LOGIN,
  grants: GRANTS,
  time: TIME,
};

const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--write")) {
  writeFileSync(fileURLToPath(new URL("./vectors/um-v1.json", import.meta.url)), text);
} else {
  process.stdout.write(text);
}
