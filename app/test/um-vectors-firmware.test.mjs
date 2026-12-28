// The firmware's host tests copy values of app/test/vectors/um-v1.json into C constants (test_um.c on the light,
// test_gw_um.c on the gateway). This checks that every such constant is still a value of the vector file, so a
// rewritten vector file cannot leave the C tests on old bytes (C and JS test the same layouts and key inputs).

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const V = JSON.parse(readFileSync(new URL("./vectors/um-v1.json", import.meta.url), "utf8"));
const values = new Set();
(function walk(o) {
  if (typeof o === "string") values.add(o);
  else if (o && typeof o === "object") for (const v of Object.values(o)) walk(v);
})(V);

// Derived in the C test from vector values, not stored in the JSON itself.
const DERIVED = new Set(["V_ROUTE_TOKEN_SHA"]);

function constants(url) {
  const src = readFileSync(url, "utf8");
  const out = [];
  for (const m of src.matchAll(/static const char \*(V_\w+)\s*=\s*((?:\s*"[^"]*")+)\s*;/g)) {
    out.push({ name: m[1], value: [...m[2].matchAll(/"([^"]*)"/g)].map((x) => x[1]).join("") });
  }
  return out;
}

for (const [label, url] of [
  ["light test_um.c", new URL("../../devices/outdoor-light/firmware/test_apps/lamp_core/main/test_um.c", import.meta.url)],
  ["gateway test_gw_um.c", new URL("../../devices/gateway/firmware/test_apps/host/test_gw_um.c", import.meta.url)],
]) {
  test(`${label}: every vector constant is a value of um-v1.json`, () => {
    const c = constants(url);
    assert.ok(c.length >= 20, `${label}: only ${c.length} constants found`);
    const missing = c.filter((x) => !DERIVED.has(x.name) && !values.has(x.value)).map((x) => x.name);
    assert.deepEqual(missing, []);
  });
}

test("um_format.h labels equal the vector labels (every key schedule and signature input)", () => {
  const h = readFileSync(new URL("../../shared/components/um_format/include/um_format.h", import.meta.url), "utf8");
  const names = { token: "TOKEN", dir: "DIR", cert: "CERT", kdir: "KDIR", box_p2g: "BOX_P2G", box_g2p: "BOX_G2P",
    call_p2g: "CALL_P2G", call_g2p: "CALL_G2P", route: "ROUTE", route_msg: "ROUTE_MSG", tok_p2d: "TOK_P2D", tok_d2p: "TOK_D2P",
    login: "LOGIN", login_p2d: "LOGIN_P2D", login_d2p: "LOGIN_D2P", login_aad: "LOGIN_AAD" };
  assert.deepEqual(Object.keys(V.labels).sort(), Object.keys(names).sort());
  for (const [k, c] of Object.entries(names)) {
    const m = h.match(new RegExp(`#define UM_L_${c} "([^"]*)"`));
    assert.ok(m, c);
    assert.equal(JSON.parse(`"${m[1]}"`), V.labels[k], c);
  }
});

test("the derived route token hash is SHA-256 of the admin token (the last 32 bytes of the route MAC input)", async () => {
  const { createHash } = await import("node:crypto");
  const sha = createHash("sha256").update(Buffer.from(V.route_mac.token, "base64url")).digest("hex");
  for (const f of ["../../devices/outdoor-light/firmware/test_apps/lamp_core/main/test_um.c",
    "../../devices/gateway/firmware/test_apps/host/test_gw_um.c"]) {
    const c = constants(new URL(f, import.meta.url)).find((x) => x.name === "V_ROUTE_TOKEN_SHA");
    assert.ok(c, f);
    assert.equal(c.value, sha, f);
  }
  for (const k of V.route_mac.cases) assert.ok(k.input_hex.endsWith(sha));
});
