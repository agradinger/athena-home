// Request/response client over any packet transport. Knows nothing about Web Bluetooth:
// the transport only has to offer write(packet) -> Promise and call client.receivePacket(packet)
// and client.close(reason) itself (see ble.js).

import { b64url, field, hex, randomBytes, wipe } from "./bytes.js";
import { DEFAULT_PACKET, Reassembler, fragment, packetSizeForMtu } from "./frame.js";
import { KIND_GATEWAY, KIND_PLAIN, KIND_SEALED, ProtoError, SealedChannel, decodeGateway, decodePlain, encodeGateway, encodePlain, importAesKey } from "./proto.js";
import { NONCE_LEN, generateKeyPair } from "./pairing.js";
import { lightLoginBox, loginKeys, tokenKeys } from "./um.js";

export const REQUEST_TIMEOUT_MS = 15000;

// source: "gateway" when the gateway itself (not the light) failed or answered, so the app can word it for the gateway.
export class LightError extends Error {
  constructor(code, message, source) {
    super(message || code);
    this.code = code;
    if (source) this.source = source;
  }
}

// An error reply ({code, message, retry_s?}) as a LightError; retry_s (whole seconds of a "locked" failure lock) is
// kept on the error.
function replyError(e, source) {
  const err = new LightError(String(e.code || "error"), String(e.message || e.code || "error"), source);
  if (Number.isInteger(e.retry_s) && e.retry_s > 0) err.retry_s = e.retry_s;
  return err;
}

export class Client {
  constructor(transport, opts = {}) {
    this.transport = transport;
    this.timeoutMs = opts.timeoutMs || REQUEST_TIMEOUT_MS;
    this.packetSize = DEFAULT_PACKET;
    this.nextId = 1;
    this.pending = new Map(); // id -> {resolve, reject, timer, plain}
    this.gatewayPending = new Map(); // id -> {resolve, reject, timer}: gateway control requests (kind 0x10)
    this.channel = null;
    this.overGateway = false; // set by routeThrough: the light's hello.mtu is ignored (the gateway's packet size counts)
    this.closed = null;
    this.onEvent = null; // (event object) => void; only sealed events are delivered
    this.onClose = null; // (reason) => void
    this.onWarning = null; // (text) => void; dropped or rejected messages
    this.reasm = new Reassembler((why) => this.warn("dropped message: " + why));
    this.txQueue = Promise.resolve();
    this.rxQueue = Promise.resolve();
  }

  warn(text) {
    if (this.onWarning) this.onWarning(text);
  }

  // Sends a request; sealed once a session is running (except hello). Resolves with data.
  request(op, args) {
    if (this.closed) return Promise.reject(new LightError("disconnected", this.closed));
    const id = this.nextId++;
    const sealed = this.channel !== null && op !== "hello";
    const msg = { id, op, args: args || {} };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new LightError("timeout", "The light did not answer in time"));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer, plain: !sealed });
      // seal inside the queue: counters must go out in order
      this.txQueue = this.txQueue
        .then(async () => {
          const bytes = sealed ? await this.channel.seal(msg) : encodePlain(msg);
          for (const p of fragment(bytes, this.packetSize)) await this.transport.write(p);
        })
        .catch((e) => this.settle(id, null, new LightError("send_failed", "Sending to the light failed: " + (e && e.message))));
    });
  }

  // Gateway control request [0x10][JSON], answered by the gateway itself (never by the light). Resolves with data.
  gatewayRequest(op, args) {
    if (this.closed) return Promise.reject(new LightError("disconnected", this.closed, "gateway"));
    const id = this.nextId++;
    const msg = { id, op, args: args || {} };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.gatewayPending.delete(id);
        reject(new LightError("timeout", "The gateway did not answer in time", "gateway"));
      }, this.timeoutMs);
      this.gatewayPending.set(id, { resolve, reject, timer });
      this.txQueue = this.txQueue
        .then(async () => {
          for (const p of fragment(encodeGateway(msg), this.packetSize)) await this.transport.write(p);
        })
        .catch((e) => this.settle(id, null, new LightError("send_failed", "Sending to the gateway failed: " + (e && e.message), "gateway"), this.gatewayPending));
    });
  }

  // gateway.hello: the gateway's packet size comes from its ATT MTU (the light's hello over a gateway has none).
  async gatewayHello() {
    const h = await this.gatewayRequest("gateway.hello", {});
    if (!h || h.proto !== 1) throw new LightError("unsupported", "This gateway speaks an unsupported protocol version", "gateway");
    this.packetSize = packetSizeForMtu(h.mtu);
    return h;
  }

  async hello() {
    const h = await this.request("hello", {});
    if (!h || h.proto !== 1) throw new LightError("unsupported", "This light speaks an unsupported protocol version");
    // over a gateway's Wi-Fi the light's hello has no mtu, over its relay it has the gateway's: keep the packet size
    // from gateway.hello
    if (h.mtu !== undefined && !this.overGateway) this.packetSize = packetSizeForMtu(h.mtu);
    return h;
  }

  // session.start with the stored K_phone (HKDF CryptoKey). Afterwards every request is sealed.
  async startSession(phoneIdHex, kPhone, nonce) {
    const nP = nonce || randomBytes(NONCE_LEN);
    const r = await this.request("session.start", { phone_id: phoneIdHex, n_p: b64url(nP) });
    const nD = field(r, "n_d", NONCE_LEN);
    this.channel = await SealedChannel.fromSession(kPhone, nP, nD);
  }

  // session.token on a trusted light (user management): token (base64url), privateKey the account's static ECDH key,
  // pkD the light's identity key (65 bytes, from the device list). The first sealed reply proves the light's key: a
  // wrong pk_d fails there (bad_tag). opts.keyPair, opts.nonce: test vectors only.
  async startTokenSession(token, privateKey, pkD, opts = {}) {
    const e = opts.keyPair || (await generateKeyPair());
    const nP = opts.nonce || randomBytes(NONCE_LEN);
    const r = await this.request("session.token", { token, pk_e: b64url(e.pk), n_p: b64url(nP) });
    const pkDe = field(r, "pk_de", 65);
    const nD = field(r, "n_d", NONCE_LEN);
    const k = await tokenKeys(privateKey, e.privateKey, pkDe, pkD, nP, nD, token);
    try {
      this.channel = new SealedChannel(await importAesKey(k.p2d), await importAesKey(k.d2p));
    } finally {
      wipe(k.p2d);
      wipe(k.d2p);
    }
  }

  // session.login on a trusted light this phone cannot open with its token, no gateway in reach (app README "Sign in at
  // the light"): the password and pkPhone sealed to the light's pkD (from the device list); the light finds the user
  // by the password. Who that is comes only from the first sealed request, session.who (it proves pk_phone to the
  // light and S_d to the phone; the plain reply could be rewritten): resolves with its {user (16 hex digits), name,
  // role} (the app switches to that user if it is not the account's, lib/um.js accountSwitch). The keys bind
  // privateKey (the account's static key of pkPhone). opts.keyPair, opts.nonce, opts.iv: test vectors only.
  async startLoginSession(password, privateKey, pkPhone, pkD, opts = {}) {
    const e = opts.keyPair || (await generateKeyPair());
    const nP = opts.nonce || randomBytes(NONCE_LEN);
    const box = await lightLoginBox(e.privateKey, pkD, nP, pkPhone, password, { iv: opts.iv });
    const r = await this.request("session.login", { pk_e: b64url(e.pk), n_p: b64url(nP), box: b64url(box) });
    const pkDe = field(r, "pk_de", 65);
    const nD = field(r, "n_d", NONCE_LEN);
    const k = await loginKeys(privateKey, e.privateKey, pkDe, pkD, nP, nD, box);
    try {
      this.channel = new SealedChannel(await importAesKey(k.p2d), await importAesKey(k.d2p));
    } finally {
      wipe(k.p2d);
      wipe(k.d2p);
    }
    let who;
    try {
      who = await this.request("session.who", {});
      if (!who || typeof who.user !== "string" || !/^[0-9a-f]{16}$/.test(who.user) || (who.role !== "admin" && who.role !== "user") ||
          typeof who.name !== "string" || !who.name || new TextEncoder().encode(who.name).length > 32) {
        throw new ProtoError("bad_reply", "session.who: user, name and role expected");
      }
    } catch (err) {
      this.channel = null; // not proven: no session
      throw err;
    }
    return { user: who.user, name: who.name, role: who.role };
  }

  receivePacket(packet) {
    const msg = this.reasm.push(packet);
    if (!msg) return;
    this.rxQueue = this.rxQueue.then(() => this.handle(msg)).catch((e) => this.warn("rejected message: " + e.message));
  }

  async handle(msg) {
    let obj;
    let sealed = false;
    if (msg[0] === KIND_GATEWAY) return this.handleGateway(decodeGateway(msg));
    if (msg[0] === KIND_PLAIN) {
      obj = decodePlain(msg);
    } else if (msg[0] === KIND_SEALED) {
      if (!this.channel) throw new ProtoError("no_session", "sealed message without session");
      obj = await this.channel.open(msg);
      sealed = true;
    } else {
      throw new ProtoError("bad_message", "unknown message kind 0x" + hex(msg.subarray(0, 1)));
    }
    if (typeof obj.ev === "string") {
      if (sealed && this.onEvent) this.onEvent(obj);
      return;
    }
    if (obj.id === undefined && obj.ok === false) {
      // The light dropped a message without reading it (e.g. "busy": its queue was full), so it cannot name the
      // request. Replies do not come in request order, so no pending request can be failed here: the dropped one
      // runs into its timeout.
      const e = obj.error || {};
      this.warn("light dropped a message: " + String(e.code || "error"));
      return;
    }
    const p = this.pending.get(obj.id);
    if (!p) throw new ProtoError("bad_message", "response to unknown id " + obj.id);
    if (p.plain === sealed) throw new ProtoError("bad_message", "response sealing does not match the request");
    if (obj.ok === true) {
      this.settle(obj.id, obj.data === undefined ? null : obj.data, null);
    } else {
      const e = obj.error || {};
      this.settle(obj.id, null, replyError(e));
    }
  }

  handleGateway(obj) {
    if (typeof obj.ev === "string") return;
    if (obj.id === undefined) {
      const e = obj.error || {};
      this.warn("gateway refused a message: " + String(e.code || "error"));
      return;
    }
    if (!this.gatewayPending.has(obj.id)) {
      // on a relay the gateway refuses a pairing step itself (pair_forbidden, too_far) with the light request's id:
      // that request fails with the gateway's error (ids are unique across both maps)
      const p = this.pending.get(obj.id);
      if (p && p.plain && obj.ok === false) {
        const e = obj.error || {};
        this.settle(obj.id, null, replyError(e, "gateway"));
        return;
      }
      throw new ProtoError("bad_message", "gateway response to unknown id " + obj.id);
    }
    if (obj.ok === true) {
      this.settle(obj.id, obj.data === undefined ? null : obj.data, null, this.gatewayPending);
    } else {
      const e = obj.error || {};
      this.settle(obj.id, null, replyError(e, "gateway"), this.gatewayPending);
    }
  }

  settle(id, data, err, map = this.pending) {
    const p = map.get(id);
    if (!p) return;
    map.delete(id);
    clearTimeout(p.timer);
    if (err) p.reject(err);
    else p.resolve(data);
  }

  // Called by the transport on disconnect (or by the app). Rejects everything pending.
  close(reason) {
    if (this.closed) return;
    this.closed = reason || "Connection to the light lost";
    this.channel = null;
    for (const id of [...this.pending.keys()]) this.settle(id, null, new LightError("disconnected", this.closed));
    for (const id of [...this.gatewayPending.keys()]) this.settle(id, null, new LightError("disconnected", this.closed, "gateway"), this.gatewayPending);
    if (this.onClose) this.onClose(this.closed);
  }
}
