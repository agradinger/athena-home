// Firmware update of the outdoor light from the app (README "Firmware"; firmware README "Update (OTA)").
//
// The published manifest fw/outdoor-light.json names the newest signed image; the light checks the signature itself
// (the app does not, it only compares versions). With Wi-Fi the light downloads the image (fw.fetch) and reports its
// progress as the settings event "fw"; without Wi-Fi, and only on a Bluetooth connection to the light (directly or
// through a gateway's relay), the app sends the image (fw.begin, fw.chunk, fw.end) one piece at a time. No DOM here: app.js draws the card from Updater's view, so this
// file runs in Node (test/update.test.mjs).

import { b64url } from "./bytes.js";
import { LightError } from "./client.js";

export const MANIFEST_URL = "./fw/outdoor-light.json";
export const FW_BASE = "./fw/";
export const CHUNK_MAX = 2880; // bytes per fw.chunk: the sealed request stays below 4096 bytes
export const BLE_BYTES_PER_S = 8000; // estimate for the warning (to be measured)
export const MANIFEST_MAX_AGE_MS = 30 * 60 * 1000; // the home tile hint fetches the manifest at most this often
const U32_MAX = 4294967295;
const VERSION_RE = /^r([0-9]{1,10})-[0-9a-f]{7}$/;
const RESUMABLE = new Set(["disconnected", "timeout", "bad_offset"]);

const cancelled = () => new LightError("cancelled", "Update cancelled. Nothing was changed.");

// seq of "r<seq>-<sha7>" (as fw_version_seq() on the light), 0 for anything else (a local build).
export function versionSeq(v) {
  const m = typeof v === "string" ? VERSION_RE.exec(v) : null;
  if (!m) return 0;
  const seq = Number(m[1]);
  return seq <= U32_MAX ? seq : 0;
}

const isU32 = (n) => Number.isInteger(n) && n >= 1 && n <= U32_MAX;
const printable = (s, max) => typeof s === "string" && s.length >= 1 && s.length <= max && /^[\x20-\x7e]*$/.test(s);

// The manifest's shape (the light checks it again, and the signature); throws TypeError.
export function checkManifest(m) {
  if (!m || typeof m !== "object") throw new TypeError("manifest: not an object");
  if (m.fw !== 1) throw new TypeError("manifest: fw must be 1");
  if (!printable(m.project, 31)) throw new TypeError("manifest: project");
  if (!isU32(m.seq)) throw new TypeError("manifest: seq");
  if (!printable(m.version, 31) || versionSeq(m.version) !== m.seq) throw new TypeError("manifest: version");
  if (!isU32(m.size)) throw new TypeError("manifest: size");
  if (typeof m.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(m.sha256)) throw new TypeError("manifest: sha256");
  if (typeof m.sig !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(m.sig)) throw new TypeError("manifest: sig");
  return { fw: 1, project: m.project, seq: m.seq, version: m.version, size: m.size, sha256: m.sha256, sig: m.sig };
}

// The published manifest, never from a cache (a stale one would offer an outdated image); throws if it cannot be
// read or has the wrong shape.
export async function fetchManifest(fetchFn = globalThis.fetch, url = MANIFEST_URL) {
  const r = await fetchFn(url, { cache: "no-store" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return checkManifest(await r.json());
}

export const imageUrl = (m, base = FW_BASE) => base + m.project + "-r" + m.seq + ".bin";

// The image for a transfer over Bluetooth. Only the size is checked here (hash and signature: the light).
export async function fetchImage(m, fetchFn = globalThis.fetch) {
  const failed = () => new LightError("download_failed", "The update could not be downloaded. Please try again.");
  let r, b;
  try {
    r = await fetchFn(imageUrl(m), { cache: "no-store" });
    if (!r.ok) throw failed();
    b = new Uint8Array(await r.arrayBuffer());
  } catch (e) {
    throw e instanceof LightError ? e : failed(); // a network error (TypeError "Failed to fetch") is no message for people
  }
  if (b.length !== m.size) throw new LightError("download_failed", "The downloaded update has the wrong size. Please try again.");
  return b;
}

// "newer", "same", "older", or "unknown" without a manifest.
export function compare(manifest, fw) {
  if (!manifest) return "unknown";
  const own = versionSeq(fw);
  return manifest.seq > own ? "newer" : manifest.seq === own ? "same" : "older";
}

export function checkText(manifest, fw, failed) {
  if (failed || !manifest) return "Could not check for updates.";
  return compare(manifest, fw) === "newer" ? "Update " + manifest.version.split("-")[0] + " available." : "Up to date.";
}

export function versionText(version, unconfirmed) {
  return "Version " + (version || "unknown") + (unconfirmed ? " (not confirmed yet)" : "");
}

export const bluetoothMinutes = (size) => Math.max(1, Math.ceil(size / BLE_BYTES_PER_S / 60));

// why: the sentence that says why Bluetooth is offered (default: the light has no Wi-Fi). Names the power cable
// because unplugging aborts the update. relay: through a gateway's Bluetooth (the phone stays near the gateway).
export function bluetoothWarning(size, why, relay = false) {
  const n = bluetoothMinutes(size);
  return (why || "The light has no Wi-Fi.") + " Updating over Bluetooth takes about " + n + (n === 1 ? " minute" : " minutes") +
    (relay ? " through the gateway; keep the phone near the gateway and the light plugged in." : "; keep the phone next to the light and the light plugged in.");
}

// Install: "wifi" (the light downloads it, always preferred), "bluetooth" (ask first: directly, or through a
// gateway's relay) or "none" (through a gateway's Wi-Fi without Wi-Fi on the light: nothing to offer).
export function choosePath(wifi, via, relay = false) {
  if (wifi && wifi.state === "connected") return "wifi";
  return !via || relay ? "bluetooth" : "none";
}

// The home tile hint: an admin phone, a light with the update ops, and a manifest newer than its last known version
// (lanEntry: a fresh gateway.lan entry {dev, fw?} of this light, else the version from its last hello).
export function updateHint(light, lanEntry, manifest) {
  if (!manifest || !light || light.role !== "admin" || light.fw_app !== true) return false;
  const fw = lanEntry && typeof lanEntry.fw === "string" ? lanEntry.fw : light.fw;
  return typeof fw === "string" && manifest.seq > versionSeq(fw);
}

// The manifest for the home tiles: fetched at most every maxAgeMs (a failure counts too), one fetch at a time.
export class ManifestCache {
  constructor(fetchFn, { maxAgeMs = MANIFEST_MAX_AGE_MS, now = () => Date.now() } = {}) {
    this.fetchFn = fetchFn;
    this.maxAgeMs = maxAgeMs;
    this.now = now;
    this.at = -Infinity;
    this.value = null;
    this.pending = null;
  }

  set(m) {
    this.value = m;
    this.at = this.now();
  }

  async get() {
    if (this.now() - this.at < this.maxAgeMs) return this.value;
    if (!this.pending) {
      this.pending = (async () => {
        try {
          this.set(await this.fetchFn());
        } catch (e) {
          this.set(null);
        } finally {
          this.pending = null;
        }
        return this.value;
      })();
    }
    return this.pending;
  }
}

// Sends the image over direct Bluetooth: fw.begin, fw.chunk from the light's offset, fw.end. One resume after a
// dropped connection, a timeout or an offset the light did not expect: reconnect() (for a drop) gives a new client,
// fw.begin with the same manifest answers the light's offset. signal: Cancel sends fw.cancel and throws "cancelled".
// Resolves with {client, data} (data: the fw.end reply, restart: true).
export async function sendImage({ client, manifest, image, reconnect, onProgress, signal }) {
  if (!(image instanceof Uint8Array) || image.length !== manifest.size) throw new TypeError("image does not match the manifest");
  let c = client;
  const size = image.length;
  const progress = (off) => { if (onProgress) onProgress(Math.min(100, Math.floor((off * 100) / size))); };
  const stop = async () => {
    try { await c.request("fw.cancel", {}); } catch (e) { /* the light drops it after 2 minutes anyway */ }
    throw cancelled();
  };
  const begin = async () => {
    const r = await c.request("fw.begin", { manifest });
    if (!r || !Number.isInteger(r.offset) || r.offset < 0 || r.offset > size || !Number.isInteger(r.chunk) || r.chunk < 1) {
      throw new LightError("bad_request", "The light could not start the update. Please try again.");
    }
    return r;
  };
  let r = await begin();
  const chunk = Math.min(r.chunk, CHUNK_MAX);
  let off = r.offset;
  let resumed = false;
  progress(off);
  while (off < size) {
    if (signal && signal.aborted) return stop();
    const piece = image.subarray(off, Math.min(size, off + chunk));
    try {
      const a = await c.request("fw.chunk", { off, data: b64url(piece) });
      if (!a || a.offset !== off + piece.length) throw new LightError("bad_offset", "The light lost its place in the update. Please try again.");
      off = a.offset;
    } catch (e) {
      if (signal && signal.aborted) return stop();
      if (resumed || !RESUMABLE.has(e && e.code)) throw e;
      resumed = true;
      if (e.code === "disconnected") {
        if (!reconnect) throw e;
        c = await reconnect();
      }
      r = await begin();
      off = r.offset;
    }
    progress(off);
  }
  if (signal && signal.aborted) return stop();
  const data = await c.request("fw.end", {});
  return { client: c, data };
}

/* The Firmware card's logic. view:
 *   version, unconfirmed          from fw.status
 *   manifest, check               the published manifest; check "checking", "newer", "same", "older" or "failed"
 *   phase                         "idle", "ask" (the Bluetooth warning), "fetching" (the light downloads), "sending"
 *                                 (over Bluetooth), "running" (another update runs), "done" or "failed"
 *   progress, message, ask        0..100, a status or error text, the warning text
 * Callbacks: onChange(view) after every change; onRestart(data) once the light installed the update (it restarts).
 * client: the connected Client; via: the gateway or null (direct); relay: via runs over the gateway's Bluetooth relay;
 * reconnect(): a new client the same way (directly, or one new route through the relay). */
export class Updater {
  constructor({ client, via = null, relay = false, getManifest = () => fetchManifest(), getImage = (m) => fetchImage(m), reconnect = null, onChange = null, onRestart = null }) {
    this.client = client;
    this.via = via;
    this.relay = !!via && !!relay;
    this.getManifest = getManifest;
    this.getImage = getImage;
    this.reconnect = reconnect;
    this.onChange = onChange;
    this.onRestart = onRestart;
    this.ctrl = null;
    this.view = { version: "", unconfirmed: false, manifest: null, check: "checking", phase: "idle", progress: 0, message: "", ask: "" };
  }

  set(patch) {
    Object.assign(this.view, patch);
    if (this.onChange) this.onChange(this.view);
  }

  available() {
    return this.view.check === "newer" && !!this.view.manifest;
  }

  // Bluetooth to the light: directly or through a gateway's relay.
  bluetoothOk() {
    return !this.via || this.relay;
  }

  // The light downloads our update over its own Wi-Fi: a dropped connection then means it restarts (lost()).
  downloading() {
    return this.view.phase === "fetching";
  }

  async load() {
    this.set({ check: "checking" });
    const [st, m] = await Promise.allSettled([this.client.request("fw.status", {}), this.getManifest()]);
    const manifest = m.status === "fulfilled" ? m.value : null;
    const status = st.status === "fulfilled" ? st.value : null;
    const version = status && typeof status.version === "string" ? status.version : this.view.version;
    this.set({ version, unconfirmed: !!(status && status.unconfirmed), manifest, check: manifest ? compare(manifest, version) : "failed" });
    if (status) this.applyStatus(status);
    else this.set({ message: "Could not read the light's firmware version. Go back and open the light again." });
    return this.view;
  }

  // fw.status: our download's progress and result, or an update another phone runs ("running").
  applyStatus(st) {
    if (!st || typeof st.state !== "string") return;
    const progress = Number.isInteger(st.progress) ? st.progress : 0;
    const mine = this.view.phase === "fetching";
    if (st.state === "done") {
      this.set({ phase: "done", progress: 100, message: "Update installed. The light restarts." });
      if (this.onRestart) this.onRestart({ message: "Update installed. The light restarts." });
    } else if (st.state === "download" || st.state === "verify") {
      this.set({ phase: mine ? "fetching" : "running", progress, message: st.state === "verify" ? "The light checks the update…" : "" });
    } else if (st.state === "receive") {
      if (this.view.phase !== "sending") this.set({ phase: "running", progress, message: "" });
    } else if (mine && st.state === "failed") {
      const e = st.error || {};
      const text = typeof e.message === "string" && e.message ? e.message : "The update failed. Please try again.";
      if (this.bluetoothOk() && e.code === "download_failed" && this.view.manifest) {
        // the light could not download it: on a Bluetooth connection offer Bluetooth
        this.set({ phase: "ask", ask: bluetoothWarning(this.view.manifest.size, text + ".", this.relay), message: "" });
      } else {
        this.set({ phase: "failed", message: text });
      }
    } else if (mine) {
      this.set({ phase: "idle", progress: 0, message: "Download cancelled. Nothing was changed." });
    } else if (this.view.phase === "running") {
      this.set({ phase: "idle", progress: 0, message: "" }); // the other update ended
    }
  }

  // A settings event: {"ev":"settings","ids":[...]} with "fw" reads fw.status again (not during our own transfer).
  async event(ev) {
    if (!ev || ev.ev !== "settings" || !Array.isArray(ev.ids) || !ev.ids.includes("fw")) return;
    if (this.view.phase === "sending") return;
    try {
      this.applyStatus(await this.client.request("fw.status", {}));
    } catch (e) {
      this.lost(e);
    }
  }

  // The light stopped answering while it downloads: it restarts into the new image (or rolled back on a failure,
  // which the version after the reconnect shows).
  lost(e) {
    if (this.view.phase !== "fetching") return;
    if (e && (e.code === "busy" || e.code === "disconnected")) {
      this.set({ phase: "done", message: "The light restarts." });
      if (this.onRestart) this.onRestart({ message: "The light installs the update and restarts." });
    }
  }

  async install() {
    if (!this.available() || ["fetching", "sending", "running", "done"].includes(this.view.phase)) return;
    const m = this.view.manifest;
    this.set({ phase: "idle", message: "Checking the light's Wi-Fi…" });
    let wifi = null;
    try {
      wifi = await this.client.request("wifi.get", {});
    } catch (e) {
      // unknown, not "no Wi-Fi": through a gateway's Wi-Fi there is nothing to offer, over Bluetooth it still works
      if (!this.bluetoothOk()) {
        this.set({ phase: "failed", message: "Could not read the light's Wi-Fi status. Please try again." });
        return;
      }
      this.set({ phase: "ask", ask: bluetoothWarning(m.size, "The light's Wi-Fi status could not be read.", this.relay), message: "" });
      return;
    }
    const path = choosePath(wifi, this.via, this.relay);
    if (path === "none") {
      this.set({ phase: "failed", message: "The light has no Wi-Fi. Open it again (the gateway then uses its Bluetooth) or connect next to the light to update over Bluetooth." });
      return;
    }
    if (path === "bluetooth") {
      this.set({ phase: "ask", ask: bluetoothWarning(m.size, undefined, this.relay), message: "" });
      return;
    }
    try {
      await this.client.request("fw.fetch", { seq: m.seq });
      this.set({ phase: "fetching", progress: 0, message: "" });
    } catch (e) {
      if (this.bluetoothOk() && (e.code === "no_wifi" || e.code === "download_failed")) {
        this.set({ phase: "ask", ask: bluetoothWarning(m.size, e.code === "no_wifi" ? "The light has no Wi-Fi." : undefined, this.relay), message: "" });
      } else {
        this.set({ phase: "failed", message: e.message || String(e) });
      }
    }
  }

  // The warning's Cancel: nothing was sent, nothing changes.
  dismiss() {
    if (this.view.phase === "ask") this.set({ phase: "idle", ask: "", message: "" });
  }

  // The warning's "Update over Bluetooth". Reads the manifest again first (the light refuses a stale one only at
  // fw.end, after the whole transfer). Resolves with the fw.end reply (onRestart was called) or throws (also
  // "cancelled"); this.client is the client in use afterwards (a new one after a reconnect).
  async sendBluetooth({ onProgress } = {}) {
    if (this.view.phase !== "ask" || !this.bluetoothOk()) {
      throw new LightError("ble_only", "Updating over Bluetooth works only next to the light or through a gateway's Bluetooth relay.");
    }
    this.ctrl = new AbortController();
    const signal = this.ctrl.signal;
    this.set({ phase: "sending", progress: 0, ask: "", message: "Downloading the update…" });
    try {
      let m;
      try {
        m = checkManifest(await this.getManifest());
      } catch (e) {
        throw new LightError("download_failed", "Could not check for updates. Please try again.");
      }
      if (compare(m, this.view.version) !== "newer") {
        this.set({ manifest: m, check: compare(m, this.view.version) });
        throw new LightError("not_newer", "The light already runs this version or a newer one.");
      }
      this.set({ manifest: m });
      if (signal.aborted) throw cancelled();
      const image = await this.getImage(m);
      if (signal.aborted) throw cancelled();
      this.set({ message: "" });
      const r = await sendImage({
        client: this.client,
        manifest: m,
        image,
        reconnect: this.reconnect ? async () => (this.client = await this.reconnect()) : null,
        onProgress: (p) => { this.set({ progress: p }); if (onProgress) onProgress(p); },
        signal,
      });
      this.client = r.client;
      this.set({ phase: "done", progress: 100, message: (r.data && r.data.message) || "Update installed. The light restarts." });
      if (this.onRestart) this.onRestart(r.data || { restart: true });
      return r.data;
    } catch (e) {
      const isCancel = e && e.code === "cancelled";
      this.set({ phase: isCancel ? "idle" : "failed", progress: 0, message: isCancel ? "Update cancelled. Nothing was changed." : e.message || String(e) });
      throw e;
    } finally {
      this.ctrl = null;
    }
  }

  // Cancel: the Bluetooth transfer stops after the piece in flight; a download on the light gets fw.cancel.
  async cancel() {
    if (this.ctrl) {
      this.ctrl.abort();
      return;
    }
    if (this.view.phase === "fetching") {
      try {
        const d = await this.client.request("fw.cancel", {});
        this.set({ message: (d && d.message) || "" });
      } catch (e) {
        this.set({ message: e.message || String(e) });
      }
    }
  }
}
