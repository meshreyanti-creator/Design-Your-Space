"use strict";
/*
 * Tiny key-value store with three backends, chosen automatically:
 *   redis : Upstash Redis REST (Vercel: Storage -> Upstash Redis / KV). Used when its env vars exist.
 *   file  : data/store.json. For local development only.
 *   none  : running on Vercel with no database connected. Reads work, writes are refused.
 * Values are JSON. Keys used: atlas:content, atlas:enquiries, atlas:auth, rl:* (rate limits).
 */
const fs = require("fs");
const path = require("path");

class StorageError extends Error {
  constructor(message) { super(message); this.storage = true; }
}

const url = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || "").replace(/\/$/, "");
const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || "";

const memory = new Map(); // rate-limit counters for file/none backends: key -> {n, reset}
function memIncr(key, windowSec) {
  const now = Date.now(), h = memory.get(key);
  if (!h || h.reset < now) { memory.set(key, { n: 1, reset: now + windowSec * 1000 }); return 1; }
  return ++h.n;
}

/* ---------- Upstash Redis (REST) ---------- */
async function redis(cmd) {
  let r;
  try {
    r = await fetch(url, { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify(cmd) });
  } catch {
    throw new StorageError("The database could not be reached. Try again in a moment.");
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) {
    console.error("Redis error:", j.error || r.status);
    throw new StorageError("The database rejected the request. Check the Upstash environment variables in Vercel.");
  }
  return j.result;
}

const redisStore = {
  kind: "redis",
  async get(key) { const v = await redis(["GET", key]); return v == null ? null : JSON.parse(v); },
  async set(key, value) { await redis(["SET", key, JSON.stringify(value)]); },
  async incr(key, windowSec) {
    const n = await redis(["INCR", key]);
    if (n === 1) await redis(["EXPIRE", key, windowSec]);
    return n;
  }
};

/* ---------- local file ---------- */
const FILE = path.join(__dirname, "..", "data", "store.json");
function readFile() { try { return JSON.parse(fs.readFileSync(FILE, "utf8")); } catch { return {}; } }
const fileStore = {
  kind: "file",
  async get(key) { const v = readFile()[key]; return v === undefined ? null : v; },
  async set(key, value) {
    const all = readFile(); all[key] = value;
    fs.mkdirSync(path.dirname(FILE), { recursive: true });
    fs.writeFileSync(FILE + ".tmp", JSON.stringify(all, null, 2));
    fs.renameSync(FILE + ".tmp", FILE);
  },
  async incr(key, windowSec) { return memIncr(key, windowSec); }
};

/* ---------- no database (Vercel without storage) ---------- */
const noneStore = {
  kind: "none",
  async get() { return null; },
  async set() { throw new StorageError("No database is connected. In Vercel open Storage, add Upstash Redis to this project, then redeploy."); },
  async incr(key, windowSec) { return memIncr(key, windowSec); }
};

module.exports = (url && token ? redisStore : process.env.VERCEL ? noneStore : fileStore);
module.exports.StorageError = StorageError;
