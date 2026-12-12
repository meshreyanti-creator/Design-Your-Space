// Shared helpers for the admin API: env config, Redis (Upstash REST), password
// hashing, signed session cookies and login rate limiting.
// Files starting with "_" inside /api are NOT exposed as routes by Vercel.
const crypto = require("crypto");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const COOKIE = "admin_session";
const SESSION_SECONDS = 8 * 60 * 60; // 8 hours
const MAX_FAILS = 5;
const LOCK_SECONDS = 15 * 60;
const P = "atlas:admin:"; // Redis key prefix

/* ---------- config ---------- */
const cfg = () => ({
  id: (process.env.ADMIN_ID || "").trim(),
  password: process.env.ADMIN_PASSWORD || "",
  secret: process.env.ADMIN_SECRET || "",
});
const isConfigured = () => {
  const c = cfg();
  return Boolean(c.id && c.password && c.secret);
};

/* ---------- constant-time compare (hash first so lengths match) ---------- */
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

/* ---------- Redis over the Upstash REST API (no dependencies) ---------- */
function storeConf() {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  return url && token ? { url: url.replace(/\/$/, ""), token } : null;
}
const hasStore = () => Boolean(storeConf());

async function redis(command) {
  const c = storeConf();
  if (!c) throw new Error("NO_STORE");
  const r = await fetch(c.url, {
    method: "POST",
    headers: { Authorization: `Bearer ${c.token}`, "Content-Type": "application/json" },
    body: JSON.stringify(command),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error("STORE_ERROR");
  return j.result;
}

/* ---------- password storage: env password until one is saved in Redis ---------- */
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt, 64);
  return `scrypt$${salt.toString("hex")}$${key.toString("hex")}`;
}
async function checkHash(pw, record) {
  const [, saltHex, keyHex] = record.split("$");
  const expected = Buffer.from(keyHex, "hex");
  const actual = await scrypt(pw, Buffer.from(saltHex, "hex"), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}
// Fails closed: if Redis is configured but unreachable we throw, so the old
// environment password can never be used to bypass a changed password.
async function verifyPassword(input) {
  const record = hasStore() ? await redis(["GET", P + "pw"]) : null;
  if (record) return checkHash(input, record);
  return safeEqual(input, cfg().password);
}
async function passwordSource() {
  if (!hasStore()) return "environment";
  return (await redis(["GET", P + "pw"])) ? "custom" : "environment";
}
async function savePassword(newPassword) {
  if (!hasStore()) throw new Error("NO_STORE");
  await redis(["SET", P + "pw", await hashPassword(newPassword)]);
  await redis(["INCR", P + "ver"]); // signs out every existing session
}
const getVersion = async () => (hasStore() ? (await redis(["GET", P + "ver"])) || "0" : "0");

function validateNewPassword(pw) {
  if (typeof pw !== "string" || pw.length < 10) return "Use at least 10 characters.";
  if (pw.length > 128) return "Use 128 characters or fewer.";
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return "Include at least one letter and one number.";
  return null;
}

/* ---------- signed session cookie ---------- */
const sigKey = () => sha("atlas-admin-session:" + cfg().secret + ":" + cfg().id);
const hmac = (s) => crypto.createHmac("sha256", sigKey()).update(s).digest("base64url");

function makeToken(version) {
  const payload = { sub: cfg().id, v: String(version), exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS };
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${body}.${hmac(body)}`;
}
function readCookie(req, name) {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
async function getSession(req) {
  if (!isConfigured()) return null;
  const token = readCookie(req, COOKIE);
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const good = hmac(body);
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  let p;
  try { p = JSON.parse(Buffer.from(body, "base64url").toString()); } catch { return null; }
  if (!p || p.sub !== cfg().id || p.exp < Date.now() / 1000) return null;
  if (p.v !== String(await getVersion())) return null;
  return p;
}
function cookieFlags(req) {
  const secure = req.headers["x-forwarded-proto"] === "https" || process.env.VERCEL ? "; Secure" : "";
  return `Path=/; HttpOnly; SameSite=Strict${secure}`;
}
const setSession = (req, res, token) =>
  res.setHeader("Set-Cookie", `${COOKIE}=${token}; Max-Age=${SESSION_SECONDS}; ${cookieFlags(req)}`);
const clearSession = (req, res) =>
  res.setHeader("Set-Cookie", `${COOKIE}=; Max-Age=0; ${cookieFlags(req)}`);

/* ---------- password reset code (delivered via Vercel runtime logs, not shown on the site) ---------- */
const codeHash = (code) => hmac("reset:" + code);
async function issueResetCode() {
  const rec = JSON.parse((await redis(["GET", P + "reset"])) || "null");
  if (rec && Date.now() - rec.t < 60000) return null; // at most one new code per minute
  const code = String(crypto.randomInt(0, 1e8)).padStart(8, "0");
  await redis(["SET", P + "reset", JSON.stringify({ h: codeHash(code), n: 0, t: Date.now() }), "EX", 900]);
  return code;
}
async function consumeResetCode(code) {
  const rec = JSON.parse((await redis(["GET", P + "reset"])) || "null");
  if (!rec) return false;
  if (/^\d{8}$/.test(code) && safeEqual(codeHash(code), rec.h)) {
    await redis(["DEL", P + "reset"]);
    return true;
  }
  rec.n += 1; // 5 wrong guesses burn the code
  if (rec.n >= 5) await redis(["DEL", P + "reset"]);
  else await redis(["SET", P + "reset", JSON.stringify(rec), "EX", 900]);
  return false;
}

/* ---------- rate limiting (shared by sign in, reset and password change) ---------- */
const mem = new Map(); // best effort when no Redis is configured
const clientIp = (req) =>
  String(req.headers["x-forwarded-for"] || req.headers["x-real-ip"] || req.socket?.remoteAddress || "unknown")
    .split(",")[0].trim();

async function isLocked(ip) {
  if (hasStore()) return Number((await redis(["GET", P + "rl:" + ip])) || 0) >= MAX_FAILS;
  const e = mem.get(ip);
  return Boolean(e && e.until > Date.now() && e.n >= MAX_FAILS);
}
async function recordFail(ip) {
  if (hasStore()) {
    const n = await redis(["INCR", P + "rl:" + ip]);
    if (n === 1) await redis(["EXPIRE", P + "rl:" + ip, LOCK_SECONDS]);
    return;
  }
  const e = mem.get(ip);
  if (!e || e.until < Date.now()) mem.set(ip, { n: 1, until: Date.now() + LOCK_SECONDS * 1000 });
  else e.n += 1;
}
async function clearFails(ip) {
  if (hasStore()) await redis(["DEL", P + "rl:" + ip]);
  else mem.delete(ip);
}

module.exports = {
  cfg, isConfigured, safeEqual, hasStore, verifyPassword, passwordSource, savePassword,
  validateNewPassword, makeToken, getSession, getVersion, setSession, clearSession,
  clientIp, isLocked, recordFail, clearFails, issueResetCode, consumeResetCode, SESSION_SECONDS,
};
