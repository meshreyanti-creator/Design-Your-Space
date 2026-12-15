"use strict";
/*
 * All API routes. Used by api/index.js (Vercel) and server.js (local).
 *
 * Sign-in needs three values that only you know:
 *   ADMIN_ID        who you are
 *   ADMIN_PASSWORD  your password (the initial one; see "password changes" below)
 *   ADMIN_SECRET    the admin secret / client key. Also the recovery key for "Forgot password".
 *
 * Password changes: env vars cannot be edited at run time, so a changed password is stored
 * (scrypt hash) in the database and takes precedence. If you later edit ADMIN_PASSWORD in
 * Vercel and redeploy, the new env value wins again and the stored one is discarded.
 */
const crypto = require("crypto");
const { promisify } = require("util");
const store = require("./store");
const SEED = require("./seed.json");

const scrypt = promisify(crypto.scrypt);
const SESSION_HOURS = 12;
const MIN_PASSWORD = 10;
const MAX_ENQUIRIES = 500;

const DEFAULT_SITE = {
  brand: "Atlas Interiors",
  metaTitle: "Atlas Interiors: search projects and furnishings",
  metaDescription: "Search interior design projects and home furnishings by room, style, material and budget.",
  navBrowse: "Browse",
  navAsk: "Ask a designer",
  heroTitle: "Search rooms, projects and furnishings by how you want the space to feel.",
  searchPlaceholder: "Try: small living room, warm oak, low sofa",
  quickLabel: "Quick searches:",
  quickSearches: ["compact kitchen", "walnut dining", "reading lamp", "rental bedroom", "cane storage"],
  bands: { 1: "Compact", 2: "Mid-range", 3: "Premium" },
  enquireTitle: "Can't find it? Describe the room.",
  enquireText: "Tell us the space, the budget and what you want to keep. A designer replies within two working days with project references and pieces to look at.",
  footer: "Atlas Interiors. Sample data for demonstration. Prices are indicative."
};

/* ---------- small helpers ---------- */
const str = (v, max = 600) => String(v ?? "").trim().slice(0, max);
const list = (v, max = 20) =>
  (Array.isArray(v) ? v : String(v || "").split(",")).map((x) => str(x, 60)).filter(Boolean).slice(0, max);
const HEX = /^#[0-9a-fA-F]{6}$/;
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const safeEq = (a, b) => crypto.timingSafeEqual(crypto.createHash("sha256").update(String(a)).digest(), crypto.createHash("sha256").update(String(b)).digest());
const httpError = (status, message, extra) => Object.assign(new Error(message), { status, ...extra });

/* ---------- credentials, passwords, sessions ---------- */
function creds() {
  const id = (process.env.ADMIN_ID || "").trim(), password = process.env.ADMIN_PASSWORD || "", secret = process.env.ADMIN_SECRET || "";
  return id && password && secret ? { id, password, secret } : null;
}
function needCreds() {
  const c = creds();
  if (!c) throw httpError(503, "Admin sign-in is not set up. Add ADMIN_ID, ADMIN_PASSWORD and ADMIN_SECRET to the server environment and redeploy.");
  return c;
}
const signKey = (c) => process.env.SESSION_SECRET || sha("atlas-session:" + c.id + ":" + c.secret);

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(pw, salt, 64);
  return `scrypt$${salt.toString("base64")}$${h.toString("base64")}`;
}
async function checkHash(pw, stored) {
  const [alg, s, h] = String(stored).split("$");
  if (alg !== "scrypt" || !s || !h) return false;
  const calc = await scrypt(pw, Buffer.from(s, "base64"), 64), want = Buffer.from(h, "base64");
  return calc.length === want.length && crypto.timingSafeEqual(calc, want);
}
/* The stored password only counts while ADMIN_PASSWORD is unchanged since it was stored. */
async function authState(c) {
  const a = await store.get("atlas:auth");
  return a && a.hash && a.envFp === sha(c.password) ? a : null;
}
const verifyPassword = (pw, c, a) => (a ? checkHash(pw, a.hash) : Promise.resolve(safeEq(pw, c.password)));
async function setPassword(c, a, pw) {
  const next = { hash: await hashPassword(pw), version: (a ? a.version : 0) + 1, envFp: sha(c.password), updatedAt: new Date().toISOString() };
  await store.set("atlas:auth", next);
  return next;
}
function checkPolicy(pw, c, field) {
  const fields = {};
  if (typeof pw !== "string" || pw.length < MIN_PASSWORD) fields[field] = `Use at least ${MIN_PASSWORD} characters.`;
  else if (pw.length > 128) fields[field] = "Use 128 characters or fewer.";
  else if (pw === c.id || pw === c.secret) fields[field] = "Choose something different from your admin ID and admin secret.";
  if (Object.keys(fields).length) throw httpError(422, "That password can't be used.", { fields });
}

const sign = (c, payload) => crypto.createHmac("sha256", signKey(c)).update(payload).digest("base64url");
const makeToken = (c, version) => { const p = `${Date.now() + SESSION_HOURS * 3600e3}.${version}`; return `${p}.${sign(c, p)}`; };
const COOKIES = ["__Host-atlas_admin", "atlas_admin"];
const isSecure = (req) => !!process.env.VERCEL || req.headers["x-forwarded-proto"] === "https" || process.env.COOKIE_SECURE === "1";
const cookieHeader = (req, token, maxAge) => {
  const secure = isSecure(req);
  return `${secure ? COOKIES[0] : COOKIES[1]}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
};
function readCookie(req) {
  const jar = Object.fromEntries((req.headers.cookie || "").split(";").map((c) => c.trim().split(/=(.*)/s).slice(0, 2)).filter((c) => c[0]));
  return jar[COOKIES[0]] || jar[COOKIES[1]] || "";
}
async function session(req) {
  const c = creds();
  if (!c) return null;
  const [exp, v, sig] = readCookie(req).split(".");
  if (!sig || !safeEq(sig, sign(c, `${exp}.${v}`)) || Number(exp) <= Date.now()) return null;
  const a = await authState(c);
  return Number(v) === (a ? a.version : 0) ? { c, a } : null;
}

/* ---------- rate limits ---------- */
function clientIp(req) {
  if (process.env.VERCEL) return str(req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "").split(",")[0] || "x", 64);
  return req.socket.remoteAddress || "x";
}
async function limited(key, max, windowSec) {
  try { return (await store.incr(key.replace(/[^\w:.-]/g, "_"), windowSec)) > max; }
  catch (e) { console.error("rate limit unavailable:", e.message); return false; }
}

/* ---------- content ---------- */
async function loadContent() {
  const c = await store.get("atlas:content");
  return c && Array.isArray(c.catalogue) ? c : { site: DEFAULT_SITE, catalogue: structuredClone(SEED) };
}
const saveContent = (c) => store.set("atlas:content", c);

function cleanItem(b, id) {
  const fields = {};
  const type = b.type === "furnishing" ? "furnishing" : "project";
  const item = {
    id, type, title: str(b.title, 120), place: str(b.place, 80), room: str(b.room, 60), style: str(b.style, 60),
    size: str(b.size, 60), band: Number(b.band), cost: str(b.cost, 40), year: parseInt(b.year, 10), summary: str(b.summary, 1200),
    materials: list(b.materials), palette: (Array.isArray(b.palette) ? b.palette : []).filter((c) => HEX.test(c)).slice(0, 6),
    tags: list(b.tags), updatedAt: new Date().toISOString()
  };
  if (type === "furnishing") item.category = str(b.category, 40);
  const need = { title: "Enter a title.", place: type === "project" ? "Enter the city." : "Enter the maker or brand.", room: "Enter a room.",
    style: "Enter a style.", size: type === "project" ? "Enter the area." : "Enter the dimensions.",
    cost: "Enter a cost, like ₹9.5 lakh or ₹68,000.", summary: "Add a short description." };
  for (const k of Object.keys(need)) if (!item[k]) fields[k] = need[k];
  if (![1, 2, 3].includes(item.band)) fields.band = "Choose a budget band.";
  if (!(item.year >= 1990 && item.year <= 2100)) fields.year = "Enter a year between 1990 and 2100.";
  if (item.cost && !/\d/.test(item.cost)) fields.cost = "Cost needs a number, like ₹9.5 lakh or ₹68,000.";
  if (!item.materials.length) fields.materials = "Add at least one material, separated by commas.";
  if (!item.palette.length) fields.palette = "Add at least one colour.";
  if (type === "furnishing" && !item.category) fields.category = "Enter a category, like Seating.";
  return Object.keys(fields).length ? { fields } : { item };
}

function cleanSite(b) {
  const out = {}, fields = {};
  for (const [k, def] of Object.entries(DEFAULT_SITE)) {
    if (typeof def !== "string") continue;
    out[k] = str(b[k] ?? def, k.includes("Text") || k === "metaDescription" || k === "heroTitle" ? 400 : 160);
    if (!out[k]) fields[k] = "This can't be empty.";
  }
  out.quickSearches = (Array.isArray(b.quickSearches) ? b.quickSearches : DEFAULT_SITE.quickSearches).map((x) => str(x, 60)).filter(Boolean).slice(0, 12);
  out.bands = {};
  for (const n of [1, 2, 3]) {
    out.bands[n] = str((b.bands || DEFAULT_SITE.bands)[n], 30);
    if (!out.bands[n]) fields["band" + n] = "Enter a label.";
  }
  return Object.keys(fields).length ? { fields, site: out } : { site: out };
}

function nextId(content, type) {
  const pre = type === "project" ? "p" : "f";
  return pre + (content.catalogue.filter((c) => c.id.startsWith(pre)).reduce((m, c) => Math.max(m, parseInt(c.id.slice(1), 10) || 0), 0) + 1);
}

/* ---------- http helpers ---------- */
function json(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(JSON.stringify(body));
}
function readBody(req) {
  if (req.body !== undefined && req.body !== null && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return Promise.resolve(req.body);
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > 1e6) { reject(httpError(413, "Request too large.")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); } catch { reject(httpError(400, "Invalid JSON.")); } });
    req.on("error", reject);
  });
}

/* ---------- routes ---------- */
async function route(req, res, p) {
  const m = req.method;

  if (m !== "GET" && m !== "HEAD") {
    if (m !== "DELETE" && !/^application\/json/i.test(req.headers["content-type"] || "")) return json(res, 415, { error: "Send JSON." });
    const origin = req.headers.origin;
    if (origin) { let same = false; try { same = new URL(origin).host === req.headers.host; } catch { /* bad origin */ } if (!same) return json(res, 403, { error: "Cross-origin request blocked." }); }
  }

  /* public */
  if (p === "/api/catalogue" && m === "GET") {
    const c = await loadContent();
    return json(res, 200, { site: c.site, catalogue: c.catalogue }, { "Cache-Control": "public, max-age=0, s-maxage=15, stale-while-revalidate=60" });
  }
  if (p === "/api/enquiries" && m === "POST") {
    if (await limited("rl:enq:" + clientIp(req), 10, 3600)) return json(res, 429, { error: "Too many enquiries. Try again later." });
    const b = await readBody(req);
    const e = { name: str(b.name, 100), email: str(b.email, 160), space: str(b.space, 60), brief: str(b.brief, 3000) };
    if (!e.name) return json(res, 400, { error: "Enter your name so we know who to reply to." });
    if (!/^\S+@\S+\.\S+$/.test(e.email)) return json(res, 400, { error: "Enter a valid email address, like name@example.com." });
    if (e.brief.length < 15) return json(res, 400, { error: "Add a few more details about the room and your budget." });
    try {
      const all = (await store.get("atlas:enquiries")) || [];
      all.unshift({ id: "e" + Date.now().toString(36) + crypto.randomBytes(2).toString("hex"), ...e, status: "new", createdAt: new Date().toISOString() });
      await store.set("atlas:enquiries", all.slice(0, MAX_ENQUIRIES));
    } catch (err) {
      if (!err.storage) throw err;
      console.error("enquiry not saved:", err.message);
      return json(res, 503, { error: "We couldn't save your enquiry right now. Please try again later." });
    }
    return json(res, 201, { ok: true });
  }

  /* sign in, recovery */
  if (p === "/api/admin/login" && m === "POST") {
    const c = needCreds();
    if (await limited("rl:login:" + clientIp(req), 8, 600)) return json(res, 429, { error: "Too many attempts. Wait ten minutes and try again." });
    const b = await readBody(req), a = await authState(c);
    const idOk = safeEq(str(b.adminId, 200), c.id), secretOk = safeEq(String(b.secret ?? ""), c.secret);
    const pwOk = await verifyPassword(String(b.password ?? ""), c, a);
    if (!(idOk && secretOk && pwOk)) return json(res, 401, { error: "Those details are not right. Check the admin ID, password and admin secret." });
    return json(res, 200, { ok: true }, { "Set-Cookie": cookieHeader(req, makeToken(c, a ? a.version : 0), SESSION_HOURS * 3600) });
  }
  if (p === "/api/admin/reset" && m === "POST") {
    const c = needCreds();
    if (await limited("rl:reset:" + clientIp(req), 5, 900)) return json(res, 429, { error: "Too many attempts. Wait fifteen minutes and try again." });
    const b = await readBody(req);
    if (!(safeEq(str(b.adminId, 200), c.id) & safeEq(String(b.secret ?? ""), c.secret))) return json(res, 401, { error: "The admin ID or admin secret is not right." });
    checkPolicy(b.next, c, "next");
    await setPassword(c, await authState(c), b.next);
    return json(res, 200, { ok: true });
  }
  if (p === "/api/admin/logout" && m === "POST") return json(res, 200, { ok: true }, { "Set-Cookie": cookieHeader(req, "", 0) });

  if (!p.startsWith("/api/admin/")) return json(res, 404, { error: "Not found." });
  const s = await session(req);
  if (!s) return json(res, 401, { error: "Not signed in." });

  if (p === "/api/admin/me" && m === "GET") return json(res, 200, { ok: true, adminId: s.c.id, storage: store.kind, sessionHours: SESSION_HOURS });

  /* change password (signed in) */
  if (p === "/api/admin/password" && m === "POST") {
    if (await limited("rl:pw:" + clientIp(req), 10, 900)) return json(res, 429, { error: "Too many attempts. Try again in a few minutes." });
    const b = await readBody(req);
    if (!(await verifyPassword(String(b.current ?? ""), s.c, s.a))) return json(res, 422, { error: "Your current password is not right.", fields: { current: "That is not your current password." } });
    checkPolicy(b.next, s.c, "next");
    if (b.next === b.current) return json(res, 422, { error: "That password can't be used.", fields: { next: "Choose a password you haven't been using." } });
    const next = await setPassword(s.c, s.a, b.next);
    return json(res, 200, { ok: true }, { "Set-Cookie": cookieHeader(req, makeToken(s.c, next.version), SESSION_HOURS * 3600) });
  }

  /* catalogue */
  if (p === "/api/admin/catalogue" && m === "GET") return json(res, 200, { items: (await loadContent()).catalogue });
  if (p === "/api/admin/catalogue" && m === "POST") {
    const b = await readBody(req), content = await loadContent();
    const r = cleanItem(b, nextId(content, b.type === "furnishing" ? "furnishing" : "project"));
    if (r.fields) return json(res, 422, { error: "Fix the highlighted fields.", fields: r.fields });
    content.catalogue.push(r.item); await saveContent(content);
    return json(res, 201, { item: r.item });
  }
  let mm = p.match(/^\/api\/admin\/catalogue\/([\w-]+)$/);
  if (mm) {
    const content = await loadContent(), i = content.catalogue.findIndex((c) => c.id === mm[1]);
    if (i < 0) return json(res, 404, { error: "Item not found." });
    if (m === "PUT") {
      const r = cleanItem(await readBody(req), mm[1]);
      if (r.fields) return json(res, 422, { error: "Fix the highlighted fields.", fields: r.fields });
      content.catalogue[i] = r.item; await saveContent(content);
      return json(res, 200, { item: r.item });
    }
    if (m === "DELETE") { content.catalogue.splice(i, 1); await saveContent(content); return json(res, 200, { ok: true }); }
  }

  /* page content */
  if (p === "/api/admin/site" && m === "GET") return json(res, 200, { site: (await loadContent()).site, defaults: DEFAULT_SITE });
  if (p === "/api/admin/site" && m === "PUT") {
    const r = cleanSite(await readBody(req));
    if (r.fields) return json(res, 422, { error: "Fix the highlighted fields.", fields: r.fields });
    const content = await loadContent(); content.site = r.site; await saveContent(content);
    return json(res, 200, { site: content.site });
  }

  /* enquiries */
  if (p === "/api/admin/enquiries" && m === "GET") return json(res, 200, { enquiries: (await store.get("atlas:enquiries")) || [] });
  mm = p.match(/^\/api\/admin\/enquiries\/([\w-]+)$/);
  if (mm) {
    const all = (await store.get("atlas:enquiries")) || [], i = all.findIndex((c) => c.id === mm[1]);
    if (i < 0) return json(res, 404, { error: "Enquiry not found." });
    if (m === "PATCH") {
      const b = await readBody(req);
      if (!["new", "replied", "archived"].includes(b.status)) return json(res, 422, { error: "Unknown status." });
      all[i].status = b.status; await store.set("atlas:enquiries", all);
      return json(res, 200, { enquiry: all[i] });
    }
    if (m === "DELETE") { all.splice(i, 1); await store.set("atlas:enquiries", all); return json(res, 200, { ok: true }); }
  }
  return json(res, 404, { error: "Not found." });
}

async function handle(req, res) {
  try {
    const p = decodeURIComponent(new URL(req.url, "http://localhost").pathname).replace(/\/+$/, "") || "/";
    await route(req, res, p);
  } catch (e) {
    if (e instanceof URIError) return json(res, 400, { error: "Bad request." });
    if (e.status) return json(res, e.status, { error: e.message, ...(e.fields ? { fields: e.fields } : {}) });
    if (e.storage) return json(res, 503, { error: e.message });
    console.error(e);
    if (!res.headersSent) json(res, 500, { error: "Something went wrong on the server." });
  }
}

module.exports = { handle, creds };
