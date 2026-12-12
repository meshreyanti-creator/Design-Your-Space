// One serverless function for every admin endpoint:
//   POST /api/admin/login            id + password  -> session cookie
//   (ADMIN_SECRET never leaves Vercel: it signs session cookies and reset codes)
//   POST /api/admin/logout
//   GET  /api/admin/session          who am I / status for the dashboard
//   POST /api/admin/change-password  signed in: current + new password
//   POST /api/admin/forgot           id -> one-time reset code printed to Vercel Logs
//   POST /api/admin/reset            id + code + new password
const a = require("../_lib/auth");

const send = (res, status, body) => res.status(status).json(body);
const str = (v) => (typeof v === "string" ? v.slice(0, 200) : "");
const LOCKED = "Too many failed attempts. Try again in 15 minutes.";
const BUSY = "The service is temporarily unavailable. Please try again shortly.";

function body(req) {
  if (req.body && typeof req.body === "object") return req.body;
  try { return JSON.parse(req.body || "{}"); } catch { return {}; }
}
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const action = String((req.query && req.query.action) || "");
  const post = req.method === "POST";

  try {
    if (action !== "session" && (!post || !sameOrigin(req))) {
      res.setHeader("Allow", "POST");
      return send(res, post ? 403 : 405, { error: "Request not allowed." });
    }
    if (!a.isConfigured()) {
      return send(res, 500, { error: "Admin is not configured. Add ADMIN_ID, ADMIN_PASSWORD and ADMIN_SECRET in Vercel, then redeploy." });
    }
    const ip = a.clientIp(req);

    /* ----- session status ----- */
    if (action === "session") {
      const s = await a.getSession(req);
      if (!s) return send(res, 401, { authenticated: false });
      return send(res, 200, {
        authenticated: true,
        id: s.sub,
        expiresAt: s.exp * 1000,
        store: a.hasStore(),
        passwordSource: await a.passwordSource(),
      });
    }

    /* ----- sign in ----- */
    if (action === "login") {
      if (await a.isLocked(ip)) return send(res, 429, { error: LOCKED });
      const b = body(req), c = a.cfg();
      const okId = a.safeEqual(str(b.id).trim(), c.id);
      const okPass = await a.verifyPassword(str(b.password)); // always evaluate both
      if (!(okId && okPass)) {
        await a.recordFail(ip);
        return send(res, 401, { error: "Those details don’t match. Check your admin ID and password." });
      }
      await a.clearFails(ip);
      a.setSession(req, res, a.makeToken(await a.getVersion()));
      return send(res, 200, { ok: true, redirect: "/admin/dashboard" });
    }

    /* ----- sign out ----- */
    if (action === "logout") {
      a.clearSession(req, res);
      return send(res, 200, { ok: true });
    }

    /* ----- change password (signed in) ----- */
    if (action === "change-password") {
      if (!(await a.getSession(req))) return send(res, 401, { error: "Your session has expired. Sign in again." });
      if (!a.hasStore()) return send(res, 503, { error: "Connect a Redis database to Vercel to change the password from the dashboard." });
      if (await a.isLocked(ip)) return send(res, 429, { error: LOCKED });
      const b = body(req), current = str(b.current), next = str(b.next);
      if (!(await a.verifyPassword(current))) {
        await a.recordFail(ip);
        return send(res, 400, { error: "Your current password is incorrect." });
      }
      const problem = a.validateNewPassword(next);
      if (problem) return send(res, 400, { error: problem });
      if (next === current) return send(res, 400, { error: "Choose a password you haven’t used for this account." });
      await a.savePassword(next);
      await a.clearFails(ip);
      a.setSession(req, res, a.makeToken(await a.getVersion())); // keep this device signed in
      return send(res, 200, { ok: true });
    }

    /* ----- forgot password, step 1: generate a one-time code, log it to Vercel ----- */
    if (action === "forgot") {
      if (!a.hasStore()) return send(res, 503, { error: "Password reset needs a Redis database. Update ADMIN_PASSWORD in Vercel and redeploy instead." });
      if (await a.isLocked(ip)) return send(res, 429, { error: LOCKED });
      const b = body(req);
      if (a.safeEqual(str(b.id).trim(), a.cfg().id)) {
        const code = await a.issueResetCode();
        if (code) console.log(`[ADMIN PASSWORD RESET] one-time code: ${code} (valid 15 minutes)`);
      } else {
        await a.recordFail(ip);
      }
      // Same answer either way, so the form never confirms whether an ID exists.
      return send(res, 200, { ok: true });
    }

    /* ----- forgot password, step 2: code + new password ----- */
    if (action === "reset") {
      if (!a.hasStore()) return send(res, 503, { error: "Password reset needs a Redis database." });
      if (await a.isLocked(ip)) return send(res, 429, { error: LOCKED });
      const b = body(req), next = str(b.next);
      const problem = a.validateNewPassword(next);
      if (problem) return send(res, 400, { error: problem });
      const okId = a.safeEqual(str(b.id).trim(), a.cfg().id);
      const okCode = okId && (await a.consumeResetCode(str(b.code).trim()));
      if (!okCode) {
        await a.recordFail(ip);
        return send(res, 400, { error: "That code is invalid or has expired. Request a new one." });
      }
      await a.savePassword(next);
      await a.clearFails(ip);
      a.clearSession(req, res);
      return send(res, 200, { ok: true });
    }

    return send(res, 404, { error: "Not found." });
  } catch (e) {
    console.error("admin api error:", e && e.message);
    return send(res, 503, { error: BUSY });
  }
};
