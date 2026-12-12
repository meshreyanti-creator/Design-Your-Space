// Guard: no valid session -> back to the sign-in page.
async function boot() {
  let s;
  try { s = await api("session"); } catch { s = {}; }
  if (!s.authenticated) return location.replace("/admin");
  $("#who").textContent = s.id;
  $("#expires").textContent = new Date(s.expiresAt).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  $("#source").textContent = s.passwordSource === "custom" ? "Custom" : "From Vercel";
  $("#sourceNote").textContent = s.passwordSource === "custom" ? "Set from this dashboard" : "Using ADMIN_PASSWORD";
  $("#store").textContent = s.store ? "Connected" : "Not connected";
  $("#storeNote").textContent = s.store ? "Redis is storing your password" : "Needed to change the password here";
  $("#app").hidden = false;
  route();
}

function route() {
  const name = location.hash === "#security" ? "security" : "overview";
  $("#overview").hidden = name !== "overview";
  $("#security").hidden = name !== "security";
  document.querySelectorAll("[data-nav]").forEach((a) =>
    a.dataset.nav === name ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
}
window.addEventListener("hashchange", route);

$("#logout").addEventListener("click", async () => {
  await api("logout", {}).catch(() => {});
  location.replace("/admin");
});

/* ----- live password checks ----- */
const cur = $("#cur"), nw = $("#nw"), cf = $("#cf");
function check() {
  const v = nw.value;
  const met = {
    len: v.length >= 10,
    mix: /[A-Za-z]/.test(v) && /\d/.test(v),
    diff: v.length > 0 && v !== cur.value,
    match: v.length > 0 && v === cf.value,
  };
  document.querySelectorAll("#reqs li").forEach((li) => li.classList.toggle("met", met[li.dataset.r]));
  let score = 0;
  if (v.length >= 10) score++;
  if (v.length >= 14) score++;
  if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
  if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) score++;
  if (!v) score = 0;
  $("#meter").dataset.level = String(score);
  $("#meterText").textContent = "Strength: " + (v ? ["Too weak", "Weak", "Fair", "Good", "Strong"][score] : "enter a password");
  return met;
}
[cur, nw, cf].forEach((i) => i.addEventListener("input", check));

$("#pwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = $("#pwMsg"), btn = $("#pwBtn"), met = check();
  msg.hidden = true;
  if (!cur.value) return show(msg, "Enter your current password.", "err");
  if (!(met.len && met.mix)) return show(msg, "Your new password needs at least 10 characters, with a letter and a number.", "err");
  if (!met.diff) return show(msg, "Choose a password different from the current one.", "err");
  if (!met.match) return show(msg, "The two new passwords don’t match.", "err");
  busy(btn, true, "Updating…");
  try {
    const r = await api("change-password", { current: cur.value, next: nw.value });
    if (r.status === 401) return location.replace("/admin");
    if (r.ok) {
      e.target.reset(); check();
      show(msg, "Password updated. Other devices have been signed out.", "ok");
      $("#source").textContent = "Custom";
      $("#sourceNote").textContent = "Set from this dashboard";
    } else show(msg, r.error || "Could not update the password.", "err");
  } catch {
    show(msg, "Network problem. Check your connection and try again.", "err");
  }
  busy(btn, false, "Update password");
});

boot();
