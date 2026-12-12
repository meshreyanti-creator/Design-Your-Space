// Already signed in? Go straight to the dashboard.
api("session").then((r) => { if (r.authenticated) location.replace("/admin/dashboard"); });

const views = { login: $("#viewLogin"), forgot: $("#viewForgot") };
function go(name) {
  views.login.hidden = name !== "login";
  views.forgot.hidden = name !== "forgot";
  if (name === "forgot") { $("#forgotForm").hidden = false; $("#resetForm").hidden = true; }
  $(name === "login" ? "#id" : "#fid").focus();
}
$("#toForgot").addEventListener("click", () => { $("#fid").value = $("#id").value; go("forgot"); });
$("#toLogin").addEventListener("click", () => go("login"));
$("#toLogin2").addEventListener("click", () => go("login"));

$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#loginErr"), btn = $("#loginBtn");
  err.hidden = true; $("#loginOk").hidden = true;
  const data = { id: $("#id").value.trim(), password: $("#password").value };
  if (!data.id || !data.password) {
    show(err, "Fill in your admin ID and password.", "err");
    return;
  }
  busy(btn, true, "Signing in…");
  try {
    const r = await api("login", data);
    if (r.ok) return location.replace(r.redirect || "/admin/dashboard");
    show(err, r.error || "Could not sign in. Try again.", "err");
  } catch {
    show(err, "Network problem. Check your connection and try again.", "err");
  }
  busy(btn, false, "Sign in");
  $("#password").value = "";
});

// Step 1: ask for a one-time code (it is printed to the Vercel logs, not shown here).
$("#forgotForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#forgotErr"), btn = $("#forgotBtn");
  err.hidden = true;
  const id = $("#fid").value.trim();
  if (!id) return show(err, "Enter your admin ID.", "err");
  busy(btn, true, "Generating…");
  try {
    const r = await api("forgot", { id });
    if (r.ok) {
      $("#forgotForm").hidden = true; $("#resetForm").hidden = false; $("#rcode").focus();
    } else show(err, r.error || "Could not start the reset.", "err");
  } catch {
    show(err, "Network problem. Check your connection and try again.", "err");
  }
  busy(btn, false, "Generate reset code");
});

// Step 2: code + new password.
$("#resetForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#resetErr"), btn = $("#resetBtn");
  err.hidden = true;
  const data = { id: $("#fid").value.trim(), code: $("#rcode").value.trim(), next: $("#fnew").value };
  if (!/^\d{8}$/.test(data.code)) return show(err, "Enter the 8-digit code from the Vercel logs.", "err");
  if (data.next !== $("#fconfirm").value) return show(err, "The two new passwords don’t match.", "err");
  busy(btn, true, "Resetting…");
  try {
    const r = await api("reset", data);
    if (r.ok) {
      e.target.reset();
      go("login");
      show($("#loginOk"), "Password updated. Sign in with your new password.", "ok");
      busy(btn, false, "Reset password");
      return;
    }
    show(err, r.error || "Could not reset the password.", "err");
  } catch {
    show(err, "Network problem. Check your connection and try again.", "err");
  }
  busy(btn, false, "Reset password");
});
