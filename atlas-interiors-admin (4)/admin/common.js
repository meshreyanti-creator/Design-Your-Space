// Shared by the login and dashboard pages.
const $ = (s, r = document) => r.querySelector(s);

// Adds the show/hide icon button to every .pw wrapper.
const EYE = '<svg class="on" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>' +
  '<svg class="off" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18"/><path d="M10.6 5.1A9.7 9.7 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4.2M6.3 6.4C3.7 8.2 2 12 2 12s3.6 7 10 7c1.9 0 3.5-.6 4.9-1.4"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
document.querySelectorAll(".pw").forEach((wrap) => {
  const input = $("input", wrap);
  const b = document.createElement("button");
  b.type = "button";
  b.className = "eye";
  b.setAttribute("aria-pressed", "false");
  b.setAttribute("aria-label", "Show password");
  b.innerHTML = EYE;
  b.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    b.setAttribute("aria-pressed", String(show));
    b.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
  wrap.appendChild(b);
});

async function api(action, data) {
  const res = await fetch("/api/admin/" + action, {
    method: data === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, ...json };
}

function show(el, text, kind) {
  el.textContent = text;
  el.className = "msg " + kind;
  el.hidden = false;
}
function busy(btn, on, label) {
  btn.disabled = on;
  if (label) btn.textContent = label;
}
