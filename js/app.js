(() => {
  const $ = (s) => document.querySelector(s);
  const state = { q: "", type: "all", room: "", style: "", band: "", sort: "rel" };
  const BAND = { 1: "Compact", 2: "Mid-range", 3: "Premium" };
  const STOP = new Set(["a","an","the","for","with","in","and","of","my","to","i","need","want"]);
  const SYN = {
    sofa: ["couch","seating"], couch: ["sofa"], lamp: ["lighting","pendant"], light: ["lighting","lamp"],
    table: ["desk"], desk: ["table"], cupboard: ["wardrobe","storage"], wardrobe: ["storage"],
    renter: ["rental"], rented: ["rental"], cheap: ["budget","compact"], tiny: ["small","compact"]
  };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const num = (c) => parseFloat(c.cost.replace(/[^\d.,]/g, "").replace(/,/g, "")) * (/lakh/.test(c.cost) ? 100000 : 1) * (c.type === "project" ? 1 : 1);

  const unique = (key) => [...new Set(CATALOGUE.map((c) => c[key]))].sort();
  function fillSelect(el, label, values) {
    el.innerHTML = `<option value="">${label}</option>` + values.map((v) => `<option>${esc(v)}</option>`).join("");
  }
  fillSelect($("#room"), "Any room", unique("room"));
  fillSelect($("#style"), "Any style", unique("style"));
  fillSelect($("#space"), "Choose a room", unique("room").concat("Whole home"));

  function terms(q) {
    return q.toLowerCase().split(/[^a-z0-9']+/).filter((t) => t && !STOP.has(t));
  }

  function score(item, tokens) {
    const fields = [
      [item.title, 4], [(item.tags || []).join(" "), 3], [item.materials.join(" "), 3],
      [item.room + " " + item.style + " " + (item.category || ""), 2], [item.summary + " " + item.place, 1]
    ];
    let total = 0;
    for (const t of tokens) {
      const options = [t, ...(SYN[t] || [])];
      let best = 0;
      for (const [text, w] of fields) {
        const low = text.toLowerCase();
        if (options.some((o) => low.includes(o))) best = Math.max(best, w);
      }
      if (!best) return 0;
      total += best;
    }
    return tokens.length ? total : 1;
  }

  function results() {
    const tokens = terms(state.q);
    let out = CATALOGUE
      .filter((c) => (state.type === "all" || c.type === state.type) &&
        (!state.room || c.room === state.room) && (!state.style || c.style === state.style) &&
        (!state.band || c.band === +state.band))
      .map((c) => ({ c, s: score(c, tokens) }))
      .filter((r) => r.s > 0);
    const sorters = {
      rel: (a, b) => b.s - a.s || b.c.year - a.c.year,
      low: (a, b) => a.c.band - b.c.band || num(a.c) - num(b.c),
      high: (a, b) => b.c.band - a.c.band || num(b.c) - num(a.c),
      new: (a, b) => b.c.year - a.c.year
    };
    return out.sort(sorters[state.sort]).map((r) => r.c);
  }

  function hl(text, tokens) {
    let html = esc(text);
    tokens.forEach((t) => {
      if (t.length < 3) return;
      html = html.replace(new RegExp("(" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")(?![^<]*>)", "gi"), "<mark>$1</mark>");
    });
    return html;
  }

  function render() {
    const tokens = terms(state.q);
    const list = results();
    $("#count").textContent = list.length
      ? `${list.length} ${list.length === 1 ? "result" : "results"}${state.q ? ` for “${state.q.trim()}”` : ""}`
      : "";
    $("#empty").hidden = list.length > 0;
    $("#rows").innerHTML = list.map((c) => `
      <li class="row">
        <div>
          <div class="pal" aria-hidden="true">${c.palette.map((p) => `<span style="background:${p}"></span>`).join("")}</div>
          <p class="kind">${c.type === "project" ? "Project" : "Furnishing"}</p>
        </div>
        <div>
          <h3><button type="button" data-id="${c.id}">${hl(c.title, tokens)}</button></h3>
          <p class="meta">${esc(c.room)}, ${esc(c.style)}, ${esc(c.place)}</p>
          <p class="sum">${hl(c.summary, tokens)}</p>
          <ul class="mats" aria-label="Materials">${c.materials.map((m) => `<li>${hl(m, tokens)}</li>`).join("")}</ul>
        </div>
        <div class="cost">${esc(c.cost)}<small>${BAND[c.band]}</small></div>
      </li>`).join("");
  }

  function openDetail(id) {
    const c = CATALOGUE.find((x) => x.id === id);
    if (!c) return;
    const isProject = c.type === "project";
    $("#dBody").innerHTML = `
      <h2 id="dTitle">${esc(c.title)}</h2>
      <p class="meta">${isProject ? "Project" : "Furnishing"} by ${esc(c.place)}, ${c.year}</p>
      <div class="dpal" aria-label="Colour palette">${c.palette.map((p) => `<span style="background:${p}">${p}</span>`).join("")}</div>
      <p>${esc(c.summary)}</p>
      <dl>
        <dt>Room</dt><dd>${esc(c.room)}</dd>
        <dt>Style</dt><dd>${esc(c.style)}</dd>
        <dt>${isProject ? "Area" : "Dimensions"}</dt><dd>${esc(c.size)}</dd>
        <dt>${isProject ? "Project cost" : "Price"}</dt><dd>${esc(c.cost)} (${BAND[c.band]})</dd>
        <dt>Materials</dt><dd>${c.materials.map(esc).join(", ")}</dd>
      </dl>
      <a class="dlink" href="#enquire" data-enquire="${esc(c.title)}">${isProject ? "Ask about a similar project" : "Ask about this piece"}</a>`;
    $("#detail").showModal();
  }

  function sync() {
    state.q = $("#q").value;
    render();
  }

  $("#searchForm").addEventListener("submit", (e) => { e.preventDefault(); sync(); $("#results").scrollIntoView(); });
  $("#q").addEventListener("input", sync);
  document.querySelectorAll(".try button").forEach((b) => b.addEventListener("click", () => {
    $("#q").value = b.dataset.q; sync(); $("#results").scrollIntoView();
  }));
  document.querySelectorAll("input[name=type]").forEach((r) => r.addEventListener("change", () => { state.type = r.value; render(); }));
  ["room", "style", "band", "sort"].forEach((k) => $("#" + k).addEventListener("change", (e) => { state[k] = e.target.value; render(); }));
  $("#reset").addEventListener("click", () => {
    Object.assign(state, { type: "all", room: "", style: "", band: "", sort: "rel" });
    $("#q").value = ""; state.q = "";
    document.querySelector("input[name=type][value=all]").checked = true;
    ["room", "style", "band"].forEach((k) => ($("#" + k).value = ""));
    $("#sort").value = "rel";
    render();
  });
  $("#rows").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-id]");
    if (b) openDetail(b.dataset.id);
  });
  $("#detail").addEventListener("click", (e) => {
    if (e.target.id === "detail") e.target.close();
    const a = e.target.closest("[data-enquire]");
    if (a) {
      $("#detail").close();
      $("#brief").value = `I'd like to know more about: ${a.dataset.enquire}.\n`;
    }
  });

  $("#enquiryForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const err = $("#formErr"), ok = $("#formOk");
    err.hidden = ok.hidden = true;
    const name = $("#name").value.trim(), email = $("#email").value.trim(), brief = $("#brief").value.trim();
    if (!name) { err.textContent = "Enter your name so we know who to reply to."; err.hidden = false; return $("#name").focus(); }
    if (!/^\S+@\S+\.\S+$/.test(email)) { err.textContent = "Enter a valid email address, like name@example.com."; err.hidden = false; return $("#email").focus(); }
    if (brief.length < 15) { err.textContent = "Add a few more details about the room and your budget."; err.hidden = false; return $("#brief").focus(); }
    // Replace with: fetch("/api/enquiries", { method: "POST", body: JSON.stringify({ name, email, brief }) })
    ok.textContent = `Enquiry sent. A designer will reply to ${email} within two working days.`;
    ok.hidden = false;
    e.target.reset();
  });

  render();
})();
