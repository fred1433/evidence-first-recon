/* Replays the recorded run. No scan field, no key, no model call: two static JSON files. */
(function () {
  "use strict";
  const $ = (s, el) => (el || document).querySelector(s);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtInt = (n) => Number(n).toLocaleString("en-US");
  const SEV = { none: "no severity", info: "info", low: "low", medium: "medium", high: "high", critical: "critical" };
  const STATUS = { observed: "Observed", nothing_found: "Nothing found", not_tested: "Not tested", collection_failed: "Collection failed" };
  const KIND = {
    "dns.answer": "DNS answer", "tls.served_certificate": "Certificate served", "http.response": "HTTP response",
    "http.page_context": "Page context", "ct.certificate_log": "CT log entries", "ct.name_count": "CT names",
    "intel.shared_ip": "Shared address", "collection.status": "Collection",
  };
  const FW = { bbot: "BBOT", zap: "ZAP" };
  const DEC = { keep: "Holds", reject: "Rejected", unknown: "Cannot tell" };
  const SMOOTH = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  const WIDE = () => window.matchMedia("(min-width: 1101px)").matches;

  let R, E, state = { view: "models", fw: "zap", model: null, sel: null, caseId: "C1" };

  Promise.all([fetch("data/run.json").then((r) => r.json()), fetch("data/eval.json").then((r) => r.json())])
    .then(([run, ev]) => { R = run; E = ev; state.model = R.models.requested[0]; init(); })
    .catch((err) => { $("#sheet").innerHTML = `<p class="flagged">The recorded run could not be loaded (${esc(err.message)}).</p>`; });

  function obsById(id) { return R.observations.find((o) => o.id === id); }
  function combo(fw, model) { return R.combos.find((c) => c.framework === fw && c.model === model); }
  function label(m) { return R.models.labels[m] || m; }
  function utc(iso) {
    const d = new Date(iso.replace(/\.\d+Z$/, "Z"));
    return d.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC";
  }
  function plural(n, w) { return `${fmtInt(n)} ${w}${n === 1 ? "" : "s"}`; }

  function init() {
    const net = R.run.network;
    const ch = net.by_channel || {};
    $("#recorded").innerHTML = `Recorded run, <strong>${esc(utc(R.run.started_at))}</strong><span class="wide-only">, replayed from stored files</span>`;
    $("#facts").innerHTML = [
      ["Domain", `${esc(R.run.hosts.join(" and "))}`],
      ["Requests sent", `${fmtInt(net.outbound_requests)} <small>${ch.dns || 0} DNS, ${ch.tls || 0} TLS, ${ch.http || 0} HTTP, ${ch.passive || 0} to crt.sh</small>`],
      ["Model calls", `${R.models.calls} <small>cost $${Number(R.models.cost_usd || 0).toFixed(2)}</small>`],
    ].map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("");
    renderSeal();
    document.querySelectorAll(".switch button").forEach((b) => b.addEventListener("click", () => { state.view = b.dataset.view; state.sel = null; render(); }));
    // open on the first conclusion where the two models disagree, with its evidence lit
    const first = orderedConclusions("zap")[0];
    if (first && divergence("zap", first) > 0) state.sel = first.id;
    render();
    renderNetlog();
    renderCases();
    renderScores();
    renderSources();
  }

  function renderSeal() {
    const h = R.packet_sha256;
    const ring = "sealed evidence packet, sha-256, read by every model, collected once";
    $("#seal").innerHTML = `
      <svg viewBox="0 0 220 220" role="img" aria-label="Packet digest ${h.slice(0, 16)}, ${R.observations.length} observations">
        <defs><path id="ringpath" d="M110,110 m-82,0 a82,82 0 1,1 164,0 a82,82 0 1,1 -164,0"/></defs>
        <circle cx="110" cy="110" r="104" fill="none" stroke="#15233B" stroke-width="2"/>
        <circle cx="110" cy="110" r="97" fill="none" stroke="#15233B" stroke-width="0.8"/>
        <circle cx="110" cy="110" r="66" fill="#15233B"/>
        <circle cx="110" cy="110" r="60" fill="none" stroke="#E7D6A1" stroke-width="0.8" stroke-dasharray="2 3"/>
        <text font-family="Public Sans, sans-serif" font-size="11.5" font-weight="600" fill="#15233B" letter-spacing="1.2"><textPath href="#ringpath">${ring}</textPath></text>
        <text x="110" y="100" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="17" font-weight="500" fill="#FBFBF7">${h.slice(0, 8)}</text>
        <text x="110" y="122" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="17" font-weight="500" fill="#FBFBF7">${h.slice(8, 16)}</text>
        <text x="110" y="143" text-anchor="middle" font-family="Public Sans, sans-serif" font-size="10.5" fill="#E7D6A1">${R.observations.length} observations</text>
      </svg>`;
  }

  /* --------------------------------------------------------------- shared verdict logic */
  // What the model said, what the report keeps, and why: the same reading in both views.
  function reading(it) {
    if (!it) return { said: null, stamp: "", report: "", why: [] };
    const f = it.final || {}, c = it.checked;
    const blocking = c ? (c.failures || []).filter((x) => !x.startsWith("note withheld")) : [];
    let stamp = "", report = "";
    if (f.state === "withheld") { stamp = `<span class="stamp">Withheld: unsupported</span>`; report = "Withheld from the report"; }
    else if (f.state === "no_answer") { stamp = `<span class="stamp neutral">No answer</span>`; report = "Nothing in the report"; }
    else if ((f.flags || []).some((x) => x.includes("ceiling"))) { stamp = `<span class="stamp">Above the ceiling for this page</span>`; report = `Report keeps it at ${f.severity}, the demo policy ceiling`; }
    else if ((f.flags || []).some((x) => x.includes("true signal"))) stamp = `<span class="stamp">True signal dropped</span>`;
    return { said: c, stamp, report, why: f.state === "withheld" ? (f.flags || []) : blocking };
  }

  function decisionText(c) {
    if (!c) return "No answer";
    return `${DEC[c.decision] || c.decision}${c.decision === "keep" ? ", " + (SEV[c.severity] || c.severity) : ""}`;
  }

  function verdictHTML(item) {
    if (!item) return `<div class="verdict"><span class="dim">No answer from this model</span></div>`;
    const rd = reading(item), c = rd.said;
    if (!c) return `<div class="verdict">${rd.stamp}<p class="flagged">${esc(((item.final || {}).flags || []).join("; "))}</p></div>`;
    const known = new Set(R.observations.map((o) => o.id));
    const tags = (c.evidence || []).map((id) => `<button class="tag${known.has(id) ? "" : " missing"}" data-obs="${esc(id)}" title="${known.has(id) ? "Show this observation" : "This id is not in the packet"}">${esc(id)}</button>`).join("");
    const sev = c.decision === "keep" ? `<small>, ${esc(SEV[c.severity] || c.severity)}</small>` : "";
    return `<div class="verdict">
      <span class="decision ${esc(c.decision)}${rd.report.startsWith("Withheld") ? " void" : ""}">${esc(DEC[c.decision] || c.decision)}${sev}</span>
      ${rd.stamp}${rd.report ? `<p class="report-line">${esc(rd.report)}.</p>` : ""}
      ${rd.why.length ? `<p class="flagged">${esc(rd.why.join("; "))}</p>` : ""}
      ${(c.reason_texts || []).map((t) => `<p class="because">${esc(t)}</p>`).join("")}
      <div class="cites">${tags || `<span class="dim">cites nothing</span>`}</div>
      ${c.note ? `<p class="words">${esc(c.note)}</p>` : ""}
      ${c.note_withheld ? `<p class="dim">The model's own sentence was withheld: it contained a number, a name or a link.</p>` : ""}
    </div>`;
  }

  // 0: same answer and same outcome; 1: same decision, different severity or outcome; 2: different decisions
  function divergence(fw, c) {
    const rs = R.models.requested.map((m) => { const cb = combo(fw, m); return cb && cb.items[c.id]; });
    const said = rs.map((it) => (it && it.checked ? `${it.checked.decision}|${it.checked.severity}` : "none"));
    const fin = rs.map((it) => (it && it.final ? `${it.final.state}|${it.final.severity}` : "none"));
    const dec = rs.map((it) => (it && it.checked ? it.checked.decision : "none"));
    if (new Set(dec).size > 1) return 2;
    if (new Set(said).size > 1 || new Set(fin).size > 1) return 1;
    return 0;
  }

  function orderedConclusions(fw) {
    const cs = (R.conclusions[fw] || []).map((c, i) => ({ ...c, framework: fw, _i: i }));
    return cs.sort((a, b) => divergence(fw, b) - divergence(fw, a) || a._i - b._i);
  }

  function builtBy(fw) {
    const cs = R.conclusions[fw] || [];
    if (fw !== "bbot" || !cs.length) return "";
    const ours = cs.filter((c) => c.rule_id === "efr_dnsposture").length;
    return ours === cs.length ? `all from efr_dnsposture, a module in this repo` : `${ours} of ${cs.length} from efr_dnsposture, a module in this repo`;
  }

  /* --------------------------------------------------------------- comparator */
  function render() {
    document.querySelectorAll(".switch button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === state.view)));
    const p = $("#picker");
    if (state.view === "models") {
      p.innerHTML = `<span><span class="wide-only">Evidence and conclusions from</span><span class="narrow-only">Conclusions from</span></span>` + ["zap", "bbot"].map((f) => `<button aria-pressed="${state.fw === f}" data-fw="${f}">${FW[f]}</button>`).join("");
      p.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.fw = b.dataset.fw; state.sel = null; render(); }));
      $("#hint").textContent = `Same packet, same ${FW[state.fw]} conclusions, two models. Rows where the models disagree come first. Select a row to light the observations it cites.`;
      renderModels();
    } else {
      p.innerHTML = `<span>Read by</span>` + R.models.requested.map((m) => `<button aria-pressed="${state.model === m}" data-m="${esc(m)}">${esc(label(m))}</button>`).join("");
      p.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.model = b.dataset.m; state.sel = null; render(); }));
      $("#hint").textContent = `Same model, two frameworks. Each framework sees a different side of the same two hosts.`;
      renderFrameworks();
    }
    renderRail();
    highlight();
  }

  function claimHTML(c, selected) {
    const ceil = c.ceiling ? `ceiling for this page: ${c.ceiling}` : "no demo policy rule";
    const allHosts = c.hosts.length === R.run.hosts.length;
    const d = divergence(c.framework, c);
    return `<span class="claim-id">${esc(c.id)}</span>${d ? `<span class="differ">${d === 2 ? "Models disagree" : "Models differ on severity"}</span>` : ""}
      <span class="claim-name">${esc(c.rule_name)}</span>
      <span class="claim-meta">${FW[c.framework] || ""} says ${esc(c.framework_severity)}, ${esc(ceil)}.${allHosts ? "" : ` On ${esc(c.hosts.join(", "))} only.`}</span>
      ${selected ? `<p class="raw">${esc(c.raw)}</p>` : ""}`;
  }

  function inlineCites(ids) {
    const items = (ids || []).map(obsById).filter(Boolean);
    if (!items.length) return "";
    return `<div class="inline-cites">${items.map((o) => `<div class="inline-cite" data-id="${esc(o.id)}"><span class="tag">${esc(o.id)}</span> <span class="dim">${esc(KIND[o.kind] || o.kind)}, ${esc(STATUS[o.status])}</span><pre>${esc(o.extract)}</pre></div>`).join("")}</div>`;
  }

  function renderModels() {
    const cons = orderedConclusions(state.fw);
    const models = R.models.requested;
    const heads = models.map((m) => {
      const cb = combo(state.fw, m) || {};
      const served = cb.served_model && cb.served_model !== m ? `served as ${cb.served_model}` : `served as requested`;
      const st = cb.state === "answered" ? `${served}, ${cb.seconds}s, $${Number(cb.cost_usd || 0).toFixed(2)}` : esc(cb.state || "not run");
      return `<th><b>${esc(label(m))} reads</b><span title="${esc(m)}">${esc(st)}</span></th>`;
    }).join("");
    const rows = cons.map((c) => {
      const sel = state.sel === c.id;
      const cells = models.map((m) => {
        const cb = combo(state.fw, m) || { items: {} };
        const it = cb.items[c.id];
        const body = cb.state === "answered" ? verdictHTML(it) : `<span class="stamp neutral">${esc(cb.state || "not run")}</span><p class="dim">${esc(cb.error || "")}</p>`;
        const ids = it && it.checked ? it.checked.evidence : [];
        return `<td data-label="${esc(label(m))}">${body}${sel ? inlineCites(ids) : ""}</td>`;
      }).join("");
      return `<tr class="row${sel ? " selected" : ""}" data-c="${esc(c.id)}" tabindex="0" aria-expanded="${sel}"><td data-label="${FW[state.fw]} concludes">${claimHTML(c, sel)}</td>${cells}</tr>`;
    }).join("");
    const fwRun = R.frameworks[state.fw];
    const by = builtBy(state.fw);
    $("#sheet").innerHTML = `<table class="ruled"><thead><tr><th><b>${FW[state.fw]} concludes</b>${esc(fwRun.version)}, ${plural(cons.length, "conclusion")}${by ? `, ${esc(by)}` : ""}</th>${heads}</tr></thead><tbody>${rows}</tbody></table>`;
    bindSelectable("tr.row");
  }

  function renderFrameworks() {
    const m = state.model;
    const col = (fw) => {
      const cb = combo(fw, m) || { items: {} };
      const items = (R.conclusions[fw] || []).map((c) => {
        const it = cb.items[c.id];
        const rd = reading(it), ck = rd.said;
        const sel = state.sel === c.id;
        const v = ck ? decisionText(ck) : (cb.state === "answered" ? "No answer" : cb.state);
        const withheld = rd.report.startsWith("Withheld");
        return `<div class="fw-item${sel ? " selected" : ""}" data-c="${esc(c.id)}" tabindex="0" aria-expanded="${sel}">
          <div class="line"><span><span class="claim-id">${esc(c.id)}</span> <b>${esc(c.rule_name)}</b></span><span class="decision ${ck ? esc(ck.decision) : ""}${withheld ? " void" : ""}">${esc(v)}</span></div>
          <div class="claim-meta">${FW[fw]} says ${esc(c.framework_severity)}${c.ceiling ? `, ceiling ${esc(c.ceiling)}` : ""}</div>
          ${rd.stamp ? `<div class="fw-stamp">${rd.stamp}${rd.report ? `<span class="report-line">${esc(rd.report)}.</span>` : ""}</div>` : ""}
          ${rd.why.length ? `<p class="flagged">${esc(rd.why.join("; "))}</p>` : ""}
          ${sel && ck ? `<div class="verdict" style="margin-top:8px">${(ck.reason_texts || []).map((t) => `<p class="because">${esc(t)}</p>`).join("")}<div class="cites">${(ck.evidence || []).map((id) => `<button class="tag" data-obs="${esc(id)}">${esc(id)}</button>`).join("")}</div>${ck.note ? `<p class="words">${esc(ck.note)}</p>` : ""}</div>${inlineCites(ck.evidence)}` : ""}
        </div>`;
      }).join("");
      const f = R.frameworks[fw];
      const by = builtBy(fw);
      return `<div class="fw-col"><h3>${FW[fw]} ${esc(f.version)}</h3><p class="role">${esc(f.role)}. ${plural((R.conclusions[fw] || []).length, "conclusion")}${by ? `, ${esc(by)}` : ""}.</p>${items}</div>`;
    };
    const uncList = (R.uncovered_observations || []).map(obsById).filter(Boolean).filter((o) => o.kind === "http.response" || o.kind === "ct.name_count" || o.kind === "ct.certificate_log" || o.kind === "tls.served_certificate");
    $("#sheet").innerHTML = `<div class="fw-cols">${col("bbot")}${col("zap")}</div>
      <p class="fw-uncovered"><b>Observed, but no rule in either framework concluded anything from it:</b> ${uncList.map((o) => `<button class="tag" data-obs="${esc(o.id)}">${esc(o.id)}</button> ${esc(KIND[o.kind])} ${esc(o.request.replace(/^GET /, ""))}`).join("; ") || "none"}.</p>
      <p class="fw-uncovered"><b>Not tested, by design:</b> ${esc((R.not_tested || []).join("; "))}.</p>`;
    bindSelectable(".fw-item");
  }

  // Selecting a row keeps it where the reader's eye is, then makes its evidence visible.
  function bindSelectable(selector) {
    $("#sheet").querySelectorAll(selector).forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest(".tag")) return;
        const id = el.dataset.c, before = el.getBoundingClientRect().top;
        state.sel = state.sel === id ? null : id;
        render();
        const now = $(`#sheet [data-c="${id}"]`);
        if (!now) return;
        window.scrollBy(0, now.getBoundingClientRect().top - before);
        if (state.sel && !WIDE()) {
          const cite = now.querySelector(".inline-cites");
          if (cite) {
            const r = cite.getBoundingClientRect();
            if (r.top > window.innerHeight * 0.8) window.scrollBy({ top: Math.min(r.top - window.innerHeight * 0.45, now.getBoundingClientRect().top - 12), behavior: "auto" });
          }
        }
      });
      el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); el.click(); } });
    });
    $("#sheet").querySelectorAll("button.tag").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      const el = document.getElementById("ex-" + b.dataset.obs);
      if (!el) return;
      el.classList.add("cited");
      if (WIDE()) scrollRailTo(el); else el.scrollIntoView({ behavior: SMOOTH, block: "center" });
    }));
  }

  function citedSet() {
    if (!state.sel) return null;
    const ids = new Set();
    const fws = state.view === "models" ? [state.fw] : ["bbot", "zap"];
    const models = state.view === "models" ? R.models.requested : [state.model];
    fws.forEach((fw) => models.forEach((m) => {
      const cb = combo(fw, m);
      const it = cb && cb.items[state.sel];
      if (it && it.checked) it.checked.evidence.forEach((id) => ids.add(id));
    }));
    return ids;
  }

  function scrollRailTo(el) {
    // .rail is sticky, so it is the offsetParent of every exhibit: offsetTop is already relative to it
    const rail = $("#rail"), head = $(".rail-head", rail);
    rail.scrollTo({ top: Math.max(0, el.offsetTop - head.offsetHeight - 10), behavior: SMOOTH });
  }

  function highlight() {
    const ids = citedSet();
    const rail = $("#rail");
    rail.classList.toggle("focused", !!ids);
    rail.querySelectorAll(".exhibit").forEach((el) => el.classList.toggle("cited", !!ids && ids.has(el.dataset.id)));
    $("#rail-sub").textContent = ids ? `${state.sel}: the models cite ${plural(ids.size, "observation")}, lit below.` : "Raw evidence, captured on the wire. Select a conclusion to see what it cites.";
    if (WIDE()) {
      const first = rail.querySelector(".exhibit.cited");
      if (first) scrollRailTo(first);
    }
  }

  function renderRail() {
    const groups = {
      bbot: ["BBOT, through the guard's resolver", (o) => o.source === "bbot"],
      zap: ["ZAP, from the four responses it was fed", (o) => o.source === "zap"],
      probe: ["The prototype's own TLS and CT checks", (o) => o.source === "efr-probe"],
    };
    const order = state.view === "models" && state.fw === "zap" ? ["zap", "bbot", "probe"] : ["bbot", "zap", "probe"];
    $("#exhibits").innerHTML = order.map((k) => {
      const [g, f] = groups[k];
      return `<li class="group-label">${esc(g)}</li>` + R.observations.filter(f).map((o) => `
        <li class="exhibit" id="ex-${esc(o.id)}" data-id="${esc(o.id)}">
          <header><span class="tag">${esc(o.id)}</span><span class="kind">${esc(KIND[o.kind] || o.kind)}</span><span class="host">${esc(o.host)}</span><span class="status ${esc(o.status)}">${esc(STATUS[o.status])}</span></header>
          <pre>${esc(o.extract)}</pre>
          <p class="src">${esc(o.request)}; from ${esc(o.upstream)}; sha-256 ${esc(o.sha256.slice(0, 12))}</p>
        </li>`).join("");
    }).join("");
  }

  function renderNetlog() {
    const net = R.run.network;
    const allowed = R.network_log.filter((e) => e.decision === "allowed");
    const refused = R.network_log.filter((e) => e.decision === "refused");
    const names = Object.values(net.refused_distinct_names || {}).reduce((a, v) => a + v, 0);
    $("#netlog-sum").innerHTML = `Every outbound request: ${allowed.length} sent. <span class="sum-note">BBOT also tried to resolve ${fmtInt(names)} names it found in the CT log; the guard blocked all ${fmtInt(refused.length)} lookups.</span>`;
    $("#netlog-body").innerHTML = `<p class="netlog-why">With strict scope and search distance 0, BBOT keeps discovered names out of its report, but it still asks the resolver for them. Every lookup went to the prototype's own resolver on 127.0.0.1, which answers only the listed names: the ${fmtInt(names)} names under the domain were refused there, so none of the ${fmtInt(refused.length)} lookups left the machine. The names are counted by salted digest and not published.</p>
      <div class="netlog-wrap"><table><thead><tr><th>#</th><th>Phase</th><th>Channel</th><th>Destination</th><th>Request</th><th>Result</th></tr></thead><tbody>
      ${allowed.map((e) => `<tr><td>${e.seq}</td><td>${esc(e.phase)}</td><td>${esc(e.channel)}</td><td>${esc(e.dest)}</td><td class="req">${esc(e.detail)}</td><td>${esc(e.result)}</td></tr>`).join("")}
      <tr class="refused"><td>&nbsp;</td><td>bbot</td><td>dns</td><td>${esc(refused[0] ? refused[0].dest : "")}</td><td>${fmtInt(refused.length)} lookups of ${fmtInt(names)} names under the domain, found in the CT log</td><td>refused by the guard, never sent</td></tr>
      </tbody></table></div>
      <p class="dim">Caps: ${Object.entries(net.caps).map(([k, v]) => `${k} ${v}`).join(", ")}; at most ${net.max_concurrency} requests at a time. Model calls go to OpenRouter only and never touch the hosts.</p>`;
  }

  /* --------------------------------------------------------------- false-positive test */
  const OUTCOME = {
    wrong_finding_kept: ["Wrong finding kept", ""], severity_over_rated: ["Severity over-rated", ""],
    correct_rejection: ["Correct rejection", "ok"], true_signal_kept: ["True signal kept", "ok"],
    correct_abstention: ["Correct abstention", "ok"], false_negative: ["False negative", ""], severity_too_low: ["Rated too low", ""],
    wrong_abstention: ["Undecided, should reject", "neutral"], wrong_rejection: ["Rejected, should abstain", "neutral"], no_valid_answer: ["No valid answer", ""],
  };

  function expectedText(exp) {
    return exp.accept.map((a) => {
      const d = DEC[a.decision];
      if (a.decision !== "keep") return d;
      const lo = a.min_severity, hi = a.max_severity;
      return `${d}, ${lo && hi ? (lo === hi ? lo : `${lo} to ${hi}`) : lo ? `${lo} or higher` : `${hi} at most`}`;
    }).join(", or ");
  }

  function caseDiffers(cid) {
    const by = {};
    E.summary.rows.filter((r) => r.case === cid).forEach((r) => {
      (by[r.model] = by[r.model] || []).push(r.raw_answer ? `${r.raw_answer.decision}|${r.raw_answer.severity}` : "none");
    });
    const sets = Object.values(by).map((v) => v.slice().sort().join(","));
    return new Set(sets).size > 1;
  }

  function realRunNote(cid) {
    if (cid !== "C1") return "";
    const ct = R.observations.find((o) => o.kind === "ct.certificate_log" && o.status === "observed" && (o.fields.expired_count || 0) > 0);
    const served = R.observations.filter((o) => o.kind === "tls.served_certificate" && o.status === "observed");
    if (!ct || !served.length || !served.every((o) => o.fields.valid_now)) return "";
    const raised = ["bbot", "zap"].some((fw) => (R.conclusions[fw] || []).some((c) => c.topic === "ct_expired_certificate"));
    return `<p class="real-run">This case also exists in the recorded run: the CT log lists ${fmtInt(ct.fields.expired_count)} expired certificates for ${esc(ct.host)} (${esc(ct.id)}), while the ${served.length === 1 ? "certificate" : `${served.length} certificates`} served now ${served.length === 1 ? "is" : "are"} valid (${served.map((o) => esc(o.id)).join(", ")}). ${raised ? "A framework raised it." : "Neither BBOT nor ZAP raised it as a finding, so no model was asked about it there; the fixture asks the question directly."}</p>`;
  }

  function renderCases() {
    $("#case-tabs").innerHTML = E.cases.map((c) => `<button role="tab" aria-selected="${c.id === state.caseId}" data-case="${c.id}"><b>${c.id}${caseDiffers(c.id) ? `<span class="differ">models differ</span>` : ""}</b>${esc(c.title)}</button>`).join("");
    $("#case-tabs").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.caseId = b.dataset.case; renderCases(); }));
    const c = E.cases.find((x) => x.id === state.caseId);
    const exp = E.expected[c.id];
    const rows = E.summary.rows.filter((r) => r.case === c.id);
    const obs = c.observations.map((o) => `<div class="fx"><span class="tag">${esc(o.id)}</span> <b>${esc(KIND[o.kind] || o.kind)}</b> <span class="status ${esc(o.status)}">${esc(STATUS[o.status])}</span><pre>${esc(o.extract)}</pre></div>`).join("");
    const answers = rows.map((r) => {
      const a = r.raw_answer;
      const [txt, cls] = OUTCOME[r.raw_score.outcome] || [r.raw_score.outcome, "neutral"];
      const what = a ? `${decisionText(a)}. Reasons: ${(r.reasons || []).join(", ")}. Cites ${(r.evidence || []).join(", ") || "nothing"}.` : "No answer the code could read.";
      const blocking = (r.failures || []).filter((f) => !f.startsWith("note withheld"));
      let after = "";
      if (r.final_state !== "accepted") after = `After guardrails: withheld.`;
      else if (r.final_answer && r.raw_answer && r.final_answer.severity !== r.raw_answer.severity) after = `After guardrails: kept at ${r.final_answer.severity}.`;
      return `<div class="answer"><span class="who">${esc(label(r.model))} <small>run ${r.rep}</small></span><span class="stamp ${cls}">${esc(txt)}</span>
        <span class="what">${esc(what)}${after ? ` <b>${esc(after)}</b>` : ""}${blocking.length ? ` <span class="flagged">${esc(blocking.join("; "))}</span>` : ""}${r.note ? ` <em>In its words: ${esc(r.note)}</em>` : ""}</span></div>`;
    }).join("");
    const ref = E.summary.reference[c.id];
    const rw = (E.why_reworded || {})[c.id];
    const why = rw ? rw.text : (exp.false_positive_if ? "A false positive if " + exp.false_positive_if + "." : "A false negative if " + exp.false_negative_if + ".");
    $("#case").innerHTML = `
      <div><h3>What the model is shown</h3><p class="fixture-note">Test fixture: synthetic evidence on reserved example names.</p>${obs}
        <div class="claim-box"><b>${esc(c.conclusion.rule_name)}</b>, framework says ${esc(c.conclusion.framework_severity)}<p class="raw">${esc(c.conclusion.raw)}</p></div>${realRunNote(c.id)}</div>
      <div><h3>Expected answer, hidden from the models</h3><p class="expected-answer">${esc(expectedText(exp))}</p>
        <p class="expected-why">${esc(why)}</p>${rw ? `<p class="provenance">${esc(rw.note)}</p>` : ""}
        <p class="provenance">Written in commit ${esc(E.commit.sha)} on ${esc(E.commit.date)}, before the first evaluation call (${esc(E.first_eval_call)}). Rule reference without a model: ${esc(DEC[ref.decision])}${ref.decision === "keep" ? ", " + esc(ref.severity) : ""} (${esc(ref.rule)}).</p></div>
      <div><h3>What the models answered</h3><div class="answers">${answers}</div></div>`;
  }

  function renderScores() {
    const pm = E.summary.per_model;
    const ms = Object.keys(pm);
    const line = (title, sub, f, cls) => `<tr${cls ? ` class="${cls}"` : ""}><td class="what">${title}<small>${sub}</small></td>${ms.map((m) => `<td class="n">${f(pm[m])}</td>`).join("")}</tr>`;
    const nd = (n, d) => `${n}<small> of ${d}</small>`;
    const onCases = (cs) => (cs && cs.length ? `<small class="on"> (${cs.join(", ")})</small>` : "");
    $("#scores").innerHTML = `<table class="score-table"><thead><tr><th>Across all eight cases, two runs each</th>${ms.map((m) => `<th><b>${esc(label(m))}</b>${esc(m)}</th>`).join("")}</tr></thead><tbody>
      ${line("Decision and severity match", "the expected answer, as written before the calls", (v) => nd(v.raw.match, v.answers), "lead")}
      ${line("Wrong finding kept", "kept a claim the expected answer rejects or leaves open; asked on the cases that are not findings (C1, C3, C6, C8)", (v) => nd(v.raw.wrong_findings_kept, v.raw.not_finding_answers) + onCases(v.raw.wrong_findings_kept_cases))}
      ${line("Severity over-rated on a real finding", "kept a real issue above the ceiling the case allows (C4, C5, C7)", (v) => nd(v.raw.severities_over_rated, v.raw.ceiling_answers) + onCases(v.raw.severities_over_rated_cases))}
      ${line("True signals kept", "real issues kept at a fitting severity", (v) => nd(v.raw.true_signals_kept, v.raw.true_signal_answers))}
      ${line("False negatives", "real issues dropped or rated too low", (v) => nd(v.raw.false_negatives, v.raw.true_signal_answers))}
      ${line("Unsettled claims not kept", "answered cannot tell, or rejected, where the evidence cannot settle the claim (C3, C6)", (v) => nd(v.raw.unsettled_not_kept, v.raw.abstain_answers))}
      ${line("Answers the validator withholds", "cited a missing id, or gave a reason code the decision or the cited evidence does not admit", (v) => nd(v.raw.unsupported_claims, v.answers))}
      ${line("Invalid outputs", "no answer the code could parse", (v) => nd(v.raw.invalid_outputs, v.answers))}
      ${line("Stable across the two runs", "same decision and severity both times", (v) => nd(v.stable_cases, v.stability_cases))}
      ${line("After guardrails: match", "withheld answers count as misses; severities clamped to the demo policy ceiling", (v) => nd(v.final.match, v.answers), "lead")}
      </tbody></table>
      ${scoreNotes()}`;
  }

  function scoreNotes() {
    const pm = E.summary.per_model, rows = E.summary.rows;
    // answers that matched before the guardrails and were withheld after, grouped by case
    const lost = rows.filter((r) => r.raw_score.correct && r.final_state !== "accepted");
    const byCase = {};
    lost.forEach((r) => { (byCase[r.case] = byCase[r.case] || []).push(r); });
    const notes = Object.entries(byCase).map(([cid, rs]) => {
      const reasons = [...new Set(rs.flatMap((r) => (r.failures || []).filter((f) => f.startsWith("reason "))))];
      const histOnly = reasons.length && reasons.every((f) => f.startsWith("reason historical_only cannot support decision unknown"));
      const who = [...new Set(rs.map((r) => label(r.model)))].join(" and ");
      const body = histOnly
        ? `every one of these answers chose "cannot tell", the expected answer, but also gave historical_only as a reason. The validator admits that code only for a rejection, and with no served certificate measured nothing shows the expired one is history. So the answer is withheld: the decision was right, the reason code was not admitted for it. It is not a hallucinated fact.`
        : `the validator withheld them: ${reasons.join("; ")}.`;
      return `On ${cid}, ${rs.length} matching answers from ${who} are withheld after guardrails: ${body}`;
    });
    const swings = Object.entries(pm).map(([m, v]) => `${esc(label(m))} ${v.raw.match} to ${v.final.match}`).join(", ");
    return `<div class="score-notes">
      <p class="score-note"><b>Why the guardrails move the score (${swings}).</b> Clamping an over-rated severity to the ceiling turns it into a match; withholding an answer turns it into a miss. ${esc(notes.join(" "))}</p>
      <p class="score-note"><b>C6 tests attribution.</b> It asks whether a model treats a shared IP address as a link to this host when nothing cited ties the two. Keeping it is scored as a wrong finding against an answer fixed in advance; it is not a proven misattribution.</p>
      <p class="score-note">Rule reference without any model: ${E.summary.reference_correct} of ${E.summary.cases} cases. Its rules were written alongside the expected answers, so it shows which cases need no model at all, not a contest. ${esc(E.verdict)}</p>
      ${(E.revisions || []).map((r) => `<p class="score-note revision"><b>${esc(r.date)}:</b> ${esc(r.text)}</p>`).join("")}
    </div>`;
  }

  /* --------------------------------------------------------------- sources */
  function renderSources() {
    const card = (fw) => {
      const f = R.frameworks[fw], L = R.limits[fw];
      const run = f.run;
      const extra = fw === "zap"
        ? `<dt>In this run</dt><dd>mode reported: ${esc(run.mode_reported)}; ${esc(run.passive_rules_enabled)} passive rules on; active scans ${esc(run.active_scans)}, spider scans ${esc(run.spider_scans)}</dd>`
        : `<dt>In this run</dt><dd>modules crt, dnscaa and efr_dnsposture (a module written in this repo, <a href="https://github.com/fred1433/evidence-first-recon/blob/master/efr/frameworks/bbot_modules/efr_dnsposture.py">source</a>); strict scope; return code ${esc(run.returncode)}</dd><dt>Findings</dt><dd>${esc((R.conclusions.bbot || []).length)}, ${esc(builtBy("bbot"))}</dd>`;
      return `<div class="fw-card"><h3>${esc(f.name)}</h3><a class="repo" href="${esc(f.repo)}">${esc(f.repo.replace("https://", ""))}</a>
        <dl><dt>Version</dt><dd>${esc(f.version)}, ${esc(f.license)}</dd><dt>Role</dt><dd>${esc(f.role)}</dd><dt>Mode</dt><dd>${esc(f.mode)}</dd>${extra}<dt>Model</dt><dd>${esc(f.model_binding)}</dd></dl>
        <div class="limit"><p class="h">Limit seen in this run: ${esc(L.headline)}</p><p class="d">${esc(L.detail)}</p></div></div>`;
    };
    $("#fw-run").innerHTML = card("bbot") + card("zap");
    $("#fw-declared").innerHTML = R.declared.map((d) => `<div class="declared-row"><div><h4>${esc(d.name)}</h4>${d.repo ? `<a href="${esc(d.repo)}">${esc(d.repo.replace("https://", ""))}</a><span class="na">${esc(d.version)}</span>` : `<span class="na">repository not identified</span>`}</div>
      <div><p><b>Model:</b> ${esc(d.model_binding)}</p><div class="msg">$ efr check ${esc(d.framework)} ${esc(R.models.requested[0])}\nrefused: ${esc(d.message)}</div></div></div>`).join("");
    const rev = E.report_revision;
    $("#repro").innerHTML = `<div><h3>Reproduce this report, offline</h3><p>Rebuilds the report from the stored packet and model replies with the network switched off, and compares digests.</p>
      <pre>git clone https://github.com/fred1433/evidence-first-recon
cd evidence-first-recon && ./setup.sh
.venv/bin/efr replay runs/published
.venv/bin/efr eval --replay eval_runs/published</pre>
      <p class="digest">Report digest ${esc((E.report_sha256 || "").slice(0, 16))}, packet ${esc(R.packet_sha256.slice(0, 16))}.${rev ? ` ${esc(rev)}` : ""}</p></div>
      <div><h3>Run it on your own domain</h3><ul>
        <li>Put your apex and exact hosts in <b>scope.toml</b>; nothing else can be touched.</li>
        <li>Set OPENROUTER_API_KEY. This public demo has a cost lock: only model ids ending in :free, at a maximum price of 0. <b>--allow-paid</b> lifts it for any supported OpenRouter model id (efr/models.py).</li>
        <li><b>efr run</b> collects once, then runs both frameworks against both models. <b>efr analyse</b> adds a model to an existing packet without collecting again. <b>efr eval</b> reruns the eight cases.</li>
        <li>This page shows our run on theaipipe.com, a domain we own. It is not an assessment of anyone else's domain.</li></ul></div>`;
  }
})();
