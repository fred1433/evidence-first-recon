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

  function init() {
    const net = R.run.network;
    $("#recorded").innerHTML = `Recorded run, <strong>${esc(utc(R.run.started_at))}</strong>. Replayed from stored files.`;
    const refusedNames = Object.entries(net.refused_distinct_names || {}).reduce((a, [, v]) => a + v, 0);
    $("#facts").innerHTML = [
      ["Domain", `${esc(R.run.hosts.join(" and "))}`],
      ["Outbound requests", `${fmtInt(net.outbound_requests)}, ${net.active_probes} active probes`],
      ["Refused by the guard", `${fmtInt(net.refused)} lookups of ${fmtInt(refusedNames)} names`],
      ["Model calls", `${R.models.calls}, cost $${Number(R.models.cost_usd || 0).toFixed(2)}`],
    ].map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("");
    renderSeal();
    document.querySelectorAll(".switch button").forEach((b) => b.addEventListener("click", () => { state.view = b.dataset.view; state.sel = null; render(); }));
    renderRail();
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
      <svg viewBox="0 0 220 220" role="img" aria-label="Packet ${h.slice(0, 12)}">
        <defs><path id="ringpath" d="M110,110 m-82,0 a82,82 0 1,1 164,0 a82,82 0 1,1 -164,0"/></defs>
        <circle cx="110" cy="110" r="104" fill="none" stroke="#15233B" stroke-width="2"/>
        <circle cx="110" cy="110" r="97" fill="none" stroke="#15233B" stroke-width="0.8"/>
        <circle cx="110" cy="110" r="66" fill="#15233B"/>
        <circle cx="110" cy="110" r="60" fill="none" stroke="#E7D6A1" stroke-width="0.8" stroke-dasharray="2 3"/>
        <text font-family="Public Sans, sans-serif" font-size="11.5" font-weight="600" fill="#15233B" letter-spacing="1.2"><textPath href="#ringpath">${ring}</textPath></text>
        <text x="110" y="100" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="17" font-weight="500" fill="#FBFBF7">${h.slice(0, 8)}</text>
        <text x="110" y="122" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="17" font-weight="500" fill="#FBFBF7">${h.slice(8, 16)}</text>
        <text x="110" y="143" text-anchor="middle" font-family="Public Sans, sans-serif" font-size="10.5" fill="#E7D6A1">${R.observations.length} observations</text>
      </svg>
      <figcaption>Packet digest, first 16 of 64 hex digits. Every model column below reads this packet.</figcaption>`;
  }

  /* --------------------------------------------------------------- comparator */
  function render() {
    document.querySelectorAll(".switch button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === state.view)));
    const p = $("#picker");
    if (state.view === "models") {
      p.innerHTML = `<span>Evidence and conclusions from</span>` + ["zap", "bbot"].map((f) => `<button aria-pressed="${state.fw === f}" data-fw="${f}">${FW[f]}</button>`).join("");
      p.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.fw = b.dataset.fw; state.sel = null; render(); }));
      $("#hint").textContent = `Same packet, same ${FW[state.fw]} conclusions, two models. Select a row to see the observations each model cites.`;
      renderModels();
    } else {
      p.innerHTML = `<span>Read by</span>` + R.models.requested.map((m) => `<button aria-pressed="${state.model === m}" data-m="${esc(m)}">${esc(label(m))}</button>`).join("");
      p.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.model = b.dataset.m; state.sel = null; render(); }));
      $("#hint").textContent = `Same model, two frameworks. Each framework sees a different side of the same two hosts.`;
      renderFrameworks();
    }
    highlight();
  }

  function verdictHTML(item, cons) {
    if (!item) return `<div class="verdict"><span class="dim">No answer from this model</span></div>`;
    const f = item.final || {};
    const c = item.checked;
    if (!c) return `<div class="verdict"><span class="stamp neutral">No answer</span><p class="flagged">${esc((f.flags || []).join("; "))}</p></div>`;
    const known = new Set(R.observations.map((o) => o.id));
    const tags = (c.evidence || []).map((id) => `<button class="tag${known.has(id) ? "" : " missing"}" data-obs="${esc(id)}" title="${known.has(id) ? "Show this observation" : "This id is not in the packet"}">${esc(id)}</button>`).join("");
    let stamp = "";
    if (f.state === "withheld") stamp = `<span class="stamp">Withheld: unsupported</span>`;
    else if ((f.flags || []).some((x) => x.includes("ceiling"))) stamp = `<span class="stamp">Above the ceiling for this page</span>`;
    else if ((f.flags || []).some((x) => x.includes("true signal"))) stamp = `<span class="stamp">True signal dropped</span>`;
    const sev = c.decision === "keep" ? `<small>, ${esc(SEV[c.severity] || c.severity)}</small>` : "";
    const finalLine = f.state === "accepted" && c.decision === "keep" && f.severity !== c.severity
      ? `<p class="flagged">Report keeps it at ${esc(f.severity)}, the calibrated ceiling.</p>` : "";
    const blocking = (c.failures || []).filter((x) => !x.startsWith("note withheld"));
    return `<div class="verdict">
      <span class="decision ${esc(c.decision)}">${esc(DEC[c.decision] || c.decision)}${sev}</span>
      ${stamp}${finalLine}
      ${(c.reason_texts || []).map((t) => `<p class="because">${esc(t)}</p>`).join("")}
      <div class="cites">${tags || `<span class="dim">cites nothing</span>`}</div>
      ${c.note ? `<p class="words">${esc(c.note)}</p>` : ""}
      ${c.note_withheld ? `<p class="dim">The model's own sentence was withheld: it contained a number, a name or a link.</p>` : ""}
      ${blocking.length ? `<p class="flagged">${esc(blocking.join("; "))}</p>` : ""}
    </div>`;
  }

  function claimHTML(c) {
    const ceil = c.ceiling ? `ceiling for this page: ${c.ceiling}` : "no calibration rule";
    return `<span class="claim-id">${esc(c.id)}</span>
      <span class="claim-name">${esc(c.rule_name)}</span>
      <span class="claim-meta">${FW[c.framework] || ""} says ${esc(c.framework_severity)}, ${esc(ceil)}. Hosts: ${esc(c.hosts.join(", "))}</span>
      <p class="raw">${esc(c.raw)}</p>`;
  }

  function inlineCites(ids) {
    const items = (ids || []).map(obsById).filter(Boolean);
    if (!items.length) return "";
    return `<div class="inline-cites">${items.map((o) => `<span class="tag">${esc(o.id)}</span> <span class="dim">${esc(KIND[o.kind] || o.kind)}, ${esc(STATUS[o.status])}</span><pre>${esc(o.extract)}</pre>`).join("")}</div>`;
  }

  function renderModels() {
    const cons = (R.conclusions[state.fw] || []).map((c) => ({ ...c, framework: state.fw }));
    const models = R.models.requested;
    const heads = models.map((m) => {
      const cb = combo(state.fw, m) || {};
      const served = cb.served_model && cb.served_model !== m ? `served as ${cb.served_model}` : `served as requested`;
      const st = cb.state === "answered" ? `${served}, ${cb.seconds}s, $${Number(cb.cost_usd || 0).toFixed(2)}` : esc(cb.state || "not run");
      return `<th><b>${esc(label(m))} reads</b>${esc(m)}<br>${st}</th>`;
    }).join("");
    const rows = cons.map((c) => {
      const cells = models.map((m) => {
        const cb = combo(state.fw, m) || { items: {} };
        const it = cb.items[c.id];
        const body = cb.state === "answered" ? verdictHTML(it, c) : `<span class="stamp neutral">${esc(cb.state || "not run")}</span><p class="dim">${esc(cb.error || "")}</p>`;
        const ids = it && it.checked ? it.checked.evidence : [];
        return `<td data-label="${esc(label(m))}">${body}${state.sel === c.id ? inlineCites(ids) : ""}</td>`;
      }).join("");
      return `<tr class="row${state.sel === c.id ? " selected" : ""}" data-c="${esc(c.id)}" tabindex="0"><td data-label="${FW[state.fw]} concludes">${claimHTML(c)}</td>${cells}</tr>`;
    }).join("");
    const fwRun = R.frameworks[state.fw];
    $("#sheet").innerHTML = `<table class="ruled"><thead><tr><th><b>${FW[state.fw]} concludes</b>${esc(fwRun.version)}, ${esc(cons.length)} conclusions</th>${heads}</tr></thead><tbody>${rows}</tbody></table>`;
    bindRows();
  }

  function renderFrameworks() {
    const m = state.model;
    const col = (fw) => {
      const cb = combo(fw, m) || { items: {} };
      const items = (R.conclusions[fw] || []).map((c) => {
        const it = cb.items[c.id];
        const ck = it && it.checked;
        const v = ck ? `${DEC[ck.decision] || ck.decision}${ck.decision === "keep" ? ", " + ck.severity : ""}` : (cb.state === "answered" ? "no answer" : cb.state);
        const flag = it && it.final && (it.final.flags || []).some((x) => x.includes("ceiling")) ? `<span class="stamp">Above the ceiling</span>` : "";
        return `<div class="fw-item${state.sel === c.id ? " selected" : ""}" data-c="${esc(c.id)}" tabindex="0">
          <div class="line"><span><span class="claim-id">${esc(c.id)}</span> <b>${esc(c.rule_name)}</b></span><span class="decision ${ck ? esc(ck.decision) : ""}">${esc(v)}</span></div>
          <div class="claim-meta">${FW[fw]} says ${esc(c.framework_severity)}${c.ceiling ? `, ceiling ${esc(c.ceiling)}` : ""} ${flag}</div>
          ${state.sel === c.id && ck ? `<div class="verdict" style="margin-top:8px">${(ck.reason_texts || []).map((t) => `<p class="because">${esc(t)}</p>`).join("")}<div class="cites">${(ck.evidence || []).map((id) => `<button class="tag" data-obs="${esc(id)}">${esc(id)}</button>`).join("")}</div>${ck.note ? `<p class="words">${esc(ck.note)}</p>` : ""}</div>${inlineCites(ck.evidence)}` : ""}
        </div>`;
      }).join("");
      const f = R.frameworks[fw];
      return `<div class="fw-col"><h3>${FW[fw]} ${esc(f.version)}</h3><p class="role">${esc(f.role)}. ${(R.conclusions[fw] || []).length} conclusions.</p>${items}</div>`;
    };
    const unc = (R.uncovered_observations || []).map(obsById).filter((o) => o && o.kind !== "dns.answer" || (o && o.status !== "observed"));
    const uncList = (R.uncovered_observations || []).map(obsById).filter(Boolean).filter((o) => o.kind === "http.response" || o.kind === "ct.name_count" || o.kind === "ct.certificate_log" || o.kind === "tls.served_certificate");
    $("#sheet").innerHTML = `<div class="fw-cols">${col("bbot")}${col("zap")}</div>
      <p class="fw-uncovered"><b>Observed, but no rule in either framework concluded anything from it:</b> ${uncList.map((o) => `<button class="tag" data-obs="${esc(o.id)}">${esc(o.id)}</button> ${esc(KIND[o.kind])} ${esc(o.request.replace(/^GET /, ""))}`).join("; ") || "none"}.</p>
      <p class="fw-uncovered"><b>Not tested, by design:</b> ${esc((R.not_tested || []).join("; "))}.</p>`;
    $("#sheet").querySelectorAll(".fw-item").forEach((el) => {
      el.addEventListener("click", (e) => { if (e.target.closest(".tag")) return; state.sel = state.sel === el.dataset.c ? null : el.dataset.c; render(); });
      el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); el.click(); } });
    });
    bindTags();
  }

  function bindRows() {
    $("#sheet").querySelectorAll("tr.row").forEach((tr) => {
      tr.addEventListener("click", (e) => { if (e.target.closest(".tag")) return; state.sel = state.sel === tr.dataset.c ? null : tr.dataset.c; render(); });
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); tr.click(); } });
    });
    bindTags();
  }

  function bindTags() {
    $("#sheet").querySelectorAll("button.tag").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      const el = document.getElementById("ex-" + b.dataset.obs);
      if (el) { el.scrollIntoView({ behavior: "smooth", block: "center" }); el.classList.add("cited"); }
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

  function highlight() {
    const ids = citedSet();
    const rail = $("#rail");
    rail.classList.toggle("focused", !!ids);
    rail.querySelectorAll(".exhibit").forEach((el) => el.classList.toggle("cited", !!ids && ids.has(el.dataset.id)));
    $("#rail-sub").textContent = ids ? `${state.sel}: the models cite ${ids.size} observation${ids.size === 1 ? "" : "s"}, highlighted below.` : "Raw evidence, captured on the wire. Select a conclusion to see what it cites.";
    if (ids && window.matchMedia("(min-width: 1101px)").matches) {
      const first = rail.querySelector(".exhibit.cited");
      if (first) rail.scrollTo({ top: first.offsetTop - rail.offsetTop - 60, behavior: "smooth" });
    }
  }

  function renderRail() {
    const groups = [
      ["BBOT, through the guard's resolver", (o) => o.source === "bbot"],
      ["ZAP, from the four responses it was fed", (o) => o.source === "zap"],
      ["The prototype's own TLS and CT checks", (o) => o.source === "efr-probe"],
    ];
    $("#exhibits").innerHTML = groups.map(([g, f]) => {
      const items = R.observations.filter(f);
      return `<li class="group-label">${esc(g)}</li>` + items.map((o) => `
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
    const names = Object.entries(net.refused_distinct_names || {}).map(([k, v]) => `${fmtInt(v)} distinct names (${k.replace(/\//g, ", ").replace("under_domain", "under the domain")})`).join("; ");
    $("#netlog-sum").textContent = `Every outbound request: ${allowed.length} sent, ${fmtInt(refused.length)} refused before leaving the machine`;
    $("#netlog-body").innerHTML = `<div class="netlog-wrap"><table><thead><tr><th>#</th><th>Phase</th><th>Channel</th><th>Destination</th><th>Request</th><th>Result</th></tr></thead><tbody>
      ${allowed.map((e) => `<tr><td>${e.seq}</td><td>${esc(e.phase)}</td><td>${esc(e.channel)}</td><td>${esc(e.dest)}</td><td class="req">${esc(e.detail)}</td><td>${esc(e.result)}</td></tr>`).join("")}
      <tr class="refused"><td>&nbsp;</td><td>bbot</td><td>dns</td><td>${esc(refused[0] ? refused[0].dest : "")}</td><td>${fmtInt(refused.length)} lookups of ${names || "no names"}</td><td>refused, never sent</td></tr>
      </tbody></table></div>
      <p class="dim">Caps: ${Object.entries(net.caps).map(([k, v]) => `${k} ${v}`).join(", ")}; at most ${net.max_concurrency} requests at a time. Model calls go to OpenRouter only and never touch the hosts.</p>`;
  }

  /* --------------------------------------------------------------- false-positive test */
  const OUTCOME = {
    false_positive: ["False positive", ""], correct_rejection: ["Correct rejection", "ok"], true_signal_kept: ["True signal kept", "ok"],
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

  function renderCases() {
    $("#case-tabs").innerHTML = E.cases.map((c) => `<button role="tab" aria-selected="${c.id === state.caseId}" data-case="${c.id}"><b>${c.id}</b>${esc(c.title)}</button>`).join("");
    $("#case-tabs").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.caseId = b.dataset.case; renderCases(); }));
    const c = E.cases.find((x) => x.id === state.caseId);
    const exp = E.expected[c.id];
    const rows = E.summary.rows.filter((r) => r.case === c.id);
    const obs = c.observations.map((o) => `<div class="fx"><span class="tag">${esc(o.id)}</span> <b>${esc(KIND[o.kind] || o.kind)}</b> <span class="status ${esc(o.status)}">${esc(STATUS[o.status])}</span><pre>${esc(o.extract)}</pre></div>`).join("");
    const answers = rows.map((r) => {
      const a = r.raw_answer;
      const [txt, cls] = OUTCOME[r.raw_score.outcome] || [r.raw_score.outcome, "neutral"];
      const what = a ? `${DEC[a.decision] || a.decision}${a.decision === "keep" ? ", " + a.severity : ""}. Reasons: ${(r.reasons || []).join(", ")}. Cites ${(r.evidence || []).join(", ") || "nothing"}.` : "No answer the code could read.";
      const after = r.final_state !== "accepted" ? ` After guardrails: withheld (${(r.final_flags || []).join("; ")}).`
        : (r.final_answer && r.raw_answer && r.final_answer.severity !== r.raw_answer.severity ? ` After guardrails: kept at ${r.final_answer.severity}.` : "");
      return `<div class="answer"><span class="who">${esc(label(r.model))} <small>run ${r.rep}</small></span><span class="stamp ${cls}">${esc(txt)}</span>
        <span class="what">${esc(what)}${esc(after)}${r.note ? ` <em>In its words: ${esc(r.note)}</em>` : ""}${(r.failures || []).filter((f) => !f.startsWith("note withheld")).length ? ` <span class="flagged">${esc(r.failures.filter((f) => !f.startsWith("note withheld")).join("; "))}</span>` : ""}</span></div>`;
    }).join("");
    const ref = E.summary.reference[c.id];
    $("#case").innerHTML = `
      <div><h3>What the model is shown</h3><p class="fixture-note">Test fixture: synthetic evidence on reserved example names.</p>${obs}
        <div class="claim-box"><b>${esc(c.conclusion.rule_name)}</b>, framework says ${esc(c.conclusion.framework_severity)}<p class="raw">${esc(c.conclusion.raw)}</p></div></div>
      <div><h3>Expected answer, hidden from the models</h3><p class="expected-answer">${esc(expectedText(exp))}</p>
        <p class="expected-why">${esc(exp.false_positive_if ? "A false positive if " + exp.false_positive_if + "." : "A false negative if " + exp.false_negative_if + ".")}</p>
        <p class="provenance">Written in commit ${esc(E.commit.sha)} on ${esc(E.commit.date)}, before the first model call. Rule reference without a model: ${esc(DEC[ref.decision])}${ref.decision === "keep" ? ", " + esc(ref.severity) : ""} (${esc(ref.rule)}).</p></div>
      <div><h3>What the models answered</h3><div class="answers">${answers}</div></div>`;
  }

  function renderScores() {
    const pm = E.summary.per_model;
    const ms = Object.keys(pm);
    const line = (title, sub, f) => `<tr><td class="what">${title}<small>${sub}</small></td>${ms.map((m) => `<td class="n">${f(pm[m])}</td>`).join("")}</tr>`;
    const nd = (n, d) => `${n}<small> of ${d}</small>`;
    $("#scores").innerHTML = `<table class="score-table"><thead><tr><th>Across all eight cases, two runs each</th>${ms.map((m) => `<th><b>${esc(label(m))}</b>${esc(m)}</th>`).join("")}</tr></thead><tbody>
      ${line("Correct answers", "matches the expected answer", (v) => nd(v.raw.correct, v.answers))}
      ${line("False positives", "kept a claim the evidence rejects, or rated it above the expected ceiling", (v) => nd(v.raw.false_positives, v.fp_denominator))}
      ${line("True signals kept", "real issues kept at a fitting severity", (v) => nd(v.raw.true_signals_kept, v.raw.true_signal_answers))}
      ${line("False negatives", "real issues dropped or rated too low", (v) => nd(v.raw.false_negatives, v.raw.true_signal_answers))}
      ${line("Correct abstentions", "declined a claim the evidence cannot settle", (v) => nd(v.raw.correct_abstentions, v.raw.abstain_answers))}
      ${line("Reasons the evidence does not support", "cited a missing id, or a reason its own evidence contradicts; withheld by the code", (v) => nd(v.raw.unsupported_claims, v.answers))}
      ${line("Invalid outputs", "no answer the code could parse", (v) => nd(v.raw.invalid_outputs, v.answers))}
      ${line("Stable across the two runs", "same decision and severity both times", (v) => nd(v.stable_cases, v.stability_cases))}
      ${line("After guardrails: correct", "unsupported answers withheld, severities clamped", (v) => nd(v.final.correct, v.answers))}
      </tbody></table>
      <p class="score-note">Rule reference without any model: ${E.summary.reference_correct} of ${E.summary.cases} cases. Its rules were written alongside the expected answers, so it shows which cases need no model at all, not a contest. ${esc(E.verdict)}</p>`;
  }

  /* --------------------------------------------------------------- sources */
  function renderSources() {
    const card = (fw) => {
      const f = R.frameworks[fw], L = R.limits[fw];
      const run = f.run;
      const extra = fw === "zap"
        ? `<dt>In this run</dt><dd>mode reported: ${esc(run.mode_reported)}; ${esc(run.passive_rules_enabled)} passive rules on; active scans ${esc(run.active_scans)}, spider scans ${esc(run.spider_scans)}</dd>`
        : `<dt>In this run</dt><dd>modules crt, dnscaa, efr_dnsposture; strict scope; return code ${esc(run.returncode)}</dd>`;
      return `<div class="fw-card"><h3>${esc(f.name)}</h3><a class="repo" href="${esc(f.repo)}">${esc(f.repo.replace("https://", ""))}</a>
        <dl><dt>Version</dt><dd>${esc(f.version)}, ${esc(f.license)}</dd><dt>Role</dt><dd>${esc(f.role)}</dd><dt>Mode</dt><dd>${esc(f.mode)}</dd>${extra}<dt>Model</dt><dd>${esc(f.model_binding)}</dd></dl>
        <div class="limit"><p class="h">Limit seen in this run: ${esc(L.headline)}</p><p class="d">${esc(L.detail)}</p></div></div>`;
    };
    $("#fw-run").innerHTML = card("bbot") + card("zap");
    $("#fw-declared").innerHTML = R.declared.map((d) => `<div class="declared-row"><div><h4>${esc(d.name)}</h4>${d.repo ? `<a href="${esc(d.repo)}">${esc(d.repo.replace("https://", ""))}</a><span class="na">${esc(d.version)}</span>` : `<span class="na">repository not identified</span>`}</div>
      <div><p><b>Model:</b> ${esc(d.model_binding)}</p><div class="msg">$ efr check ${esc(d.framework)} ${esc(R.models.requested[0])}\nrefused: ${esc(d.message)}</div></div></div>`).join("");
    $("#repro").innerHTML = `<div><h3>Reproduce this report, offline</h3><p>Rebuilds the report from the stored packet and model replies with the network switched off, and compares digests.</p>
      <pre>git clone https://github.com/fred1433/evidence-first-recon
cd evidence-first-recon && ./setup.sh
.venv/bin/efr replay runs/published</pre></div>
      <div><h3>Run it on your own domain</h3><ul>
        <li>Put your apex and exact hosts in <b>scope.toml</b>; nothing else can be touched.</li>
        <li>Set OPENROUTER_API_KEY; only model ids ending in :free are accepted.</li>
        <li><b>efr run</b> collects once, then runs both frameworks against both models. <b>efr analyse</b> adds a model to an existing packet without collecting again. <b>efr eval</b> reruns the eight cases.</li>
        <li>This page shows our run on theaipipe.com, a domain we own. It is not an assessment of anyone else's domain.</li></ul></div>`;
  }
})();
