let state = {
  config: null,
  validation_mode: "jwks",
  nodes: [],
  traces: [],
  callout: null,
};
let selectedNodeID = null;

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtVal(v) {
  if (v === undefined || v === null) return "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function fmtTTL(exp) {
  if (!exp) return "";
  const secs = Math.floor(exp - Date.now() / 1000);
  if (secs <= 0) return "expired";
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${m}m ${String(s).padStart(2, "0")}s left`;
}

function statusBadge(node) {
  if (node.status === "REVOKED") return `<span class="badge badge-err">REVOKED</span>`;
  if (node.status === "EXPIRED") return `<span class="badge badge-warn">EXPIRED</span>`;
  if (node.parent_revoked && state.validation_mode === "introspect") {
    return `<span class="badge badge-err">CASCADED</span>`;
  }
  return `<span class="badge badge-ok">ACTIVE</span>`;
}

function scopePills(node) {
  const isNHI = node.kind === "nhi_token";
  return (node.scopes || [])
    .map((s) => {
      let cls = "scope-pill";
      if (s === "mcp:admin" || s === "mcp:write") cls += " admin";
      else if (isNHI || s === "mcp:index") cls += " nhi";
      return `<span class="${cls}">${esc(s)}</span>`;
    })
    .join("");
}

function renderHeader() {
  const cfg = state.config;
  if (!cfg) return;
  const badge = document.getElementById("idpBadge");
  if (cfg.mock_idp) {
    badge.textContent = "MOCK OIDC";
    badge.className = "badge badge-warn";
  } else {
    badge.textContent = "LIVE rCIAM";
    badge.className = "badge badge-ok";
  }
  document.getElementById("issuerSubtitle").textContent = `Issuer: ${cfg.oidc_issuer}  •  Resource: ${cfg.mcp_resource_uri}`;

  const isIntro = state.validation_mode === "introspect";
  document.getElementById("modeJWKS").classList.toggle("active", !isIntro);
  document.getElementById("modeIntrospect").classList.toggle("active", isIntro);
  document.getElementById("modeHint").textContent = isIntro
    ? "Real-time /introspect check — revoking User Session immediately blocks OBO tokens"
    : "Local JWKS signature check — revoked tokens keep working until exp";
}

function renderCallout() {
  const c = state.callout;
  if (!c) return;
  const box = document.getElementById("calloutBox");
  box.className = `callout callout-${c.tone || "info"}`;
  document.getElementById("calloutTitle").textContent = c.title || "";
  document.getElementById("calloutMsg").textContent = c.message || "";
}

function renderNodeCard(node) {
  const sel = node.id === selectedNodeID ? " selected" : "";
  const rev = node.status === "REVOKED" ? " revoked" : "";
  const actLine = node.act ? `<div class="node-meta">act: ${esc(JSON.stringify(node.act))}</div>` : "";
  let parentNote = "";
  if (node.parent_revoked) {
    parentNote =
      state.validation_mode === "introspect"
        ? `<div class="parent-note" style="color:#fca5a5;">Parent session revoked → rejected by /introspect (401)</div>`
        : `<div class="parent-note">Parent revoked — still accepted in Stateless JWKS mode until exp</div>`;
  }
  return `
    <div class="node-card${sel}${rev}" data-node-id="${esc(node.id)}">
      <div class="node-top">
        <span class="node-title">${esc(node.label)}</span>
        ${statusBadge(node)}
      </div>
      <div class="node-meta">id: ${esc(node.id)} • sub: ${esc(node.subject || "—")}</div>
      ${actLine}
      <div class="scope-list">${scopePills(node)}</div>
      ${parentNote}
      <div class="node-foot">
        <span class="ttl">${esc(fmtTTL(node.exp))}</span>
        <button class="btn btn-danger btn-xs" data-revoke-id="${esc(node.id)}" ${node.status === "REVOKED" ? "disabled" : ""}>Revoke</button>
      </div>
    </div>
  `;
}

function renderLineage() {
  const nodes = state.nodes || [];
  document.getElementById("nodeCount").textContent = String(nodes.length);
  const el = document.getElementById("lineageTree");
  if (!nodes.length) {
    el.innerHTML = `<div class="empty-state">No active tokens yet. Click <strong>1. Login User</strong> in the Scenario Runner to begin.</div>`;
    return;
  }

  const users = nodes.filter((n) => n.kind === "user_session");
  const obos = nodes.filter((n) => n.kind === "obo_token");
  const nhis = nodes.filter((n) => n.kind === "nhi_token");

  let html = "";
  for (const u of users) {
    const kids = obos.filter((o) => o.parent_id === u.id);
    html += `<div class="tree-group">${renderNodeCard(u)}`;
    if (kids.length) {
      html += `<div class="tree-children">${kids.map(renderNodeCard).join("")}</div>`;
    }
    html += `</div>`;
  }
  const orphans = obos.filter((o) => !users.some((u) => u.id === o.parent_id));
  if (orphans.length) html += orphans.map(renderNodeCard).join("");
  if (nhis.length) {
    html += `<div style="margin-top:6px;font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:#d8b4fe;font-weight:700;">Independent NHI Workloads</div>`;
    html += nhis.map(renderNodeCard).join("");
  }

  el.innerHTML = html;

  el.querySelectorAll("[data-node-id]").forEach((card) => {
    card.addEventListener("click", (e) => {
      if (e.target.closest("[data-revoke-id]")) return;
      selectedNodeID = card.dataset.nodeId;
      renderLineage();
      renderTokenDiff();
    });
  });

  el.querySelectorAll("[data-revoke-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      await postJSON("/api/revoke", { token_id: btn.dataset.revokeId });
    });
  });
}

function renderTokenDiff() {
  const el = document.getElementById("tokenDiff");
  const nodes = state.nodes || [];
  const user = [...nodes].reverse().find((n) => n.kind === "user_session");
  const obo = [...nodes].reverse().find((n) => n.kind === "obo_token");
  const selected = nodes.find((n) => n.id === selectedNodeID);

  let left = user;
  let right = obo;
  let leftLabel = left ? `Parent (${left.id})` : "Parent User Token";
  let rightLabel = right ? `OBO (${right.id})` : "Exchanged OBO Token";

  if (selected && selected.kind === "nhi_token") {
    right = selected;
    rightLabel = `NHI (${selected.id})`;
  }

  if (!left && !right) {
    el.innerHTML = `<div class="empty-state">Mint a User Token and an OBO Token to see the side-by-side claim diff.</div>`;
    return;
  }

  const lp = left?.decoded?.payload || {};
  const rp = right?.decoded?.payload || {};
  const keys = ["sub", "client_id", "aud", "scope", "act", "sid", "exp"];

  const rows = keys
    .map((k) => {
      const lv = fmtVal(lp[k]);
      const rv = fmtVal(rp[k]);
      const changed = left && right && lv !== rv;
      const keyCls = ["aud", "scope", "sub", "act"].includes(k) ? " diff-key" : "";
      const chgCls = changed ? " diff-changed" : "";
      return `<tr class="${chgCls}${keyCls}"><td>${esc(k)}</td><td>${esc(lv)}</td><td>${esc(rv)}</td></tr>`;
    })
    .join("");

  el.innerHTML = `
    <table class="diff-table">
      <thead><tr><th>Claim</th><th>${esc(leftLabel)}</th><th>${esc(rightLabel)}</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function renderWireLog() {
  const traces = state.traces || [];
  document.getElementById("traceCount").textContent = String(traces.length);
  const el = document.getElementById("wireLog");
  if (!traces.length) {
    el.innerHTML = `<div class="empty-state">Every <code>/authorize</code>, <code>/token</code>, <code>/introspect</code>, <code>/revoke</code>, and <code>/mcp</code> request appears here live.</div>`;
    return;
  }

  el.innerHTML = traces
    .slice(0, 25)
    .map((t, idx) => {
      const code = t.status_code || 0;
      let bCls = "badge-info";
      if (code >= 200 && code < 300) bCls = "badge-ok";
      else if (code === 403 || code === 302) bCls = "badge-warn";
      else if (code >= 400) bCls = "badge-err";
      const open = idx === 0 ? " open" : "";
      const www = t.www_authenticate ? `<div class="www-auth"><strong>WWW-Authenticate:</strong> ${esc(t.www_authenticate)}</div>` : "";
      const req = t.req_body ? `<div class="trace-label">Request</div><pre class="trace-pre">${esc(t.req_body)}</pre>` : "";
      const resp = t.resp_body ? `<div class="trace-label">Response</div><pre class="trace-pre">${esc(t.resp_body)}</pre>` : "";
      return `
        <details class="trace-item"${open}>
          <summary>
            <span class="trace-left">
              <span class="badge ${bCls}">${code || "—"}</span>
              <span class="trace-title">${esc(t.title)}</span>
            </span>
            <span class="trace-dur">${t.duration_ms || 0}ms</span>
          </summary>
          <div class="trace-body">
            <div class="trace-summary">${esc(t.summary || "")}</div>
            <div class="node-meta" style="margin-bottom:6px;">${esc(t.method)} ${esc(t.url)}</div>
            ${www}${req}${resp}
          </div>
        </details>
      `;
    })
    .join("");
}

function renderAll() {
  renderHeader();
  renderCallout();
  renderLineage();
  renderTokenDiff();
  renderWireLog();
}

async function postJSON(path, body = {}) {
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && data.error) {
      alert(`Error: ${data.error}`);
    }
    return { ok: res.ok, data };
  } catch (err) {
    alert(`Network error: ${err.message}`);
    return { ok: false, data: {} };
  }
}

// Button handlers
document.getElementById("modeJWKS").addEventListener("click", () => postJSON("/api/mode", { mode: "jwks" }));
document.getElementById("modeIntrospect").addEventListener("click", () => postJSON("/api/mode", { mode: "introspect" }));
document.getElementById("resetBtn").addEventListener("click", () => {
  selectedNodeID = null;
  postJSON("/api/reset");
});

document.getElementById("btnStep1").addEventListener("click", async () => {
  const { ok, data } = await postJSON("/api/auth/login");
  if (!ok || !data.auth_url) return;
  const popup = window.open(data.auth_url, "mcp_oidc_login", "width=520,height=680");
  if (!popup) {
    window.location.href = data.auth_url;
  }
});

document.getElementById("btnStep2").addEventListener("click", () => postJSON("/api/obo/exchange", { scope: "mcp:read" }));

document.getElementById("btnStep3").addEventListener("click", () => {
  const obo = [...state.nodes].reverse().find((n) => n.kind === "obo_token");
  postJSON("/api/mcp/call", { tool: "read_docs", token_id: obo?.id || "" });
});

document.getElementById("btnStep4").addEventListener("click", () => {
  const obo = [...state.nodes].reverse().find((n) => n.kind === "obo_token");
  postJSON("/api/mcp/call", { tool: "delete_docs", token_id: obo?.id || "" });
});

document.getElementById("btnStep4User").addEventListener("click", () => {
  const user = [...state.nodes].reverse().find((n) => n.kind === "user_session");
  postJSON("/api/mcp/call", { tool: "delete_docs", token_id: user?.id || "" });
});

document.getElementById("btnStep5").addEventListener("click", async () => {
  const existing = [...state.nodes].reverse().find((n) => n.kind === "nhi_token" && n.status === "ACTIVE");
  let nhiID = existing?.id || "";
  if (!nhiID) {
    const { ok, data } = await postJSON("/api/nhi/token");
    if (!ok) return;
    nhiID = data.id;
  }
  await postJSON("/api/mcp/call", { tool: "reindex_corpus", token_id: nhiID });
});

document.getElementById("btnStep6").addEventListener("click", async () => {
  const user = [...state.nodes].reverse().find((n) => n.kind === "user_session");
  if (!user) {
    alert("Run Step 1 (Login User) first.");
    return;
  }
  if (user.status !== "REVOKED") {
    const r = await postJSON("/api/revoke", { token_id: user.id });
    if (!r.ok) return;
  }
  const obo = [...state.nodes].reverse().find((n) => n.kind === "obo_token");
  if (obo) {
    await postJSON("/api/mcp/call", { tool: "read_docs", token_id: obo.id });
  }
});

document.getElementById("btnRetryOBO").addEventListener("click", () => {
  const obo = [...state.nodes].reverse().find((n) => n.kind === "obo_token");
  postJSON("/api/mcp/call", { tool: "read_docs", token_id: obo?.id || "" });
});

// Live SSE stream
const es = new EventSource("/events");
es.addEventListener("state", (e) => {
  try {
    state = JSON.parse(e.data);
    renderAll();
  } catch (err) {
    console.error("Failed to parse SSE state:", err);
  }
});
es.addEventListener("trace", (e) => {
  try {
    const entry = JSON.parse(e.data);
    if (!state.traces.some((t) => t.id === entry.id)) {
      state.traces.unshift(entry);
      renderWireLog();
    }
  } catch (err) {
    console.error("Failed to parse SSE trace:", err);
  }
});

// Update TTL countdown labels every second without re-rendering wire inspector.
setInterval(() => {
  if (state.nodes && state.nodes.length) renderLineage();
}, 1000);
