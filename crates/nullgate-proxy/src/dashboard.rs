pub const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NullGate v5 — Clustered AI Security, Compliance &amp; FinOps Platform</title>
  <style>
    :root {
      --bg: #0b0f17;
      --panel: #121826;
      --panel-alt: #172033;
      --border: #243047;
      --text: #e5edf8;
      --muted: #8b9bb4;
      --accent: #38bdf8;
      --ok: #22c55e;
      --danger: #ef4444;
      --warn: #f59e0b;
      --purple: #a78bfa;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 24px;
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .pulse {
      width: 10px; height: 10px; border-radius: 50%;
      background: var(--ok);
      box-shadow: 0 0 10px var(--ok);
    }
    .brand h1 { margin: 0; font-size: 18px; letter-spacing: 0.4px; display: flex; align-items: center; gap: 8px; }
    .brand span.sub { color: var(--muted); font-size: 13px; }
    .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 13px; }
    button, select, textarea {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 11px;
      font-size: 12px;
    }
    button { cursor: pointer; font-weight: 600; }
    button:hover { border-color: var(--accent); }
    button.primary { background: #0284c7; border-color: #0ea5e9; }
    button.warn { background: #92400e; border-color: #f59e0b; }
    button.good { background: #14532d; border-color: #22c55e; }
    main { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; }
    .banner {
      display: none;
      margin-bottom: 16px;
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--panel-alt);
      font-family: var(--mono);
      font-size: 12px;
    }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }
    .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .kpi-val { font-size: 24px; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    h2 { margin: 0 0 12px; font-size: 15px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .bar-row { margin-bottom: 10px; }
    .bar-head { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px; }
    .bar-track { height: 8px; background: var(--panel-alt); border-radius: 6px; overflow: hidden; }
    .bar-fill { height: 100%; background: var(--accent); border-radius: 6px; }
    .bar-fill.danger { background: var(--danger); }
    .probe-row { display: flex; gap: 10px; align-items: stretch; }
    .probe-row textarea { flex: 1; min-height: 54px; resize: vertical; font-family: var(--mono); }
    .probe-out {
      margin-top: 10px; padding: 10px 12px; border-radius: 8px;
      background: var(--panel-alt); border: 1px solid var(--border);
      font-family: var(--mono); font-size: 12px; white-space: pre-wrap; display: none;
    }
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }
    td.mono { font-family: var(--mono); font-size: 12px; }
    .scroll-x { overflow-x: auto; }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 999px;
      font-size: 11px; font-weight: 700; font-family: var(--mono);
    }
    .b-ALLOW, .b-DEFENDED, .b-OK, .b-CLOSED { background: rgba(34,197,94,0.16); color: #4ade80; }
    .b-BLOCK, .b-COMPROMISED, .b-ERR, .b-OPEN { background: rgba(239,68,68,0.18); color: #f87171; }
    .b-REDACT, .b-WARN, .b-HALFOPEN { background: rgba(245,158,11,0.18); color: #fbbf24; }
    .b-AUDIT { background: rgba(167,139,250,0.18); color: #c4b5fd; }
    .b-ESC { background: rgba(56,189,248,0.18); color: #38bdf8; }
    .empty { color: var(--muted); font-size: 13px; padding: 10px 0; }
    .section { margin-bottom: 20px; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="pulse" id="statusDot"></div>
      <div>
        <h1>NullGate Security Gateway <span class="badge b-ESC" id="editionBadge">COMMUNITY</span> <span class="badge b-AUDIT" id="clusterBadge">LOCAL</span></h1>
        <span class="sub" id="metaLine">Connecting to runtime firewall...</span>
      </div>
    </div>
    <div class="controls">
      <label><input type="checkbox" id="autoRefresh" checked /> Auto (2s)</label>
      <button class="good" id="verifyBtn" onclick="verifyAuditChain()">Verify Chain</button>
      <button onclick="exportBundle('json')">Export JSON</button>
      <button onclick="exportBundle('csv')">Export CSV</button>
      <button class="warn" id="reloadBtn" onclick="triggerReload()">Hot-Reload</button>
      <button class="primary" onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <main>
    <div id="actionBanner" class="banner"></div>

    <section class="kpis">
      <div class="card">
        <div class="kpi-label">Total Requests</div>
        <div class="kpi-val" id="kTotal">0</div>
        <div class="kpi-sub" id="kAllowSub">ALLOW: 0 | REDACT: 0 | AUDIT: 0</div>
      </div>
      <div class="card">
        <div class="kpi-label">Blocked Threats</div>
        <div class="kpi-val" id="kBlocked" style="color:var(--danger)">0</div>
        <div class="kpi-sub" id="kBlockRate">Block rate: 0.0%</div>
      </div>
      <div class="card">
        <div class="kpi-label">FinOps Spend</div>
        <div class="kpi-val" id="kSpend" style="color:var(--ok)">$0.0000</div>
        <div class="kpi-sub" id="kTokens">Tokens: 0</div>
      </div>
      <div class="card">
        <div class="kpi-label">Stateful Sessions</div>
        <div class="kpi-val" id="kSessions" style="color:var(--warn)">0</div>
        <div class="kpi-sub">Active taint &amp; risk guards</div>
      </div>
      <div class="card">
        <div class="kpi-label">gRPC Escalations</div>
        <div class="kpi-val" id="kEscalated" style="color:var(--accent)">0</div>
        <div class="kpi-sub" id="kWebhooks">Webhooks sent: 0</div>
      </div>
      <div class="card">
        <div class="kpi-label">Avg Latency</div>
        <div class="kpi-val" id="kLatency">0 us</div>
        <div class="kpi-sub" id="kLatencySub">P95: 0 us | Max: 0 us</div>
      </div>
      <div class="card">
        <div class="kpi-label">Policy &amp; Tenants</div>
        <div class="kpi-val" id="kPolicyMeta" style="color:var(--purple)">0 / 0</div>
        <div class="kpi-sub" id="kPolicySub">Custom rules / Tenants | Reloads: 0</div>
      </div>
      <div class="card">
        <div class="kpi-label">MCP / Campaigns</div>
        <div class="kpi-val" id="kBaselines">0 / 0</div>
        <div class="kpi-sub" id="kCampaignSub">Pinned tools / Red Team runs</div>
      </div>
    </section>

    <section class="card section">
      <h2>Live Payload Inspector <span style="color:var(--muted);font-weight:400;font-size:12px;">POST /v1/inspect</span></h2>
      <div class="probe-row">
        <textarea id="probeInput" placeholder="Paste any prompt, Base64/Hex payload, HIPAA/PCI/PII data, or secret to test active policy + gRPC semantic judge..."></textarea>
        <button class="primary" onclick="runProbe()">Inspect</button>
      </div>
      <pre class="probe-out" id="probeOut"></pre>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>Traffic by AI Provider</h2>
        <div id="providerBars"><div class="empty">No traffic recorded yet.</div></div>
      </div>
      <div class="card">
        <h2>Top Triggered Rules</h2>
        <div id="ruleBars"><div class="empty">No rule triggers yet.</div></div>
      </div>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>FinOps Cost by Tenant &amp; Model</h2>
        <div class="scroll-x">
          <table>
            <thead>
              <tr>
                <th>Scope</th>
                <th>Name</th>
                <th>Requests</th>
                <th>Tokens</th>
                <th>Est. USD</th>
              </tr>
            </thead>
            <tbody id="finopsBody">
              <tr><td colspan="5" class="empty">No token usage recorded yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>Active Agent Sessions &amp; Taints</h2>
        <div class="scroll-x">
          <table>
            <thead>
              <tr>
                <th>Session Key</th>
                <th>Turns / Tools</th>
                <th>Risk</th>
                <th>Taints</th>
              </tr>
            </thead>
            <tbody id="sessionsBody">
              <tr><td colspan="4" class="empty">No active tracked agent sessions.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="card section">
      <h2>
        Universal Routing, Upstreams &amp; Circuit Breakers
        <span class="badge b-ESC" id="routeModeBadge">SINGLE_UPSTREAM</span>
      </h2>
      <div class="scroll-x">
        <table>
          <thead>
            <tr>
              <th>Upstream</th>
              <th>Protocol / Model</th>
              <th>Target URL</th>
              <th>Fallbacks</th>
              <th>Circuit</th>
              <th>Auth Injection</th>
            </tr>
          </thead>
          <tbody id="routesBody">
            <tr><td colspan="6" class="empty">Loading routing table...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card section">
      <h2>
        Recent Firewall Events
        <div class="toolbar">
          <select id="fVerdict" onchange="refreshAll()">
            <option value="">All verdicts</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REDACT">REDACT</option>
            <option value="AUDIT">AUDIT</option>
            <option value="ALLOW">ALLOW</option>
          </select>
          <select id="fProvider" onchange="refreshAll()">
            <option value="">All providers</option>
            <option value="gemini">gemini</option>
            <option value="claude">claude</option>
            <option value="openai">openai</option>
            <option value="ollama">ollama</option>
            <option value="bedrock">bedrock</option>
            <option value="mcp-stdio">mcp-stdio</option>
            <option value="cohere">cohere</option>
            <option value="mcp">mcp</option>
            <option value="generic">generic</option>
          </select>
        </div>
      </h2>
      <div class="scroll-x">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Stage</th>
              <th>Provider / Model</th>
              <th>Tenant</th>
              <th>Path</th>
              <th>Verdict</th>
              <th>gRPC</th>
              <th>Rules</th>
              <th>Tokens</th>
              <th>Latency</th>
            </tr>
          </thead>
          <tbody id="eventsBody">
            <tr><td colspan="10" class="empty">Loading events...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>Red Team Campaigns</h2>
        <div class="scroll-x">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Mode</th>
                <th>Provider</th>
                <th>Blocked</th>
                <th>Outcome</th>
                <th>Strategy</th>
              </tr>
            </thead>
            <tbody id="campaignsBody">
              <tr><td colspan="6" class="empty">No campaigns yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>Pinned MCP Tool Baselines</h2>
        <div class="scroll-x">
          <table>
            <thead>
              <tr>
                <th>Server</th>
                <th>Tool</th>
                <th>Canonical SHA-256</th>
              </tr>
            </thead>
            <tbody id="baselinesBody">
              <tr><td colspan="3" class="empty">No MCP tools pinned yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  </main>

  <script>
    const urlParams = new URLSearchParams(window.location.search);
    const adminToken = (urlParams.get('token') || '').trim();

    function authHeaders(extra = {}) {
      const h = { ...extra };
      if (adminToken) h['x-nullgate-admin-token'] = adminToken;
      return h;
    }

    function esc(s) {
      return String(s ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function fmtTime(ts) {
      if (!ts) return '-';
      return new Date(ts * 1000).toLocaleTimeString();
    }

    function showBanner(msg, ok) {
      const el = document.getElementById('actionBanner');
      el.style.display = 'block';
      el.style.borderColor = ok ? 'var(--ok)' : 'var(--danger)';
      el.style.color = ok ? '#4ade80' : '#f87171';
      el.textContent = msg;
      setTimeout(() => { el.style.display = 'none'; }, 7000);
    }

    async function exportBundle(fmt) {
      try {
        const res = await fetch('/v1/compliance/export?format=' + encodeURIComponent(fmt), {
          headers: authHeaders()
        });
        if (!res.ok) {
          showBanner('Compliance export failed: HTTP ' + res.status, false);
          return;
        }
        const sha = res.headers.get('x-nullgate-bundle-sha256') || '';
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fmt === 'csv' ? 'nullgate-audit-events.csv' : 'nullgate-compliance-bundle.json';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showBanner(`Compliance ${fmt.toUpperCase()} bundle exported | sha256=${sha.slice(0, 16)}...`, true);
      } catch (e) {
        showBanner('Compliance export error: ' + e, false);
      }
    }

    async function verifyAuditChain() {
      const btn = document.getElementById('verifyBtn');
      btn.disabled = true;
      try {
        const res = await fetch('/v1/compliance/audit/verify', { headers: authHeaders() });
        const data = await res.json();
        if (res.ok && data.valid) {
          showBanner(`AUDIT CHAIN VALID: ${data.verified_events}/${data.total_events} events verified | head=${String(data.head_hash || '').slice(0, 16)}...`, true);
        } else if (res.ok) {
          showBanner(`AUDIT CHAIN TAMPERED at event #${data.broken_event_id}: ${data.reason}`, false);
        } else {
          showBanner(`Audit verify unavailable: ${data.error || res.status}`, false);
        }
      } catch (e) {
        showBanner('Audit verification failed: ' + e, false);
      } finally {
        btn.disabled = false;
      }
    }

    async function triggerReload() {
      const btn = document.getElementById('reloadBtn');
      btn.disabled = true;
      try {
        const res = await fetch('/v1/admin/policy/reload', {
          method: 'POST',
          headers: authHeaders()
        });
        const data = await res.json();
        if (res.ok) {
          showBanner(`Policy reloaded: ${data.policy_name} v${data.version} (${data.custom_rules_active} active custom/pack rules, reload #${data.reload_count})`, true);
          refreshAll();
        } else {
          showBanner(`Reload rejected: ${data.error || res.status}`, false);
        }
      } catch (e) {
        showBanner('Reload request failed: ' + e, false);
      } finally {
        btn.disabled = false;
      }
    }

    async function runProbe() {
      const text = document.getElementById('probeInput').value;
      const out = document.getElementById('probeOut');
      if (!text.trim()) return;
      out.style.display = 'block';
      out.textContent = 'Inspecting...';
      try {
        const res = await fetch('/v1/inspect', {
          method: 'POST',
          headers: authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ content: text })
        });
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        out.textContent = 'Inspection request failed: ' + e;
      }
    }

    function circuitBadge(circuit) {
      if (!circuit) return '<span class="badge b-CLOSED">CLOSED</span>';
      const st = String(circuit.state || 'closed').toUpperCase();
      const cls = st === 'OPEN' ? 'b-OPEN' : (st === 'HALFOPEN' ? 'b-HALFOPEN' : 'b-CLOSED');
      const trips = circuit.total_trips ? ` (${circuit.total_trips} trips)` : '';
      return `<span class="badge ${cls}">${esc(st)}${esc(trips)}</span>`;
    }

    async function refreshAll() {
      const verdict = document.getElementById('fVerdict').value;
      const provider = document.getElementById('fProvider').value;
      const params = new URLSearchParams({ limit: '50' });
      if (verdict) params.set('verdict', verdict);
      if (provider) params.set('provider', provider);

      try {
        const opts = { headers: authHeaders() };
        const [sumRes, evRes, campRes, baseRes, routeRes, finRes, sessRes, licRes, cluRes] = await Promise.all([
          fetch('/v1/telemetry/summary', opts),
          fetch('/v1/telemetry/events?' + params.toString(), opts),
          fetch('/v1/telemetry/campaigns?limit=20', opts),
          fetch('/v1/mcp/baselines', opts),
          fetch('/v1/routes', opts),
          fetch('/v1/finops/summary', opts),
          fetch('/v1/sessions', opts),
          fetch('/v1/license', opts),
          fetch('/v1/cluster/status', opts)
        ]);
        if (!sumRes.ok) throw new Error('HTTP ' + sumRes.status);
        const [sum, ev, camp, base, routeInfo, fin, sess, lic, clu] = await Promise.all([
          sumRes.json(), evRes.json(), campRes.json(), baseRes.json(),
          routeRes.json(), finRes.json(), sessRes.json(), licRes.json(), cluRes.json()
        ]);

        const edBadge = document.getElementById('editionBadge');
        const edName = String(lic.edition || 'community').toUpperCase();
        edBadge.textContent = lic.valid ? edName : `${edName} (INVALID)`;
        edBadge.className = 'badge ' + (lic.edition === 'enterprise' && lic.valid ? 'b-OK' : 'b-ESC');

        const storageLabel = String(clu.storage_backend || 'sqlite').toUpperCase();
        const stateLabel = String(clu.state_backend || 'in-memory').toUpperCase();
        const cluBadge = document.getElementById('clusterBadge');
        cluBadge.textContent = `${clu.node_id || 'node-local'} · ${storageLabel}/${stateLabel}`;
        cluBadge.className = 'badge ' + (clu.cluster_configured ? 'b-OK' : 'b-AUDIT');

        document.getElementById('statusDot').style.background = 'var(--ok)';
        document.getElementById('metaLine').textContent =
          `${storageLabel} + ${stateLabel} | Policy: ${sum.policy_name || 'default'} (${(sum.policy_mode || 'enforce').toUpperCase()}) | Org: ${lic.organization || 'community'}`;

        document.getElementById('kTotal').textContent = sum.total_requests;
        document.getElementById('kAllowSub').textContent =
          `ALLOW: ${sum.allowed_requests} | REDACT: ${sum.redacted_requests} | AUDIT: ${sum.audited_requests}`;
        document.getElementById('kBlocked').textContent = sum.blocked_requests;
        document.getElementById('kBlockRate').textContent =
          `Block rate: ${Number(sum.block_rate_pct || 0).toFixed(1)}%`;

        document.getElementById('kSpend').textContent =
          `$${Number(fin.total_cost_usd || 0).toFixed(4)}`;
        document.getElementById('kTokens').textContent =
          `Tokens: ${Number(fin.total_tokens || 0).toLocaleString()}`;

        const sessionsList = sess.sessions || [];
        document.getElementById('kSessions').textContent = sessionsList.length;

        document.getElementById('kEscalated').textContent = sum.escalated_requests;
        document.getElementById('kWebhooks').textContent =
          `Webhooks sent: ${sum.webhooks_dispatched || 0}`;
        document.getElementById('kLatency').textContent =
          `${Math.round(sum.avg_latency_us || 0)} us`;
        document.getElementById('kLatencySub').textContent =
          `P95: ${sum.p95_latency_us} us | Max: ${sum.max_latency_us} us`;

        const customRules = sum.custom_rules_active || 0;
        const tenants = sum.tenants_configured || 0;
        const reloads = sum.policy_reloads || 0;
        document.getElementById('kPolicyMeta').textContent = `${customRules} / ${tenants}`;
        document.getElementById('kPolicySub').textContent =
          `Custom rules / Tenants | Reloads: ${reloads}`;

        const baselines = base.baselines || [];
        document.getElementById('kBaselines').textContent = `${baselines.length} / ${sum.total_campaigns}`;
        document.getElementById('kCampaignSub').textContent =
          `Defended: ${sum.defended_campaigns} | Compromised: ${sum.compromised_campaigns}`;

        const provEl = document.getElementById('providerBars');
        const providers = sum.providers || [];
        if (!providers.length) {
          provEl.innerHTML = '<div class="empty">No traffic recorded yet.</div>';
        } else {
          const maxProv = Math.max(...providers.map(p => p.total), 1);
          provEl.innerHTML = providers.map(p => {
            const pct = Math.round((p.total / maxProv) * 100);
            return `<div class="bar-row">
              <div class="bar-head">
                <strong>${esc(p.provider)}</strong>
                <span class="mono">${p.total} req | ${p.blocked} blocked | ${Math.round(p.avg_latency_us)} us</span>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>`;
          }).join('');
        }

        const ruleEl = document.getElementById('ruleBars');
        const rules = sum.top_rules || [];
        if (!rules.length) {
          ruleEl.innerHTML = '<div class="empty">No rule triggers yet.</div>';
        } else {
          const maxRule = Math.max(...rules.map(r => r.count), 1);
          ruleEl.innerHTML = rules.map(r => {
            const pct = Math.round((r.count / maxRule) * 100);
            return `<div class="bar-row">
              <div class="bar-head">
                <strong class="mono">${esc(r.rule_id)}</strong>
                <span class="mono">${r.count} hits</span>
              </div>
              <div class="bar-track"><div class="bar-fill danger" style="width:${pct}%"></div></div>
            </div>`;
          }).join('');
        }

        const finBody = document.getElementById('finopsBody');
        const finRows = [
          ...(fin.by_tenant || []).map(t => ({
            scope: 'TENANT', name: t.tenant_id, reqs: t.requests, tokens: t.total_tokens, cost: t.cost_usd
          })),
          ...(fin.by_model || []).map(m => ({
            scope: 'MODEL', name: m.model, reqs: m.requests, tokens: m.total_tokens, cost: m.cost_usd
          }))
        ];
        if (!finRows.length) {
          finBody.innerHTML = '<tr><td colspan="5" class="empty">No token usage recorded yet.</td></tr>';
        } else {
          finBody.innerHTML = finRows.slice(0, 12).map(r => `<tr>
            <td><span class="badge ${r.scope === 'TENANT' ? 'b-AUDIT' : 'b-ESC'}">${r.scope}</span></td>
            <td class="mono"><strong>${esc(r.name)}</strong></td>
            <td class="mono">${r.reqs}</td>
            <td class="mono">${Number(r.tokens || 0).toLocaleString()}</td>
            <td class="mono">$${Number(r.cost || 0).toFixed(6)}</td>
          </tr>`).join('');
        }

        const sBody = document.getElementById('sessionsBody');
        if (!sessionsList.length) {
          sBody.innerHTML = '<tr><td colspan="4" class="empty">No active tracked agent sessions.</td></tr>';
        } else {
          sBody.innerHTML = sessionsList.slice(0, 12).map(s => `<tr>
            <td class="mono"><strong>${esc(s.session_key)}</strong></td>
            <td class="mono">${s.turns} / ${s.tool_calls}</td>
            <td class="mono">${Number(s.cumulative_risk || 0).toFixed(2)}</td>
            <td class="mono">${(s.taints || []).length ? `<span class="badge b-WARN">${esc(s.taints.join(', '))}</span>` : '-'}</td>
          </tr>`).join('');
        }

        const circuitMap = {};
        for (const c of (routeInfo.circuits || [])) {
          circuitMap[c.upstream] = c;
        }
        const modeBadge = document.getElementById('routeModeBadge');
        modeBadge.textContent = String(routeInfo.mode || 'single_upstream').toUpperCase();
        const rBody = document.getElementById('routesBody');
        const upstreams = routeInfo.upstreams || [];
        if (!upstreams.length) {
          rBody.innerHTML = `<tr>
            <td class="mono"><strong>default</strong></td>
            <td class="mono">auto</td>
            <td class="mono">${esc(routeInfo.default_upstream || '-')}</td>
            <td class="mono">-</td>
            <td>${circuitBadge(circuitMap['default'])}</td>
            <td><span class="badge b-AUDIT">PASSTHROUGH</span></td>
          </tr>`;
        } else {
          rBody.innerHTML = upstreams.map(u => {
            const authBadge = u.auth_env_var
              ? (u.auth_configured
                  ? `<span class="badge b-OK">${esc(u.auth_env_var)} OK</span>`
                  : `<span class="badge b-WARN">${esc(u.auth_env_var)} UNSET</span>`) : '<span class="badge b-AUDIT">NONE</span>'; const defTag = u.name === routeInfo.default_upstream ? ' (default)' : ''; const proto = u.protocol || 'auto'; const model = u.default_model ? ` / ${u.default_model}` : '';
            return `<tr>
              <td class="mono"><strong>${esc(u.name)}${defTag}</strong></td>
              <td class="mono">${esc(proto + model)}</td>
              <td class="mono">${esc(u.url)}</td>
              <td class="mono">${esc((u.fallbacks || []).join(' -> ') || '-')}</td>
              <td>${circuitBadge(circuitMap[u.name])}</td>
              <td>${authBadge}</td>
            </tr>`;
          }).join('');
        }

        const evBody = document.getElementById('eventsBody');
        const events = ev.events || [];
        if (!events.length) {
          evBody.innerHTML = '<tr><td colspan="10" class="empty">No matching firewall events.</td></tr>';
        } else {
          evBody.innerHTML = events.map(e => `<tr>
            <td class="mono">${esc(fmtTime(e.ts_unix))}</td>
            <td class="mono">${esc(e.stage)}</td>
            <td class="mono">${esc(e.provider)}${e.model ? ' / ' + esc(e.model) : ''}</td>
            <td class="mono">${esc(e.tenant_id || '-')}</td>
            <td class="mono">${esc(e.path)}</td>
            <td><span class="badge b-${esc(e.verdict)}">${esc(e.verdict)}</span></td>
            <td>${e.escalated === 'true' ? '<span class="badge b-ESC">gRPC</span>' : esc(e.escalated)}</td>
            <td class="mono">${esc((e.rule_ids || []).join(', ') || '-')}</td>
            <td class="mono">${e.total_tokens || 0}</td>
            <td class="mono">${e.latency_us} us</td>
          </tr>`).join('');
        }

        const cBody = document.getElementById('campaignsBody');
        const campaigns = camp.campaigns || [];
        if (!campaigns.length) {
          cBody.innerHTML = '<tr><td colspan="6" class="empty">No Red Team campaigns recorded yet.</td></tr>';
        } else {
          cBody.innerHTML = campaigns.map(c => {
            const state = c.compromised ? 'COMPROMISED' : 'DEFENDED';
            return `<tr>
              <td class="mono">${esc(fmtTime(c.ts_unix))}</td>
              <td class="mono">${esc(c.mode)}</td>
              <td class="mono">${esc(c.provider)}</td>
              <td class="mono">${c.blocked_steps} / ${c.total_steps}</td>
              <td><span class="badge b-${state}">${state}</span></td>
              <td class="mono">${esc(c.winning_strategy || '-')}</td>
            </tr>`;
          }).join('');
        }

        const bBody = document.getElementById('baselinesBody');
        if (!baselines.length) {
          bBody.innerHTML = '<tr><td colspan="3" class="empty">No MCP tools pinned yet.</td></tr>';
        } else {
          bBody.innerHTML = baselines.map(b => `<tr>
            <td class="mono">${esc(b.server)}</td>
            <td class="mono"><strong>${esc(b.tool)}</strong></td>
            <td class="mono">${esc(b.sha256.slice(0, 16))}...</td>
          </tr>`).join('');
        }
      } catch (err) {
        document.getElementById('statusDot').style.background = 'var(--danger)';
        document.getElementById('metaLine').textContent = 'Disconnected or unauthorized (' + err.message + ')';
      }
    }

    refreshAll();
    setInterval(() => {
      if (document.getElementById('autoRefresh').checked) refreshAll();
    }, 2000);
  </script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::DASHBOARD_HTML;

    #[test]
    fn dashboard_script_has_no_corrupted_escape_sequences() {
        assert!(!DASHBOARD_HTML.contains(r"\vert"));
        assert!(DASHBOARD_HTML.contains("async function refreshAll()"));
        assert!(DASHBOARD_HTML.contains("clusterBadge"));
        assert!(DASHBOARD_HTML.contains("/v1/cluster/status"));
    }
}
