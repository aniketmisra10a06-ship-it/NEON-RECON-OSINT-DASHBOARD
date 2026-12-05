// NEON//RECON dashboard logic.
// Security note: every value that originates from a third-party source (certificate names, banners,
// WHOIS fields...) is attacker-influenceable, so DOM nodes are built with textContent – never innerHTML.
(() => {
  'use strict';

  const $ = (sel) => document.querySelector(sel);
  const C = { cyan: '#00fff7', magenta: '#ff2bd6', yellow: '#fcee0a', green: '#39ff14', violet: '#9d4dff', orange: '#ff7a00', red: '#ff3860' };
  const PALETTE = [C.cyan, C.magenta, C.yellow, C.violet, C.green, C.orange, '#4da3ff', '#ff6b9d'];

  /** Tiny hyperscript helper: h('td', {class:'x'}, 'text', node) */
  function h(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }

  const state = { config: {}, scan: null, findings: [], trends: null, tab: 'subdomains', filter: '', charts: {}, poll: null };

  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { Accept: 'application/json', ...(opts.body ? { 'Content-Type': 'application/json' } : {}) }, ...opts });
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join('; ') : data.detail;
      throw new Error(detail || `Request failed (${res.status})`);
    }
    return data;
  }

  const fmtDate = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
  const fmtShort = (iso) => new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toast.t);
    toast.t = setTimeout(() => (t.hidden = true), 3500);
  }

  function banner(msg, kind) {
    const b = $('#banner');
    b.hidden = !msg;
    b.textContent = msg || '';
    b.className = 'banner' + (kind === 'error' ? ' error' : '');
  }

  // ------------------------------------------------------------------ sidebar
  async function refreshSidebar() {
    const [targets, scans] = await Promise.all([api('/api/targets'), api('/api/scans?limit=30')]);
    const tl = $('#targets');
    tl.replaceChildren(...(targets.length ? targets.map((t) => h('li', null,
      h('button', { type: 'button', class: state.scan && state.scan.target === t.target ? 'active' : '', onclick: () => selectScan(t.last_scan_id) },
        h('span', { class: 'name', text: t.target }), h('span', { class: 'sub', text: `${t.scans}×` })))) : [h('li', { class: 'muted', text: 'none yet' })]));
    const hl = $('#history');
    hl.replaceChildren(...scans.map((s) => h('li', null,
      h('button', { type: 'button', class: state.scan && state.scan.id === s.id ? 'active' : '', onclick: () => selectScan(s.id) },
        h('span', { class: 'name' }, h('span', { class: `dot ${s.status}` }), s.target), h('span', { class: 'sub', text: fmtShort(s.started_at) })))));
    return scans;
  }

  async function loadConfig() {
    state.config = await api('/api/config');
    const pills = [
      ['shodan', state.config.shodan_api_key ? 'shodan api' : 'shodan internetdb', true],
      ['hunter', 'hunter.io', state.config.hunter_api_key],
      ['direct', 'security.txt', state.config.contact_target_directly],
    ];
    $('#keys').replaceChildren(...pills.map(([, label, on]) => h('span', { class: 'key-pill' + (on ? ' on' : ''), title: on ? 'enabled' : 'disabled / no API key' }, label)));
  }

  // --------------------------------------------------------------------- scans
  async function selectScan(id) {
    clearTimeout(state.poll);
    const scan = await api(`/api/scans/${id}`);
    state.scan = scan;
    if (scan.status === 'queued' || scan.status === 'running') {
      renderHead(scan);
      $('#empty').hidden = true;
      $('#content').hidden = false;
      banner(`Scanning ${scan.target} — querying crt.sh, Shodan, RDAP/WHOIS and e-mail sources…`);
      state.poll = setTimeout(() => selectScan(id).catch(console.error), 1500);
      await refreshSidebar();
      return;
    }
    banner(scan.status === 'failed' ? `Scan failed: ${scan.error || 'unknown error'}` : '', 'error');
    $('#scan-btn').disabled = false;
    $('#scan-btn').textContent = 'INITIATE SCAN';
    const [findings, charts, trends] = await Promise.all([
      api(`/api/scans/${id}/findings`), api(`/api/scans/${id}/charts`), api(`/api/targets/${encodeURIComponent(scan.target)}/trends`),
    ]);
    Object.assign(state, { findings, trends });
    $('#empty').hidden = true;
    $('#content').hidden = false;
    renderHead(scan);
    renderKpis(scan);
    renderCharts(charts, trends, scan);
    renderTabs();
    renderTable();
    renderSources(scan);
    await refreshSidebar();
  }

  function renderHead(scan) {
    $('#scan-target').textContent = scan.target;
    $('#scan-meta').textContent = `scan #${scan.id} · ${fmtDate(scan.started_at)} · ${scan.target_type}`;
    const chip = $('#scan-status');
    chip.textContent = scan.status;
    chip.className = `chip ${scan.status}`;
    $('#export-json').href = `/api/scans/${scan.id}/export?format=json`;
    $('#export-csv').href = `/api/scans/${scan.id}/export?format=csv`;
    $('#kpis').hidden = $('#sources-panel').hidden = scan.status === 'queued' || scan.status === 'running';
    document.querySelectorAll('.chart-card, .data-panel').forEach((n) => (n.hidden = scan.status === 'queued' || scan.status === 'running'));
  }

  const KPI_DEFS = [
    ['subdomains', 'Subdomains', 'c-cyan'], ['certificates', 'Certificates', 'c-violet'], ['hosts', 'Hosts', 'c-green'],
    ['ports', 'Open ports', 'c-yellow'], ['vulns', 'Known CVEs', 'c-red'], ['emails', 'Emails exposed', 'c-magenta'],
  ];

  function renderKpis(scan) {
    const t = state.trends;
    const idx = t ? t.scan_ids.indexOf(scan.id) : -1;
    const prev = idx > 0 ? idx - 1 : -1;
    $('#kpis').replaceChildren(...KPI_DEFS.map(([key, label, cls]) => {
      const value = scan.summary[key] ?? 0;
      let delta = h('div', { class: 'delta', text: prev < 0 ? 'baseline scan' : '' });
      if (prev >= 0) {
        const diff = value - (t.series[key][prev] ?? 0);
        // for exposure metrics, an increase is worse; for the others it is just "growth"
        const moreIsWorse = key === 'vulns' || key === 'ports' || key === 'emails';
        const cls = diff === 0 ? '' : moreIsWorse ? (diff > 0 ? 'bad' : 'up') : (diff > 0 ? 'up' : 'down');
        delta = h('div', { class: `delta ${cls}`, text: diff === 0 ? '— no change' : `${diff > 0 ? '▲ +' : '▼ '}${diff} since previous` });
      }
      return h('div', { class: `panel kpi ${cls}` }, h('div', { class: 'label', text: label }), h('div', { class: 'value', text: value.toLocaleString() }), delta);
    }));
  }

  // -------------------------------------------------------------------- charts
  Chart.defaults.color = '#8e9cc7';
  Chart.defaults.borderColor = 'rgba(0,255,247,.10)';
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.font.size = 11;
  Chart.defaults.plugins.legend.labels.boxWidth = 10;
  Chart.defaults.plugins.tooltip.backgroundColor = 'rgba(6,8,24,.96)';
  Chart.defaults.plugins.tooltip.borderColor = C.cyan;
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.titleColor = C.cyan;
  Chart.defaults.maintainAspectRatio = false;

  function draw(id, config) {
    if (state.charts[id]) state.charts[id].destroy();
    state.charts[id] = new Chart(document.getElementById(id), config);
  }

  function gradient(ctx, color, h1 = 300) {
    const g = ctx.createLinearGradient(0, 0, 0, h1);
    g.addColorStop(0, color + '66');
    g.addColorStop(1, color + '00');
    return g;
  }

  const noData = (labels) => !labels || labels.length === 0;

  function renderCharts(charts, trends, scan) {
    // 1) trend over time (needs ≥1 point; shows markers if only one scan)
    const ctxT = document.getElementById('chart-trend').getContext('2d');
    const line = (key, label, color, extra = {}) => ({
      label, data: trends.series[key], borderColor: color, backgroundColor: color, pointBackgroundColor: color,
      pointBorderColor: '#04050d', pointRadius: 4, pointHoverRadius: 7, borderWidth: 2.2, tension: 0.35, ...extra,
    });
    draw('chart-trend', {
      type: 'line',
      data: {
        labels: trends.labels.map(fmtShort),
        datasets: [
          line('subdomains', 'Subdomains', C.cyan, { fill: true, backgroundColor: gradient(ctxT, C.cyan, 290) }),
          line('ports', 'Open ports', C.yellow), line('vulns', 'CVEs', C.red), line('emails', 'Emails', C.magenta),
          line('certificates', 'Certificates (right axis)', C.violet, { yAxisID: 'y1', borderDash: [6, 5], pointStyle: 'rectRot' }),
        ],
      },
      options: {
        interaction: { mode: 'index', intersect: false },
        scales: {
          y: { beginAtZero: true, grid: { color: 'rgba(0,255,247,.08)' }, ticks: { precision: 0 } },
          y1: { position: 'right', beginAtZero: true, grid: { drawOnChartArea: false }, ticks: { color: C.violet, precision: 0 } },
          x: { grid: { display: false } },
        },
        plugins: { legend: { position: 'bottom' } },
      },
    });
    const newSubs = scan.summary.new_subdomains || [];
    $('#trend-hint').replaceChildren(...(scan.summary.first_scan
      ? ['Baseline scan — run again later to see how the surface changes.']
      : [h('b', { text: `${scan.summary.new_subdomain_count || 0} new subdomain(s)` }), ' since the previous scan',
         newSubs.length ? ': ' + newSubs.slice(0, 4).join(', ') + (newSubs.length > 4 ? ' …' : '') : '.']));

    // 2) ports
    const ports = charts.ports;
    draw('chart-ports', {
      type: 'bar',
      data: { labels: ports.labels, datasets: [{ label: 'Hosts exposing port', data: ports.values,
        backgroundColor: ports.labels.map((_, i) => PALETTE[i % PALETTE.length] + 'cc'), borderColor: ports.labels.map((_, i) => PALETTE[i % PALETTE.length]), borderWidth: 1.5, borderRadius: 2 }] },
      options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } } },
    });

    // 3) certificate issuance timeline
    draw('chart-certs', {
      type: 'bar',
      data: { labels: charts.cert_timeline.labels, datasets: [{ label: 'Certificates issued', data: charts.cert_timeline.values, backgroundColor: C.magenta + 'aa', borderColor: C.magenta, borderWidth: 1.5, borderRadius: 2 }] },
      options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false }, ticks: { maxRotation: 60, autoSkip: true, maxTicksLimit: 8 } } } },
    });

    // 4) issuers doughnut
    draw('chart-issuers', {
      type: 'doughnut',
      data: { labels: charts.issuers.labels, datasets: [{ data: charts.issuers.values, backgroundColor: PALETTE.map((c) => c + 'bb'), borderColor: '#04050d', borderWidth: 2, hoverOffset: 8 }] },
      options: { cutout: '62%', plugins: { legend: { position: 'bottom' } } },
    });

    // 5) services
    draw('chart-services', {
      type: 'bar',
      data: { labels: charts.services.labels, datasets: [{ label: 'Services', data: charts.services.values, backgroundColor: C.violet + 'bb', borderColor: C.violet, borderWidth: 1.5, borderRadius: 2 }] },
      options: { indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } } },
    });

    // placeholders for empty series
    [['chart-ports', ports.labels], ['chart-certs', charts.cert_timeline.labels], ['chart-issuers', charts.issuers.labels], ['chart-services', charts.services.labels]]
      .forEach(([id, labels]) => { document.getElementById(id).parentElement.classList.toggle('muted', noData(labels)); });
  }

  // -------------------------------------------------------------------- tables
  const byType = (t) => state.findings.filter((f) => f.type === t);
  const srcTags = (d) => (d.sources || []).map((s) => h('span', { class: 'tag', text: s }));
  const link = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer nofollow', text });

  const TABS = {
    subdomains: {
      label: 'Subdomains', cols: ['Subdomain', 'First seen', 'Certs', 'Sources'],
      rows: () => { const fresh = new Set(state.scan.summary.new_subdomains || []);
        return byType('subdomain').map((f) => [h('span', null, f.value, ' ', fresh.has(f.value) ? h('span', { class: 'tag new', text: 'new' }) : null, f.data.wildcard ? h('span', { class: 'tag', text: 'wildcard' }) : null),
          f.data.first_seen || '—', f.data.cert_count ?? '—', srcTags(f.data)]); },
    },
    certificates: {
      label: 'Certificates', cols: ['crt.sh ID', 'Common name', 'Issuer', 'Valid from', 'Valid to'],
      rows: () => byType('certificate').map((f) => [/^\d+$/.test(f.value) ? link(`https://crt.sh/?id=${f.value}`, f.value) : f.value,
        f.data.common_name || '—', f.data.issuer || '—', f.data.not_before || '—', f.data.not_after || '—']),
    },
    ports: {
      label: 'Ports', cols: ['Host', 'Port', 'Service', 'Banner'],
      rows: () => byType('port').sort((a, b) => a.data.ip.localeCompare(b.data.ip) || a.data.port - b.data.port).map((f) => [f.data.ip, `${f.data.port}/${f.data.transport}`,
        [f.data.product, f.data.version].filter(Boolean).join(' ') || '—', f.data.banner || '—']),
    },
    vulns: {
      label: 'CVEs', cols: ['CVE', 'Host', 'Note'],
      rows: () => byType('vuln').map((f) => [/^CVE-\d{4}-\d{4,}$/i.test(f.value) ? link(`https://nvd.nist.gov/vuln/detail/${f.value}`, f.value) : f.value, f.data.ip || '—',
        h('span', { class: 'tag warn', text: 'unverified' }), ' Reported by Shodan from banners/CPEs — not confirmed exploitable.']),
    },
    emails: {
      label: 'Emails', cols: ['Address', 'Type', 'Scope', 'Sources', 'Found via'],
      rows: () => byType('email').map((f) => [f.value, f.data.role_based ? 'role-based' : 'personal',
        f.data.on_target_domain ? h('span', { class: 'tag warn', text: 'target domain' }) : h('span', { class: 'tag', text: 'third party' }), srcTags(f.data), f.data.via || '—']),
    },
    hosts: {
      label: 'Hosts', cols: ['IP', 'Org', 'Country', 'OS', 'Hostnames', 'Tags'],
      rows: () => byType('host').map((f) => [f.value, f.data.org || '—', f.data.country || '—', f.data.os || '—', (f.data.hostnames || []).join(', ') || '—', (f.data.tags || []).join(', ') || '—']),
    },
    whois: {
      label: 'WHOIS', cols: ['Field', 'Value'],
      rows: () => { const f = byType('whois')[0]; if (!f) return [];
        const d = f.data, v = (x) => (Array.isArray(x) ? x.join(', ') : x);
        const expiry = d.days_to_expiry != null ? `${d.expires || ''}  (${d.days_to_expiry} days left)` : d.expires;
        return [['Domain / IP', f.value], ['Registrar', d.registrar], ['Created', d.created], ['Updated', d.updated], ['Expires', expiry],
          ['Name servers', v(d.nameservers)], ['Status', v(d.status)], ['DNSSEC', d.dnssec == null ? null : d.dnssec ? 'signed' : 'unsigned'],
          ['Network', d.network_name], ['Range', d.range], ['CIDR', v(d.cidr)], ['Country', d.country], ['Protocol', d.source_protocol]]
          .filter(([, val]) => val != null && val !== '').map(([k, val]) => [k, val]); },
    },
  };

  function renderTabs() {
    $('#tabs').replaceChildren(...Object.entries(TABS).map(([key, t]) => {
      const n = key === 'whois' ? '' : TABS[key].rows().length;
      return h('button', { class: 'tab', role: 'tab', type: 'button', 'aria-selected': String(state.tab === key),
        onclick: () => { state.tab = key; state.filter = ''; $('#filter').value = ''; renderTabs(); renderTable(); } },
        t.label, n !== '' ? h('span', { class: 'n', text: n }) : null);
    }));
  }

  const cellText = (c) => (c instanceof Node ? c.textContent : String(c ?? ''));

  function renderTable() {
    const tab = TABS[state.tab];
    const all = tab.rows();
    const q = state.filter.trim().toLowerCase();
    const rows = q ? all.filter((r) => r.some((c) => cellText(Array.isArray(c) ? c.map(cellText).join(' ') : c).toLowerCase().includes(q))) : all;
    $('#table thead').replaceChildren(h('tr', null, ...tab.cols.map((c) => h('th', { text: c }))));
    $('#table tbody').replaceChildren(...(rows.length
      ? rows.slice(0, 1000).map((r) => h('tr', null, ...r.map((c) => h('td', null, c))))
      : [h('tr', null, h('td', { class: 'empty-row', colspan: tab.cols.length, text: q ? 'No rows match the filter.' : 'Nothing found for this category.' }))]));
    $('#row-count').textContent = `${rows.length}${rows.length !== all.length ? ` / ${all.length}` : ''} rows`;
  }

  function renderSources(scan) {
    const entries = Object.entries(scan.summary.sources || {});
    $('#sources').replaceChildren(...entries.map(([name, s]) => h('div', { class: 'src ' + (s.error ? 'err' : s.skipped ? 'skip' : 'ok') },
      h('div', { class: 'n', text: `${s.error ? '✖' : s.skipped ? '○' : '✔'} ${name}` }),
      h('div', { class: 'd', text: s.error || s.note || `${s.count} item(s) reported` }))));
  }

  // ---------------------------------------------------------------------- init
  $('#filter').addEventListener('input', (e) => { state.filter = e.target.value; renderTable(); });

  $('#scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('#target'), btn = $('#scan-btn');
    btn.disabled = true; btn.textContent = 'SCANNING…';
    try {
      const scan = await api('/api/scans', { method: 'POST', body: JSON.stringify({ target: input.value }) });
      input.value = '';
      await selectScan(scan.id);
    } catch (err) {
      banner(err.message, 'error');
      btn.disabled = false; btn.textContent = 'INITIATE SCAN';
    }
  });

  $('#delete-scan').addEventListener('click', async () => {
    if (!state.scan || !confirm(`Delete scan #${state.scan.id} for ${state.scan.target}?`)) return;
    await api(`/api/scans/${state.scan.id}`, { method: 'DELETE' });
    toast('Scan deleted');
    state.scan = null;
    await boot();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && !/^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName)) { e.preventDefault(); $('#target').focus(); }
  });

  async function boot() {
    try {
      await loadConfig();
      const scans = await refreshSidebar();
      const done = scans.find((s) => s.status === 'completed') || scans[0];
      if (done) await selectScan(done.id);
      else { $('#empty').hidden = false; $('#content').hidden = true; }
    } catch (err) {
      banner(`Cannot reach the API: ${err.message}`, 'error');
    }
  }
  boot();
})();
