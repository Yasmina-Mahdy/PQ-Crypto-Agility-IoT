/* PoC Demo screen: a live control panel. The page draws what the bridge sends and nothing else: the scenario buttons'
 * state, the stage (from the reducer's state), the live log (the raw lines), the metrics and the status bar. A value the
 * logs have not produced yet is shown as "—". Nothing animates on a timer.
 *
 *   /            from GET /events (Server-Sent Events: snapshot, log, scenario)
 *   /?state=F    render one saved bridge --dump file and nothing else (visual checks)
 * Each region is re-rendered only when its HTML changes.
 */
'use strict';

const B = '#3E6FA8', A = '#D9822B';

let snap = null;
let scn = null;
let connected = false;
const prev = {};

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function set(id, html) {
  if (prev[id] === html) return;
  const el = document.getElementById(id);
  if (el) el.innerHTML = html;
  prev[id] = html;
}
function ensureChildren(parentId, n, prefix) {
  const p = document.getElementById(parentId);
  while (p.children.length < n) { const d = document.createElement('div'); d.id = prefix + p.children.length; p.appendChild(d); }
  while (p.children.length > n) { const last = p.lastElementChild; delete prev[last.id]; p.removeChild(last); }
}
const topo = () => (snap && snap.topology) || {};
function dname(cert) {
  const t = topo();
  for (const d of (t.devices || [])) if (d.cert === cert) return d.display || cert;
  for (const v of (t.servers || [])) if (v.cert === cert) return v.display || cert;
  return cert || '?';
}
function fmtRho(x) {
  if (x === null || x === undefined || x === '') return '—';
  x = Number(x);
  if (x >= 10) return x.toFixed(1);
  if (x >= 0.1) return x.toFixed(2);
  if (x === 0) return '0';
  return Number(x.toPrecision(2)).toString();
}
const num = (v) => v !== null && v !== undefined && isFinite(Number(v));
function fmtMs(ms) { if (!num(ms)) return '—'; ms = Number(ms); return ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : (ms >= 100 ? Math.round(ms) : ms.toFixed(1)) + ' ms'; }
function fmtUs(v) { if (!num(v)) return '—'; v = Number(v); return (v >= 100 ? Math.round(v) : v.toFixed(1)) + ' µs'; }
function fmtRate(v) { if (!num(v)) return '—'; v = Number(v); return v >= 1024 ? (v / 1024).toFixed(1) + ' kB/s' : Math.round(v) + ' B/s'; }
function fmtRec(v) { return num(v) ? (Number(v) >= 10 ? Math.round(v) : Number(v).toFixed(1)) + ' rec/s' : '—'; }
const mode = (m) => (m === 'pq' ? 'PQ' : m === 'classical' ? 'Classical' : m || '?');

// ── look-up tables (from the mockup) ──────────────────────────────────────────────────────────────────────────
const CH = {
  cl: ['Classical OK', 'background:#E3ECF6;color:#2F5C91'],
  pq: ['PQ', 'background:#F8E7D2;color:#94500B'],
  ride: ['on PQ session', 'background:#FBF1E5;color:#94500B'],
  held: ['held', 'background:#FFFFFF;color:#94500B;outline:1px dashed #D9822B;outline-offset:-1px'],
  deciding: ['deciding…', 'background:rgba(61,61,61,.06);color:#3D3D3D;outline:1px dashed #7A8591;outline-offset:-1px'],
  jev: ['JEV labelling…', 'background:rgba(61,61,61,.06);color:#3D3D3D;outline:1px dashed #7A8591;outline-offset:-1px'],
  ref: ['needs PQ', 'background:#F5DDD9;color:#8A2E24'],
  closed: ['closed', 'background:rgba(61,61,61,.06);color:#7A8591']
};
const PILL = {
  off: ['OFFLINE', 'background:rgba(61,61,61,.08);color:#535A63'],
  hs: ['HANDSHAKE', 'background:#3D3D3D;color:#FFFFFF'],
  deciding: ['DECIDING', 'background:#3D3D3D;color:#FFFFFF'],
  cl: ['CLASSICAL', 'background:#E3ECF6;color:#2F5C91'],
  rekey: ['UPGRADING', 'background:#D9822B;color:#2B1703'],
  pq: ['PQ', 'background:#F8E7D2;color:#94500B'],
  ref: ['REFUSED', 'background:#F5DDD9;color:#8A2E24'],
  closed: ['DISCONNECTED', 'background:rgba(61,61,61,.08);color:#535A63']
};
const LINE = { off: [3, 'dashed', 'transparent'], closed: [3, 'dashed', 'transparent'], hs: [3, 'dashed', '#7A8591'], deciding: [3, 'dashed', '#7A8591'], cl: [3, 'solid', B], rekey: [5, 'dashed', A], pq: [6, 'solid', A], ref: [3, 'dashed', '#A33A2E'] };
const STATUS_CODE = { offline: 'off', closed: 'closed', handshake: 'hs', deciding: 'deciding', classical: 'cl', rekey: 'rekey', pq: 'pq', refused: 'ref' };
const CHIP_ICON = '<svg width="20" height="20" viewBox="0 0 28 28" aria-hidden="true" fill="none" stroke="#3D3D3D" stroke-width="1.8"><rect x="7" y="7" width="14" height="14" rx="2"></rect><path d="M11 3v4M17 3v4M11 21v4M17 21v4M3 11h4M3 17h4M21 11h4M21 17h4"></path></svg>';
const CLOUD_ICON = '<svg width="22" height="22" viewBox="0 0 26 26" aria-hidden="true" fill="none" stroke="#3D3D3D" stroke-width="1.8"><path d="M7 19h12a5 5 0 0 0 .5-10A7 7 0 0 0 6 10a4.5 4.5 0 0 0 1 9z"></path></svg>';
const X_ICON = (sz) => `<svg width="${sz}" height="${sz}" viewBox="0 0 12 12" aria-hidden="true" stroke="#FFFFFF" stroke-width="2.4" stroke-linecap="round"><path d="M2 2l8 8M10 2l-8 8"></path></svg>`;

// ── scenario buttons ─────────────────────────────────────────────────────────────────────────────────────────
function renderScenarios() {
  const steps = (scn && scn.steps) || [];
  if (!steps.length) {
    set('scn', '<div style="grid-column:1/-1;display:flex;align-items:center;font-size:13px;color:#535A63">' +
      (snap && !snap.live ? 'Replay (developer tool): the scenario buttons are off.' : 'No scenarios configured.') + '</div>');
    return;
  }
  const live = !snap || snap.live !== false;
  set('scn', steps.map((s) => {
    let cls = s.status, st;
    if (s.status === 'running') st = 'running… ' + (s.dur_ms != null ? (s.dur_ms / 1000).toFixed(1) + ' s' : '') + (s.waiting_for && s.waiting_for.length ? ' · waiting for ' + s.waiting_for[0] : '');
    else if (s.status === 'done') st = '✓ done in ' + fmtMs(s.dur_ms);
    else if (s.status === 'failed') st = s.error || 'failed';
    else if (s.blocked) { st = s.blocked; cls = 'idle blocked'; }
    else st = 'ready';
    const badge = s.status === 'running' ? '<span class="spin" aria-hidden="true"></span>' : s.status === 'done' ? '✓' : s.status === 'failed' ? '✗' : s.id;
    const dis = !live || !s.enabled;
    return `<button type="button" class="sb ${cls}" data-n="${s.id}" ${dis ? 'disabled' : ''} title="${esc(s.status === 'failed' ? (s.error || '') : s.title)}">` +
      `<span class="no">${badge}</span><b>${esc(s.title)}</b><span class="st">${esc(st)}</span></button>`;
  }).join(''));
}

// ── metrics ──────────────────────────────────────────────────────────────────────────────────────────────────
function spark(pts, w, h, t1) {
  if (!pts || pts.length < 2) return `<svg class="spark" width="${w}" height="${h}" aria-hidden="true"><line x1="0" y1="${h - 1}" x2="${w}" y2="${h - 1}" stroke="#C9CED4" stroke-width="1"/></svg>`;
  const t0 = t1 - 60000;
  const mx = Math.max(1e-9, ...pts.map((p) => p[1] || 0));
  const xy = pts.map((p) => `${(Math.max(0, p[0] - t0) / 60000 * w).toFixed(1)},${(h - 1 - (p[1] || 0) / mx * (h - 3)).toFixed(1)}`).join(' ');
  return `<svg class="spark" width="${w}" height="${h}" aria-hidden="true"><polyline points="${xy}" fill="none" stroke="#3E6FA8" stroke-width="1.4"/></svg>`;
}

function tile(title, src, rows, extra) {
  const body = rows.length ? rows.map((r) => `<div class="r"><span>${esc(r[0])}</span><b>${esc(r[1])}</b></div>`).join('') : '<div class="none">—</div>';
  return `<div class="mt"><div class="k"><span>${title}</span><i>${esc(src)}</i></div>${body}${extra || ''}</div>`;
}

function renderMetrics(s) {
  const m = s.metrics || {};
  // handshake: newest per device
  const hs = {};
  (m.handshakes || []).forEach((h) => { hs[h.peer || '?'] = h; });
  const hsRows = Object.values(hs).slice(-3).map((h) => [dname(h.peer) + (h.kem ? ' ' + mode(h.kem) : ''), fmtMs(h.ms)]);
  // rekey
  const rk = {};
  (m.rekeys || []).forEach((r) => { rk[r.device] = r; });
  const rkRows = Object.values(rk).slice(-3).map((r) => [dname(r.device) + ' → ' + mode(r.kem), fmtMs(r.ms)]);
  // crypto
  const hal = Object.values(m.hal || {}).sort((a, b) => (a.engine + a.backend).localeCompare(b.engine + b.backend));
  const halRows = hal.slice(0, 3).map((h) => [`${h.engine} · ${h.backend}`, `p50 ${fmtUs(h.p50_us)} · p95 ${fmtUs(h.p95_us)}`]);
  // throughput: per stream (rx + tx together), total
  const T = s.t || 0;
  const per = {};
  Object.entries(m.traffic || {}).forEach(([k, v]) => {
    const id = v.sess + '/' + v.stream;
    const o = per[id] || (per[id] = { device: v.device, type: v.type, rate: null, rec: null, hist: {} });
    if (num(v.rate)) { o.rate = (o.rate || 0) + v.rate; }
    if (num(v.rate_rec)) { o.rec = (o.rec || 0) + v.rate_rec; }
    ((m.traffic_hist || {})[k] || []).forEach((p) => { const b = Math.floor(p[0] / 1000) * 1000; o.hist[b] = (o.hist[b] || 0) + (p[1] || 0); });
  });
  const streams = Object.values(per);
  const tot = (m.total_hist || []).slice(-1)[0];
  const totHist = {};
  (m.total_hist || []).forEach((p) => { totHist[Math.floor(p[0] / 1000) * 1000] = p; });
  const totPts = Object.keys(totHist).sort((a, b) => a - b).map((b) => totHist[b]);
  const left = `<div><div class="k"><span>THROUGHPUT</span><i>[STATS] traffic · bridge clock</i></div>` +
    (tot ? `<div class="big">${fmtRate(tot[1])}</div><div class="r"><span>${fmtRec(tot[2])} · total</span></div>${spark(totPts, 150, 20, T)}` : '<div class="none">—</div>') + '</div>';
  const right = '<div>' + (streams.length ? streams.slice(-4).map((o) => {
    const pts = Object.keys(o.hist).sort((a, b) => a - b).map((b) => [Number(b), o.hist[b]]);
    return `<div class="r"><span>${esc(dname(o.device))} ${esc(o.type || '')}</span><span style="display:flex;gap:6px;align-items:center"><b>${fmtRate(o.rate)}</b>${spark(pts, 44, 12, T)}</span></div>`;
  }).join('') : '<div class="none" style="margin-top:14px">—</div>') + '</div>';
  // JEV labelling time
  const jobs = Object.values((s.jev || {}).jobs || {}).filter((j) => num(j.ms)).slice(-3).map((j) => [j.proposed || '?', fmtMs(j.ms)]);
  const h = [
    tile('HANDSHAKE', 'gateway · [STATS] handshake', hsRows),
    tile('REKEY LATENCY', 'gateway · "rekeyed in N ms"', rkRows),
    tile('CRYPTO CALLS', 'gateway · [STATS] hal', halRows),
    `<div class="mt tp">${left}${right}</div>`,
    tile('JEV LABELLING', 'jev_start → jev_done lines', jobs)
  ];
  set('metrics', h.join(''));
}

// ── devices ──────────────────────────────────────────────────────────────────────────────────────────────────
function streamChip(d, st, jev) {
  const name = st.type + (st.jev ? ' · new' : '');
  let c, txt;
  switch (st.status) {
    case 'jev': c = 'jev'; txt = jev.status === 'down' ? 'held · JEV down' : (jev.status === 'labelling' ? 'JEV labelling…' : 'waiting for JEV'); break;
    case 'held': c = 'held'; txt = d.status === 'rekey' ? 'held · upgrading' : 'held · ρ ' + fmtRho(st.rho); break;
    case 'accepted': c = st.mode === 'pq' ? 'pq' : (d.kem === 'pq' ? 'ride' : 'cl'); break;
    case 'refused': c = 'ref'; txt = st.reason_code === 'peer_cannot_pq' ? 'needs PQ' : 'refused'; break;
    case 'closed': c = 'closed'; break;
    default: c = 'deciding';
  }
  return { name, status: txt || CH[c][0], style: CH[c][1] };
}

function devGeo(n) {
  if (n <= 3) return { pitch: 164, h: 120, top0: 56 };
  const pitch = 448 / n;
  return { pitch, h: Math.max(36, Math.floor(pitch - 8)), top0: 56 };
}

function renderDevices(s) {
  const names = s.device_order || [];
  const g = devGeo(names.length);
  ensureChildren('devs', names.length, 'dev');
  set('empty', names.length ? '' : 'No device has connected yet. Use the buttons above.');
  names.forEach((name, i) => {
    const d = s.devices[name];
    const code = STATUS_CODE[d.status] || 'off';
    const top = g.top0 + i * g.pitch, cy = Math.round(top + g.h / 2);
    const L = LINE[code];
    let html = `<span class="ln" aria-hidden="true" style="left:256px;width:64px;top:${cy - L[0] / 2}px;border-top:${L[0]}px ${L[1]} ${L[2]}"></span>`;
    if (code === 'ref') html += `<span style="position:absolute;left:274px;top:${cy - 14}px;width:28px;height:28px;border-radius:50%;background:#A33A2E;display:flex;align-items:center;justify-content:center">${X_ICON(12)}</span>`;
    const streams = (d.stream_order || []).map((k) => streamChip(d, d.streams[k], s.jev));
    const live = streams.filter((x) => x.status !== 'needs PQ' && x.status !== 'refused' && x.status !== 'closed').length;
    if (live > 0 && code !== 'ref' && g.h >= 60) html += `<span class="cnt" style="top:${cy - 26}px">${live} stream${live === 1 ? '' : 's'}</span>`;
    if ((d.up || d.down) && code !== 'ref' && g.h >= 60) html += `<span class="cnt" style="top:${cy + 8}px;font-weight:500;color:#535A63">↑${d.up} ↓${d.down}</span>`;
    let card = 'background:rgba(255,255,255,.85);border:1px solid rgba(61,61,61,.15)';
    if (code === 'off' || code === 'closed') card = 'background:rgba(255,255,255,.3);border:1px dashed #9AA3AD;opacity:.55';
    const P = PILL[code];
    const role = d.cls || '';
    const compact = g.h < 100;
    let body = `<span class="row"><span class="who">${CHIP_ICON}<span style="min-width:0"><b>${esc(dname(name))}</b>${role && !compact ? '<br><span class="role">' + esc(role) + '</span>' : ''}</span></span><span class="pill" style="${P[1]}">${P[0]}</span></span>`;
    if (compact) {
      const pq = streams.filter((x) => x.status === 'PQ').length;
      body += `<span class="muted">${streams.length ? streams.length + ' stream' + (streams.length === 1 ? '' : 's') + (pq ? ' · ' + pq + ' PQ' : '') : (code === 'off' ? '' : 'no data streams yet')}</span>`;
    } else {
      const fit = Math.max(1, Math.floor((g.h - 44) / 25));
      if (!streams.length && code !== 'off' && code !== 'closed') body += '<span class="muted">no data streams yet</span>';
      const shown = streams.length > fit ? streams.slice(0, fit - 1) : streams;
      for (const st of shown) body += `<span class="schip" style="${st.style}"><span>${esc(st.name)}</span><b>${esc(st.status)}</b></span>`;
      if (streams.length > fit) body += `<span class="muted">+${streams.length - shown.length} more stream${streams.length - shown.length === 1 ? '' : 's'}</span>`;
    }
    html += `<div class="card${compact ? ' compact' : ''}" style="top:${top}px;height:${g.h}px;${card}">${body}</div>`;
    set('dev' + i, html);
  });
}

// ── gateway modules ──────────────────────────────────────────────────────────────────────────────────────────
function hwEvidence(s) {
  const hal = Object.values((s.metrics || {}).hal || {});
  const aesHw = s.gateway.aes_backend === 'hardware' || s.gateway.aes_backend === 'axi-lite' ||
    hal.some((h) => h.engine === 'aes' && h.backend !== 'software' && (h.calls || 0) > 0);
  const aesSw = s.gateway.aes_backend === 'software' || (hal.length > 0 && !aesHw);
  const kecHw = s.gateway.keccak_backend === 'FPGA' || hal.some((h) => h.engine === 'keccak' && h.backend !== 'software' && (h.calls || 0) > 0);
  const kecSw = s.gateway.keccak_backend === 'software' && !kecHw;
  return { aesHw, aesSw, kecHw, kecSw };
}

function renderModules(s, M) {
  M = M || {};
  const hw = hwEvidence(s);
  const devs = Object.values(s.devices || {});
  const nSess = devs.filter((d) => ['classical', 'pq', 'rekey'].includes(d.status)).length;
  const nStreams = devs.reduce((a, d) => a + (d.stream_order || []).filter((k) => ['accepted', 'held', 'jev'].includes(d.streams[k].status)).length, 0);
  const nRef = devs.filter((d) => d.status === 'refused').length;
  const sessDef = `${nSess} session${nSess === 1 ? '' : 's'}` + (nStreams ? ` · ${nStreams} stream${nStreams === 1 ? '' : 's'}` : '') + (nRef ? ` · ${nRef} refused` : '');
  const mod = (x, y, w, h, title, act, txt, extra = '') =>
    `<div class="mod ${act ? 'on' : 'off'}" style="left:${x}px;top:${y}px;width:${w}px;height:${h}px;${extra}"><b>${title}</b><span>${esc(txt)}</span></div>`;
  const aesOn = !!M.aes && !hw.aesSw, kecOn = !!M.kec && !hw.kecSw;
  const swOn = (!!M.aes && hw.aesSw) || (!!M.kec && hw.kecSw);
  const where = (hwOk, swKnown) => hwOk ? 'FPGA' : (swKnown ? 'software' : '—');
  let html = '';
  html += mod(340, 92, 320, 58, 'Sessions · handshake', !!M.sess, M.sess || sessDef);
  html += mod(340, 160, 320, 58, 'Risk engine · registry + ρ', !!M.risk, M.risk || '—');
  html += mod(340, 228, 320, 58, 'Crypto API · hardware or software', !!M.hal, M.hal || '—');
  html += '<div class="fpga-frame"></div><div class="fpga-lab">FPGA</div>';
  html += mod(352, 324, 142, 80, 'AES-GCM', aesOn, aesOn ? 'records' : where(hw.aesHw, hw.aesSw), 'padding:10px 12px;border-radius:10px');
  html += mod(506, 324, 142, 80, 'Keccak', kecOn, kecOn ? 'PQ key maths' : where(hw.kecHw, hw.kecSw), 'padding:10px 12px;border-radius:10px');
  const swTxt = (hw.aesSw || hw.kecSw) ? 'in use: ' + [hw.aesSw ? 'AES-GCM' : '', hw.kecSw ? 'Keccak' : ''].filter(Boolean).join(' + ') : '—';
  html += `<div class="mod ${swOn ? 'on' : 'off'}" style="left:340px;top:428px;width:320px;height:44px;padding:0 14px;border-radius:10px;flex-direction:row;align-items:center;justify-content:space-between;font-size:13px"><b style="font-size:13px">Software fallback</b><span>${esc(swTxt)}</span></div>`;
  set('gw-mods', html);
}

// ── servers and JEV ──────────────────────────────────────────────────────────────────────────────────────────
function srvGeo(n) {
  if (n <= 2) return { top0: 80, pitch: 156, h: 96 };
  const pitch = 320 / n;
  return { top0: 80, pitch, h: Math.max(56, Math.floor(pitch - 10)) };
}

function renderServers(s) {
  const names = s.server_order || [];
  const g = srvGeo(names.length);
  ensureChildren('srvs', names.length, 'srv');
  names.forEach((name, i) => {
    const v = s.servers[name];
    const top = g.top0 + i * g.pitch;
    const yC = top + Math.round(g.h * 0.375), yQ = top + Math.round(g.h * 0.667);
    const st = v.links;
    const line = (y, w, c, vis, dashed) => `<span class="ln" aria-hidden="true" style="left:680px;width:80px;top:${y - w / 2}px;border-top:${w}px ${dashed ? 'dashed' : 'solid'} ${vis ? c : 'transparent'}"></span>`;
    let html = line(yC, 3, st.classical === 'opening' ? '#7A8591' : B, st.classical !== 'down', st.classical === 'opening');
    html += line(yQ, 6, st.pq === 'opening' ? '#7A8591' : A, st.pq !== 'down', st.pq === 'opening');
    const rx = (v.rx.classical || 0) + (v.rx.pq || 0);
    const on = st.classical !== 'down' || st.pq !== 'down' || rx > 0;
    const txt = st.pq === 'up' && st.classical === 'up' ? 'Classical + PQ links' : st.pq === 'up' ? 'PQ link' : st.classical === 'up' ? 'Classical link'
      : (st.pq === 'opening' || st.classical === 'opening') ? 'connecting…' : (rx ? 'idle (link closed)' : 'no link yet');
    const cnt = rx ? `received ${rx} (Classical ${v.rx.classical || 0} · PQ ${v.rx.pq || 0})` : '';
    html += `<div class="srv ${on ? 'on-card' : 'off-card'}" style="top:${top}px;height:${g.h}px"><span style="display:flex;align-items:center;gap:8px">${CLOUD_ICON}<b style="font-size:15px">${esc(dname(name))}</b></span><span class="t">${esc(txt)}</span>${cnt && g.h >= 80 ? '<span class="t">' + esc(cnt) + '</span>' : ''}</div>`;
    set('srv' + i, html);
  });
}

function renderJev(s) {
  const j = s.jev || {};
  const t = topo().jev || {};
  if (j.on !== true) { set('jev', ''); return; }
  const busy = j.status === 'labelling';
  const down = j.status === 'down';
  let html = `<span class="ln" aria-hidden="true" style="left:680px;top:458px;width:80px;border-top:3px dashed ${busy ? '#3D3D3D' : (down ? '#A33A2E' : 'rgba(61,61,61,.2)')}"></span>`;
  const card = busy ? 'background:#FFFFFF;border:2px solid #3D3D3D' : 'background:rgba(255,255,255,.4);border:1px dashed #9AA3AD';
  const where = t.where ? ' · ' + t.where : '';
  const txt = busy ? 'labelling…' + where : down ? 'not answering' : (j.labelled ? `labelled ${j.labelled} new type${j.labelled === 1 ? '' : 's'}` : 'idle' + where);
  html += `<div class="srv" style="top:418px;height:80px;padding:12px 14px;justify-content:center;gap:2px;${card}"><b style="font-size:14px">${esc(t.display || 'JEV labeller')}</b><span class="t">${esc(txt)}</span></div>`;
  set('jev', html);
}

// ── status bar and header ────────────────────────────────────────────────────────────────────────────────────
function renderStatus() {
  if (!snap) return;
  const st = snap.status || {};
  const dot = (c) => `<span class="dot" style="background:${c}"></span>`;
  const gw = st.gateway_up === true ? dot('#6FCF7A') + 'gateway up' : st.gateway_up === false ? dot('#E5604F') + 'gateway down' : dot('#9AA3AD') + 'gateway ?';
  const sc = (st.streams || {});
  const j = st.jev || {};
  const jtxt = j.on === false ? 'off' : j.on === null ? '—' : j.status + (j.labelled ? ` · ${j.labelled} labelled` : '');
  const f = st.fact;
  set('bar',
    `<div class="row1"><span>${snap.live === false ? dot('#E8C86A') + 'replay' : (connected ? dot('#6FCF7A') + 'LIVE' : dot('#E5604F') + 'disconnected')}</span>` +
    `<span title="${esc(st.gateway_why || '')}">${gw}</span>` +
    `<span>${st.sessions || 0} session${st.sessions === 1 ? '' : 's'}</span>` +
    `<span>streams: Classical ${sc.classical || 0} <span class="sp">·</span> PQ ${sc.pq || 0} <span class="sp">·</span> held ${sc.held || 0} <span class="sp">·</span> refused ${sc.refused || 0}</span>` +
    `<span>JEV: ${esc(jtxt)}</span></div>` +
    `<div class="fact">${f ? esc(f.text) : '—'}</div>`);
  const chip = document.getElementById('src-chip');
  const c = snap.live === false ? '#E8C86A' : (connected ? '#3C7A3F' : '#A33A2E');
  const h = `<span class="dot" style="background:${c}"></span>${snap.live === false ? 'REPLAY (developer tool)' : (connected ? 'LIVE' : 'disconnected')}`;
  if (prev['chip'] !== h) { chip.innerHTML = h; prev['chip'] = h; }
  const rb = document.getElementById('btn-reset');
  rb.hidden = snap.live === false;
}

function render() {
  if (!snap) return;
  const s = snap.state;
  renderStatus();
  renderScenarios();
  renderMetrics(s);
  renderDevices(s);
  renderModules(s, snap.modules);
  renderServers(s);
  renderJev(s);
}

// ── live log ─────────────────────────────────────────────────────────────────────────────────────────────────
const GROUPS = [['all', 'all'], ['gateway', 'gateway'], ['servers', 'servers'], ['devices', 'devices'], ['jev', 'jev']];
let logLines = [];
let logEpoch = null;
let filt = 'all';
let hideStats = false;
let hover = false;
const LOG_MAX = 2500;
const groupOf = (src) => (src === 'gateway' ? 'gateway' : /^server/.test(src) ? 'servers' : /^dev/.test(src) ? 'devices' : src === 'jev' ? 'jev' : 'other');
const logEl = () => document.getElementById('log');

function lineHtml(e) {
  const c = e.cls || '';
  return `<div class="ln2 c-${c}" data-g="${groupOf(e.src)}" title="${esc(e.raw)}"><span class="ts">${esc(e.ts || '')}</span> <span class="sr">[${esc(e.src)}]</span> ${esc(e.raw)}</div>`;
}
function visible(e) {
  if (hideStats && e.cls === 'stats') return false;
  return filt === 'all' || groupOf(e.src) === filt;
}
function renderFilter() {
  const h = GROUPS.map((g) => `<button type="button" data-f="${g[0]}" class="${filt === g[0] ? 'on' : ''}">${g[1]}</button>`).join('') +
    `<button type="button" data-stats="1" class="${hideStats ? 'on' : ''}" title="Hide the [STATS] lines">no stats</button>`;
  set('log-filter', h);
}
function rebuildLog() {
  logEl().innerHTML = logLines.filter(visible).map(lineHtml).join('');
  stick(true);
}
function stick(force) {
  const el = logEl();
  if (force || (!hover && el.dataset.pinned !== '0')) el.scrollTop = el.scrollHeight;
}
function onLog(msg) {
  const el = logEl();
  if (logEpoch !== null && msg.epoch !== logEpoch) { logLines = []; el.innerHTML = ''; }
  logEpoch = msg.epoch;
  if (!msg.lines.length) return;
  logLines = logLines.concat(msg.lines);
  if (logLines.length > LOG_MAX) logLines = logLines.slice(-LOG_MAX);
  el.insertAdjacentHTML('beforeend', msg.lines.filter(visible).map(lineHtml).join(''));
  while (el.childElementCount > LOG_MAX) el.removeChild(el.firstChild);
  stick(false);
  logState();
}
function logState() {
  const shown = logLines.filter(visible).length;
  set('log-state', `${shown} line${shown === 1 ? '' : 's'}${hover ? ' · paused while you point at it' : ''}`);
}

// ── wiring ───────────────────────────────────────────────────────────────────────────────────────────────────
const STATIC = new URLSearchParams(location.search).get('state');
function post(msg) {
  if (STATIC) return Promise.resolve();
  return fetch('/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(msg) }).then((r) => r.json()).catch((e) => ({ ok: false, error: String(e) }));
}
document.getElementById('scn').onclick = (e) => {
  const b = e.target.closest('[data-n]');
  if (b && !b.disabled) post({ action: 'run', scenario: +b.dataset.n });
};
document.getElementById('btn-reset').onclick = () => post({ action: 'reset' });
document.getElementById('log-filter').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.f) filt = b.dataset.f;
  if (b.dataset.stats) hideStats = !hideStats;
  renderFilter();
  rebuildLog();
  logState();
};
const lg = logEl();
lg.addEventListener('mouseenter', () => { hover = true; logState(); });
lg.addEventListener('mouseleave', () => { hover = false; stick(true); logState(); });
lg.addEventListener('scroll', () => { lg.dataset.pinned = (lg.scrollHeight - lg.scrollTop - lg.clientHeight < 24) ? '1' : '0'; });
document.addEventListener('keydown', (e) => {
  if (e.key === 'f' || e.key === 'F') { if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {}); else document.exitFullscreen(); }
});

function fit() {
  const sc = Math.min(innerWidth / 1600, innerHeight / 900);
  const st = document.getElementById('stage');
  st.style.transform = 'scale(' + sc + ')';
  st.style.left = ((innerWidth - 1600 * sc) / 2) + 'px';
  st.style.top = ((innerHeight - 900 * sc) / 2) + 'px';
}
addEventListener('resize', fit);
fit();
renderFilter();

if (STATIC) {
  fetch(STATIC).then((r) => r.json()).then((j) => {
    snap = j; scn = j.scenarios; connected = true;
    render();
    if (j.log) onLog({ epoch: 0, lines: j.log });
  });
} else {
  const conn = document.getElementById('conn');
  const open = () => {
    const es = new EventSource('/events');
    es.onopen = () => { connected = true; conn.hidden = true; render(); };
    es.addEventListener('snapshot', (m) => { snap = JSON.parse(m.data); if (snap.scenarios) scn = snap.scenarios; render(); });
    es.addEventListener('scenario', (m) => { scn = JSON.parse(m.data); renderScenarios(); });
    es.addEventListener('log', (m) => onLog(JSON.parse(m.data)));
    es.onerror = () => { connected = false; conn.hidden = false; render(); };
  };
  open();
}
