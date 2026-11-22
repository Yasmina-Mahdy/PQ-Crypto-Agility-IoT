/* PoC Demo screen: renders the bridge's snapshot (state + story + controls). No build step, no dependencies.
 * The look-up tables (chip and pill styles, line styles, ladders) are ported from docs/mockup.html renderVals();
 * every value shown comes from the snapshot. Each region is re-rendered only when its HTML changes, so the packet
 * animations keep running between updates.
 *
 *   /            live or replay, from GET /events (Server-Sent Events)
 *   /?state=F    render one saved snapshot (bridge --dump output) and nothing else (visual checks)
 */
'use strict';

const B = '#3E6FA8', A = '#D9822B';
const PQ_KEM = 'ML-KEM-768', CL_KEM = 'X25519';
// Algorithm constants (FIPS 203, RFC 7748): the log's [HEX] sizes are buffer sizes, so they are not used.
const KEM_SIZES = { pq: { pk: 1184, ct: 1088 }, classical: { pk: 32, ct: 32 } };

let snap = null;
let mode = 'story';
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
  return cert || 'a device';
}
function drole(cert) {
  for (const d of (topo().devices || [])) if (d.cert === cert) return d.role || '';
  return '';
}
function srole(cert) {
  for (const v of (topo().servers || [])) if (v.cert === cert) return v.role || '';
  return '';
}
const tname = (t) => ((topo().types || {})[t]) || String(t || '').replace(/-/g, ' ');
function fmtRho(x) {
  if (x === null || x === undefined || x === '') return '—';
  x = Number(x);
  if (x >= 10) return x.toFixed(1);
  if (x >= 0.1) return x.toFixed(2);
  if (x === 0) return '0';
  return Number(x.toPrecision(2)).toString();
}
function fmtYears(L) {
  L = Number(L);
  if (!isFinite(L)) return '—';
  const days = L * 365.25;
  if (L >= 1) return (Math.round(L * 10) / 10) + ' yrs';
  if (days >= 1) return 'about ' + Math.round(days) + ' days';
  return 'under a day';
}
function fmtPct(p) {
  p = Number(p) * 100;
  if (!isFinite(p)) return '—';
  if (p >= 10) return Math.round(p) + '%';
  if (p >= 0.1) return p.toFixed(1) + '%';
  return Number(p.toPrecision(2)) + '%';
}
const fmtNum = (n) => Number(n || 0).toLocaleString('en-US');
function fmtClock(ms) { ms = Math.max(0, Math.floor((ms || 0) / 1000)); return String(Math.floor(ms / 60)).padStart(2, '0') + ':' + String(ms % 60).padStart(2, '0'); }
function fmtUs(v) { if (v === null || v === undefined) return '—'; v = Number(v); return (v >= 100 ? Math.round(v) : v.toFixed(1)) + ' µs'; }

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

// ── devices ──────────────────────────────────────────────────────────────────────────────────────────────────
function streamChip(d, st, jev) {
  const name = tname(st.type) + (st.jev ? ' · new' : '');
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

function renderDevices(s, story) {
  const names = s.device_order || [];
  const g = devGeo(names.length);
  ensureChildren('devs', names.length, 'dev');
  const focus = story.focus;
  names.forEach((name, i) => {
    const d = s.devices[name];
    const code = STATUS_CODE[d.status] || 'off';
    const top = g.top0 + i * g.pitch, cy = Math.round(top + g.h / 2);
    const L = LINE[code];
    let html = `<span class="ln" aria-hidden="true" style="left:256px;width:64px;top:${cy - L[0] / 2}px;border-top:${L[0]}px ${L[1]} ${L[2]}"></span>`;
    const flowing = code === 'cl' || code === 'pq';
    const talking = code === 'hs' || code === 'deciding' || code === 'rekey';
    const big = code === 'pq' || code === 'rekey';
    const sz = big ? 14 : 10;
    const col = big ? A : (code === 'cl' ? B : '#3D3D3D');
    const pk = `top:${cy - sz / 2}px;width:${sz}px;height:${sz}px;background:${col};border:2px solid #FFFFFF;box-sizing:border-box`;
    if (flowing || talking) html += `<span class="pk ${flowing ? 'pkt' : 'bnc'}" style="left:256px;--d:50px;${pk}"></span>`;
    if (flowing) html += `<span class="pk pktb" style="left:256px;--d:50px;${pk}"></span>`;
    if (code === 'ref') html += `<span style="position:absolute;left:274px;top:${cy - 14}px;width:28px;height:28px;border-radius:50%;background:#A33A2E;display:flex;align-items:center;justify-content:center">${X_ICON(12)}</span>`;
    const streams = (d.stream_order || []).map((k) => streamChip(d, d.streams[k], s.jev));
    const live = streams.filter((x) => x.status !== 'needs PQ' && x.status !== 'refused' && x.status !== 'closed').length;
    if (live > 0 && code !== 'ref' && g.h >= 60) html += `<span class="cnt" style="top:${cy - 26}px">${live} stream${live === 1 ? '' : 's'}</span>`;
    let card = 'background:rgba(255,255,255,.85);border:1px solid rgba(61,61,61,.15)';
    if (code === 'off' || code === 'closed') card = 'background:rgba(255,255,255,.3);border:1px dashed #9AA3AD;opacity:.45';
    if (focus === name) card = 'background:#FFFFFF;border:2px solid #3D3D3D;box-shadow:0 0 0 5px rgba(61,61,61,.12)';
    const P = PILL[code];
    const role = drole(name);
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

function renderModules(s, story) {
  const M = story.modules || {};
  const hw = hwEvidence(s);
  const devs = Object.values(s.devices || {});
  const nSess = devs.filter((d) => ['classical', 'pq', 'rekey'].includes(d.status)).length;
  const nStreams = devs.reduce((a, d) => a + (d.stream_order || []).filter((k) => ['accepted', 'held', 'jev'].includes(d.streams[k].status)).length, 0);
  const nRef = devs.filter((d) => d.status === 'refused').length;
  const sessDef = `${nSess} session${nSess === 1 ? '' : 's'}` + (nStreams ? ` · ${nStreams} stream${nStreams === 1 ? '' : 's'}` : '') + (nRef ? ` · ${nRef} refused` : '');
  const mod = (x, y, w, h, title, act, txt, extra = '') =>
    `<div class="mod ${act ? 'on' : 'off'}" style="left:${x}px;top:${y}px;width:${w}px;height:${h}px;${extra}"><b>${title}</b><span>${esc(txt)}</span></div>`;
  const aesOn = !!M.aes && !hw.aesSw, kecOn = !!M.kec && !hw.kecSw;
  const swOn = !!M.sw || (!!M.aes && hw.aesSw) || (!!M.kec && hw.kecSw);
  const where = (hwOk, swKnown) => hwOk ? '' : (swKnown ? 'not in use (software)' : 'idle');
  let html = '';
  html += mod(340, 92, 320, 58, 'Sessions · handshake', !!M.sess, M.sess || sessDef);
  html += mod(340, 160, 320, 58, 'Risk engine · registry + ρ', !!M.risk, M.risk || 'idle');
  html += mod(340, 228, 320, 58, 'Crypto API · hardware or software', !!M.hal, M.hal || 'idle');
  html += '<div class="fpga-frame"></div><div class="fpga-lab">FPGA</div>';
  html += mod(352, 324, 142, 80, 'AES-GCM', aesOn, aesOn ? 'encrypting records' : where(hw.aesHw, hw.aesSw), 'padding:10px 12px;border-radius:10px');
  html += mod(506, 324, 142, 80, 'Keccak', kecOn, kecOn ? 'PQ key maths' : where(hw.kecHw, hw.kecSw), 'padding:10px 12px;border-radius:10px');
  const swTxt = swOn ? ((hw.aesSw || hw.kecSw) ? 'doing the crypto (no FPGA)' : 'takes over when FPGA is busy') : 'standby';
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
    if (st.classical === 'up') html += `<span class="pk pkt" style="left:680px;top:${yC - 5}px;width:10px;height:10px;background:${B};--d:68px"></span>`;
    if (st.pq === 'up') html += `<span class="pk pkt" style="left:680px;top:${yQ - 7}px;width:14px;height:14px;background:${A};border:2px solid #FFFFFF;box-sizing:border-box;--d:64px;animation-delay:.5s"></span>`;
    const on = st.classical !== 'down' || st.pq !== 'down' || (v.rx.classical + v.rx.pq) > 0;
    const txt = st.pq === 'up' && st.classical === 'up' ? 'Classical + PQ links' : st.pq === 'up' ? 'PQ link' : st.classical === 'up' ? 'Classical link'
      : (st.pq === 'opening' || st.classical === 'opening') ? 'connecting…' : ((v.rx.classical + v.rx.pq) ? 'idle (link closed)' : 'waiting');
    const role = srole(name);
    html += `<div class="srv ${on ? 'on-card' : 'off-card'}" style="top:${top}px;height:${g.h}px"><span style="display:flex;align-items:center;gap:8px">${CLOUD_ICON}<b style="font-size:15px">${esc(dname(name))}</b></span>${role && g.h >= 80 ? '<span class="t">' + esc(role) + '</span>' : ''}<span class="t">${esc(txt)}</span></div>`;
    set('srv' + i, html);
  });
}

function renderJev(s) {
  const j = s.jev || {};
  const t = topo().jev || {};
  if (j.on === false) { set('jev', ''); return; }
  const busy = j.status === 'labelling';
  const down = j.status === 'down';
  let html = `<span class="ln" aria-hidden="true" style="left:680px;top:458px;width:80px;border-top:3px dashed ${busy ? '#3D3D3D' : (down ? '#A33A2E' : 'rgba(61,61,61,.2)')}"></span>`;
  if (busy) html += `<span class="pk bnc" style="left:680px;top:452px;width:12px;height:12px;background:#3D3D3D;border:2px solid #FFFFFF;box-sizing:border-box;--d:66px"></span>`;
  const card = busy ? 'background:#FFFFFF;border:2px solid #3D3D3D' : 'background:rgba(255,255,255,.4);border:1px dashed #9AA3AD';
  const where = t.where ? ' · ' + t.where : '';
  const txt = busy ? 'labelling…' + where : down ? 'not answering' : (j.labelled ? `labelled ${j.labelled} new type${j.labelled === 1 ? '' : 's'}` : 'idle' + where);
  html += `<div class="srv" style="top:418px;height:80px;padding:12px 14px;justify-content:center;gap:2px;${card}"><b style="font-size:14px">${esc(t.display || 'JEV labeller')}</b><span class="t">${esc(txt)}</span></div>`;
  set('jev', html);
}

function renderToast(story) {
  const t = story.toast;
  if (!t) { set('toast', ''); return; }
  const c = t.tone === 'ref' ? '#A33A2E' : A;
  set('toast', `<div class="toast" style="border:2px solid ${c}"><span class="dot" style="background:${c}"></span><span>${esc(t.text)}</span></div>`);
}

// ── spotlight ────────────────────────────────────────────────────────────────────────────────────────────────
function ladder(labels, cur) {
  return '<ol class="ladder">' + labels.map((l, i) => {
    const st = i < cur ? 'done' : (i === cur ? 'cur' : 'todo');
    return `<li class="${i === cur ? 'cur' : ''}"><span class="n ${st}">${i + 1}</span><span class="txt ${i > cur ? 'todo' : ''}"><b>${esc(l[0])}</b><br>${esc(l[1])}</span></li>`;
  }).join('') + '</ol>';
}
function head(kicker, title) { return `<div><div class="kicker">${esc(kicker)}</div><div class="d stitle">${esc(title)}</div></div>`; }

function spotHs(sp) {
  const h = sp.hs || {};
  const D = dname(sp.device);
  const off = (h.offers || {}).kem || {};
  const offered = off.pq && off.classical ? 'Classical + PQ' : off.classical ? 'Classical only' : off.pq ? 'PQ only' : 'its modes';
  const step = h.step || 0;
  const cur = h.done ? 6 : step <= 1 ? 0 : step === 2 ? 1 : step <= 4 ? 2 : step <= 9 ? 3 : step <= 13 ? 4 : 5;
  const HS = [
    ['Hello', 'Device lists what it can do: ' + offered],
    ['Risk check', h.recommend ? 'Gateway: start ' + (h.recommend === 'pq' ? 'post-quantum' : 'Classical') + (h.why ? ' (' + h.why.replace(/\s*\(.*$/, '') + ')' : '') : 'Gateway decides which mode this session needs'],
    ['Agree the mode', 'Gateway proposes, device confirms'],
    ['Swap keys', 'Both sides build one shared secret'],
    ['Prove identity', 'Certificates signed by the gateway’s CA'],
    ['Seal it', 'Both confirm nobody altered the handshake']
  ];
  const locked = (h.locked || {}).kem;
  let foot, fs;
  if (locked) {
    const z = KEM_SIZES[locked];
    foot = (locked === 'pq' ? `PQ (${PQ_KEM}): key ${fmtNum(z.pk)} B · reply ${fmtNum(z.ct)} B` : `Classical (${CL_KEM}): key ${z.pk} B`) +
      (h.sig_bytes ? ` · signature ${fmtNum(h.sig_bytes)} B` : '');
    fs = locked === 'pq' ? 'background:#F8E7D2;color:#94500B' : 'background:#E3ECF6;color:#2F5C91';
  } else {
    foot = off.pq && off.classical ? `Offered: Classical (${CL_KEM}) and post-quantum (${PQ_KEM})` : off.classical ? `Offered: Classical (${CL_KEM}) only` : 'Waiting for the hello';
    fs = 'background:rgba(61,61,61,.07)';
  }
  const title = h.done ? 'Connected' : cur === 0 ? 'Saying hello' : cur === 1 ? 'Which mode for this session?' : cur <= 3 ? 'Agreeing and swapping keys' : 'Keys and identities';
  return head('HANDSHAKE · ' + D.toUpperCase() + ' ↔ GATEWAY', title) + ladder(HS, cur) + `<div class="note" style="${fs}">${esc(foot)}</div>`;
}

function spotRisk(sp) {
  const e = sp.ev || {};
  const pq = e.mode === 'pq';
  const label = e.reason === 'label_ready';
  const kick = 'RISK ENGINE · ' + (label ? 'REGISTRY UPDATED' : e.reason === 'reeval' || e.reason === 'policy_reload' ? 'RE-EVALUATED' : 'NEW STREAM');
  const title = label ? 'Learned once, decided by the same rule' : (pq ? 'Needs post-quantum' : 'Classical is enough here');
  let html = head(kick, title);
  if (e.action === 'escalate') html += '<div class="note">Stream held until the session is post-quantum</div>';
  else if (label) html += `<div class="note">New registry entry: <b class="m" style="font-size:12px">${esc(e.type)}</b></div>`;
  const rows = [
    ['Data', `<span class="m" style="font-size:12px">${esc(e.type)}</span>`],
    ['Must stay secret', esc(fmtYears(e.L))],
    ['If leaked', esc((e.tier || '—') + ' · q = ' + (e.q ?? '—'))],
    ['Chance of a quantum computer in time', esc(fmtPct(e.p_q))]
  ];
  html += '<div style="display:flex;flex-direction:column;gap:2px">' + rows.map((r) => `<div class="kv"><span>${r[0]}</span><b>${r[1]}</b></div>`).join('') + '</div>';
  const calc = (e.p_q !== undefined && e.q) ? `${Number(e.p_q).toPrecision(3)} ÷ ${e.q}` : '';
  html += `<div class="rho"><span><span class="d" style="font-size:36px;color:${pq ? '#F0A85A' : '#8FB3DC'}">ρ = ${esc(fmtRho(e.rho))}</span><br><span class="m" style="font-size:12px;color:#C9CED4">${esc(calc)}</span></span>` +
    `<span class="verdict" style="${pq ? 'background:#D9822B;color:#2B1703' : 'background:#8FB3DC;color:#14304F'}">${pq ? 'NEEDS POST-QUANTUM' : 'CLASSICAL IS ENOUGH'}</span></div>`;
  html += `<div class="small">PQ if ρ ≥ 1. ${esc(topo().policy_note || '')}</div>`;
  return html;
}

function refVal(k) { const r = (topo().reference || {})[k]; return r && typeof r === 'object' ? r : null; }

function spotCrypto(sp, s) {
  const hw = hwEvidence(s);
  const hal = (s.metrics || {}).hal || {};
  const aes = Object.values(hal).filter((h) => h.engine === 'aes');
  const best = aes.sort((a, b) => (b.calls || 0) - (a.calls || 0))[0];
  const backendTxt = best ? (best.backend === 'dma' ? 'FPGA · DMA' : best.backend === 'axil' || best.backend === 'axi-lite' ? 'FPGA · registers' : best.backend === 'software' ? 'software' : 'FPGA') : (hw.aesSw ? 'software' : 'FPGA · DMA');
  let html = head('CRYPTO HARDWARE', hw.aesSw && !hw.aesHw ? 'Every reading, encrypted (software here)' : 'Every reading, encrypted on the FPGA');
  html += `<div class="path"><span class="s">Session</span><span aria-hidden="true">→</span><span class="s">Crypto API</span><span aria-hidden="true">→</span><span class="s hot">${esc(backendTxt)}</span><span aria-hidden="true">→</span><span class="s">Back</span></div>`;
  const r256 = refVal('aes_dma_256_us'), r16 = refVal('aes_axil_16_us');
  if (best && best.p50_us !== undefined) {
    html += `<div style="display:flex;align-items:baseline;gap:14px"><span class="d" style="font-size:56px;line-height:60px">${esc(fmtUs(best.p50_us))}</span><span style="font-size:13px;line-height:18px;color:#535A63">median, call to result<br>${fmtNum(best.calls)} calls this run · p95 ${esc(fmtUs(best.p95_us))}</span></div>`;
  } else if (r256) {
    html += `<div style="display:flex;align-items:baseline;gap:14px"><span class="d" style="font-size:56px;line-height:60px">${esc(fmtUs(r256.value))}</span><span style="font-size:13px;line-height:18px;color:#535A63">from the call to the result<br>256 B record · board median*</span></div>`;
  }
  const br = (topo().reference || {}).aes_breakdown_256;
  if (br && br.parts) {
    html += '<div><div style="font-size:12px;font-weight:600;margin-bottom:6px">Where the time goes*</div><div style="display:flex;height:20px;border-radius:6px;overflow:hidden">' +
      br.parts.map((p, i) => `<span style="width:${p.pct}%;background:${['#8FB3DC', '#3E6FA8', '#3D3D3D', '#9AA3AD'][i % 4]}"></span>`).join('') +
      '</div><div style="display:flex;gap:14px;font-size:11px;color:#535A63;margin-top:6px">' + br.parts.map((p) => `<span>${esc(p.name)} ${p.pct}%</span>`).join('') + '</div></div>';
  }
  if (r16 || r256) {
    html += '<div class="grid2">' +
      (r16 ? `<div class="tile"><b>Tiny record, 16 B</b><br><span style="color:#535A63">registers (AXI-Lite) · ${esc(fmtUs(r16.value))}*</span></div>` : '') +
      (r256 ? `<div class="tile"><b>Larger record, 256 B</b><br><span style="color:#535A63">streamed (DMA) · ${esc(fmtUs(r256.value))}*</span></div>` : '') + '</div>';
    html += '<div class="small">* measured on the KR260 (' + esc((r256 || r16).source.split(' (')[0].split('/').slice(-1)[0]) + '), not from this run' + (best ? '' : ' · this run has no [STATS] line') + '</div>';
  }
  return html;
}

function spotRekey(sp, s) {
  const r = sp.rekey || {};
  const d = s.devices[sp.device] || {};
  const step = r.step || 0;
  const cur = (r.done || sp.done) ? 5 : step >= 14 ? 4 : step >= 10 ? 3 : step >= 6 ? 2 : step > 0 ? 1 : 0;
  const RK = [
    ['Upgrade request', 'Gateway: this session now needs PQ'],
    ['Accepted', d.device_pq === false ? 'The device did not offer PQ' : 'The device offered PQ when it joined'],
    ['Swap PQ keys', PQ_KEM + ' · Keccak (SHA-3) does the heavy maths'],
    ['Prove identity again', 'Certificates and signatures'],
    ['Switch keys', 'Old records still arrive, nothing lost']
  ];
  const z = KEM_SIZES.pq;
  let html = head('LIVE REKEY · ' + dname(sp.device).toUpperCase() + ' ↔ GATEWAY', 'Upgrading without hanging up') + ladder(RK, cur);
  html += `<div class="note" style="background:#F8E7D2;color:#94500B">PQ sizes: key ${fmtNum(z.pk)} B · reply ${fmtNum(z.ct)} B (vs ${KEM_SIZES.classical.pk} B Classical)${r.ms !== null && r.ms !== undefined ? ' · rekey took ' + r.ms + ' ms' : ''}</div>`;
  return html;
}

function spotUp(sp, s) {
  const d = s.devices[sp.device] || {};
  const before = (d.rekey && d.rekey.kem_from) || 'classical';
  let html = head('RESULT', 'Same connection, now quantum-safe');
  html += `<div style="display:flex;align-items:center;gap:12px">
    <div style="flex:1;padding:14px;border-radius:14px;background:#E3ECF6;color:#2F5C91"><div style="font-size:11px;font-weight:700;letter-spacing:.1em">BEFORE</div><b style="font-size:16px">${before === 'pq' ? 'Post-quantum' : 'Classical'}</b><div class="m" style="font-size:12px">${before === 'pq' ? PQ_KEM : CL_KEM}</div></div>
    <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="#3D3D3D" stroke-width="2" stroke-linecap="round"><path d="M4 12h16M14 6l6 6-6 6"></path></svg>
    <div style="flex:1;padding:14px;border-radius:14px;background:#F8E7D2;color:#94500B"><div style="font-size:11px;font-weight:700;letter-spacing:.1em">AFTER</div><b style="font-size:16px">Post-quantum</b><div class="m" style="font-size:12px">${PQ_KEM}</div></div></div>`;
  html += `<div class="grid3">
    <div class="tile"><div class="d" style="font-size:32px">${fmtNum(sp.dropped)}</div><div class="small">messages lost</div></div>
    <div class="tile"><div class="d" style="font-size:32px">${fmtNum(sp.reconnects)}</div><div class="small">reconnects</div></div>
    <div class="tile"><div class="d" style="font-size:32px">${sp.rekey_ms !== null && sp.rekey_ms !== undefined ? sp.rekey_ms + ' ms' : '—'}</div><div class="small">rekey, gateway side</div></div></div>`;
  const srv = (sp.servers_pq || []).map(dname);
  html += `<div class="note">${srv.length ? 'The gateway also has a post-quantum link to ' + esc(srv.join(' and ')) + '. ' : ''}Post-quantum data never travels over a Classical link.</div>`;
  return html;
}

function spotJev(sp, s) {
  const job = sp.job || {};
  const lab = sp.label;
  const decl = sp.declared || {};
  const busy = sp.status === 'labelling';
  let html = head('UNKNOWN DATA · ' + dname(job.device || sp.device).toUpperCase(), 'A type the registry has never seen');
  html += `<div class="tile" style="padding:14px"><div class="kicker" style="margin-bottom:6px">WHAT THE DEVICE DECLARED</div><div class="m" style="font-size:12px;line-height:20px">name: ${esc(job.proposed || '—')}<br>device: ${esc(dname(job.device || sp.device))}${decl.n_fields ? '<br>fields: ' + decl.n_fields + ' declared' : ''}<br>type on the wire: undefined</div></div>`;
  if (busy) {
    html += `<div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px"><b>JEV is reading it…</b><span style="color:#535A63">usually 1–2 s</span></div><div style="height:10px;border-radius:5px;background:rgba(61,61,61,.1);overflow:hidden"><span class="load" style="display:block;height:10px;border-radius:5px;background:#3D3D3D"></span></div></div>`;
  } else if (sp.status === 'down' || job.status === 'down') {
    html += '<div class="note" style="background:#F5DDD9;color:#8A2E24"><b>JEV is not answering.</b> The gateway applies its JEV-down policy and queues the job.</div>';
  } else if (job.status === 'labelled') {
    html += `<div style="font-size:13px"><b>JEV answered</b>${job.ms ? ' <span style="color:#535A63">in ' + (job.ms / 1000).toFixed(1) + ' s</span>' : ''}</div>`;
  }
  if (lab) {
    html += '<div style="display:flex;flex-wrap:wrap;gap:6px">' +
      [['tier', lab.tier], ['keeps for', lab.horizon], ['if leaked', lab.reversibility], ['pattern', lab.aggregation]]
        .filter((x) => x[1]).map((x) => `<span class="tag">${esc(x[0])}: ${esc(x[1])}</span>`).join('') + '</div>';
  }
  html += '<div class="note">The stream waits, no data flows yet. JEV only describes the data. It never picks the mode: the ρ rule does.</div>';
  return html;
}

function spotRef(sp, s) {
  const d = s.devices[sp.device] || {};
  const needsPq = sp.reason === 'peer_cannot_pq' || sp.reason === 'GW_ERR_PEER_KEM_CAP';
  let html = head('REFUSED · ' + dname(sp.device).toUpperCase() + ' ↔ GATEWAY', needsPq ? 'Needs PQ, can’t do PQ' : 'Refused, fail closed');
  html += '<div style="display:flex;flex-direction:column;gap:2px">';
  if (sp.type) html += `<div class="kv" style="padding:10px 0"><span>Wanted to send</span><b class="m" style="font-size:12px">${esc(sp.type)}</b></div>`;
  if (needsPq) html += '<div class="kv" style="padding:10px 0"><span>That data needs</span><b style="color:#94500B">post-quantum (ρ ≥ 1)</b></div>';
  html += `<div class="kv" style="padding:10px 0"><span>Device can do</span><b style="color:#2F5C91">${d.device_pq === false ? 'Classical only' : d.device_pq ? 'Classical + PQ' : '—'}</b></div>`;
  if (!needsPq) html += `<div class="kv" style="padding:10px 0"><span>Reason</span><b class="m" style="font-size:12px">${esc(sp.reason || '—')}</b></div>`;
  html += '</div>';
  html += `<div style="padding:18px;border-radius:16px;background:#F5DDD9;color:#8A2E24;display:flex;gap:14px;align-items:center"><span style="flex:none;width:40px;height:40px;border-radius:50%;background:#A33A2E;display:flex;align-items:center;justify-content:center">${X_ICON(16)}</span><span style="font-size:14px;line-height:20px"><b>Refused before any of that data flows.</b><br>The gateway never falls back to a weaker mode.</span></div>`;
  if (needsPq) html += '<div class="small" style="font-size:13px;line-height:19px">Fix: flash a firmware build that offers ML-KEM, then the device joins in post-quantum.</div>';
  return html;
}

function spotPerf(sp, s) {
  const m = s.metrics || {};
  const hw = hwEvidence(s);
  let html = head('PERFORMANCE · WHOLE RUN', hw.aesHw || hw.kecHw ? 'Many sessions, one accelerator' : 'Many sessions, one crypto engine');
  const traffic = Object.values(m.traffic || {}).filter((x) => x.dir === 'rx' && x.rate !== undefined && x.rate !== null);
  let rows, unit, foot = '';
  if (traffic.length) {
    const kb = Math.max(...traffic.map((x) => x.rate)) >= 10240;
    rows = traffic.map((x) => {
      const d = s.devices[x.device] || {};
      const st = Object.values(d.streams || {}).find((y) => y.type === x.type) || {};
      return { k: `<b>${esc(dname(x.device).replace(/^ESP32-/, ''))}</b> · ${esc(tname(x.type))}`, v: kb ? x.rate / 1024 : x.rate, pq: st.mode === 'pq' || d.kem === 'pq' };
    });
    unit = kb ? 'KB/s' : 'bytes/s';
  } else {
    rows = Object.entries(m.routes || {}).map(([dev, r]) => ({ k: `<b>${esc(dname(dev))}</b>`, v: r.up, pq: (s.devices[dev] || {}).kem === 'pq' }));
    unit = 'messages';
    foot = 'Messages relayed device → server (from the route lines; this run has no [STATS] traffic line).';
  }
  rows = rows.slice(0, 6);
  const max = Math.max(1, ...rows.map((r) => r.v));
  const total = rows.reduce((a, r) => a + r.v, 0);
  html += `<div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:8px"><b>${traffic.length ? 'Throughput per stream' : 'Traffic per device'}</b><span style="color:#535A63">${unit}</span></div><div style="display:flex;flex-direction:column;gap:6px">` +
    rows.map((r) => `<div class="barrow"><span>${r.k}</span><span style="height:12px;width:${Math.max(2, r.v / max * 100)}%;background:${r.pq ? A : B};border-radius:4px"></span><span class="m" style="text-align:right">${fmtNum(Math.round(r.v))}</span></div>`).join('') +
    `<div class="barrow"><b>Gateway total</b><span style="height:12px;width:100%;background:#3D3D3D;border-radius:4px"></span><b class="m" style="text-align:right">${fmtNum(Math.round(total))}</b></div></div></div>`;
  const hal = Object.values(m.hal || {});
  const tiles = [];
  for (const h of hal.filter((x) => x.p50_us !== undefined).slice(0, 3)) tiles.push([fmtUs(h.p50_us), `${h.engine.toUpperCase()} · ${h.backend} · ${fmtNum(h.calls)} calls`]);
  if (!tiles.length) {
    const r16 = refVal('aes_axil_16_us'), r256 = refVal('aes_dma_256_us');
    if (r16) tiles.push([fmtUs(r16.value), 'AES, 16 B, registers*']);
    if (r256) tiles.push([fmtUs(r256.value), 'AES, 256 B, DMA*']);
    if (m.timing) tiles.push([m.timing.wall_ms + ' ms', 'handshake, keccak ' + m.timing.keccak_backend]);
  }
  if (tiles.length) html += '<div><div style="font-size:13px;font-weight:700;margin-bottom:8px">Crypto call time, call to result</div><div class="grid3">' + tiles.map((t) => `<div class="tile"><div class="d" style="font-size:22px">${esc(t[0])}</div><div style="font-size:11px;color:#535A63">${esc(t[1])}</div></div>`).join('') + '</div></div>';
  const calls = { hw: 0, sw: 0 };
  for (const h of hal) { if (h.backend === 'software') calls.sw += h.calls || 0; else calls.hw += h.calls || 0; calls.sw += h.fallback || 0; }
  if (calls.hw + calls.sw > 0) {
    const pHw = Math.round(calls.hw * 100 / (calls.hw + calls.sw));
    html += `<div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px"><b>Who served the calls</b><span style="color:#535A63">FPGA ${pHw}% · software ${100 - pHw}%</span></div><div style="display:flex;height:14px;border-radius:5px;overflow:hidden"><span style="width:${pHw}%;background:#3D3D3D"></span><span style="width:${100 - pHw}%;background:#C9CED4"></span></div></div>`;
  }
  html += `<div style="font-size:11px;color:#535A63">${esc(foot)}${tiles.some((t) => t[1].endsWith('*')) ? ' * measured on the KR260, not from this run.' : ''}</div>`;
  return html;
}

function renderSpot(s, story, ctl) {
  const sp = story.spotlight || { k: 'idle' };
  let html;
  switch (sp.k) {
    case 'hs': html = spotHs(sp); break;
    case 'risk': html = spotRisk(sp); break;
    case 'crypto': html = spotCrypto(sp, s); break;
    case 'rekey': html = spotRekey(sp, s); break;
    case 'up': html = spotUp(sp, s); break;
    case 'jev': html = spotJev(sp, s); break;
    case 'ref': html = spotRef(sp, s); break;
    case 'perf': html = spotPerf(sp, s); break;
    default: html = head(ctl.live ? 'LIVE' : 'READY', 'Waiting for the first device') + '<div class="note">The gateway is up. Devices appear here as soon as they say hello.</div>';
  }
  if (mode === 'eng') {
    const lines = (story.log || []).map(esc).join('\n');
    html += `<div class="m englog">${lines || esc(story.anchor_raw || '')}</div>`;
  }
  set('spot', html);
}

// ── header, chapters, narration bar ──────────────────────────────────────────────────────────────────────────
function renderChrome(s, story, ctl) {
  set('src-chip', `<span class="dot" style="background:${ctl.live ? '#A33A2E' : B}"></span><b>${esc(ctl.source)}</b><span class="m" style="color:#535A63">${esc(ctl.label || '')}</span>`);
  document.getElementById('btn-story').className = mode === 'story' ? 'on' : '';
  document.getElementById('btn-eng').className = mode === 'eng' ? 'on' : '';
  document.getElementById('gw-board').textContent = (topo().gateway || {}).board || 'KR260';
  set('chapters', (ctl.chapters || []).map((c, n) => `<button type="button" data-ch="${n}" class="${n === ctl.chapter ? 'on' : ''}">${esc(c.title)}</button>`).join(''));
  const nk = (ctl.keys || []).length;
  set('stepno', ctl.live ? `${nk} key moment${nk === 1 ? '' : 's'} so far` : (nk ? `Moment ${Math.max(0, ctl.key_index) + 1} of ${nk}` : ''));
  const cap = story.caption || '';
  set('caption', mode === 'eng' && story.anchor_raw ? esc(cap) + `<br><span class="m" style="font-size:12px;color:#C9CED4">${esc(story.anchor_raw.trim().slice(0, 160))}</span>` : esc(cap));
  const dots = (ctl.keys || []).map((k, i) => `<span title="${esc(k.label)}" data-seek="${k.i}" style="background:${i < ctl.key_index ? '#C9CED4' : i === ctl.key_index ? '#F0A85A' : 'rgba(255,255,255,.18)'}"></span>`).join('');
  const dEl = document.getElementById('dots');
  dEl.style.gridTemplateColumns = `repeat(${Math.max(1, nk)}, minmax(0, 1fr))`;
  set('dots', dots);
  set('time', ctl.live ? `${fmtClock(ctl.t)} <span style="color:#9AA3AD">live</span>` : `${fmtClock(ctl.t)} <span style="color:#9AA3AD">/ ${fmtClock(ctl.t_end)}</span>`);
  const devs = Object.values(s.devices || {});
  const nSess = devs.filter((d) => ['classical', 'pq', 'rekey'].includes(d.status)).length;
  const nPq = devs.filter((d) => d.status === 'pq').length;
  const nRef = devs.filter((d) => d.status === 'refused').length;
  set('stats', [`${nSess} session${nSess === 1 ? '' : 's'}`, nPq ? `${nPq} in PQ` : '', nRef ? `${nRef} refused` : ''].filter(Boolean).join(' · '));
  const playBtn = document.getElementById('btn-play');
  playBtn.setAttribute('aria-label', ctl.playing ? 'Pause' : 'Play');
  set('btn-play', ctl.playing
    ? '<svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" fill="#3D3D3D"><rect x="4" y="3" width="3.5" height="12" rx="1"></rect><rect x="10.5" y="3" width="3.5" height="12" rx="1"></rect></svg>'
    : '<svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" fill="#3D3D3D"><path d="M5 3v12l10-6z"></path></svg>');
  for (const id of ['btn-play', 'btn-back', 'btn-next']) document.getElementById(id).disabled = !!ctl.live;
  set('playopts', ctl.live ? '' : [0.5, 1, 2].map((x) => `<button type="button" data-speed="${x}" class="${ctl.speed === x ? 'on' : ''}">${x}×</button>`).join('') +
    `<button type="button" data-pak="1" class="${ctl.pause_at_keys ? 'on' : ''}" title="Pause at key moments">pause at key moments</button>`);
}

function render() {
  if (!snap) return;
  const s = snap.state, story = snap.story || {}, ctl = snap.ctl || {};
  renderChrome(s, story, ctl);
  renderDevices(s, story);
  renderModules(s, story);
  renderServers(s);
  renderJev(s);
  renderToast(story);
  renderSpot(s, story, ctl);
}

// ── wiring ───────────────────────────────────────────────────────────────────────────────────────────────────
const STATIC = new URLSearchParams(location.search).get('state');
function control(msg) {
  if (STATIC) return;
  fetch('/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(msg) }).catch(() => {});
}
function setMode(m) { mode = m; try { localStorage.setItem('demo-mode', m); } catch (e) { /* storage may be blocked */ } control({ action: 'mode', value: m }); render(); }

document.getElementById('btn-story').onclick = () => setMode('story');
document.getElementById('btn-eng').onclick = () => setMode('eng');
document.getElementById('btn-play').onclick = () => control({ action: 'toggle' });
document.getElementById('btn-next').onclick = () => control({ action: 'next' });
document.getElementById('btn-back').onclick = () => control({ action: 'back' });
document.getElementById('chapters').onclick = (e) => { const b = e.target.closest('[data-ch]'); if (b) control({ action: (snap.ctl.chapters[+b.dataset.ch] || {}).perf ? 'perf' : 'chapter', value: +b.dataset.ch }); };
document.getElementById('dots').onclick = (e) => { const d = e.target.closest('[data-seek]'); if (d) control({ action: 'seek', value: +d.dataset.seek }); };
document.getElementById('playopts').onclick = (e) => {
  const b = e.target.closest('button'); if (!b) return;
  if (b.dataset.speed) control({ action: 'speed', value: +b.dataset.speed });
  if (b.dataset.pak) control({ action: 'pause_at_keys', value: !snap.ctl.pause_at_keys });
};
document.addEventListener('keydown', (e) => {
  if (e.target.closest && e.target.closest('input,textarea')) return;
  if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'PageDown') { e.preventDefault(); control({ action: 'next' }); }
  else if (e.key === 'ArrowLeft' || e.key === 'PageUp') { e.preventDefault(); control({ action: 'back' }); }
  else if (e.key === 'p' || e.key === 'P' || e.key === 'Enter') control({ action: 'toggle' });
  else if (e.key === 'e' || e.key === 'E') setMode(mode === 'eng' ? 'story' : 'eng');
  else if (e.key === 'f' || e.key === 'F') { if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {}); else document.exitFullscreen(); }
  else if (e.key === 'Home') control({ action: 'restart' });
  else if (/^[1-9]$/.test(e.key) && snap) { const n = +e.key - 1; const c = snap.ctl.chapters[n]; if (c) control({ action: c.perf ? 'perf' : 'chapter', value: n }); }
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
try { mode = localStorage.getItem('demo-mode') || 'story'; } catch (e) { mode = 'story'; }

if (STATIC) {
  fetch(STATIC).then((r) => r.json()).then((j) => { snap = j; if (new URLSearchParams(location.search).get('mode') === 'eng') mode = 'eng'; render(); });
} else {
  const conn = document.getElementById('conn');
  const open = () => {
    const es = new EventSource('/events');
    es.onopen = () => { conn.hidden = true; };
    es.onmessage = (m) => {
      snap = JSON.parse(m.data);
      if (snap.ctl && snap.ctl.mode && snap.ctl.mode !== mode) mode = snap.ctl.mode;
      render();
    };
    es.onerror = () => { conn.hidden = false; };
  };
  open();
}
