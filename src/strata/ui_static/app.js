// Strata graph explorer. No libraries: a canvas force layout plus plain DOM.
// Every value from the graph is attacker-writable data, so it is only ever set with textContent or drawn
// as canvas text. Never parse graph values as HTML.
{
const $ = id => document.getElementById(id);
const canvas = $('canvas'), ctx = canvas.getContext('2d');
const COLORS = {catalog:'#e3120b', runtime:'#2e6f8e', network:'#7a5195', data:'#d48a00', identity:'#2a9d5c',
  config:'#8a8f98', code:'#3c4bd6', delivery:'#b5179e', iac:'#8c6d46', cloud:'#0096c7', 'k8s-custom':'#5c677d',
  category:'#2e6f8e', other:'#9aa0a6'};
const ARGS = {service_footprint:['service'], blast_radius:['ref'], who_owns:['ref'], service_access:['service'],
  explain_membership:['service','target'], find_path:['source','target'], neighbors:['ref'], unlinked_resources:[], findings:[]};
const PLACEHOLDER = {service:'service name, e.g. checkout', ref:'name, IP, hostname or key', target:'resource name or key',
  source:'name or key'};

let G = {nodes: [], edges: [], byKey: new Map(), mode: 'graph'};
let view = {x: 0, y: 0, k: 1};
let sel = null;              // {type:'node', key} | {type:'edge', e}
let hover = null;
let focus = null;            // Set of keys from a question (others are dimmed) or null
let pathSet = new Set();     // "src|rel|dst" of path edges in the current answer
let hiddenCats = new Set();
let alpha = 0, W = 0, H = 0, dpr = 1, autoFit = false;
let schema = {relationships: [], owners: [], tools: {}};
const css = () => getComputedStyle(document.documentElement);
let ink = '#121212', mute = '#5b6670', bg = '#fff', red = '#e3120b';

// ------------------------------------------------------------------ data
async function api(path, params) {
  const u = new URL(path, location.origin);
  for (const [k, v] of Object.entries(params || {})) {
    if (Array.isArray(v)) v.forEach(x => u.searchParams.append(k, x)); else if (v !== '' && v != null) u.searchParams.set(k, v);
  }
  const r = await fetch(u, {headers: {'Accept': 'application/json'}});
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json();
}
const ek = e => `${e.src}|${e.rel}|${e.dst}`;

function setGraph(data, {merge = false} = {}) {
  const old = G.byKey;
  const nodes = merge ? G.nodes.slice() : [];
  const byKey = merge ? new Map(old) : new Map();
  const edgeMap = new Map(merge ? G.edges.map(e => [ek(e), e]) : []);
  for (const n of data.nodes) {
    if (byKey.has(n.key)) { Object.assign(byKey.get(n.key), n); continue; }
    const prev = old.get(n.key);
    const node = {...n, x: prev ? prev.x : (Math.random() - .5) * 400, y: prev ? prev.y : (Math.random() - .5) * 400, vx: 0, vy: 0, deg: 0};
    nodes.push(node); byKey.set(n.key, node);
  }
  for (const e of data.edges) if (byKey.has(e.src) && byKey.has(e.dst)) edgeMap.set(ek(e), e);
  G = {nodes, edges: [...edgeMap.values()], byKey, mode: data.mode || 'graph'};
  for (const n of G.nodes) n.deg = 0;
  for (const e of G.edges) { byKey.get(e.src).deg++; byKey.get(e.dst).deg++; }
  // place new nodes next to a connected node that already has a position
  for (const e of G.edges) {
    const a = byKey.get(e.src), b = byKey.get(e.dst);
    if (!old.has(a.key) && old.has(b.key)) { a.x = b.x + (Math.random() - .5) * 60; a.y = b.y + (Math.random() - .5) * 60; }
    if (!old.has(b.key) && old.has(a.key)) { b.x = a.x + (Math.random() - .5) * 60; b.y = a.y + (Math.random() - .5) * 60; }
  }
  alpha = 1;
  renderLegend();
  if (!merge) autoFit = true;
}

async function loadWhole(params = {}) {
  focus = null; pathSet = new Set();
  const d = await api('/api/graph', {hubs: $('hubs').checked ? 1 : '', owner: $('owner').value, ...params});
  setGraph(d);
  $('stats').textContent = `${d.total.nodes} nodes · ${d.total.edges} edges` +
    (d.mode === 'overview' ? ' · overview by category' : d.filtered ? ` · showing ${d.nodes.length}` : '');
  $('hint').textContent = d.mode === 'overview' ? d.hint :
    'Scroll to zoom, drag to move, click for details, double-click a node to expand it.';
}

// ------------------------------------------------------------------ layout
function tick() {
  const N = G.nodes, cell = 70, grid = new Map();
  for (const n of N) { const k = `${Math.floor(n.x / cell)},${Math.floor(n.y / cell)}`; (grid.get(k) || grid.set(k, []).get(k)).push(n); }
  for (const n of N) {
    const cx = Math.floor(n.x / cell), cy = Math.floor(n.y / cell);
    for (let i = -2; i <= 2; i++) for (let j = -2; j <= 2; j++) {
      const bucket = grid.get(`${cx + i},${cy + j}`); if (!bucket) continue;
      for (const m of bucket) {
        if (m === n) continue;
        let dx = n.x - m.x, dy = n.y - m.y, d2 = dx * dx + dy * dy;
        if (d2 < .01) { dx = Math.random() - .5; dy = Math.random() - .5; d2 = .5; }
        if (d2 > 40000) continue;
        const f = 1800 / d2 * alpha;
        n.vx += dx * f / Math.sqrt(d2); n.vy += dy * f / Math.sqrt(d2);
      }
    }
  }
  const L = G.mode === 'overview' ? 220 : 70;
  for (const e of G.edges) {
    const a = G.byKey.get(e.src), b = G.byKey.get(e.dst);
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
    const f = (d - L) * 0.03 * alpha;
    a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
  }
  for (const n of N) {
    n.vx -= n.x * 0.004 * alpha; n.vy -= n.y * 0.004 * alpha;
    if (n === dragNode) { n.vx = n.vy = 0; continue; }
    n.vx *= 0.82; n.vy *= 0.82;
    n.x += Math.max(-30, Math.min(30, n.vx)); n.y += Math.max(-30, Math.min(30, n.vy));
  }
  alpha *= 0.985;
}

// ------------------------------------------------------------------ drawing
const radius = n => n.kind === 'category' ? 10 + Math.sqrt(n.count || 1) * 3 : 4 + Math.min(10, Math.sqrt(n.deg) * 1.6);
const visible = n => !hiddenCats.has(n.category);
const toScreen = (x, y) => [(x - view.x) * view.k + W / 2, (y - view.y) * view.k + H / 2];
const toWorld = (sx, sy) => [(sx - W / 2) / view.k + view.x, (sy - H / 2) / view.k + view.y];

function draw() {
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
  ctx.save();
  ctx.translate(W / 2, H / 2); ctx.scale(view.k, view.k); ctx.translate(-view.x, -view.y);
  const selKey = sel && sel.type === 'node' ? sel.key : null;
  const near = new Set();
  if (selKey) for (const e of G.edges) { if (e.src === selKey) near.add(e.dst); if (e.dst === selKey) near.add(e.src); }
  const dim = k => (focus && !focus.has(k)) || (selKey && k !== selKey && !near.has(k));
  // edges
  for (const e of G.edges) {
    const a = G.byKey.get(e.src), b = G.byKey.get(e.dst);
    if (!visible(a) || !visible(b)) continue;
    const onPath = pathSet.has(ek(e)), picked = sel && sel.type === 'edge' && ek(sel.e) === ek(e);
    const touch = selKey && (e.src === selKey || e.dst === selKey);
    ctx.globalAlpha = onPath || picked || touch ? 1 : (dim(e.src) || dim(e.dst)) ? 0.07 : 0.35;
    ctx.strokeStyle = onPath || picked ? red : touch ? ink : mute;
    ctx.lineWidth = (onPath || picked ? 2.4 : touch ? 1.5 : 1) / view.k;
    ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
    if (view.k > 0.55 || onPath || picked || touch) arrow(a, b, radius(b));
    if ((view.k > 1.6 && !(dim(e.src) || dim(e.dst))) || onPath || picked || touch) {
      label((a.x + b.x) / 2, (a.y + b.y) / 2, e.count ? `${e.rel} ×${e.count}` : e.rel, 10, onPath || picked ? red : mute);
    }
  }
  // nodes
  for (const n of G.nodes) {
    if (!visible(n)) continue;
    const r = radius(n), d = dim(n.key), isSel = n.key === selKey, isHover = hover && hover.key === n.key;
    ctx.globalAlpha = d ? 0.15 : 1;
    ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
    ctx.fillStyle = n.observed ? (COLORS[n.category] || COLORS.other) : bg;
    ctx.fill();
    ctx.lineWidth = (isSel ? 3 : n.observed ? 1 : 1.6) / view.k;
    ctx.strokeStyle = isSel ? red : n.observed ? bg : (COLORS[n.category] || COLORS.other);
    ctx.stroke();
    if (!d && (view.k > 1.7 || isSel || isHover || n.kind === 'category' || (focus && focus.has(n.key)) || (n.deg > 9 && view.k > 0.6))) {
      label(n.x, n.y + r + 11 / view.k, n.kind === 'category' ? `${n.name} (${n.count})` : n.name, 11.5, ink);
    }
  }
  ctx.restore(); ctx.globalAlpha = 1;
}
function arrow(a, b, rb) {
  const ang = Math.atan2(b.y - a.y, b.x - a.x), s = 6 / view.k;
  const x = b.x - Math.cos(ang) * (rb + 1 / view.k), y = b.y - Math.sin(ang) * (rb + 1 / view.k);
  ctx.beginPath(); ctx.moveTo(x, y);
  ctx.lineTo(x - s * Math.cos(ang - .4), y - s * Math.sin(ang - .4));
  ctx.lineTo(x - s * Math.cos(ang + .4), y - s * Math.sin(ang + .4));
  ctx.closePath(); ctx.fillStyle = ctx.strokeStyle; ctx.fill();
}
function label(x, y, text, size, color) {
  const t = String(text).length > 42 ? String(text).slice(0, 40) + '…' : String(text);
  ctx.font = `${size / view.k}px Inter, "Segoe UI", system-ui, sans-serif`;
  ctx.textAlign = 'center'; ctx.lineJoin = 'round';
  ctx.lineWidth = 3 / view.k; ctx.strokeStyle = bg; ctx.strokeText(t, x, y);
  ctx.fillStyle = color; ctx.fillText(t, x, y);
}

function frame() {
  if (alpha > 0.02) tick();
  if (autoFit && (alpha < 0.025 || G.nodes.length < 2)) { fit(); autoFit = false; }
  draw();
  requestAnimationFrame(frame);
}

function resize() {
  const r = canvas.getBoundingClientRect(); dpr = window.devicePixelRatio || 1;
  W = r.width; H = r.height; canvas.width = W * dpr; canvas.height = H * dpr;
  const c = css(); ink = c.getPropertyValue('--ink').trim() || ink; mute = c.getPropertyValue('--mute').trim() || mute;
  bg = c.getPropertyValue('--bg').trim() || bg; red = c.getPropertyValue('--red').trim() || red;
  // light-dark() values come back unresolved in some browsers: resolve through a probe element
  for (const [name, set] of [['--ink', v => ink = v], ['--mute', v => mute = v], ['--bg', v => bg = v], ['--red', v => red = v]]) {
    const p = document.createElement('i'); p.style.color = `var(${name})`; document.body.appendChild(p);
    set(getComputedStyle(p).color); p.remove();
  }
}
function fit() {
  const ns = G.nodes.filter(visible); if (!ns.length) return;
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const n of ns) { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); }
  view.x = (x0 + x1) / 2; view.y = (y0 + y1) / 2;
  view.k = Math.max(0.05, Math.min(2.5, 0.85 * Math.min(W / Math.max(60, x1 - x0), H / Math.max(60, y1 - y0))));
}

// ------------------------------------------------------------------ interaction
let dragNode = null, panning = false, moved = false, last = null;
function hitNode(sx, sy) {
  const [x, y] = toWorld(sx, sy); let best = null, bd = Infinity;
  for (const n of G.nodes) {
    if (!visible(n)) continue;
    const d = Math.hypot(n.x - x, n.y - y), r = radius(n) + 4 / view.k;
    if (d < r && d < bd) { best = n; bd = d; }
  }
  return best;
}
function hitEdge(sx, sy) {
  const [x, y] = toWorld(sx, sy); let best = null, bd = 6 / view.k;
  for (const e of G.edges) {
    const a = G.byKey.get(e.src), b = G.byKey.get(e.dst);
    if (!visible(a) || !visible(b)) continue;
    const dx = b.x - a.x, dy = b.y - a.y, l2 = dx * dx + dy * dy || 1;
    const t = Math.max(0, Math.min(1, ((x - a.x) * dx + (y - a.y) * dy) / l2));
    const d = Math.hypot(x - (a.x + t * dx), y - (a.y + t * dy));
    if (d < bd) { best = e; bd = d; }
  }
  return best;
}
const pos = ev => { const r = canvas.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
canvas.addEventListener('pointerdown', ev => {
  const [sx, sy] = pos(ev); moved = false; last = [sx, sy];
  dragNode = hitNode(sx, sy); panning = !dragNode; autoFit = false;
  canvas.setPointerCapture(ev.pointerId); canvas.classList.add('drag');
});
canvas.addEventListener('pointermove', ev => {
  const [sx, sy] = pos(ev);
  if (last && (dragNode || panning)) {
    const dx = sx - last[0], dy = sy - last[1];
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    if (dragNode) { const [wx, wy] = toWorld(sx, sy); dragNode.x = wx; dragNode.y = wy; alpha = Math.max(alpha, 0.3); }
    else { view.x -= dx / view.k; view.y -= dy / view.k; }
    last = [sx, sy];
    return;
  }
  const n = hitNode(sx, sy), e = n ? null : hitEdge(sx, sy);
  hover = n;
  const tip = $('tip');
  if (n || e) {
    tip.hidden = false; tip.style.left = `${sx + 14}px`; tip.style.top = `${sy + 10}px`;
    tip.textContent = n ? `${n.kind}: ${n.name}` : `${G.byKey.get(e.src).name} —${e.rel}→ ${G.byKey.get(e.dst).name}`;
    canvas.style.cursor = 'pointer';
  } else { tip.hidden = true; canvas.style.cursor = ''; }
});
canvas.addEventListener('pointerup', ev => {
  const [sx, sy] = pos(ev); canvas.classList.remove('drag');
  if (!moved) {
    const n = hitNode(sx, sy);
    if (n) selectNode(n);
    else { const e = hitEdge(sx, sy); if (e) selectEdge(e); else { sel = null; showIntro(); } }
  }
  dragNode = null; panning = false; last = null;
});
canvas.addEventListener('dblclick', ev => { const n = hitNode(...pos(ev)); if (n) expand(n); });
canvas.addEventListener('wheel', ev => {
  ev.preventDefault(); autoFit = false;
  const [sx, sy] = pos(ev), [wx, wy] = toWorld(sx, sy);
  view.k = Math.max(0.03, Math.min(6, view.k * (ev.deltaY < 0 ? 1.15 : 1 / 1.15)));
  const [nx, ny] = toWorld(sx, sy); view.x += wx - nx; view.y += wy - ny;
}, {passive: false});

async function expand(n) {
  if (n.kind === 'category') { await loadWhole({category: n.name}); return; }
  const d = await api('/api/neighbors', {key: n.key, hubs: $('hubs').checked ? 1 : ''});
  if (d.error) return;
  setGraph(d, {merge: true});
  if (focus) for (const x of d.nodes) focus.add(x.key);
}

// ------------------------------------------------------------------ details panel (textContent only)
function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
function kv(rows) {
  const t = el('table'); t.className = 'kv';
  for (const [k, v] of rows) {
    const tr = el('tr'); tr.append(el('td', k));
    const td = el('td'); td.textContent = typeof v === 'string' ? v : JSON.stringify(v); tr.append(td); t.append(tr);
  }
  return t;
}
function showIntro() {
  const d = $('details'); d.replaceChildren(el('p', 'Click a node or an edge to see its details. Double-click a node to expand its neighbours.', 'muted'));
}
async function selectNode(n) {
  sel = {type: 'node', key: n.key};
  const d = $('details');
  if (n.kind === 'category') {
    d.replaceChildren(el('h2', `Category: ${n.name}`), el('p', `${n.count} nodes. Double-click it (or use the button) to draw them.`));
    const b = el('button', 'Show these nodes'); b.onclick = () => loadWhole({category: n.name}); d.append(b); return;
  }
  d.replaceChildren(el('p', 'Loading…', 'muted'));
  const r = await api('/api/node', {key: n.key});
  if (r.error) { d.replaceChildren(el('p', r.error, 'err')); return; }
  const ent = r.entity;
  d.replaceChildren(el('h2', ent.name), el('div', ent.kind, 'pill'), el('div', r.category, 'pill'),
    el('div', ent.observed ? 'observed by a source' : 'referenced only (no source describes it directly)', 'pill'));
  const acts = el('div', null, 'actions');
  const bx = el('button', 'Expand neighbours'); bx.onclick = () => expand(n);
  const bb = el('button', 'Blast radius'); bb.onclick = () => runAsk('blast_radius', [ent.key]);
  const bo = el('button', 'Who owns it'); bo.onclick = () => runAsk('who_owns', [ent.key]);
  acts.append(bx, bb, bo);
  if (ent.kind === 'Service') {
    const bf = el('button', 'Footprint'); bf.onclick = () => runAsk('service_footprint', [ent.name]); acts.append(bf);
  }
  d.append(acts, el('h3', 'Key'), el('div', ent.key, 'key'), el('h3', 'Seen by'), el('div', ent.owners.join(', ') || 'nobody (stub)'));
  for (const [owner, props] of Object.entries(r.props_by_owner || {})) {
    d.append(el('h3', `Properties from ${owner}`), kv(Object.entries(props)));
  }
  d.append(el('h3', `Edges (${r.edges.length})`));
  for (const e of r.edges) {
    const b = el('button', null, 'edgeRow');
    b.append(el('span', e.direction === 'out' ? `—${e.rel}→ ${e.other.name}` : `←${e.rel}— ${e.other.name}`));
    b.append(el('small', `${e.other.kind} · ${e.meaning}`));
    b.onclick = () => selectEdge(e.direction === 'out' ? {src: ent.key, rel: e.rel, dst: e.other.key} : {src: e.other.key, rel: e.rel, dst: ent.key});
    d.append(b);
  }
}
async function selectEdge(e) {
  sel = {type: 'edge', e};
  const d = $('details');
  if (G.mode === 'overview') {
    d.replaceChildren(el('h2', `${e.src.slice(9)} → ${e.dst.slice(9)}`), el('p', `${e.count} edges between these categories:`),
      kv(Object.entries(e.rels).sort((a, b) => b[1] - a[1])));
    return;
  }
  d.replaceChildren(el('p', 'Loading…', 'muted'));
  const r = await api('/api/edge', e);
  if (r.error) { d.replaceChildren(el('p', r.error, 'err')); return; }
  d.replaceChildren(el('h2', r.rel), el('p', r.meaning), el('div', `failure impact: ${r.impact}`, 'pill'));
  if (r.hub) d.append(el('div', 'structural (hub) edge', 'pill'));
  d.append(el('p', r.impact_text, 'muted'), el('h3', 'From'));
  const a = el('button', `${r.src.kind}: ${r.src.name}`, 'edgeRow'); a.onclick = () => { const n = G.byKey.get(r.src.key); if (n) selectNode(n); };
  d.append(a, el('h3', 'To'));
  const b = el('button', `${r.dst.kind}: ${r.dst.name}`, 'edgeRow'); b.onclick = () => { const n = G.byKey.get(r.dst.key); if (n) selectNode(n); };
  d.append(b);
  for (const x of r.asserted_by) {
    d.append(el('h3', `Asserted by ${x.owner}`), Object.keys(x.props).length ? kv(Object.entries(x.props)) : el('p', 'no extra properties', 'muted'));
  }
}

// ------------------------------------------------------------------ questions
function renderArgs() {
  const box = $('argFields'); box.replaceChildren();
  for (const a of ARGS[$('tool').value]) {
    const l = el('label', a); const i = el('input'); i.name = a; i.id = `arg-${a}`; i.placeholder = PLACEHOLDER[a] || a; l.append(i); box.append(l);
  }
}
$('tool').addEventListener('change', renderArgs);
$('askForm').addEventListener('submit', ev => {
  ev.preventDefault();
  runAsk($('tool').value, ARGS[$('tool').value].map(a => $(`arg-${a}`).value));
});
async function runAsk(tool, args) {
  $('tool').value = tool; renderArgs(); ARGS[tool].forEach((a, i) => { $(`arg-${a}`).value = args[i] || ''; });
  lastHash = '#' + new URLSearchParams([['q', tool], ...args.map(a => ['arg', a])]).toString();
  history.replaceState(null, '', lastHash);
  const box = $('answer'); box.hidden = false; box.replaceChildren(el('p', 'Working…', 'muted'));
  const r = await api('/api/ask', {tool, arg: args});
  if (r.error) { box.replaceChildren(el('p', r.error, 'err')); return; }
  const res = r.result || {};
  if (res.error) { box.replaceChildren(el('p', res.error, 'err')); return; }
  setGraph(r.subgraph);
  focus = new Set(r.subgraph.nodes.map(n => n.key));
  pathSet = new Set(r.subgraph.path.map(ek));
  box.replaceChildren(...summarise(tool, res));
  if (r.subgraph.truncated) box.append(el('p', `Showing the first ${r.subgraph.nodes.length} related nodes.`, 'muted'));
  const det = el('details'); det.append(el('summary', 'Full answer (JSON)'), el('pre', JSON.stringify(res, null, 2))); box.append(det);
  $('stats').textContent = `answer: ${r.subgraph.nodes.length} nodes · ${r.subgraph.edges.length} edges`;
  $('hint').textContent = 'Red edges are the path that explains the answer. "Whole graph" returns to everything.';
}
function list(items) { const u = el('ul'); for (const t of items) u.append(el('li', t)); return u; }
function summarise(tool, r) {
  const out = [];
  if (tool === 'blast_radius') {
    out.push(el('p', `If ${r.origin.name} fails, ${r.impacted_services.length} service(s) may be affected:`),
      list(r.impacted_services.map(s => s.service.name)), el('p', `Teams: ${r.impacted_teams.map(t => t.name).join(', ') || 'none'}`));
  } else if (tool === 'who_owns') {
    out.push(el('p', `${r.entity.name}: ${r.owners.length ? 'owned by' : 'no owner found'}${r.shared ? ' (shared)' : ''}`),
      list(r.owners.map(o => `${o.service.name}${o.teams && o.teams.length ? ' — ' + o.teams.map(t => t.name).join(', ') : ''}`)));
  } else if (tool === 'service_footprint') {
    out.push(el('p', `${r.service.name} footprint by category:`), list(Object.entries(r.counts).map(([k, v]) => `${k}: ${v}`)));
  } else if (tool === 'explain_membership' || tool === 'find_path') {
    out.push(el('p', r.path ? `${r.path.length} hop(s):` : 'No path found.'), list((r.path || []).map(p => `${p.rel} → ${p.to.split('/').pop()}`)));
  } else if (tool === 'service_access') {
    const roles = new Set(); for (const i of r.identities) for (const g of i.gcp) for (const x of g.roles) roles.add(x);
    out.push(el('p', `${r.service.name} can use these GCP roles:`), list([...roles]));
    const warn = r.identities.flatMap(i => i.warnings).concat(r.node_service_accounts.length ? ['falls back to node service account(s)'] : []);
    if (warn.length) out.push(el('p', 'Warnings:'), list(warn.map(w => typeof w === 'string' ? w : JSON.stringify(w))));
  } else if (tool === 'unlinked_resources') {
    out.push(el('p', 'Not claimed by any service:'), list([...r.workloads, ...r.gcp_resources].map(n => `${n.kind}: ${n.name}`)));
  } else if (tool === 'findings') {
    out.push(el('p', `${r.count} finding(s):`), list(r.findings.map(f => `${f.severity}: ${f.message}`)));
  } else if (tool === 'neighbors') {
    out.push(el('p', `${r.neighbors.length} direct connection(s) of ${r.entity.name}`));
  }
  return out;
}

// ------------------------------------------------------------------ side panels
function renderLegend() {
  const counts = {};
  for (const n of G.nodes) counts[n.category] = (counts[n.category] || 0) + (n.kind === 'category' ? n.count : 1);
  const box = $('legend'); box.replaceChildren();
  for (const [c, n] of Object.entries(counts).sort((a, b) => b[1] - a[1])) {
    const b = el('button'); if (hiddenCats.has(c)) b.className = 'off';
    const dot = el('span', null, 'dot'); dot.style.background = COLORS[c] || COLORS.other;
    b.append(dot, el('span', c), el('span', String(n), 'n'));
    b.title = 'Click to hide or show';
    b.onclick = () => { hiddenCats.has(c) ? hiddenCats.delete(c) : hiddenCats.add(c); renderLegend(); };
    box.append(b);
  }
}
function renderRels() {
  const f = $('relFilter').value.toLowerCase(), box = $('rels'); box.replaceChildren();
  for (const r of schema.relationships.filter(r => r.count > 0 || f).sort((a, b) => b.count - a.count)) {
    if (f && !(r.rel.toLowerCase().includes(f) || r.description.toLowerCase().includes(f))) continue;
    const d = el('div', null, 'rel');
    d.append(el('b', `${r.rel} (${r.count})`), el('span', r.description), el('span', `Failure impact: ${r.impact}${r.hub ? ' · structural' : ''}`));
    box.append(d);
  }
}
$('relFilter').addEventListener('input', renderRels);

// search
let searchTimer = null;
$('search').addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    const q = $('search').value.trim(), box = $('results');
    if (q.length < 2) { box.hidden = true; return; }
    const r = await api('/api/search', {q});
    box.replaceChildren();
    for (const n of r.results || []) {
      const b = el('button', `${n.name}  ·  ${n.kind}`);
      b.onclick = async () => {
        box.hidden = true;
        let node = G.byKey.get(n.key);
        if (!node) { const d = await api('/api/neighbors', {key: n.key}); setGraph(d, {merge: true}); node = G.byKey.get(n.key); }
        if (node) { view.x = node.x; view.y = node.y; view.k = Math.max(view.k, 1.4); selectNode(node); }
      };
      box.append(b);
    }
    box.hidden = !box.children.length;
  }, 220);
});
$('searchForm').addEventListener('submit', ev => { ev.preventDefault(); const f = $('results').querySelector('button'); if (f) f.click(); });
$('btnWhole').onclick = () => { $('answer').hidden = true; history.replaceState(null, '', location.pathname); loadWhole(); };
$('btnFit').onclick = fit;
$('hubs').onchange = () => loadWhole();
$('owner').onchange = () => loadWhole();

// ------------------------------------------------------------------ start
window.addEventListener('resize', resize);
let lastHash = '';
window.addEventListener('hashchange', () => {
  if (location.hash === lastHash) return;
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get('q') && ARGS[h.get('q')]) runAsk(h.get('q'), h.getAll('arg'));
});
async function start() {
  resize(); renderArgs(); requestAnimationFrame(frame);
  schema = await api('/api/schema');
  for (const o of schema.owners) { const opt = el('option', o); opt.value = o; $('owner').append(opt); }
  renderRels();
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get('q') && ARGS[h.get('q')]) { await runAsk(h.get('q'), h.getAll('arg')); }
  else await loadWhole();
}
start().catch(err => { $('stats').textContent = `Could not load the graph: ${err.message}`; });
}
