let state = null;
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

async function api(path, body) {
  const r = await fetch(path, body ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)} : {});
  if (r.status === 401) { location.href = '/login'; return null; }
  return r.json();
}

const POS = {"Lab PC 1": [70, 40], "Lab PC 2": [70, 115], "Lab PC 3": [70, 190],
  "Web Service": [310, 115], "Database Service": [540, 55], "File Service": [540, 175]};

function drawGraph() {
  const s = state, svc = s.services, svg = $('graph');
  let h = '';
  for (const [a, b] of s.graph.edges) {
    const [x1, y1] = POS[a], [x2, y2] = POS[b];
    h += `<line x1="${x1+55}" y1="${y1}" x2="${x2-60}" y2="${y2}" stroke="#64748b" stroke-width="2"/>`;
  }
  for (const n of s.graph.nodes) {
    const [x, y] = POS[n];
    let col = '#334155', sub = '';
    if (n in s.clients) {
      const c = s.clients[n];
      col = c.restricted ? '#f87171' : c.alert ? '#fbbf24' : '#34d399';
      sub = c.restricted ? `restricted ${c.seconds_left}s` : c.ip;
    } else {
      col = svc[n] === 'Available' ? '#34d399' : '#f87171'; sub = svc[n];
    }
    h += `<rect x="${x-58}" y="${y-22}" width="116" height="44" rx="8" fill="#0f172a" stroke="${col}" stroke-width="2.5"/>
      <text x="${x}" y="${y-3}" text-anchor="middle" font-weight="600">${esc(n)}</text>
      <text x="${x}" y="${y+13}" text-anchor="middle" style="font-size:11px;fill:${col}">${esc(sub)}</text>`;
  }
  svg.innerHTML = h;
}

function render() {
  const s = state;
  $('thr').textContent = s.config.threshold; $('win').textContent = s.config.window; $('rs').textContent = s.config.restrict;
  $('clients').innerHTML = Object.entries(s.clients).map(([n, c]) => {
    const cls = c.restricted ? 'restricted' : c.alert ? 'alert' : '';
    const st = c.restricted ? `Restricted ${c.seconds_left}s` : c.alert ? 'Alert' : 'Normal';
    return `<div class="pc ${cls}"><b>${esc(n)}</b>${c.ip}<br>Window: ${c.in_window}/${s.config.threshold} · Total: ${c.total}<br>
      <span class="badge">${st}</span>
      ${c.restricted ? `<button class="mini ghost" onclick="release('${n}')">Release</button>` : ''}</div>`;
  }).join('');
  $('faults').innerHTML = Object.entries(s.service_up).map(([k, up]) =>
    `<button class="mini ghost" onclick="fault('${k}',${!up})">${esc(k)}: ${up ? 'UP → fail it' : 'DOWN → restore'}</button>`).join(' ');
  $('log').innerHTML = s.log.map(l => `<div class="${l.level}">${l.t}  ${esc(l.msg)}</div>`).join('');
  drawGraph();
}

function fmt(o) {
  const ip = o.ip, L = [`Selected client: ${o.client} (${ip})`, ''];
  if (o.status === 'blocked') return L.concat([o.result]).join('\n');
  L.push(o.status === 'allowed' ? `Request ${o.request_no}: Allowed` : `Request ${o.request_no}: Threshold exceeded`);
  if (o.impact) {
    L.push('', 'Impact analysis (if this client is restricted):');
    for (const [k, v] of Object.entries(o.impact.after)) L.push(`  ${k}: ${v}`);
    if (o.action === 'refused') L.push('', 'Containment: NOT applied.');
    else L.push('', 'Containment:', `  Restricting ${o.client} for ${state.config.restrict} seconds.`);
  }
  if (o.verification) {
    L.push('', 'Verification:');
    for (const [k, v] of Object.entries(o.verification)) L.push(`  ${k}: ${v}`);
  }
  if (o.result && o.status !== 'allowed') L.push('', 'Result:', '  ' + o.result);
  return L.join('\n');
}

async function sendReq() {
  const o = await api('/api/request', {client: $('sel').value});
  if (!o) return;
  state = o.state; $('result').textContent = fmt(o); render();
}
async function burst() {
  let last;
  for (let i = 0; i < 3; i++) { last = await api('/api/request', {client: $('sel').value}); if (!last) return;
    state = last.state; if (last.status !== 'allowed') break; }
  $('result').textContent = fmt(last); render();
}
async function fault(service, up) { state = await api('/api/fault', {service, up}); render(); }
async function release(client) { state = await api('/api/release', {client}); render(); }
async function resetAll() { state = await api('/api/reset', {}); $('result').textContent = 'Demo reset.'; render(); }

async function poll() { const s = await api('/api/state'); if (s) { state = s; render(); } }
poll(); setInterval(poll, 1000);
