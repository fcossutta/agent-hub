'use strict';
// Agent Hub UI (2026-12-17). No inline handlers and no HTML built from data: every server value goes
// through textContent, and every handler is a closure over the raw value (round-3 review H2).

const state = { sessions: [], paused: false, defaultCwd: '', specs: [], inbox: [], filter: '', closed: new Set(JSON.parse(localStorage.getItem('hub.closed') || '[]')), usage: null, tab: 'sessions', kind: localStorage.getItem('hub.kind') || 'all', sort: ['recent', 'manual'].includes(localStorage.getItem('hub.sort')) ? localStorage.getItem('hub.sort') : 'tmux' };
const prevAttention = new Map();
const isPhone = () => window.matchMedia('(max-width: 820px)').matches;
const openPanes = new Map();
const $ = (id) => document.getElementById(id);

function el(tag, opts = {}, ...children) {
  const e = document.createElement(tag);
  if (opts.cls) e.className = opts.cls;
  if (opts.text !== undefined) e.textContent = String(opts.text);
  if (opts.title) e.title = String(opts.title);
  if (opts.type) e.type = opts.type;
  if (opts.on) for (const [ev, fn] of Object.entries(opts.on)) e.addEventListener(ev, fn);
  for (const c of children) if (c) e.appendChild(c);
  return e;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
// Rebuild a scrolling list without losing the reader's place (the list refreshes every few seconds)
function keepScroll(node, build) {
  const top = node.scrollTop;
  build();
  node.scrollTop = top;
}
function base(p) { const parts = String(p || '').split('/').filter(Boolean); return parts.slice(-2).join('/'); }
const KNOWN_TAGS = new Set(['claude', 'claude-fc', 'claude-pop', 'codex', 'agy', 'local', 'shell', 'external']);

function ago(sec) {
  const s = Math.max(0, Number(sec) || 0);
  if (s < 60) return 'agora';
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} d`;
}
// What to call a window: the task title the agent set, else the window name.
function label(s) { return s.title || s.window || s.name; }
function where(s) { return `${s.project} · #${s.window_index >= 0 ? s.window_index : '?'}`; }

let toastTimer = null;
function toast(msg, bad = false) {
  const t = $('toast');
  t.textContent = String(msg);
  t.className = 'toast' + (bad ? ' bad' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), bad ? 6000 : 2500);
}

// A toast with one button: a click is a user gesture, so the clipboard write is then allowed
function toastAction(msg, label, fn) {
  const t = $('toast');
  clear(t);
  t.appendChild(el('span', { text: msg + ' ' }));
  t.appendChild(el('button', { cls: 'primary', type: 'button', text: label, on: { click: () => { t.classList.add('hidden'); fn(); } } }));
  t.className = 'toast';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 10000);
}

async function api(path, opts = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  const r = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
  if (r.status === 401) throw new Error('Sem acesso: abre esta página num aparelho teu na tailnet.');
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}

// ── data ─────────────────────────────────────────────────────────────────
let lastSessSig = '', lastInboxAt = 0;
async function refreshAll(force = false) {
  try {
    const s = await api('/api/sessions');
    state.sessions = s.sessions || [];
    state.paused = !!s.paused;
    state.defaultCwd = s.default_cwd || '';
    noteAttention();
    // rebuild the list only when something a person can see changed (not every poll)
    const sig = JSON.stringify([state.paused, state.sessions.map(x => Object.assign({}, x,
      { idle_seconds: ago(x.idle_seconds), interaction_seconds: ago(x.interaction_seconds ?? x.idle_seconds), last_activity: 0, last_interaction: 0 }))]);
    if (force || sig !== lastSessSig) {
      lastSessSig = sig;
      renderTop();
      renderSessions();
      renderPaneHeads();
    }
    if (state.tab === 'usage') refreshUsage();
    if (state.tab === 'board') refreshBoard();
    // the Conversas data is the heaviest answer: every poll only while that tab is open
    if (force || state.tab === 'inbox' || Date.now() - lastInboxAt > 30000) { lastInboxAt = Date.now(); await refreshInbox(); }
  } catch (e) { toast(e.message, true); }
}

// Poll every 4 s while someone is using the page, every 15 s after 90 s without a touch or key,
// and not at all while the page is hidden (other tab, phone locked): a phone radio that is woken
// every few seconds never sleeps.
let lastInputAt = Date.now(), pollTimer = null;
function schedulePoll() {
  clearTimeout(pollTimer);
  if (document.visibilityState !== 'visible') return;
  const delay = Date.now() - lastInputAt > 90000 ? 15000 : 4000;
  pollTimer = setTimeout(async () => { await refreshAll(); schedulePoll(); }, delay);
}
for (const t of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
  window.addEventListener(t, () => {
    const wasIdle = Date.now() - lastInputAt > 90000;
    lastInputAt = Date.now();
    if (wasIdle) { refreshAll(); schedulePoll(); }
  }, { passive: true, capture: true });
}

async function refreshInbox() {
  try {
    const d = await api('/api/inbox');
    state.inbox = d.pending || [];
    state.talk = d.conversations || [];
    renderInbox();
  } catch (e) { /* the list stays as it was */ }
}

async function refreshSpecs() {
  try {
    const d = await api('/api/specs?limit=30');
    state.specs = d.specs || [];
    renderSpecs();
  } catch (e) { toast(e.message, true); }
}

// ── attention: an agent waiting for the operator ─────────────────────────
// needs = a permission prompt or a question on screen; done = finished working and not looked at yet
function attention(s) {
  if (s.attention === 'done' && openPanes.has(s.name)) return '';   // you are looking at it
  return s.attention || '';
}
function noteAttention() {
  const fresh = [];
  for (const s of state.sessions) {
    const a = attention(s);
    if (a === 'needs' && prevAttention.get(s.name) !== 'needs') fresh.push(s);
    if (s.attention === 'done' && openPanes.has(s.name)) api(`/api/sessions/${encodeURIComponent(s.name)}/seen`, { method: 'POST', body: '{}' }).catch(() => {});
    prevAttention.set(s.name, a);
  }
  const n = state.sessions.filter(s => attention(s) === 'needs').length;
  document.title = n ? `(${n}) Agent Hub` : 'Agent Hub';
  if (navigator.setAppBadge) (n ? navigator.setAppBadge(n) : navigator.clearAppBadge()).catch(() => {});
  if (!fresh.length || !state.loaded) { state.loaded = true; return; }
  if (navigator.vibrate) navigator.vibrate([120, 60, 120]);
}
function nextNeeding() {
  const list = state.sessions.filter(s => attention(s) === 'needs');
  if (!list.length) return;
  const cur = [...openPanes.keys()][0];
  const i = list.findIndex(s => s.name === cur);
  openPane(list[(i + 1) % list.length].name, true);
}

// ── render ───────────────────────────────────────────────────────────────
function renderTop() {
  const b = $('pauseBtn');
  b.textContent = state.paused ? 'Mensagens: em pausa' : 'Mensagens: ligadas';
  b.className = 'chip ' + (state.paused ? 'off' : 'on');
  $('sessCount').textContent = String(state.sessions.length);
  const n = state.sessions.filter(s => attention(s) === 'needs').length;
  const nb = $('needBtn');
  nb.classList.toggle('hidden', !n);
  nb.textContent = `👁 ${n}`;
  nb.title = n === 1 ? '1 agente à tua espera: tocar para abrir' : `${n} agentes à tua espera: tocar para abrir o próximo`;
}

// Kind filter chips: all, any agent (hides plain shells), or one agent/account
const AGENT_KINDS = new Set(['claude', 'claude-fc', 'claude-pop', 'codex', 'agy', 'local']);
function kindOk(s) {
  const k = state.kind || 'all';
  if (k === 'all') return true;
  if (k === 'agents') return AGENT_KINDS.has(s.profile);
  if (k === 'needs') return !!attention(s);
  if (k === 'fav') return !!s.favorite;
  return s.profile === k;
}
function renderKindChips() {
  const box = $('kindChips');
  const counts = new Map();
  for (const s of state.sessions) counts.set(s.profile, (counts.get(s.profile) || 0) + 1);
  const agents = state.sessions.filter(s => AGENT_KINDS.has(s.profile)).length;
  const needs = state.sessions.filter(s => attention(s)).length;
  const opts = [['all', 'Todas', state.sessions.length], ['fav', '★ Preferidas', state.sessions.filter(s => s.favorite).length], ['agents', 'Com agente', agents]];
  opts.push(['needs', '👁 À espera', needs]);
  for (const k of ['claude-fc', 'claude-pop', 'claude', 'agy', 'codex', 'local']) if (counts.get(k)) opts.push([k, k, counts.get(k)]);
  if (!opts.some(o => o[0] === state.kind)) state.kind = 'all';
  const sig = opts.map(o => o.join(':')).join('|') + '#' + state.kind;
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  clear(box);
  for (const [k, t, n] of opts) {
    box.appendChild(el('button', { cls: 'chip kind' + (state.kind === k ? ' sel' : ''), type: 'button', text: `${t} ${n}`,
      on: { click: () => { state.kind = k; localStorage.setItem('hub.kind', k); $('sessionsList').scrollTop = 0; renderKindChips(); renderSessions(); } } }));
  }
}

function matches(s) {
  if (!kindOk(s)) return false;
  const q = state.filter;
  if (!q) return true;
  return [label(s), s.window, s.name, s.project, s.cwd, s.profile].some(v => String(v || '').toLowerCase().includes(q));
}

function renderSessions() {
  if (dragging) return;          // a poll must not rebuild the list under the finger
  renderKindChips();
  const list = $('sessionsList');
  keepScroll(list, () => renderSessionsBody(list));
}
function renderSessionsBody(list) {
  clear(list);
  const groups = new Map();
  for (const s of state.sessions) {
    if (!matches(s)) continue;
    if (!groups.has(s.project)) groups.set(s.project, []);
    groups.get(s.project).push(s);
  }
  if (!groups.size) {
    list.appendChild(el('p', { cls: 'hint', text: state.sessions.length ? 'Nenhuma sessão corresponde a este filtro.' : 'Sem janelas tmux. Abre o tmux no Ghostty primeiro.' }));
    return;
  }
  const waiting = state.sessions.filter(s => matches(s) && attention(s));
  if (waiting.length) {
    waiting.sort((a, b) => (attention(a) === 'needs' ? 0 : 1) - (attention(b) === 'needs' ? 0 : 1));
    const rows = el('div', { cls: 'rows' });
    for (const s of waiting) rows.appendChild(sessionRow(s));
    list.appendChild(el('div', { cls: 'group waiting' }, el('div', { cls: 'group-head' }, el('span', { text: `À tua espera · ${waiting.length}` })), rows));
  }
  if (state.sort === 'manual') {
    // the operator's order (dragged by the ⠿ grip); windows never placed come first, newest first
    const items = state.sessions.filter(matches).sort((a, b) => {
      const pa = a.order ?? -1, pb = b.order ?? -1;
      if ((pa < 0) !== (pb < 0)) return pa < 0 ? -1 : 1;
      return pa < 0 ? (a.interaction_seconds || 0) - (b.interaction_seconds || 0) : pa - pb;
    });
    const rows = el('div', { cls: 'rows sortable' });
    for (const s of items) rows.appendChild(sessionRow(s, 'manual'));
    list.appendChild(el('div', { cls: 'group' }, el('div', { cls: 'group-head' }, el('span', { text: `A minha ordem · ${items.length} · arrasta ⠿` })), rows));
    return;
  }
  if (state.sort === 'recent') {
    // one flat list, the newest conversation message first (shells: newest tmux activity)
    const items = state.sessions.filter(matches).sort((a, b) => (a.interaction_seconds || 0) - (b.interaction_seconds || 0));
    const rows = el('div', { cls: 'rows' });
    for (const s of items) rows.appendChild(sessionRow(s));
    list.appendChild(el('div', { cls: 'group' }, el('div', { cls: 'group-head' }, el('span', { text: `Mais recentes · ${items.length}` })), rows));
    return;
  }
  for (const [proj, items] of groups.entries()) {
    const grp = el('div', { cls: 'group' + (state.closed.has(proj) && !state.filter ? ' closed' : '') });
    const head = el('div', { cls: 'group-head', on: { click: () => { state.closed.has(proj) ? state.closed.delete(proj) : state.closed.add(proj); localStorage.setItem('hub.closed', JSON.stringify([...state.closed])); renderSessions(); } } },
      el('span', { text: `${proj} · ${items.length}` }), el('span', { cls: 'caret', text: '▾' }));
    const rows = el('div', { cls: 'rows sortable' });
    rows.dataset.project = proj;
    const canDrag = !state.filter && items.length > 1;
    for (const s of items) rows.appendChild(sessionRow(s, canDrag ? 'tmux' : false));
    grp.appendChild(head);
    grp.appendChild(rows);
    list.appendChild(grp);
  }
}

function renderSortBtn() {
  const b = $('sortBtn');
  b.textContent = { recent: '⇅ Recentes', manual: '⇅ Minha ordem', tmux: '⇅ Por tmux' }[state.sort];
  b.title = { recent: 'Ordenadas pela última mensagem na conversa. Clicar para a tua ordem.',
    manual: 'A tua ordem: arrasta pela pega ⠿ para mudar. Clicar para agrupar por tmux.',
    tmux: 'Agrupadas por tmux. Clicar para ordenar pelas mais recentes.' }[state.sort];
}

// Drag to reorder ("Minha ordem"): pointer events on the grip only, so scrolling and the long press still work.
let dragging = null;
function wireDrag(grip, row) {
  grip.addEventListener('click', (ev) => ev.stopPropagation());
  grip.addEventListener('pointerdown', (ev) => {
    ev.preventDefault(); ev.stopPropagation();
    grip.setPointerCapture(ev.pointerId);
    dragging = { row, box: row.parentElement, list: $('sessionsList'), y: ev.clientY, raf: 0 };
    row.classList.add('dragging');
    if (navigator.vibrate) navigator.vibrate(10);
    const scroll = () => {         // near the list's top or bottom edge, scroll it
      if (!dragging) return;
      const r = dragging.list.getBoundingClientRect(), edge = 48;
      const dy = dragging.y < r.top + edge ? -8 : (dragging.y > r.bottom - edge ? 8 : 0);
      if (dy) { dragging.list.scrollTop += dy; place(); }
      dragging.raf = requestAnimationFrame(scroll);
    };
    dragging.raf = requestAnimationFrame(scroll);
  });
  // move the neighbours, never the dragged row itself: taking it out of the DOM would end the touch
  const place = () => {
    const { box, row: r, y } = dragging;
    const mid = (c) => { const b = c.getBoundingClientRect(); return b.top + b.height / 2; };
    for (let guard = 0; guard < 500; guard++) {
      const prev = r.previousElementSibling, next = r.nextElementSibling;
      if (prev && y < mid(prev)) box.insertBefore(prev, r.nextSibling);
      else if (next && y > mid(next)) box.insertBefore(next, r);
      else break;
    }
  };
  grip.addEventListener('pointermove', (ev) => { if (!dragging || dragging.row !== row) return; dragging.y = ev.clientY; place(); });
  const end = async () => {
    if (!dragging || dragging.row !== row) return;
    cancelAnimationFrame(dragging.raf);
    const box = dragging.box;
    row.classList.remove('dragging');
    dragging = null;
    suppressClickUntil = Date.now() + 400;
    const order = [...box.children].map(c => c.dataset.wid).filter(Boolean);
    if (box.dataset.project) {      // "Por tmux": the order of the windows in that tmux group
      try {
        await api('/api/tmux-order', { method: 'POST', body: JSON.stringify({ project: box.dataset.project, order }) });
        toast(`Ordem aplicada no tmux (${box.dataset.project}).`);
      } catch (e) { toast(e.message, true); }
      refreshAll();
      return;
    }
    const at = new Map(order.map((w, i) => [w, i]));
    // windows hidden by a filter keep their places after the visible ones
    const rest = state.sessions.filter(x => !at.has(x.window_id) && (x.order ?? -1) >= 0).sort((a, b) => a.order - b.order).map(x => x.window_id);
    const full = order.concat(rest);
    full.forEach((w, i) => { const x = state.sessions.find(z => z.window_id === w); if (x) x.order = i; });
    renderSessions();
    try { await api('/api/order', { method: 'POST', body: JSON.stringify({ order: full }) }); }
    catch (e) { toast(e.message, true); }
  };
  grip.addEventListener('pointerup', end);
  grip.addEventListener('pointercancel', end);
}

// Long press on a row (phone): rename the window, since the hover buttons do not exist there.
let suppressClickUntil = 0;   // the click that follows a long press must not open the terminal
function wireLongPress(row, s) {
  let timer = null, x0 = 0, y0 = 0, fired = false;
  const cancel = () => { clearTimeout(timer); timer = null; };
  row.addEventListener('touchstart', (ev) => {
    if (ev.touches.length !== 1) return cancel();
    x0 = ev.touches[0].clientX; y0 = ev.touches[0].clientY;
    cancel();
    fired = false;
    timer = setTimeout(() => {
      timer = null;
      fired = true;
      suppressClickUntil = Date.now() + 1500;
      if (navigator.vibrate) navigator.vibrate(15);
      openSettings(s);
      suppressClickUntil = Date.now() + 1500;   // prompt() blocked until now
    }, 550);
  }, { passive: true });
  row.addEventListener('touchmove', (ev) => {
    const t = ev.touches[0];
    if (timer && t && Math.hypot(t.clientX - x0, t.clientY - y0) > 10) cancel();
  }, { passive: true });
  row.addEventListener('touchend', (ev) => { cancel(); if (fired) { ev.preventDefault(); suppressClickUntil = Date.now() + 800; } });
  row.addEventListener('touchcancel', cancel);
  row.addEventListener('contextmenu', (ev) => ev.preventDefault());
}

// 12-19: what the agent waits for (Claude hook + screen agree) and one-tap answers. The hub re-reads the
// screen at the tap and refuses if the request changed; "Aprovar" = this time only, never "always allow".
// 12-19 plan_continue: where an approved plan stands for this agent (the Stop hook writes it).
function planInfo(s) {
  const p = s.plan;
  if (!p || !p.state) return null;
  const busy = s.state === 'working';
  let text, cls = 'sess-plan';
  if (p.state === 'continue') text = `▶ Plano: a avançar para ${p.step}`;
  else if (p.state === 'done') text = '✓ Plano: todos os passos feitos';
  else if (p.state === 'sleep') text = `⏳ Plano: ${p.why}`;
  else if (busy) return null;                       // the operator already answered; the next stop will tell
  else { text = `⏸ Plano parado em ${p.step || '?'}: ${p.why}`; cls += ' wait'; }
  return el('div', { cls, text, title: `${p.plan}\n${p.why || ''}` });
}

function requestBox(s) {
  const r = s.request;
  const q = r.kind === 'question';
  const box = el('div', { cls: 'req', on: { click: (ev) => ev.stopPropagation() } },
    el('div', { cls: 'req-what', text: q ? `Pergunta: ${r.text || ''}` : `${r.tool || 'Pedido'}${r.text ? ': ' + r.text : ''}` }));
  if (r.answerable) box.appendChild(el('div', { cls: 'req-acts' },
    el('button', { cls: 'primary', type: 'button', text: 'Aprovar', on: { click: (ev) => answerRequest(s, 'yes', ev.currentTarget) } }),
    el('button', { cls: 'ghost', type: 'button', text: 'Recusar', on: { click: (ev) => answerRequest(s, 'no', ev.currentTarget) } }),
    el('button', { cls: 'ghost', type: 'button', text: 'Abrir', on: { click: () => openPane(s.name, true) } })));
  else box.appendChild(el('div', { cls: 'req-acts' },
    el('button', { cls: 'ghost', type: 'button', text: q ? 'Abrir para responder' : 'Abrir', on: { click: () => openPane(s.name, true) } })));
  return box;
}
async function answerRequest(s, decision, btn) {
  for (const b of btn.parentElement.querySelectorAll('button')) b.disabled = true;
  try {
    await api(`/api/sessions/${encodeURIComponent(s.name)}/answer`, { method: 'POST', body: JSON.stringify({ decision, t: s.request.t }) });
    toast(decision === 'yes' ? `Aprovado em ${label(s)}.` : `Recusado em ${label(s)}.`);
  } catch (e) { toast(e.message, true); }
  refreshAll();
}

function sessionRow(s, sortable = false) {
  const name = s.name;
  const tag = KNOWN_TAGS.has(s.profile) ? s.profile : 'external';
  const more = el('button', { cls: 'ghost more', type: 'button', text: '⋯', title: 'Definições desta sessão',
    on: { click: (ev) => { ev.stopPropagation(); openSettings(s); } } });
  const sub = el('div', { cls: 'sess-sub' },
    el('span', { cls: 'tag ' + tag, text: tag === 'external' ? (s.current_command || 'outro') : tag }),
    el('span', { text: ` · ${where(s)} · ${base(s.cwd)}` }),
    s.unread_inbox > 0 ? el('span', { cls: 'tag unread', text: ` · ${Number(s.unread_inbox)} msg` }) : null);
  if (s.agents_may_talk) sub.appendChild(el('span', { cls: 'tag talk', text: ' · aberto a outros grupos' }));
  const att = attention(s);
  if (att === 'needs') sub.insertBefore(el('span', { cls: 'badge needs', text: 'à tua espera' }), sub.firstChild);
  const reqBox = (att === 'needs' && s.request) ? requestBox(s) : null;
  const planLine = planInfo(s);
  const row = el('div', { cls: 'sess' + (openPanes.has(name) ? ' open' : ''), title: `Nome para agentes: ${agentName(s)}\n${s.cwd}`, on: { click: () => {
    if (Date.now() < suppressClickUntil) return;   // the long press already acted
    openPane(name, true);
  } } },
    stateDot(s),
    el('span', { cls: 'sess-name', text: label(s) }),
    el('span', { cls: 'sess-age', text: ago(s.interaction_seconds ?? s.idle_seconds), title: 'Última mensagem na conversa' }),
    more, sub, s.summary ? el('div', { cls: 'sess-sum', text: s.summary, title: 'Resumo automático (Haiku) da conversa' }) : null, planLine, reqBox,
    el('button', { cls: 'star' + (s.favorite ? ' on' : ''), type: 'button', text: s.favorite ? '★' : '☆',
      title: s.favorite ? 'Tirar das preferidas' : 'Marcar como preferida',
      on: { click: (ev) => { ev.stopPropagation(); setFavorite(s, !s.favorite); } } }));
  row.tabIndex = 0;
  row.dataset.wid = s.window_id || '';
  if (sortable) {
    row.classList.add('sortable');
    if (sortable === 'manual') row.classList.add('manual');
    const grip = el('span', { cls: 'grip', text: '⠿', title: sortable === 'tmux' ? 'Arrastar para mudar a ordem no grupo (também no tmux)' : 'Arrastar para mudar a ordem' });
    row.appendChild(grip);
    wireDrag(grip, row);
  }
  wireLongPress(row, s);
  row.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') openPane(name, true); });
  return row;
}

const STATE_TEXT = { needs: 'À tua espera: aprovação ou pergunta no ecrã', working: 'A trabalhar', idle: 'Parado, à espera de nova mensagem', shell: 'Terminal sem agente' };
function stateDot(s) {
  const st = s.status === 'dead' ? 'dead' : (attention(s) === 'needs' ? 'needs' : (attention(s) === 'done' ? 'done' : (s.state || '')));
  if (st === 'needs' || st === 'done')
    return el('span', { cls: 'eye ' + st, text: '👁', title: st === 'needs' ? 'Olha aqui: está à tua espera (aprovação ou pergunta)' : 'Terminou e ainda não viste' });
  return el('span', { cls: 'dot st-' + st, title: STATE_TEXT[st] || '' });
}

// ── Quadro: per-project claims and findings (agents use the board_* MCP tools) ─────
state.board = { project: localStorage.getItem('hub.boardProject') || '', q: '', data: null, armed: null };
let boardQTimer = null;
async function refreshBoard() {
  const b = state.board;
  if (!b.project) b.project = (state.sessions.find(x => x.name === state.lastPane) || {}).project || '';
  try {
    const qs = new URLSearchParams({ project: b.project, q: b.q });
    b.data = await api('/api/board?' + qs.toString());
    b.project = b.data.project;
    renderBoard();
  } catch (e) { /* keep what is shown */ }
}
function renderBoard() {
  const b = state.board, d = b.data;
  if (!d) return;
  const chips = $('boardProjects');
  clear(chips);
  for (const p of d.projects) chips.appendChild(el('button', { cls: 'chip kind' + (p === d.project ? ' sel' : ''), type: 'button', text: p,
    on: { click: () => { b.project = p; localStorage.setItem('hub.boardProject', p); refreshBoard(); } } }));
  const box = $('boardBox');
  keepScroll(box, () => {
    clear(box);
    const active = d.claims.filter(c => c.status === 'active'), open = d.claims.filter(c => c.status === 'open'),
      ended = d.claims.filter(c => c.status !== 'active' && c.status !== 'open');
    if (open.length) {
      box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Pedidos de ajuda · ${open.length}` })));
      for (const c of open) {
        const armed = b.armed && b.armed.id === c.id && Date.now() < b.armed.until;
        box.appendChild(el('div', { cls: 'item' },
          el('div', { cls: 'item-head', text: c.topic }),
          el('div', { cls: 'item-meta', text: `pedido por ${whoText(c.assigned_by)} · ${fmtTime(c.t)} · por aceitar · expira ${fmtTime(c.expires_at)}` }),
          c.note ? el('div', { cls: 'item-body', text: c.note }) : null,
          el('div', { cls: 'item-acts' }, el('button', { cls: 'ghost' + (armed ? ' armed' : ''), type: 'button',
            text: armed ? 'Toca outra vez para cancelar' : 'Cancelar',
            on: { click: () => armed ? boardAct(`/api/board/${encodeURIComponent(d.project)}/claims/${c.id}/release`, 'Pedido cancelado.')
                                     : (b.armed = { id: c.id, until: Date.now() + 4000 }, renderBoard()) } }))));
      }
    }
    box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Reservado agora · ${active.length}` })));
    if (!active.length) box.appendChild(el('p', { cls: 'hint', text: 'Nenhum agente deste projeto tem um tema reservado.' }));
    for (const c of active) {
      const armed = b.armed && b.armed.id === c.id && Date.now() < b.armed.until;
      box.appendChild(el('div', { cls: 'item' },
        el('div', { cls: 'item-head', text: c.topic }),
        el('div', { cls: 'item-meta', text: `${whoText(c.by)}${c.assigned_by ? ' · delegada por ' + whoText(c.assigned_by) : ''} · desde ${fmtTime(c.t)} · expira ${fmtTime(c.expires_at)}` }),
        c.note ? el('div', { cls: 'item-body', text: c.note }) : null,
        el('div', { cls: 'item-acts' }, el('button', { cls: 'ghost' + (armed ? ' armed' : ''), type: 'button',
          text: armed ? 'Toca outra vez para libertar' : 'Libertar',
          on: { click: () => armed ? boardAct(`/api/board/${encodeURIComponent(d.project)}/claims/${c.id}/release`, 'Reserva libertada.')
                                   : (b.armed = { id: c.id, until: Date.now() + 4000 }, renderBoard()) } }))));
    }
    box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Descobertas · ${d.findings.length}` })));
    if (!d.findings.length) box.appendChild(el('p', { cls: 'hint', text: b.q ? 'Nada encontrado.' : 'Ainda sem descobertas neste projeto.' }));
    for (const f of d.findings) {
      const armed = b.armed && b.armed.id === f.id && Date.now() < b.armed.until;
      box.appendChild(el('div', { cls: 'item' },
        el('div', { cls: 'item-body', text: f.text }),
        el('div', { cls: 'item-meta', text: `${whoText(f.by)} · ${fmtTime(f.t)}${f.tags.length ? ' · #' + f.tags.join(' #') : ''}` }),
        el('div', { cls: 'item-meta', text: 'Fonte: ' + f.source }),
        el('div', { cls: 'item-acts' }, el('button', { cls: 'ghost' + (armed ? ' armed' : ''), type: 'button',
          text: armed ? 'Toca outra vez para apagar' : 'Apagar',
          on: { click: () => armed ? boardAct(`/api/board/${encodeURIComponent(d.project)}/findings/${f.id}/delete`, 'Descoberta apagada.')
                                   : (b.armed = { id: f.id, until: Date.now() + 4000 }, renderBoard()) } }))));
    }
    if (ended.length) {
      box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Terminadas · ${ended.length}` })));
      for (const c of ended) box.appendChild(el('div', { cls: 'item' },
        el('div', { cls: 'item-head', text: c.topic }),
        el('div', { cls: 'item-meta', text: `${c.by ? whoText(c.by) : 'ninguém'}${c.assigned_by ? ' · delegada por ' + whoText(c.assigned_by) : ''} · ${{ done: 'feito', released: 'libertado', expired: 'expirou' }[c.status] || c.status} ${fmtTime(c.ended_at)}` }),
        c.result ? el('div', { cls: 'item-body', text: c.result }) : null));
    }
  });
}
async function boardAct(url, ok) {
  state.board.armed = null;
  try { await api(url, { method: 'POST', body: '{}' }); toast(ok); } catch (e) { toast(e.message, true); }
  refreshBoard();
}

function renderInbox() {
  const box = $('inboxBox');
  keepScroll(box, () => renderInboxBody(box));
}
// An agent name (supa:liquidate, supa:w61, pane:supa:w61, ext:...) shown with the window's task title
function whoSession(n) {
  const raw = String(n || '').replace(/^(pane|ext):/, '');
  return [raw, state.sessions.find(x => x.name === raw || agentName(x) === raw)];
}
function whoText(n) {
  const [raw, s] = whoSession(n);
  return s ? agentName(s) : (raw || '?');
}
// "a → b" with each side's task title on hover
function pairLine(from, to, cls) {
  const tip = (n) => { const [raw, s] = whoSession(n); return s ? `${agentName(s)}: ${label(s)}` : raw; };
  return el('div', { cls, title: `${tip(from)}\n→ ${tip(to)}`, text: `${whoText(from)} → ${whoText(to)}` });
}
const HOW_TEXT = { terminal: ['escrito no terminal', 'ok'], autodelivered: ['entregue pelo hub quando ficou livre', 'ok'], read: ['lida pelo agente na caixa', 'ok'], seen: ['o agente já a tinha (vista na conversa)', 'ok'], expired: ['fechada pelo hub (aviso antigo, substituído ou tarefa já terminada)', 'off'], delivered: ['entregue por ti', 'ok'], inbox: ['por entregar', 'wait'], cancelled: ['cancelada', 'off'] };
function renderInboxBody(box) {
  clear(box);
  // 12-19: notes that say "NÃO precisas de responder" are information, not work: own group, not in the badge
  const isInfo = (m) => /N[ÃA]O precisas de responder/i.test(String(m.body || ''));
  const work = state.inbox.filter(m => !isInfo(m)), info = state.inbox.filter(isInfo);
  const n = work.length;
  $('inboxCount').textContent = String(n);
  $('inboxCount').classList.toggle('hot', n > 0);
  box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Por entregar · ${n}` })));
  if (!n) box.appendChild(el('p', { cls: 'hint', text: 'Nada à espera. As mensagens entre agentes do mesmo tmux (ou com 💬) entram sozinhas no terminal.' }));
  const groups = [[work, null], [info, `Avisos informativos · ${info.length} (fecham sozinhos: substituídos por um mais novo, ou ao fim de 3 h)`]];
  for (const [list, head] of groups) {
  if (head && list.length) box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: head })));
  for (const m of list) {
    const body = String(m.body || '');
    box.appendChild(el('div', { cls: 'item' },
      pairLine(m.from, m.to, 'item-head'),
      el('div', { cls: 'hint', text: `${fmtTime(m.t)} · fio ${m.thread_id} · salto ${m.hop}/${m.max_hops}` }),
      el('div', { cls: 'item-body', text: body.length > 220 ? body.slice(0, 220) + '…' : body }),
      el('div', { cls: 'item-acts' },
        el('button', { type: 'button', text: 'Rever e entregar…', on: { click: () => reviewDeliver(m) } }),
        el('button', { cls: 'ghost danger' + (armedOn(m) ? ' armed' : ''), type: 'button', text: armedOn(m) ? 'Toca outra vez para cancelar' : 'Cancelar', on: { click: () => armDismiss(m) } }))));
  }
  }
  const talk = state.talk || [];
  // who talked with whom: one line per pair, newest first
  const pairs = new Map();
  for (const m of talk) {
    const k = `${m.from}\u0000${m.to}`;
    if (!pairs.has(k)) pairs.set(k, { from: m.from, to: m.to, n: 0, t: m.t });
    pairs.get(k).n++;
  }
  box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: `Quem falou com quem · ${pairs.size}` })));
  if (!talk.length) { box.appendChild(el('p', { cls: 'hint', text: 'Ainda nenhum agente falou com outro.' })); return; }
  for (const p of pairs.values()) {
    box.appendChild(el('div', { cls: 'pair' },
      pairLine(p.from, p.to, 'pair-who'),
      el('span', { cls: 'hint-inline', text: `${p.n} msg · ${ago(Date.now() / 1000 - p.t)}` })));
  }
  box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: 'Mensagens' })));
  for (const m of talk) {
    const [howT, howC] = HOW_TEXT[m.how] || [m.how, ''];
    const full = String(m.body || m.preview || '');
    const bodyEl = el('div', { cls: 'item-body', text: full.length > 220 ? full.slice(0, 220) + '…' : full });
    if (full.length > 220) {
      bodyEl.classList.add('more');
      bodyEl.title = 'Clicar para ver tudo';
      bodyEl.addEventListener('click', () => { bodyEl.textContent = full; bodyEl.classList.remove('more'); });
    }
    box.appendChild(el('div', { cls: 'item' },
      pairLine(m.from, m.to, 'item-head'),
      el('div', { cls: 'hint' }, el('span', { text: `${fmtTime(m.t)} · fio ${m.thread_id} · ` }), el('span', { cls: 'how ' + howC, text: howT })),
      bodyEl));
  }
}
// Two taps, no confirm(): a native dialog can be suppressed (iOS standalone, repeated dialogs)
// (kept in state: the list is rebuilt every 4 s)
let armed = { id: '', until: 0 };
function armedOn(m) { return armed.id === m.id && Date.now() < armed.until; }
function armDismiss(m) {
  if (armedOn(m)) { armed = { id: '', until: 0 }; return dismissInbox(m); }
  armed = { id: m.id, until: Date.now() + 5000 };
  renderInbox();
  setTimeout(renderInbox, 5100);
}
async function dismissInbox(m) {
  try {
    await api(`/api/sessions/${encodeURIComponent(m.to)}/inbox/${encodeURIComponent(m.id)}/dismiss`, { method: 'POST', body: '{}' });
    toast('Mensagem cancelada.');
    refreshInbox();
  } catch (e) { toast(e.message, true); }
}

function renderSpecs() {
  const box = $('specsBox');
  clear(box);
  if (!state.specs.length) { box.appendChild(el('p', { cls: 'hint', text: 'Sem specs.' })); return; }
  for (const sp of state.specs) {
    const name = String(sp.name);
    box.appendChild(el('div', { cls: 'spec' },
      el('span', { cls: 'spec-name', text: name, title: sp.path }),
      el('button', { cls: 'ghost', type: 'button', text: 'Enviar', on: { click: () => chooseSpecTarget(name) } })));
  }
}

async function refreshUsage() {
  try {
    const [u, r] = await Promise.all([api('/api/usage'), api('/api/restore').catch(() => null)]);
    state.usage = u; state.restore = r; renderUsage();
  } catch (e) { toast(e.message, true); }
}
async function restorePrevious() {
  const r = state.restore || {};
  if (!confirm(`Recriar as janelas em falta da fotografia de ${fmtTime(r.prev_snapshot_at)} (${r.prev_windows} janelas)? As que já existem ficam como estão.`)) return;
  try {
    const res = await api('/api/restore', { method: 'POST', body: '{}' });
    const n = (res.restored || []).filter(x => !x.error).length;
    toast(n ? `${n} janelas recriadas` : 'Nada em falta: todas as janelas já existem');
    refreshAll(); refreshUsage();
  } catch (e) { toast(e.message, true); }
}
function fmtTime(ts) {
  if (!ts) return '?';
  const d = new Date(ts * 1000);
  return d.toLocaleDateString('pt-PT', { day: 'numeric', month: 'short' }) + ' ' + d.toLocaleTimeString('pt-PT', { hour: '2-digit', minute: '2-digit' });
}
function restoreCard(r, now) {
  const card = el('div', { cls: 'acct' },
    el('div', { cls: 'acct-head' }, el('strong', { text: 'Restauro após reinício' }),
      el('span', { cls: 'hint-inline', text: r.snapshot_at ? `fotografia há ${ago(now - r.snapshot_at)}` : 'sem fotografia' })));
  card.appendChild(el('p', { cls: 'hint', text:
    `${r.windows} janelas guardadas, ${r.agents} com agente (${r.agents_resumable} com conversa identificada). ` +
    (r.auto ? 'Se o tmux reiniciar, as janelas voltam sozinhas e cada agente reabre a sua conversa, parado à tua espera.' : 'Restauro automático desligado (~/.agent-hub/NO_AUTO_RESTORE).') }));
  const last = r.last_restore;
  if (last && last.at) {
    const ok = (last.restored || []).filter(x => !x.error).length;
    const bad = (last.restored || []).filter(x => x.error).length;
    const typed = (last.restored || []).filter(x => x.command && !x.submitted).length;
    card.appendChild(el('p', { cls: 'hint', text: `Último restauro ${fmtTime(last.at)}: ${ok} janelas` + (typed ? `, ${typed} com o comando escrito à espera de Enter` : '') + (bad ? `, ${bad} falharam` : '') + '.' }));
  }
  if (r.prev_windows) {
    card.appendChild(el('button', { cls: 'ghost', type: 'button', text: `Restaurar janelas em falta (${fmtTime(r.prev_snapshot_at)})`, on: { click: restorePrevious } }));
  }
  return card;
}
function untilText(ts, now) {
  if (!ts) return '';
  const s = Math.max(0, ts - now);
  if (s < 3600) return `renova em ${Math.ceil(s / 60)} min`;
  if (s < 86400) return `renova em ${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  const d = new Date(ts * 1000);
  return 'renova ' + d.toLocaleDateString('pt-PT', { weekday: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString('pt-PT', { hour: '2-digit', minute: '2-digit' });
}
// Colour by what is still free: green at 100 %, yellow at 50 %, red at 20 % and below, blended between.
function freeColor(free) {
  const f = Math.max(0, Math.min(100, free));
  const hue = f >= 50 ? 52 + (f - 50) / 50 * (130 - 52) : f > 20 ? (f - 20) / 30 * 52 : 0;
  return `hsl(${hue.toFixed(0)}, 72%, 55%)`;
}
function renderUsage() {
  const box = $('usageBox');
  keepScroll(box, () => renderUsageBody(box));
}
function renderUsageBody(box) {
  clear(box);
  const u = state.usage || { accounts: [], missing: [], now: Date.now() / 1000 };
  for (const a of u.accounts) {
    const card = el('div', { cls: 'acct' },
      el('div', { cls: 'acct-head' }, el('strong', { cls: 'tag ' + (KNOWN_TAGS.has(a.account) ? a.account : ''), text: a.account }),
        el('span', { cls: 'hint-inline', text: a.updated ? `visto há ${ago(u.now - a.updated)}` : '' })));
    if (!a.windows.length) card.appendChild(el('p', { cls: 'hint', text: 'Sem limites conhecidos ainda.' }));
    for (const w of a.windows) {
      const pct = Math.max(0, Math.min(100, Number(w.used_percentage) || 0));
      const gone = w.resets_at && w.resets_at < u.now;
      const color = freeColor(gone ? 100 : 100 - pct);
      const bar = el('div', { cls: 'meter' }, el('span'));
      bar.firstChild.style.width = (gone ? 0 : pct) + '%';
      bar.firstChild.style.background = color;
      const num = el('strong', { text: gone ? 'renovado' : `${Math.round(pct)}%` });
      num.style.color = color;
      num.title = gone ? '' : `${Math.round(100 - pct)}% livre`;
      card.appendChild(el('div', { cls: 'win' },
        el('div', { cls: 'win-row' }, el('span', { text: w.label }), num),
        bar,
        el('div', { cls: 'hint-inline', text: gone ? '' : untilText(w.resets_at, u.now) })));
    }
    box.appendChild(card);
  }
  if (state.restore) box.appendChild(restoreCard(state.restore, u.now));
  for (const m of u.missing || []) {
    box.appendChild(el('div', { cls: 'acct' },
      el('div', { cls: 'acct-head' }, el('strong', { cls: 'tag ' + m, text: m })),
      el('p', { cls: 'hint', text: 'Ainda sem dados. Aparecem depois da próxima resposta numa sessão desta conta aberta depois de hoje às 16h.' })));
  }
}

function emptyPanes() {
  const c = $('panes');
  clear(c);
  c.appendChild(el('div', { cls: 'empty' }, el('div', {},
    el('h2', { text: 'Nenhum terminal aberto' }),
    el('p', { text: 'Escolhe uma sessão na lista. ⧉ abre outra ao lado.' }))));
}

// ── panes ────────────────────────────────────────────────────────────────
function paneHeadText(name) {
  const s = state.sessions.find(x => x.name === name);
  return s ? [label(s), `${where(s)} · ${s.profile} · ${base(s.cwd)}`] : [name, ''];
}

function renderPaneHeads() {
  for (const [name, e] of openPanes) {
    const [a, b] = paneHeadText(name);
    e.titleEl.textContent = a;
    e.subEl.textContent = b;
  }
}

function openPane(name, solo) {
  state.lastPane = name;
  if (isPhone()) solo = true;
  if (solo) for (const k of [...openPanes.keys()]) if (k !== name) closePane(k);
  if (openPanes.has(name)) { openPanes.get(name).term?.focus(); renderSessions(); return; }
  const container = $('panes');
  if (!openPanes.size) clear(container);

  const [t1, t2] = paneHeadText(name);
  const titleEl = el('strong', { text: t1 });
  const subEl = el('span', { text: t2 });
  const termEl = el('div', { cls: 'pane-term' });
  const input = el('textarea');
  input.rows = 1;
  input.placeholder = isPhone() ? 'Mensagem…' : 'Mensagem para esta sessão (Enter envia)';
  input.autocomplete = 'off';
  // Enter sends, Shift+Enter makes a new paragraph; the box grows with the text (up to 8 lines)
  const grow = () => { input.style.height = 'auto'; input.style.height = Math.min(input.scrollHeight, 180) + 'px'; };
  input.addEventListener('input', grow);
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); form.requestSubmit(); }
  });
  const picker = el('input', { type: 'file' });
  picker.accept = 'image/png,image/jpeg,image/gif,image/webp';
  picker.multiple = true;
  picker.hidden = true;
  picker.addEventListener('change', () => { const fs = [...(picker.files || [])]; picker.value = ''; uploadImages(name, fs); });
  const form = el('form', { cls: 'pane-send', on: { submit: (ev) => sendFromBar(ev, name, input) } },
    picker,
    el('button', { cls: 'img-btn', type: 'button', text: '🖼', title: 'Juntar uma imagem (galeria, câmara ou ficheiro)', on: { click: () => picker.click() } }),
    input, el('button', { type: 'submit', text: 'Enviar' }));
  const drop = el('div', { cls: 'drop hidden', text: 'Larga a imagem para a colar nesta sessão' });
  const chords = chordBar(name);
  const paneEl = el('section', { cls: 'pane' },
    el('div', { cls: 'pane-head' },
      el('button', { cls: 'ghost back', type: 'button', text: '‹', title: 'Voltar à lista', on: { click: () => closePane(name) } }),
      el('div', { cls: 'pane-title' }, titleEl, subEl),
      el('button', { cls: 'ghost copy-btn', type: 'button', text: 'Copiar', title: 'Ver o texto recente em blocos, cada um com botão de copiar', on: { click: () => openCopy(name) } }),
      el('button', { cls: 'ghost copy-btn', type: 'button', text: '⋯', title: 'Definições desta sessão', on: { click: () => { const x = state.sessions.find(z => z.name === name); if (x) openSettings(x); } } }),
      el('button', { cls: 'ghost copy-btn', type: 'button', text: 'Imagens', title: 'Ver as imagens que o agente te mostrou e as que lhe mandaste', on: { click: () => openImages(name) } }),
      el('div', { cls: 'row-tight' },
        el('button', { cls: 'ghost bar-toggle', type: 'button', text: 'Barra de texto', title: 'Mostrar ou esconder a barra para escrever a mensagem inteira',
          on: { click: () => { paneEl.classList.toggle('show-bar'); refitAll(); if (paneEl.classList.contains('show-bar')) input.focus(); } } }),
        el('button', { cls: 'ghost', type: 'button', text: 'Fechar painel', on: { click: () => closePane(name) } }))),
    termEl, chords, keyRow(name), form, drop);
  container.appendChild(paneEl);
  wireImageDrop(paneEl, drop, name);

  document.body.classList.add('has-pane');
  const entry = { el: paneEl, titleEl, subEl, term: null, fit: null, ws: null, poll: null };
  openPanes.set(name, entry);

  if (window.Terminal && window.FitAddon) {
    const term = new Terminal({ macOptionClickForcesSelection: true, rightClickSelectsWord: false, cursorBlink: true, fontSize: isPhone() ? 11 : 13, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: { background: '#000000' }, scrollback: 5000 });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(termEl);
    // tmux (set-clipboard on) sends what you copy as OSC 52: put it on this device's clipboard
    term.parser.registerOscHandler(52, (data) => {
      const b64 = data.slice(data.indexOf(';') + 1);
      if (!b64 || b64 === '?') return true;
      try {
        const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
        deliverCopy(new TextDecoder().decode(bytes));
      } catch (e) { /* not base64: ignore */ }
      return true;
    });
    // Safari (and others) only allow clipboard writes during a user gesture, but the copied text
    // arrives from tmux a moment after the mouse is released. So the write starts at mouseup with a
    // promise that the OSC 52 text fills in; nothing arrives (a plain click) -> it just fails quietly.
    termEl.addEventListener('mouseup', armCopy, true);
    fit.fit();
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/ws/term/${encodeURIComponent(name)}?cols=${term.cols}&rows=${term.rows}`);
    ws.binaryType = 'arraybuffer';
    const dec = new TextDecoder();
    ws.onmessage = (e) => term.write(typeof e.data === 'string' ? e.data : dec.decode(new Uint8Array(e.data), { stream: true }));
    ws.onclose = () => term.write('\r\n\x1b[33m[desligado]\x1b[0m\r\n');
    // Shift+Enter = new line in the agent's prompt (Claude Code reads ESC+CR as Option+Enter), not send
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.key === 'Enter' && ev.shiftKey && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        if (ev.type === 'keydown' && ws.readyState === 1) ws.send(JSON.stringify({ type: 'input', data: '\x1b\r' }));
        return false;
      }
      return true;
    });
    term.onData(data => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'input', data })); });
    term.onResize(({ cols, rows }) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols, rows })); });
    entry.term = term; entry.fit = fit; entry.ws = ws;
    let chordT = null;
    term.onWriteParsed(() => { clearTimeout(chordT); chordT = setTimeout(() => chords.update(screenTail(term)), 250); });
    wireTouchScroll(termEl, term, ws, name);
    if (!isPhone()) term.focus();   // on a phone the keyboard would cover the screen
  } else {
    const pre = el('pre', { cls: 'pane-fallback' });
    termEl.appendChild(pre);
    const pollFn = async () => {
      try {
        const d = await api(`/api/sessions/${encodeURIComponent(name)}/capture?lines=120`);
        pre.textContent = d.text || '';
        chords.update((d.text || '').split('\n').slice(-25));
        pre.scrollTop = pre.scrollHeight;
      } catch (e) { /* keep the last screen */ }
    };
    pollFn();
    entry.poll = setInterval(pollFn, 2000);
  }
  refitAll();
  renderSessions();
}

// Keys a phone keyboard lacks: answer menus (1/2/3, arrows, Enter, Esc), Shift+Tab mode, Ctrl+C
const KEYS = [['Esc', '\x1b', 'Esc'], ['Tab', '\t', 'Tab: aceita a sugestão de prompt do CLI'], ['1', '1', '1'], ['2', '2', '2'], ['3', '3', '3'], ['⏎', '\r', 'Enter'], ['^C', '\x03', 'Ctrl+C'], ['↑', '\x1b[A', 'Seta para cima'], ['↓', '\x1b[B', 'Seta para baixo'], ['←', '\x1b[D', 'Seta para a esquerda (ex.: baixar o esforço/thinking)'], ['→', '\x1b[C', 'Seta para a direita (ex.: subir o esforço/thinking)'], ['⤓', 'BOTTOM', 'Ir para o fim do texto (sai do histórico)'], ['⇧⇥', '\x1b[Z', 'Shift+Tab: muda o modo'], ['⌫', 'CLEAR', 'Apagar o texto escrito na linha do agente (não interrompe o que ele está a fazer)']];
// 12-19: clear the agent's input line, all of it: Ctrl+U (delete to line start) + Backspace (join with the line
// above), paced, because a burst is read as one paste and only partly applied. Never Esc (interrupts the agent).
async function clearInput(ws) {
  for (let i = 0; i < 24 && ws.readyState === 1; i++) {
    ws.send(JSON.stringify({ type: 'input', data: '\x15' }));
    await new Promise(r => setTimeout(r, 30));
    ws.send(JSON.stringify({ type: 'input', data: '\x7f' }));
    await new Promise(r => setTimeout(r, 30));
  }
  if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'input', data: '\x15' }));
}
// 12-20: back to the end of the text. Claude Code's own scroll view offers "Jump to bottom (click)": click it
// when it is on screen. Otherwise wheel-down in bursts: it scrolls Claude's view down, and tmux copy mode
// leaves itself at the bottom. Wheel-down at the bottom does nothing, so too many is harmless.
async function scrollToBottom(e) {
  const term = e.term, ws = e.ws;
  const clickJump = () => {
    if (!term) return false;
    const buf = term.buffer.active;
    for (let r = term.rows - 1; r >= 0; r--) {
      const l = buf.getLine(buf.viewportY + r), t = l ? l.translateToString(true) : '';
      const i = t.indexOf('Jump to bottom');
      if (i >= 0) {
        const c = i + 3, y = r + 1;
        ws.send(JSON.stringify({ type: 'input', data: `\x1b[<0;${c};${y}M\x1b[<0;${c};${y}m` }));
        return true;
      }
    }
    return false;
  };
  if (clickJump()) return;
  const cols = term ? Math.max(1, Math.floor(term.cols / 2)) : 1, rows = term ? Math.max(1, Math.floor(term.rows / 2)) : 1;
  for (let i = 0; i < 8 && ws.readyState === 1; i++) {
    ws.send(JSON.stringify({ type: 'input', data: `\x1b[<65;${cols};${rows}M`.repeat(40) }));
    await new Promise(r => setTimeout(r, 120));
    if (clickJump()) return;
  }
}
function keyRow(name) {
  const row = el('div', { cls: 'keys' });
  for (const [t, seq, tip] of KEYS) {
    const b = el('button', { type: 'button', text: t, title: tip, on: { click: () => {
      const e = openPanes.get(name);
      if (e?.ws?.readyState !== 1) { toast('Terminal desligado.', true); return; }
      if (seq === 'CLEAR') clearInput(e.ws);
      else if (seq === 'BOTTOM') scrollToBottom(e);
      else e.ws.send(JSON.stringify({ type: 'input', data: seq }));
    } } });
    b.addEventListener('mousedown', (ev) => ev.preventDefault());   // keep the keyboard / focus where it is
    row.appendChild(b);
  }
  return row;
}

// 12-19: Claude Code answers some prompts with Ctrl+X chords ("ctrl+x o to allow once", "ctrl+x y to allow
// for this session and retry" after an auto-mode block). A phone has no Ctrl key: when the screen offers
// such a chord, show it as a button. The chord is sent as two keys, like a person typing it.
const CHORD_LABELS = { 'allow once': 'Permitir 1×', 'allow for this session and retry': 'Permitir nesta sessão' };
function chordBar(name) {
  const bar = el('div', { cls: 'keys chords hidden' });
  let sig = '';
  bar.update = (lines) => {
    const found = [];
    const re = /ctrl\+x\s+([a-z])\s+to\s+([a-z][a-z ]*[a-z])/gi;
    for (const m of lines.join(' ').matchAll(re)) {
      const key = m[1].toLowerCase(), what = m[2].toLowerCase().trim();
      if (key === 'r' || found.some(f => f[0] === key)) continue;    // r = report the prompt to Anthropic: not here
      found.push([key, CHORD_LABELS[what] || `^X ${key}: ${what}`]);
    }
    const nsig = found.map(f => f.join(':')).join('|');
    if (nsig === sig) return;
    sig = nsig;
    clear(bar);
    bar.classList.toggle('hidden', !found.length);
    for (const [key, label] of found) {
      const b = el('button', { type: 'button', cls: 'chord', text: label, title: `Ctrl+X ${key}`, on: { click: () => {
        const e = openPanes.get(name);
        if (e?.ws?.readyState !== 1) { toast('Terminal desligado.', true); return; }
        e.ws.send(JSON.stringify({ type: 'input', data: '\x18' }));
        setTimeout(() => { if (e.ws.readyState === 1) e.ws.send(JSON.stringify({ type: 'input', data: key })); }, 150);
      } } });
      b.addEventListener('mousedown', (ev) => ev.preventDefault());
      bar.appendChild(b);
    }
    refitAll();
  };
  return bar;
}
function screenTail(term, n = 25) {
  const buf = term.buffer.active, out = [];
  for (let y = buf.baseY; y < buf.baseY + term.rows; y++) { const l = buf.getLine(y); const t = l ? l.translateToString(true) : ''; if (t.trim()) out.push(t); }
  return out.slice(-n);         // the last n non-empty lines of the visible screen
}

// A finger drag on the terminal becomes mouse-wheel input for tmux (mouse is on in the view), so the
// history scrolls in tmux copy mode; dragging back to the bottom leaves copy mode (Esc also does).
// The touches land on a still layer over the terminal: xterm replaces its row elements on every tmux
// redraw, and a touch whose target element is removed stops delivering move events.
function wireTouchScroll(termEl, term, ws, name) {
  const layer = el('div', { cls: 'touch-layer' });
  termEl.appendChild(layer);
  let lastY = null, acc = 0, col = 1, row = 1, sx = 0, sy = 0, moved = false, t0 = 0, pressT = null, pressed = false;
  const lineH = () => Math.max(8, termEl.clientHeight / Math.max(1, term.rows));
  layer.addEventListener('touchstart', (ev) => {
    if (ev.touches.length !== 1) { lastY = null; return; }
    const t = ev.touches[0], r = termEl.getBoundingClientRect();
    lastY = t.clientY; acc = 0;
    sx = t.clientX; sy = t.clientY; moved = false; t0 = Date.now();
    clearTimeout(pressT);
    pressT = setTimeout(() => { if (!moved && lastY !== null) { lastY = null; pressed = true; openCopy(name); } }, 550);
    col = Math.min(term.cols, Math.max(1, Math.floor((t.clientX - r.left) / (r.width / term.cols)) + 1));
    row = Math.min(term.rows, Math.max(1, Math.floor((t.clientY - r.top) / lineH()) + 1));
  }, { passive: true });
  layer.addEventListener('touchmove', (ev) => {
    if (lastY === null || ev.touches.length !== 1) return;
    ev.preventDefault();
    const y = ev.touches[0].clientY;
    if (!moved && Math.hypot(ev.touches[0].clientX - sx, y - sy) > 8) { moved = true; clearTimeout(pressT); }
    acc += y - lastY; lastY = y;
    const step = lineH();
    let seq = '';
    while (Math.abs(acc) >= step) {
      const up = acc > 0;              // finger down = older lines = wheel up
      seq += `\x1b[<${up ? 64 : 65};${col};${row}M`;
      acc += up ? -step : step;
    }
    if (seq && ws.readyState === 1) ws.send(JSON.stringify({ type: 'input', data: seq }));
  }, { passive: false });
  const end = () => { lastY = null; clearTimeout(pressT); };
  // 12-20: a tap (no drag) opens what is under the finger: a link, a sent image; a long press opens
  // the copy view, where a part of the text can be selected (the terminal itself has no selection on a phone)
  layer.addEventListener('touchend', (ev) => {
    const wasTap = !moved && !pressed && lastY !== null && Date.now() - t0 < 550;
    end(); pressed = false;
    if (!wasTap) return;
    const hit = tapTarget(term, row, col);
    if (!hit) return;
    ev.preventDefault();
    if (hit.kind === 'url') window.open(hit.value, '_blank', 'noopener');
    else if (hit.kind === 'drop' || hit.kind === 'path') openImages(name, hit.value);
    else openImages(name);
  }, { passive: false });
  layer.addEventListener('touchcancel', end, { passive: true });
}

function closePane(name) {
  const e = openPanes.get(name);
  if (!e) return;
  if (e.ws) e.ws.close();
  if (e.term) e.term.dispose();
  if (e.poll) clearInterval(e.poll);
  e.el.remove();
  openPanes.delete(name);
  if (!openPanes.size) { emptyPanes(); document.body.classList.remove('has-pane'); }
  refitAll();
  renderSessions();
}

function refitAll() { setTimeout(() => { for (const e of openPanes.values()) if (e.fit) e.fit.fit(); }, 50); }

// ── links and sent images (12-20) ────────────────────────────────────────
const URL_RE = /https?:\/\/[^\s<>"'`)\]]+/g;
const DROP_RE = /drop-\d{8}-\d{6}-[0-9a-f]{6}\.(?:png|jpe?g|gif|webp)/g;
const IMGREF_RE = /\[Image #\d+\]/g;
const PATH_IMG_RE = /\/(?:Users|private\/tmp|private\/var\/folders|tmp)\/[^\s"'`<>|\\()\[\]{}$*]+?\.(?:png|jpe?g|gif|webp)(?![\w.])/gi;
// The text around a screen row as one string: Claude Code breaks a long URL onto the next line (indented),
// so a line that reaches the right edge is joined to the next one without its leading spaces.
function tapTarget(term, row, col) {
  const buf = term.buffer.active, y0 = buf.viewportY + row - 1;
  const get = (y) => { const l = buf.getLine(y); return l ? l.translateToString(true) : ''; };
  const full = (t) => t.length >= term.cols - 4;
  let a = y0; while (a > y0 - 4 && a > 0 && full(get(a - 1))) a--;
  let z = y0; while (z < y0 + 4 && z < buf.length - 1 && full(get(z))) z++;
  let text = '', pos = -1;
  for (let y = a; y <= z; y++) {
    let line = get(y), shift = 0;
    if (y > a) { const lead = line.length - line.trimStart().length; line = line.slice(lead); shift = lead; }
    if (y === y0) { const c = col - 1 - shift; if (c < 0 || c > line.length) return null; pos = text.length + c; }
    text += line;
  }
  for (const [re, kind] of [[URL_RE, 'url'], [DROP_RE, 'drop'], [PATH_IMG_RE, 'path'], [IMGREF_RE, 'ref']]) {
    for (const m of text.matchAll(re)) {
      if (pos >= m.index && pos <= m.index + m[0].length) return { kind, value: m[0].replace(/[.,;:]+$/, '') };
    }
  }
  return null;
}
// Text with its links (open in a new tab) and sent-image names (open the image) made tappable
function linkified(text, name) {
  const pre = el('pre', { cls: 'copy-text' });
  const re = new RegExp(`${URL_RE.source}|${DROP_RE.source}|${PATH_IMG_RE.source}`, 'gi');
  let at = 0;
  for (const m of text.matchAll(re)) {
    if (m.index > at) pre.appendChild(document.createTextNode(text.slice(at, m.index)));
    const v = m[0].replace(/[.,;:]+$/, '');
    const link = el('a', { text: v });
    if (v.startsWith('http')) { link.href = v; link.target = '_blank'; link.rel = 'noopener noreferrer'; }
    else { link.href = '#'; link.addEventListener('click', (ev) => { ev.preventDefault(); openImages(name, v); }); }
    pre.appendChild(link);
    if (v.length < m[0].length) pre.appendChild(document.createTextNode(m[0].slice(v.length)));
    at = m.index + m[0].length;
  }
  if (at < text.length) pre.appendChild(document.createTextNode(text.slice(at)));
  return pre;
}
let imgSession = '', imgList = [];
// 12-20: two kinds: images the agent showed (files it named in its conversation) and images the operator sent
function imgItems(d, name) {
  const q = encodeURIComponent(name);
  return [...(d.agent || []).map(x => ({ key: x.path, src: `/api/sessions/${q}/image?path=${encodeURIComponent(x.path)}`, label: x.file, t: x.t, kind: 'agent' })),
          ...(d.images || []).map(x => ({ key: x.file, src: `/api/drops/${x.file}`, label: 'enviada por ti', t: x.t, kind: 'sent' }))];
}
async function openImages(name, key) {
  imgSession = name;
  const dm = key && key.match(/drop-\d{8}-\d{6}-[0-9a-f]{6}\.(?:png|jpe?g|gif|webp)/);
  if (dm) key = dm[0];          // a sent image, by its full path: it is served by name
  const dlg = $('imgModal');
  try { imgList = imgItems(await api(`/api/sessions/${encodeURIComponent(name)}/images`), name); }
  catch (e) { imgList = []; }
  if (key && !imgList.some(x => x.key === key || x.key.endsWith('/' + key))) {
    // a path on screen that is not (yet) in the list: still try it
    const agentPath = key.startsWith('/');
    imgList.unshift({ key, src: agentPath ? `/api/sessions/${encodeURIComponent(name)}/image?path=${encodeURIComponent(key)}` : `/api/drops/${key}`,
                      label: key.split('/').pop(), t: 0, kind: agentPath ? 'agent' : 'sent' });
  }
  if (key) showImage(imgList.find(x => x.key === key || x.key.endsWith('/' + key)).key); else showImageGrid();
  if (!dlg.open) dlg.showModal();
}
function imgWhen(t) { return t ? new Date(t * 1000).toLocaleString('pt-PT', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : ''; }
function showImageGrid() {
  const body = $('imgBody');
  clear(body);
  $('imgBack').classList.add('hidden');
  $('imgHint').classList.remove('hidden');
  $('imgTitle').textContent = `Imagens · ${imgSession}`;
  if (!imgList.length) { body.appendChild(el('p', { cls: 'hint', text: 'Ainda não há imagens nesta sessão (nem mostradas pelo agente, nem enviadas por ti).' })); return; }
  for (const [kind, title] of [['agent', 'Mostradas pelo agente'], ['sent', 'Enviadas por ti']]) {
    const items = imgList.filter(x => x.kind === kind);
    if (!items.length) continue;
    body.appendChild(el('h3', { cls: 'img-sec', text: `${title} · ${items.length}` }));
    const grid = el('div', { cls: 'img-grid' });
    for (const it of items) {
      const img = el('img', { title: it.key });
      img.loading = 'lazy'; img.alt = it.label; img.src = it.src;
      img.addEventListener('error', () => { img.replaceWith(el('div', { cls: 'img-gone', text: 'Já não existe' })); });
      grid.appendChild(el('button', { cls: 'img-cell', type: 'button', on: { click: () => showImage(it.key) } },
        img, el('span', { cls: 'img-cap', text: kind === 'agent' ? `${it.label} · ${imgWhen(it.t)}` : imgWhen(it.t) })));
    }
    body.appendChild(grid);
  }
}
function showImage(key) {
  const body = $('imgBody');
  clear(body);
  $('imgBack').classList.remove('hidden');
  $('imgHint').classList.add('hidden');
  const it = imgList.find(x => x.key === key);
  if (!it) { showImageGrid(); return; }
  $('imgTitle').textContent = it.kind === 'agent' ? it.label : `Imagem de ${imgWhen(it.t)}`;
  const img = el('img', { cls: 'img-full' });
  img.alt = it.label; img.src = it.src;
  img.addEventListener('error', () => { img.replaceWith(el('p', { cls: 'hint', text: 'Esta imagem já não existe (ou não é uma imagem que o agente mostrou).' })); });
  const open = el('a', { cls: 'hint', text: 'Abrir noutra janela (para ampliar ou guardar)' });
  open.href = it.src; open.target = '_blank'; open.rel = 'noopener';
  body.append(img, open);
  if (it.kind === 'agent') body.appendChild(el('p', { cls: 'hint img-path', text: it.key }));
}

// ── copy ─────────────────────────────────────────────────────────────────
let pendingCopy = null;
function armCopy() {
  if (!window.ClipboardItem || !navigator.clipboard?.write) return;
  if (pendingCopy) pendingCopy.reject(new Error('superseded'));
  let resolve, reject;
  const p = new Promise((res, rej) => { resolve = res; reject = rej; });
  const entry = { resolve, reject, used: false };
  pendingCopy = entry;
  const timer = setTimeout(() => { if (pendingCopy === entry) pendingCopy = null; reject(new Error('no copy')); }, 2000);
  navigator.clipboard.write([new ClipboardItem({ 'text/plain': p.then(t => new Blob([t], { type: 'text/plain' })) })])
    .then(() => { if (entry.used) toast(`Copiado (${entry.len} caracteres).`); })
    .catch(() => { if (entry.used) copyText(entry.text); else if (pendingCopy === entry) pendingCopy = null; })
    .finally(() => clearTimeout(timer));
}
function deliverCopy(text) {
  const e = pendingCopy;
  if (e) { pendingCopy = null; e.used = true; e.text = text; e.len = text.length; e.resolve(text); return; }
  copyText(text);
}
async function copyText(text, quiet = false) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = el('textarea');
    ta.value = text;
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) { toastAction('O browser só deixa copiar com um clique teu.', 'Copiar', () => copyText(text)); return false; }
  }
  if (!quiet) toast(`Copiado (${text.length} caracteres).`);
  return true;
}
// The text of the screen as it is, without the agent's input box and footer at the bottom
function screenText(text) {
  const lines = String(text || '').replace(/\s+$/, '').split('\n');
  let end = lines.length;
  for (let i = lines.length - 1; i >= Math.max(0, lines.length - 12); i--) if (/^\s*[─━]{8,}/.test(lines[i])) end = i;
  return lines.slice(0, end).map(l => l.replace(/\s+$/, '')).join('\n').trimEnd();
}
let copyAllText = '';
async function openCopy(name) {
  try {
    const d = await api(`/api/sessions/${encodeURIComponent(name)}/capture?lines=400`);
    copyAllText = screenText(d.text);
    const box = $('copyBlocks');
    clear(box);
    box.appendChild(copyAllText ? linkified(copyAllText, name) : el('pre', { cls: 'copy-text', text: 'Ecrã vazio.' }));
    $('copyModal').showModal();
    box.scrollTop = box.scrollHeight;
  } catch (e) { toast(e.message, true); }
}

// ── image drop / paste: the image is stored on the Mac and its path is pasted (not sent) ─────
const IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const MAX_IMAGES = 10;
function images(list) { return [...(list || [])].filter(f => f && IMAGE_TYPES.has(f.type)); }
// one after the other, so the paths land in the prompt in the order chosen
async function uploadImages(name, files) {
  const all = images(files);
  if (!all.length) { if (files && files.length) toast('Só imagens PNG, JPEG, GIF ou WEBP.', true); return; }
  const list = all.slice(0, MAX_IMAGES);
  let ok = 0;
  for (const [i, file] of list.entries()) {
    if (file.size > 10 * 1024 * 1024) { toast(`Imagem ${i + 1} acima de 10 MB: ignorada.`, true); continue; }
    if (list.length > 1) toast(`A enviar imagem ${i + 1} de ${list.length}…`);
    try {
      const r = await fetch(`/api/sessions/${encodeURIComponent(name)}/image`, {
        method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/octet-stream' }, body: file });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
      ok++;
    } catch (e) { toast(`Imagem ${i + 1}: ${e.message}`, true); return; }
  }
  const extra = all.length > MAX_IMAGES ? ` (só as primeiras ${MAX_IMAGES})` : '';
  if (ok) toast((ok === 1 ? 'Imagem colada' : `${ok} imagens coladas`) + extra + '. Escreve o pedido e carrega Enter no terminal.');
  openPanes.get(name)?.term?.focus();
}
function wireImageDrop(paneEl, drop, name) {
  let depth = 0;
  const hasFiles = (ev) => [...(ev.dataTransfer?.types || [])].includes('Files');
  paneEl.addEventListener('dragenter', (ev) => { if (!hasFiles(ev)) return; ev.preventDefault(); depth++; drop.classList.remove('hidden'); });
  paneEl.addEventListener('dragover', (ev) => { if (hasFiles(ev)) { ev.preventDefault(); ev.dataTransfer.dropEffect = 'copy'; } });
  paneEl.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) drop.classList.add('hidden'); });
  paneEl.addEventListener('drop', (ev) => {
    if (!hasFiles(ev)) return;
    ev.preventDefault();
    depth = 0;
    drop.classList.add('hidden');
    uploadImages(name, ev.dataTransfer.files);
  });
  // Cmd+V of an image while the pane has focus (text paste stays with the terminal)
  paneEl.addEventListener('paste', (ev) => {
    const fs = images([...(ev.clipboardData?.items || [])].filter(i => i.kind === 'file').map(i => i.getAsFile()));
    if (!fs.length) return;
    ev.preventDefault();
    ev.stopPropagation();
    uploadImages(name, fs);
  }, true);
}
// A file dropped outside a pane must not make the browser navigate away
window.addEventListener('dragover', (ev) => ev.preventDefault());
window.addEventListener('drop', (ev) => ev.preventDefault());

// ── actions ──────────────────────────────────────────────────────────────
async function sendFromBar(ev, name, input) {
  ev.preventDefault();
  const msg = input.value;
  if (!msg.trim()) return;
  input.value = '';
  input.style.height = '';
  try { await api(`/api/sessions/${encodeURIComponent(name)}/send`, { method: 'POST', body: JSON.stringify({ message: msg }) }); refreshAll(); }
  catch (e) { toast(e.message, true); }
}

let pendingDeliver = null;
function reviewDeliver(m) {
  pendingDeliver = { to: String(m.to), id: String(m.id) };
  $('deliverHead').textContent = `${m.from} → ${m.to} · fio ${m.thread_id} · salto ${m.hop}/${m.max_hops}`;
  $('deliverBody').textContent = String(m.body || '');
  $('deliverModal').showModal();
}
async function confirmDeliver() {
  const p = pendingDeliver;
  pendingDeliver = null;
  $('deliverModal').close();
  if (!p) return;
  try {
    await api(`/api/sessions/${encodeURIComponent(p.to)}/inbox/${encodeURIComponent(p.id)}/deliver`, { method: 'POST', body: '{}' });
    toast('Entregue.');
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

// The name agents use for a window: <project>:<window name> when it is unique, else the id form
function agentName(s) {
  const dup = state.sessions.filter(x => x.project === s.project && x.window === s.window).length > 1;
  return (!s.managed && s.window && !dup && /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/.test(s.window)) ? `${s.project}:${s.window}` : s.name;
}
async function renameWindow(s) {
  const v = prompt(`Novo nome para "${label(s)}".\nOs agentes passam a usar ${s.project}:<nome>. Letras, números, - e _.`, s.window || '');
  if (v === null || !v.trim() || v.trim() === s.window) return;
  try {
    const d = await api(`/api/sessions/${encodeURIComponent(s.name)}/rename`, { method: 'POST', body: JSON.stringify({ name: v.trim() }) });
    toast(`Agora os agentes usam ${d.name}.`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function setFavorite(s, on) {
  s.favorite = on;            // show it at once; the next poll confirms
  renderSessions();
  try {
    await api('/api/favorite', { method: 'POST', body: JSON.stringify({ session: s.name, on }) });
    refreshAll();
  } catch (e) { s.favorite = !on; renderSessions(); toast(e.message, true); }
}
// 12-20 (PFD): one settings sheet per session instead of icons on every row. Rows keep state + identity;
// the sheet groups name, communication, group (with what changes) and a red zone for closing.
function openSettings(s) {
  const dlg = $('setModal'), body = $('setBody');
  clear(body);
  $('setTitle').textContent = label(s);
  $('setSub').textContent = `${agentName(s)} · ${s.project} · janela #${s.window_index ?? '?'} · ${base(s.cwd)}`;
  const sec = (title, ...kids) => el('section', { cls: 'set-sec' }, el('h3', { text: title }), ...kids);
  const btn = (text, fn, cls = '') => el('button', { cls: 'set-btn ' + cls, type: 'button', text, on: { click: fn } });
  const agent = !['shell', 'external'].includes(s.profile);
  if (!isPhone()) body.appendChild(btn('Abrir ao lado', () => { dlg.close(); openPane(s.name, false); }));
  body.appendChild(sec('Nome para os agentes',
    el('p', { cls: 'hint', text: s.managed ? `${s.name} (criada pelo hub: o nome fica o da criação).` : `Agora: ${agentName(s)}.` }),
    s.managed ? null : btn('Mudar o nome…', () => { dlg.close(); renameWindow(s); })));
  if (agent || s.managed) {
    const talk = el('input'); talk.type = 'checkbox'; talk.checked = !!s.agents_may_talk;
    talk.addEventListener('change', () => setTalk(s, talk.checked));
    const kids = [];
    if (agent) kids.push(el('label', { cls: 'set-switch' }, talk, el('span', { text: 'Agentes de outros grupos podem falar com este agente' })),
      el('p', { cls: 'hint', text: `Os agentes do grupo ${s.project} falam sempre com ele. Ligado: também os de outros grupos lhe escrevem e leem o ecrã.` }));
    if (s.managed) {
      const rd = el('input'); rd.type = 'checkbox'; rd.checked = !!s.readable_by_agents;
      rd.addEventListener('change', () => toggleReadable(s.name, rd.checked));
      kids.push(el('label', { cls: 'set-switch' }, rd, el('span', { text: 'Outros agentes podem ler o ecrã' })));
    }
    body.appendChild(sec('Comunicação', ...kids));
  }
  const groups = [...new Set(state.sessions.map(x => x.project))].filter(g => g !== s.project).sort();
  const sel = el('select', { cls: 'set-select' });
  for (const g of groups) { const o = el('option', { text: g }); o.value = g; sel.appendChild(o); }
  const alone = state.sessions.filter(x => x.project === s.project).length === 1;
  body.appendChild(sec(`Grupo: ${s.project}`,
    s.managed ? el('p', { cls: 'hint', text: 'Janela criada pelo hub: o nome inclui o grupo, por isso não muda de grupo.' }) :
    el('div', { cls: 'set-col' },
      btn('Separar num grupo novo…', () => moveGroup(s, null, alone)),
      groups.length ? el('div', { cls: 'set-row' }, sel, btn('Mover', () => moveGroup(s, sel.value, alone))) : null,
      el('p', { cls: 'hint', text: 'O agente continua a correr. Arrastar ⠿ na vista "Por tmux" muda a ordem dentro do grupo.' }))));
  body.appendChild(sec('Zona perigosa', btn('Fechar esta sessão', () => { if (killSession(s)) dlg.close(); }, 'danger'),
    el('p', { cls: 'hint', text: 'Fecha a janela do tmux: o agente (ou o programa) que lá corre termina.' })));
  if (!dlg.open) dlg.showModal();
}
async function moveGroup(s, group, alone) {
  const create = !group;
  if (create) {
    group = prompt('Nome do grupo novo (letras, números, - e _):', '');
    if (!group) return;
    group = group.trim();
  }
  const newName = `${group}:w${String(s.window_id || '').replace('@', '')}`;
  const msg = `${create ? 'Separar' : 'Mover'} "${label(s)}" para o grupo ${group}?\n\n` +
    `• O nome para os agentes passa de ${agentName(s)} a ${newName}. Mensagens, planos e agentes que usam o nome antigo deixam de o encontrar.\n` +
    `• Deixa de falar livremente com os agentes de ${s.project}` + (create ? '.' : ` e passa a falar com os de ${group}.`) + '\n' +
    (alone ? `• O grupo ${s.project} fica vazio e desaparece.\n` : '') +
    '• O agente continua a correr; nada se perde.';
  if (!confirm(msg)) return;
  try {
    const d = await api(`/api/sessions/${encodeURIComponent(s.name)}/group`, { method: 'POST', body: JSON.stringify({ group, create }) });
    $('setModal').close();
    closePane(s.name);
    toast(`Agora é ${d.name}.`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function setTalk(s, allowed) {
  try {
    await api(`/api/sessions/${encodeURIComponent(s.name)}/talk`, { method: 'POST', body: JSON.stringify({ allowed }) });
    toast(allowed ? `Agentes de outros tmux já podem escrever em "${label(s)}".` : `"${label(s)}" fechado a agentes de outros tmux (os do mesmo tmux continuam a poder).`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function toggleReadable(name, nextVal) {
  try {
    await api(`/api/sessions/${encodeURIComponent(name)}/visibility`, { method: 'POST', body: JSON.stringify({ readable_by_agents: nextVal }) });
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

let pendingSpec = null;
function chooseSpecTarget(specName) {
  if (!state.sessions.length) { toast('Sem sessões abertas.', true); return; }
  pendingSpec = specName;
  $('specHead').textContent = `specs/${specName}`;
  const sel = $('specTarget');
  clear(sel);
  const def = [...openPanes.keys()][0];
  for (const s of state.sessions) {
    const o = el('option', { text: `${label(s)} (${where(s)})` });
    o.value = s.name;
    if (s.name === def) o.selected = true;
    sel.appendChild(o);
  }
  $('specModal').showModal();
}
async function confirmSpec() {
  const spec = pendingSpec;
  const target = $('specTarget').value;
  pendingSpec = null;
  $('specModal').close();
  if (!spec || !target) return;
  const msg = `Lê o ficheiro specs/${spec} e faz a revisão / aplica o que for aplicável.`;
  try {
    await api(`/api/sessions/${encodeURIComponent(target)}/send`, { method: 'POST', body: JSON.stringify({ message: msg }) });
    toast('Enviado.');
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

function syncRc() { $('rcWrap').classList.toggle('hidden', !$('fProfile').value.startsWith('claude-')); }
// The new session starts in the project (tmux session) and folder of the window you last opened,
// else of the window with the newest conversation.
function contextSession() {
  const byName = (n) => state.sessions.find(s => s.name === n);
  const open = [...openPanes.keys()];
  return byName(state.lastPane) || byName(open[open.length - 1])
    || [...state.sessions].sort((a, b) => (a.interaction_seconds ?? 1e12) - (b.interaction_seconds ?? 1e12))[0];
}
function openNewModal() {
  const s = contextSession();
  if (s) $('fProject').value = s.project;
  $('fCwd').value = (s && s.cwd) || state.defaultCwd;
  $('dirBox').classList.add('hidden');
  syncRc();
  $('newModal').showModal();
}

// Folder picker: browses the Mac mini's folders (the hub lists them; the browser never sees Finder)
async function showDirs(path) {
  const box = $('dirBox');
  box.classList.remove('hidden');
  let d;
  try { d = await api('/api/dirs?path=' + encodeURIComponent(path || '')); }
  catch (e) { clear(box); box.appendChild(el('p', { cls: 'hint', text: e.message })); return; }
  clear(box);
  const head = el('div', { cls: 'dir-head' },
    d.parent ? el('button', { type: 'button', cls: 'ghost', text: '‹', title: 'Pasta acima', on: { click: () => showDirs(d.parent) } }) : null,
    el('span', { cls: 'dir-path', title: d.path, text: (() => { const t = d.path.replace(d.home, '~'); return t.length > 42 ? '…' + t.slice(-41) : t; })() }),
    el('button', { type: 'button', cls: 'primary', text: 'Usar esta', on: { click: () => { $('fCwd').value = d.path; box.classList.add('hidden'); } } }));
  box.appendChild(head);
  const list = el('div', { cls: 'dir-list' });
  if (!d.dirs.length) list.appendChild(el('p', { cls: 'hint', text: 'Sem sub-pastas.' }));
  for (const name of d.dirs) {
    list.appendChild(el('button', { type: 'button', cls: 'dir-item', text: '📁 ' + name,
      on: { click: () => showDirs(d.path.replace(/\/$/, '') + '/' + name) } }));
  }
  box.appendChild(list);
}
async function createSession(ev) {
  ev.preventDefault();
  const proj = $('fProject').value.trim();
  const win = $('fName').value.trim();
  const body = { name: proj ? `${proj}:${win}` : win, profile: $('fProfile').value, cwd: $('fCwd').value.trim(),
    remote_control: $('fRc').checked, readable_by_agents: $('fRead').checked };
  try {
    await api('/api/sessions', { method: 'POST', body: JSON.stringify(body) });
    $('newModal').close();
    $('fName').value = '';
    await refreshAll();
    openPane(body.name, false);
  } catch (e) { toast(e.message, true); }
}

function killSession(s) {
  const busy = s.state === 'working' ? `\n\nATENÇÃO: o agente está a trabalhar agora; o trabalho em curso é interrompido.` : '';
  const last = state.sessions.filter(x => x.project === s.project).length === 1 ? `\nÉ a última janela do grupo ${s.project}: o grupo desaparece.` : '';
  if (!confirm(`Fechar a sessão "${label(s)}" (${where(s)})?\nO agente (ou programa) que lá corre termina e a janela do tmux fecha.${last}${busy}`)) return false;
  doKill(s);
  return true;
}
async function doKill(s) {
  try {
    closePane(s.name);
    await api(`/api/sessions/${encodeURIComponent(s.name)}`, { method: 'DELETE' });
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function togglePause() {
  try {
    await api(state.paused ? '/api/bus/resume' : '/api/bus/pause', { method: 'POST', body: '{}' });
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

// 12-19 Web Push (opt-in per device). iOS: only in the app added to the Home Screen.
function b64uToBytes(s) { const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)); return Uint8Array.from(b, c => c.charCodeAt(0)); }
async function pushSub() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return null;
  const reg = await navigator.serviceWorker.ready;
  return reg.pushManager.getSubscription();
}
async function renderPushBox() {
  const box = $('pushBox');
  if (!box) return;
  clear(box);
  box.appendChild(el('div', { cls: 'group-head' }, el('span', { text: 'Avisos neste aparelho' })));
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    box.appendChild(el('p', { cls: 'hint', text: 'Este browser não recebe avisos. No iPhone: Partilhar → Adicionar ao ecrã principal, e abre o hub por esse ícone.' }));
    return;
  }
  let sub = null, st = { subscribed: false, prefs: { needs: true, done: false } };
  try { sub = await pushSub(); if (sub) st = await api('/api/push/status', { method: 'POST', body: JSON.stringify({ endpoint: sub.endpoint }) }); } catch (e) { /* keep defaults */ }
  const on = !!(sub && st.subscribed);
  box.appendChild(el('p', { cls: 'hint', text: on ? 'Ativos. O aviso diz só a janela e o tipo de pedido, nunca o comando.' : 'Desligados. Só são pedidos quando tocares no botão.' }));
  if (on) {
    for (const [k, txt] of [['needs', 'Quando um agente precisa de mim (aprovação ou pergunta)'], ['done', 'Quando um agente termina']]) {
      const cb = el('input', { type: 'checkbox' }); cb.checked = !!st.prefs[k];
      cb.addEventListener('change', async () => {
        try { await api('/api/push/subscribe', { method: 'POST', body: JSON.stringify({ subscription: sub.toJSON(), prefs: { [k]: cb.checked } }) }); toast('Guardado.'); }
        catch (e) { toast(e.message, true); }
      });
      box.appendChild(el('label', { cls: 'push-pref' }, cb, el('span', { text: ' ' + txt })));
    }
  }
  box.appendChild(el('div', { cls: 'item-acts' },
    on ? el('button', { cls: 'ghost', type: 'button', text: 'Enviar teste', on: { click: async () => {
      try { const r = await api('/api/push/test', { method: 'POST', body: JSON.stringify({ endpoint: sub.endpoint }) }); toast(r.sent ? 'Enviado.' : 'Não enviado.', !r.sent); } catch (e) { toast(e.message, true); } } } }) : null,
    el('button', { cls: on ? 'ghost' : 'primary', type: 'button', text: on ? 'Desligar avisos' : 'Ativar avisos', on: { click: async () => {
      try {
        if (on) { await api('/api/push/unsubscribe', { method: 'POST', body: JSON.stringify({ endpoint: sub.endpoint }) }); await sub.unsubscribe(); toast('Avisos desligados.'); }
        else {
          if (await Notification.requestPermission() !== 'granted') { toast('O aparelho não deu permissão.', true); return; }
          const { key } = await api('/api/push/key');
          const reg = await navigator.serviceWorker.ready;
          const ns = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64uToBytes(key) });
          await api('/api/push/subscribe', { method: 'POST', body: JSON.stringify({ subscription: ns.toJSON() }) });
          toast('Avisos ativos.');
        }
      } catch (e) { toast(e.message, true); }
      renderPushBox();
    } } })));
}

function openFromLink(name) {
  showTab('sessions');
  if (state.sessions.some(x => x.name === name)) openPane(name, true);
  else setTimeout(() => { if (state.sessions.some(x => x.name === name)) openPane(name, true); }, 1500);
}

function showTab(tab) {
  for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b.dataset.tab === tab);
  for (const t of ['sessions', 'inbox', 'board', 'usage', 'specs']) $('tab-' + t).classList.toggle('hidden', t !== tab);
  state.tab = tab;
  if (tab === 'specs' && !state.specs.length) refreshSpecs();
  if (tab === 'usage') { refreshUsage(); renderPushBox(); }
  if (tab === 'inbox') { lastInboxAt = Date.now(); refreshInbox(); }
  if (tab === 'board') refreshBoard();
}

document.addEventListener('DOMContentLoaded', () => {
  if ($('hostName')) $('hostName').textContent = location.hostname;
  $('newBtn').addEventListener('click', openNewModal);
  $('reloadBtn').addEventListener('click', () => location.reload());
  $('pauseBtn').addEventListener('click', togglePause);
  $('needBtn').addEventListener('click', nextNeeding);
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
    navigator.serviceWorker.addEventListener('message', (ev) => { if (ev.data && ev.data.open) openFromLink(ev.data.open); });
  }
  const linked = new URLSearchParams(location.search).get('s');
  if (linked) { history.replaceState(null, '', '/'); setTimeout(() => openFromLink(linked), 600); }
  $('newForm').addEventListener('submit', createSession);
  $('newCancel').addEventListener('click', () => $('newModal').close());
  $('cwdPick').addEventListener('click', () => {
    const box = $('dirBox');
    if (!box.classList.contains('hidden')) { box.classList.add('hidden'); return; }
    showDirs($('fCwd').value.trim());
  });
  $('fProfile').addEventListener('change', syncRc);
  $('deliverCancel').addEventListener('click', () => { pendingDeliver = null; $('deliverModal').close(); });
  $('deliverOk').addEventListener('click', confirmDeliver);
  $('specCancel').addEventListener('click', () => { pendingSpec = null; $('specModal').close(); });
  $('specOk').addEventListener('click', confirmSpec);
  $('copyClose').addEventListener('click', () => $('copyModal').close());
  $('imgClose').addEventListener('click', () => $('imgModal').close());
  $('setClose').addEventListener('click', () => $('setModal').close());
  $('imgBack').addEventListener('click', () => showImageGrid());
  $('copyAll').addEventListener('click', () => copyText(copyAllText));
  renderSortBtn();
  $('sortBtn').addEventListener('click', () => {
    state.sort = { tmux: 'recent', recent: 'manual', manual: 'tmux' }[state.sort] || 'tmux';
    localStorage.setItem('hub.sort', state.sort);
    renderSortBtn();
    $('sessionsList').scrollTop = 0;
    renderSessions();
  });
  $('boardQ').addEventListener('input', (ev) => { clearTimeout(boardQTimer); boardQTimer = setTimeout(() => { state.board.q = ev.target.value.trim(); refreshBoard(); }, 300); });
  $('filter').addEventListener('input', (ev) => { state.filter = ev.target.value.trim().toLowerCase(); renderSessions(); });
  for (const b of document.querySelectorAll('.tab')) b.addEventListener('click', () => showTab(b.dataset.tab));
  window.addEventListener('resize', refitAll);
  window.visualViewport?.addEventListener('resize', refitAll);   // phone keyboard / Safari bars
  emptyPanes();
  refreshAll(true);
  refreshSpecs();
  schedulePoll();
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') { clearTimeout(pollTimer); return; }
    lastInputAt = Date.now();
    refreshAll(true);
    schedulePoll();
    refitAll();
    // tmux gives a shared window the size of the view attached last: on coming back to the phone,
    // reattach so the window takes the phone's width again (else the text is cut on the right)
    if (isPhone()) for (const name of [...openPanes.keys()]) { closePane(name); openPane(name, true); }
  });
  // desktop: hide the list, or drag its edge to change its width (both remembered)
  const app = document.querySelector('.app');
  const setW = (w) => { app.style.setProperty('--side-w', w + 'px'); };
  const savedW = Number(localStorage.getItem('hub.sideW')) || 0;
  if (savedW) setW(savedW);
  if (localStorage.getItem('hub.sideHidden') === '1') app.classList.add('side-hidden');
  const toggleSide = () => { app.classList.toggle('side-hidden'); localStorage.setItem('hub.sideHidden', app.classList.contains('side-hidden') ? '1' : '0'); refitAll(); };
  $('sideBtn').addEventListener('click', toggleSide);
  document.addEventListener('keydown', (ev) => {
    if (ev.ctrlKey && ev.shiftKey && (ev.key === 'B' || ev.key === 'b')) { ev.preventDefault(); ev.stopPropagation(); toggleSide(); }
  }, true);
  $('sideGrip').addEventListener('pointerdown', (ev) => {
    ev.preventDefault();
    const grip = ev.currentTarget;
    grip.setPointerCapture(ev.pointerId);
    const move = (e) => { setW(Math.max(240, Math.min(520, e.clientX))); refitAll(); };
    const up = () => { grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', up);
      localStorage.setItem('hub.sideW', String(parseInt(getComputedStyle(app).getPropertyValue('--side-w')) || 320)); };
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', up);
  });
});
