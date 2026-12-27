// Активность: live connections, which rule caught them and where they went.

import {
  h, setText, icon, invoke, seg, toggle, pageHead, popMenu, fmtBytes, fmtClock, toast, errorToast, plural,
} from './lib.js';
import {
  store, ST, emit, connBranch, appIcon, loadIcons, connect, profileByTag, isAndroid, appLabel, ensureProcIndex,
} from './store.js';
import { groupConnections } from './connections.js';
import { Detector } from './detection.js';
import { openRuleEditor } from './rules.js';

let detector;
let logCursor;
let suggestions = [];
let inspecting = false;
let panel;

function monitor(on) {
  detector = on ? new Detector() : null;
  suggestions = [];
  logCursor = null;
  paintSuggestions();
}

function paintSuggestions() {
  if (!panel) return;
  panel.hidden = !detector;
  if (!detector) return;
  const signature = JSON.stringify(suggestions.map(x => [x.name, x.process]));
  if (panel.dataset.list === signature) return;
  panel.dataset.list = signature;
  panel.replaceChildren(h('div.set-note',
    'Пока открыта «Активность», ищем повторные ошибки и TCP-запросы без ответа напрямую. Это может быть сбой сервера. Выберите правило и подтвердите его сохранение.'));
  for (const { name, process } of suggestions) {
    const host = name.startsWith('app:') ? '' : name;
    const label = process && procName({ process });
    const dismiss = () => {
      detector?.dismiss(name);
      suggestions = suggestions.filter(x => x.name !== name);
      paintSuggestions();
    };
    const suggest = (rule) => openRuleEditor({ ...rule, route: { kind: 'proxy' } }, { first: true, onSaved: dismiss });
    panel.append(h('div.suggestion',
      h('strong', [host, label].filter(Boolean).join(' · ')),
      host && h('button.btn.small.primary', { onclick: () => suggest({ name: host, domains: ['full:' + host] }) }, 'Сайт через VPN'),
      process && h('button.btn.small', { onclick: () => suggest({ name: label, apps: [process] }) }, 'Приложение через VPN'),
      h('button.icon-btn.small', { title: 'Не предлагать', 'aria-label': 'Не предлагать', onclick: dismiss }, icon('close'))));
  }
}

async function inspect() {
  if (!detector || inspecting || paused || !store.conns) return;
  inspecting = true;
  const current = detector;
  try {
    const logs = await invoke('get_logs', { after: logCursor ?? 0 });
    if (detector !== current || paused || !panel) return;
    suggestions = detector.inspect(store.conns || [], logCursor === null ? [] : logs.lines);
    logCursor = logs.last;
    paintSuggestions();
  } catch { /* the core may be restarting */ }
  finally { inspecting = false; }
}

let paused = false;
let query = '';
let routeFilter = 'all';
let groupBy = 'conn';
const expanded = new Set();
let rows = new Map();
let tbody = null;
let empty = null;
let pauseBtn = null;

/** Android: the app's title instead of its package. */
const procName = (c) => (isAndroid() && c.process ? appLabel(c.process) : c.process);

export const activity = {
  id: 'activity',
  title: 'Активность',
  icon: 'activity',
  statusRerender: true,
  count: () => (store.traffic ? store.traffic.connections || '' : ''),
  needsConnections: () => !paused || store.conns === null,
  render(root) {
    rows.clear();
    tbody = empty = null;
    const running = ST().phase === 'running';
    pauseBtn = h('button.btn', { onclick: togglePause }, icon(paused ? 'play' : 'pause'), paused ? 'Продолжить' : 'Пауза');
    root.append(pageHead('Активность', [
      h('button.btn', { onclick: () => store.navigate('statistics') }, icon('chart'), 'Статистика'),
      running && [
      pauseBtn,
      h('button.btn', { onclick: closeAll, title: 'Программы переподключатся заново — уже по новым правилам' }, icon('close'), 'Закрыть все'),
    ]], 'Соединения программ прямо сейчас: куда идут и по какому правилу. Отсюда удобно создавать правила.'));
    panel = h('div.suggestion-list', { hidden: true });
    const enabled = toggle(!!detector, monitor, { 'aria-label': 'Подсказки VPN' });
    root.append(h('section.panel.suggestion-panel',
      h('label.suggestion-switch', enabled, 'Подсказки VPN', h('span.set-note', 'Эксперимент · только на этой вкладке')), panel));
    if (!running) {
      expanded.clear();
      monitor(!!detector);
      root.append(h('section.empty',
        h('h2.empty-title', 'Нет подключения'),
        h('p.empty-text', 'Подключитесь, и здесь появятся соединения всех программ.'),
        h('div.empty-actions', h('button.btn.primary', { onclick: connect }, icon('power'), 'Подключить'))));
      return;
    }
    paintSuggestions();
    const search = h('input.input.search', {
      type: 'search', value: query, placeholder: 'Программа, сайт или правило', 'aria-label': 'Фильтр соединений',
      oninput: () => { query = search.value.trim().toLowerCase(); rebuild(); },
    });
    root.append(h('div.toolbar',
      h('div.search-wrap', icon('search'), search),
      seg([{ value: 'all', label: 'Все' }, { value: 'tunnel', label: 'Через VPN' }, { value: 'direct', label: 'Напрямую' }],
        routeFilter, (v) => { routeFilter = v; rebuild(); }, { label: 'Маршрут' }),
      seg([{ value: 'conn', label: 'Соединения' }, { value: 'app', label: 'Программы' }],
        groupBy, (v) => { groupBy = v; store.navigate('activity', true); }, { label: 'Группировка' })));
    const head = groupBy === 'conn'
      ? ['Программа', 'Куда', 'Правило', 'Маршрут', 'Трафик', 'Время', '']
      : ['Программа', 'Соединений', 'Куда чаще всего', 'Маршрут', 'Трафик', ''];
    tbody = h('tbody');
    empty = h('div.table-empty', { hidden: true });
    root.append(h('div.panel.table-wrap',
      h('table.conn-table.' + (groupBy === 'app' ? 'by-app' : 'conn'),
        h('colgroup', groupBy === 'conn'
          ? [h('col.c1'), h('col.c2'), h('col.c3'), h('col.c4'), h('col.c5'), h('col.c6'), h('col.c7')]
          : [h('col.c1'), h('col.c2n'), h('col.c2'), h('col.c4'), h('col.c5'), h('col.c7')]),
        h('thead', h('tr', head.map((t, i) => h('th' + (i === 4 || (groupBy === 'conn' && i === 5) || (groupBy === 'app' && i === 1) ? '.num' : ''), t)))),
        tbody),
      empty));
    rebuild();
  },
  onTraffic() {
    if (tbody) inspect();
    if (tbody && (!paused || !rows.size && store.conns?.length)) update();
  },
  onIcons() {
    if (!tbody) return;
    for (const el of tbody.querySelectorAll('span.app-ic[data-app]')) {
      const fresh = appIcon(el.dataset.app);
      if (fresh.tagName === 'IMG') {
        fresh.dataset.app = el.dataset.app;
        el.replaceWith(fresh);
      }
    }
    // Android: app titles arrive with the app list, after the rows
    if (isAndroid()) for (const el of tbody.querySelectorAll('span.c-proc[data-pkg]')) if (el.dataset.pkg) el.textContent = appLabel(el.dataset.pkg);
  },
  leave() {
    rows.clear();
    tbody = empty = pauseBtn = panel = null;
    monitor(!!detector);
  },
};

function togglePause() {
  paused = !paused;
  pauseBtn.replaceChildren(icon(paused ? 'play' : 'pause'), paused ? 'Продолжить' : 'Пауза');
  if (!paused) update();
}

function rebuild() {
  if (!tbody) return;
  rows = new Map();
  tbody.replaceChildren();
  update();
}

function matches(c) {
  const b = connBranch(c);
  if (routeFilter === 'direct' && b !== 'direct') return false;
  if (routeFilter === 'tunnel' && b === 'direct') return false;
  if (!query) return true;
  return [c.process, procName(c), c.host, c.ip, c.rule, c.outbound].some((x) => x && x.toLowerCase().includes(query));
}

function routeChipFor(c) {
  const b = connBranch(c);
  if (b === 'direct') return h('span.chip.r-direct', 'Напрямую');
  const p = profileByTag(c.outbound);
  return h('span.chip.r-tunnel', { title: 'Через сервер «' + (p ? p.name : c.outbound) + '»' }, p ? p.name : c.outbound);
}

function iconFor(c) {
  const el = appIcon(c.path || c.process);
  el.dataset.app = c.path || c.process || '';
  return el;
}

const since = (iso) => {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? (Date.now() - t) / 1000 : 0;
};

function update() {
  const list = (store.conns || []).filter(matches);
  const view = appItems(list);
  const seen = new Set();
  let prev = null;
  for (const item of view) {
    seen.add(item.key);
    let tr = rows.get(item.key);
    if (!tr) {
      tr = item.build();
      rows.set(item.key, tr);
    }
    const want = prev ? prev.nextSibling : tbody.firstChild;
    if (want !== tr) tbody.insertBefore(tr, want);
    item.fill(tr);
    prev = tr;
  }
  for (const [k, tr] of rows) {
    if (!seen.has(k)) {
      tr.remove();
      rows.delete(k);
    }
  }
  empty.hidden = view.length > 0;
  empty.textContent = (store.conns || []).length ? 'Под фильтр ничего не подходит.' : 'Соединений пока нет.';
  loadIcons(list.map((c) => c.path));
  // Android: app titles come with the app list
  if (isAndroid() && !store.procIndex) ensureProcIndex().then(() => { if (store.page === 'activity') emit('icons'); });
}

function connItem(c, nested = false) {
  const compact = groupBy === 'app';
  return {
    key: (nested ? 'child:' : 'conn:') + c.id,
    build: () => h(nested ? 'tr.conn-child' : 'tr',
      !nested && h('td.c-app', iconFor(c), h('span.c-proc', { title: c.path || '', data: { pkg: c.process || '' } }, procName(c) || 'система')),
      h('td.c-dest', { colspan: nested ? 2 : 1 }, h('div.cell-flex',
        h('span.c-host', { title: c.ip ? `${c.host || c.ip} (${c.ip})` : c.host }, c.host || c.ip),
        h('span.c-port', ':' + c.port), h('span.c-net', c.network))),
      h('td.c-rule', { title: c.rule }, c.rule),
      h('td.c-route', routeChipFor(c)),
      h('td.num.c-traffic'),
      !compact && h('td.num.c-time'),
      h('td.c-act',
        h('button.icon-btn.small', { title: 'Создать правило', 'aria-label': 'Создать правило', onclick: (e) => ruleMenu(e.currentTarget, c) }, icon('plus')),
        h('button.icon-btn.small', { title: 'Закрыть соединение', 'aria-label': 'Закрыть соединение', onclick: () => closeOne(c.id) }, icon('close')))),
    fill: (tr) => {
      const traffic = tr.cells[nested ? 3 : 4];
      setText(traffic, `${fmtBytes(c.up)} / ${fmtBytes(c.down)}`);
      if (!compact) setText(traffic.nextElementSibling, fmtClock(since(c.start)));
    },
  };
}

function toggleGroup(key) {
  if (!expanded.delete(key)) expanded.add(key);
  update();
}

function groupItem(g, byApp) {
  const { key, sample } = g;
  const count = g.connections.length;
  return {
    key,
    build: () => h('tr.conn-group', { onclick: e => {
      if (!e.target.closest('.c-act')) toggleGroup(key);
    } },
      h('td.c-app', h('button.group-toggle', { type: 'button' },
        icon('chevron'), iconFor(sample),
        h('span.c-proc', { title: sample.path || '', data: { pkg: sample.process || '' } }, procName(sample) || 'система'),
        h('span.group-count'))),
      byApp && h('td.num.c-count'),
      h('td.c-dest.c-hosts'),
      !byApp && h('td.c-count'),
      h('td.c-route'),
      h('td.num.c-traffic'),
      !byApp && h('td.c-time'),
      h('td.c-act',
        (sample.process || sample.path) && h('button.icon-btn.small', { title: 'Создать правило для программы', 'aria-label': 'Создать правило для программы', onclick: () => ruleFor(sample, 'app') }, icon('plus')))),
    fill: (tr) => {
      const btn = tr.cells[0].firstChild;
      const label = plural(count, 'соединение', 'соединения', 'соединений');
      btn.setAttribute('aria-expanded', String(expanded.has(key)));
      btn.title = (expanded.has(key) ? 'Свернуть' : 'Развернуть') + ' · ' + label;
      setText(btn.lastChild, String(count));
      setText(tr.cells[byApp ? 1 : 2], byApp ? String(count) : label);
      const top = [...g.hosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k]) => k);
      const hosts = tr.cells[byApp ? 2 : 1];
      setText(hosts, top.join(', '));
      hosts.title = top.join('\n');
      const routes = [...g.routes.keys()].sort();
      const signature = JSON.stringify(routes);
      const cell = tr.cells[3];
      if (cell.dataset.routes !== signature) {
        cell.dataset.routes = signature;
        cell.replaceChildren(h('div.app-routes', routes.map(key => routeChipFor(g.routes.get(key)))));
      }
      setText(tr.cells[4], `${fmtBytes(g.up)} / ${fmtBytes(g.down)}`);
    },
  };
}

function appItems(list) {
  const byApp = groupBy === 'app';
  const items = [];
  for (const g of groupConnections(list, byApp, connBranch)) {
    if (!byApp && g.connections.length === 1) {
      items.push(connItem(g.sample));
      continue;
    }
    items.push(groupItem(g, byApp));
    if (expanded.has(g.key)) for (const c of g.connections) items.push(connItem(c, true));
  }
  return items;
}

function rootDomain(host) {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const second = parts[parts.length - 2];
  const take = ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'msk', 'spb'].includes(second) && parts[parts.length - 1].length <= 3 ? 3 : 2;
  return parts.slice(-take).join('.');
}

const isIp = (x) => /^[\d.]+$/.test(x) || x.includes(':');

function ruleFor(c, what) {
  const route = connBranch(c) === 'direct' ? { kind: 'proxy' } : { kind: 'direct' };
  if (what === 'app') openRuleEditor({ name: (procName(c) || '').replace(/\.exe$/i, ''), apps: [c.process || c.path], route });
  if (what === 'site') { const d = rootDomain(c.host); openRuleEditor({ name: d, domains: [d], route }); }
  if (what === 'ip') openRuleEditor({ name: c.ip, ips: [c.ip], route });
}

function ruleMenu(anchor, c) {
  popMenu(anchor, [
    c.process && { label: `${isAndroid() ? 'Для приложения' : 'Для программы'} ${procName(c)}`, icon: 'servers', run: () => ruleFor(c, 'app') },
    c.host && !isIp(c.host) && { label: `Для сайта ${rootDomain(c.host)}`, icon: 'external', run: () => ruleFor(c, 'site') },
    c.ip && { label: `Для адреса ${c.ip}`, icon: 'list', run: () => ruleFor(c, 'ip') },
  ]);
}

async function closeOne(id) {
  try {
    await invoke('close_connection', { id });
    store.conns = (store.conns || []).filter((c) => c.id !== id);
    if (tbody) update();
  } catch (e) {
    errorToast(e);
  }
}

async function closeAll() {
  try {
    const n = (store.conns || []).length;
    await invoke('close_all_connections');
    store.conns = [];
    if (tbody) update();
    toast(n ? `Закрыто: ${plural(n, 'соединение', 'соединения', 'соединений')}` : 'Соединения закрыты');
  } catch (e) {
    errorToast(e);
  }
}
