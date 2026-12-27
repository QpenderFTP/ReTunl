import { h, icon, fmtBytes, seg, toggle, pageHead, toast, confirmDialog } from './lib.js';
import { store, ST, appLabel, ensureProcIndex, isAndroid } from './store.js';
import { openRuleEditor } from './rules.js';
import { Metrics, volume, dayKey } from './metrics.js';

const key = 'statistics.v1';
let enabled = false, meter = new Metrics(), lastWrite = 0, days = 7, search = '', limit = 30;
let chart, ranking, history, statusLine, searchBox, selectedBar = -1;
try {
  const saved = localStorage.getItem(key);
  if (saved) {
    const data = JSON.parse(saved);
    const savedDays = Object.keys(data.days).length;
    meter = new Metrics(data);
    meter.prune(new Date());
    enabled = !!data.enabled;
    if (meter.history.length !== data.history.length || Object.keys(meter.days).length !== savedDays) save();
  }
} catch { enabled = false; meter = new Metrics(); }

function save() {
  try {
    localStorage.setItem(key, JSON.stringify({ enabled, ...meter.toJSON() }));
    lastWrite = Date.now();
  } catch {
    enabled = false;
    meter.reset();
    toast('Не удалось сохранить статистику. Запись остановлена.');
    if (store.page === 'statistics') store.navigate('statistics', true);
  }
}

export const recording = () => enabled;
export function observe(snapshot) {
  if (!enabled) return;
  meter.sample(snapshot);
  if (Date.now() - lastWrite > 10000) save();
}
export function suspend() {
  meter.reset();
  if (enabled) save();
}
window.addEventListener('pagehide', suspend);
document.addEventListener('visibilitychange', () => { if (document.hidden) suspend(); });

function graph({ bars, keys, total }) {
  const max = Math.max(1, ...bars.map(volume));
  const size = volume(total);
  const pct = n => (size ? 100 * n / size : 0) + '%';
  const label = i => days === 1 ? String(i).padStart(2, '0') + ' ч' : keys[i].slice(5).split('-').reverse().join('.');
  const summary = (s, n) => h('div', h('span.set-note', s), h('strong', fmtBytes(n)));
  const legend = (cls, text, n) => h('span', h('i.' + cls), text + ' ' + fmtBytes(n));
  const describe = i => label(i) + ' · ↓ ' + fmtBytes(bars[i].down) + ' · ↑ ' + fmtBytes(bars[i].up);
  const hint = h('div.set-note.chart-caption', selectedBar < 0 ? 'Выберите столбец, чтобы увидеть объём трафика' : describe(selectedBar));
  const focus = [...chart.querySelectorAll('.metric-bar')].indexOf(document.activeElement);
  chart.replaceChildren(
    h('div.metric-totals', summary('Всего', size), summary('↓ Получено', total.down), summary('↑ Отправлено', total.up)),
    h('div.metric-plot', bars.map((b, i) => {
      const title = describe(i);
      const mark = days === 7 || i === bars.length - 1 || (i < bars.length - 3 && i % (days === 1 ? 6 : 7) === 0);
      return h('button.metric-bar', { title, 'aria-label': title, 'aria-pressed': String(selectedBar === i),
        onclick: e => {
          chart.querySelector('[aria-pressed=true]')?.setAttribute('aria-pressed', 'false');
          e.currentTarget.setAttribute('aria-pressed', 'true');
          selectedBar = i;
          hint.textContent = title;
        } },
        h('span', { style: { height: (volume(b) / max * 100) + '%' } }), mark && h('small', label(i)));
    })), hint,
    h('div.metric-track', h('i.vpn', { style: { width: pct(total.vpn) } }), h('i.bypass', { style: { width: pct(total.direct) } })),
    h('div.metric-legend', legend('vpn', 'VPN', total.vpn), legend('bypass', 'Напрямую', total.direct),
      legend('unknown', 'Без данных', size - total.vpn - total.direct)));
  if (focus >= 0) chart.querySelectorAll('.metric-bar')[focus]?.focus({ preventScroll: true });
}

function ruleFor(row) {
  const ip = /^[\d.]+$/.test(row.host) || row.host.includes(':');
  const match = ip ? { ips: [row.host] } : { domains: ['full:' + row.host] };
  openRuleEditor({ name: row.host, ...match, route: { kind: row.route === 'vpn' ? 'direct' : 'proxy' } });
}

function paintHistory() {
  const today = new Date();
  const from = dayKey(new Date(today.getFullYear(), today.getMonth(), today.getDate() - days + 1));
  const rows = meter.history.filter(r => r.date >= from && [r.host, r.app, appLabel(r.app)]
    .some(x => x.toLowerCase().includes(search)));
  history.replaceChildren(...rows.slice(0, limit).map(r =>
    h('button.metric-line', { disabled: r.host === '—', title: 'Создать правило для ' + r.host,
      onclick: () => ruleFor(r) }, h('div', h('strong', r.host), h('div.set-note', appLabel(r.app) + ' · ' +
      new Date(r.at).toLocaleString('ru', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))),
    h('span.chip.' + (r.route === 'vpn' ? 'r-tunnel' : 'r-direct'), r.route === 'vpn' ? 'VPN' : r.route ? 'Напрямую' : '—'))));
  if (!rows.length) history.append(h('p.set-note', search ? 'Совпадений нет' : 'Нет соединений за период'));
  if (rows.length > limit) history.append(h('button.btn.small', { onclick: () => { limit += 30; paintHistory(); } }, 'Показать ещё'));
}

function paint() {
  if (!chart?.isConnected) return;
  statusLine.textContent = !enabled ? 'Запись выключена' : ST().phase === 'running' ? 'Идёт запись' : 'Ожидание подключения';
  const summary = meter.summary(days);
  graph(summary);
  const first = volume(summary.apps[0] || summary.total) || 1;
  if (ranking.contains(document.activeElement) || history.contains(document.activeElement)) return;
  ranking.replaceChildren(...summary.apps.map(app =>
    h('button.metric-line', { title: 'Найти в истории', disabled: app.name === 'Другие', onclick: () => {
      searchBox.value = app.name;
      search = app.name.toLowerCase();
      limit = 30;
      paintHistory();
      searchBox.focus();
    } }, h('div', h('strong', appLabel(app.name)), h('div.metric-track',
      h('i.vpn', { style: { width: (100 * volume(app) / first) + '%' } }))),
    h('div', fmtBytes(volume(app)), h('div.set-note', '↓ ' + fmtBytes(app.down) + '  ↑ ' + fmtBytes(app.up))))));
  if (!summary.apps.length) ranking.append(h('p.set-note', 'Пока нет данных о трафике приложений'));
  paintHistory();
}

async function clear() {
  if (!await confirmDialog({ title: 'Очистить статистику?', text: 'Все счётчики и история соединений на устройстве будут удалены.', ok: 'Очистить' })) return;
  meter = new Metrics();
  selectedBar = -1;
  search = '';
  save();
  if (store.page === 'statistics') store.navigate('statistics', true);
}

export const statistics = {
  id: 'statistics', title: 'Статистика', icon: 'chart',
  render(root) {
    root.append(pageHead('Статистика', [h('button.btn', { onclick: clear }, icon('trash'), 'Очистить')]),
      h('section.panel.metric-box', h('label.metric-toggle', toggle(enabled, on => {
        enabled = on; meter.reset(); save(); paint();
      }, { 'aria-label': 'Записывать статистику' }), statusLine = h('strong')),
      h('div.set-note', 'Локально за 30 дней, пока окно открыто на экране. История хранит последние 300 соединений, включая приложения и домены или IP. Короткие соединения могут не попасть в разбивку.')),
      seg([{ value: 1, label: 'Сегодня' }, { value: 7, label: '7 дней' }, { value: 30, label: '30 дней' }],
        days, n => { days = Number(n); selectedBar = -1; limit = 30; paint(); }, { label: 'Период' }),
      chart = h('section.panel.metric-box'),
      h('div.metric-columns',
        h('section.panel.metric-box', h('h2', 'Приложения'), ranking = h('div.metric-list')),
        h('section.panel.metric-box', h('h2', 'История соединений'),
          h('div.set-note', 'Выберите адрес, чтобы создать правило.'),
          searchBox = h('input.input', { type: 'search', placeholder: 'Домен, IP или приложение', 'aria-label': 'Поиск в истории', value: search,
            oninput: e => { search = e.target.value.trim().toLowerCase(); limit = 30; paintHistory(); } }),
          history = h('div.metric-list'))));
    paint();
    if (isAndroid()) ensureProcIndex().then(paint).catch(() => {});
  },
  onTraffic() {
    if (enabled) paint();
  },
  onStatus: paint,
};
