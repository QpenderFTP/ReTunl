import { h, icon, invoke, dialog, toggle, errorToast } from './lib.js';
import { store } from './store.js';

const blocks = { fork: 'Маршруты', traffic: 'Трафик за сеанс', speed: 'Скорость', blocks: 'Блокировки' };
export function layout() {
  const keys = Object.keys(blocks);
  try {
    const saved = JSON.parse(localStorage.getItem('dashboard'));
    if (keys.length === saved?.length && keys.every(k => saved.some(b => b.key === k))) return saved;
  } catch { /* defaults */ }
  return keys.map(key => ({ key, visible: true }));
}

export function editLayout() {
  const items = layout();
  const body = h('div');
  function draw() {
    body.replaceChildren(...items.map((item, i) => {
      const title = blocks[item.key];
      const move = (step, glyph, hint) => h('button.icon-btn', {
        'aria-label': hint + ' · ' + title, disabled: !items[i + step],
        onclick: () => { items.splice(i, 1); items.splice(i + step, 0, item); draw(); },
      }, icon(glyph));
      return h('div.metric-line', h('label.metric-toggle', toggle(item.visible, on => { item.visible = on; }), title),
        h('div', move(-1, 'up', 'Выше'), move(1, 'down', 'Ниже')));
    }));
  }
  draw();
  const modal = dialog({ title: 'Блоки обзора', lead: 'Включайте нужные блоки и меняйте их порядок стрелками.', body,
    actions: [h('button.btn.primary', { onclick: () => {
      try { localStorage.setItem('dashboard', JSON.stringify(items)); } catch (e) { errorToast(e); return; }
      modal.close();
      store.navigate('overview', true);
    } }, 'Сохранить')] });
}

let resizing = false;
let previous = 'overview';
export async function compactMode(on) {
  if (resizing || !!store.compact === on) return;
  resizing = true;
  try {
    await invoke('compact_window', { compact: on });
    if (on) previous = store.page;
    store.compact = on;
    document.documentElement.classList.toggle('compact-mode', on);
    store.navigate(on ? 'overview' : previous, true);
  } catch (e) { errorToast(e); }
  finally { resizing = false; }
}
