import { dialog, errText, h, invoke, listen, toast } from './lib.js';
import { isAndroid, store } from './store.js';

let available = null;
let popup = null;
let percent = 0;
let ready = false;
let announced = null;
let checking = false;
let installing = false;
let message = '';

function paint(root = document.getElementById('app-update')) {
  if (!root) return;
  const check = h('button.btn.small', { disabled: checking || installing, onclick: () => checkUpdate(true) },
    checking ? 'Проверяю…' : 'Проверить обновления');
  const install = available && h('button.btn.small.primary', {
    disabled: checking, onclick: showUpdate,
  }, installing ? percent + ' %' : 'Что нового');
  root.replaceChildren(h('span.set-note', { role: 'status' }, message || (available ? 'Доступна версия ' + available.version : '')), check);
  if (install) root.append(install);
}

export function updateControl() {
  const root = h('div.ctl-stack#app-update');
  paint(root);
  return root;
}

export async function checkUpdate(manual = false) {
  if (checking || installing) return;
  checking = true;
  message = '';
  paint();
  try {
    available = await invoke('check_update');
    if (available && (manual || announced !== available.version)) {
      if (announced !== available.version) ready = false;
      announced = available.version;
      showUpdate();
    }
    if (!available && manual) message = 'Установлена актуальная версия';
  } catch (e) {
    if (manual) message = errText(e);
  } finally {
    checking = false;
    paint();
  }
}

function paintPopup() {
  if (!popup) return;
  const { progress, status, install, later } = popup;
  progress.hidden = !installing && !ready;
  progress.value = percent;
  status.textContent = message;
  install.disabled = installing;
  install.hidden = ready;
  later.textContent = installing ? 'Свернуть' : ready ? 'Закрыть' : 'Позже';
}

// Release notes come from GitHub. Keep all text inert, including HTML.
function releaseNotes(notes) {
  const box = h('div.update-notes');
  const text = notes?.trim() || 'Автор релиза не добавил описание изменений.';
  let list;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/\*\*([^*]+)\*\*/g, '$1');
    const bullet = line.match(/^(?:[-*•]|\d+\.)\s+(.+)/);
    if (bullet) {
      if (!list) { list = h('ul'); box.append(list); }
      list.append(h('li', bullet[1]));
    } else {
      list = null;
      if (line) box.append(/^#+\s/.test(line) ? h('strong', line.replace(/^#+\s+/, '')) : h('p', line));
    }
  }
  return box;
}

function showUpdate() {
  if (popup?.dialog.el.open) return;
  const { version, notes } = available;
  const portable = store.view.portable;
  const progress = h('progress.update-bar', { max: 100, 'aria-label': 'Загрузка обновления' });
  const status = h('p.set-note', { role: 'status' });
  const later = h('button.btn', { onclick: () => d.close() });
  const install = h('button.btn.primary', { onclick: () => {
    if (portable) {
      invoke('open_url', { url: 'https://github.com/QpenderFTP/ReTunl/releases/tag/v' + version })
        .catch(e => toast(errText(e), { kind: 'error' }));
    } else installUpdate(version);
  } }, portable ? 'Открыть релиз' : 'Установить');
  const d = dialog({
    title: 'ReTunl ' + version,
    lead: 'Что нового',
    body: [
      releaseNotes(notes),
      h('p.set-note', portable ? 'Для портативной копии скачайте новую версию со страницы релиза.'
        : isAndroid() ? 'После загрузки APK подтвердите установку в Android.'
        : 'Во время установки VPN отключится. Система может запросить права администратора.'),
      progress, status,
    ],
    actions: [later, install],
    onClose: () => { if (popup?.dialog === d) popup = null; },
  });
  popup = { dialog: d, progress, status, install, later };
  paintPopup();
}

export async function installUpdate(version) {
  if (installing) return;
  if (available?.version !== version) available = { version };
  installing = true;
  percent = 0;
  ready = false;
  message = 'Подготовка загрузки…';
  showUpdate();
  paintPopup();
  paint();
  let unlisten;
  try {
    unlisten = await listen('update-progress', value => {
      percent = value;
      message = value === 100 ? 'Проверяю установщик…' : 'Загружено ' + value + ' %';
      paintPopup();
      paint();
    });
    await invoke('install_update', { version });
    ready = true;
    percent = 100;
    message = 'Установщик открыт';
  } catch (e) {
    message = errText(e);
    if (!popup) toast(message, { kind: 'error' });
  } finally {
    unlisten?.();
    installing = false;
    paintPopup();
    paint();
  }
}
