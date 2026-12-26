import { dialog, h, icon } from './lib.js';
import { D, isAndroid, store } from './store.js';

export function firstLaunch() {
  // Older versions already saved the last page, even on a fresh install.
  try {
    return !D().profiles.length && !localStorage.getItem('page') && !localStorage.getItem('guide-seen');
  } catch { return false; }
}

export function showGuide() {
  const steps = [
    ['servers', 'Добавьте сервер', 'На вкладке «Серверы» нажмите «Добавить». Вставьте ссылку на сервер или подписку от вашего провайдера.' +
      (isAndroid() ? ' Можно также отсканировать QR-код.' : ' Если у вас есть файл конфигурации, перетащите его в окно ReTunl.')],
    ['power', 'Подключитесь к VPN', 'Выберите сервер и нажмите «Подключить» в разделе «Обзор».' +
      (isAndroid() ? ' Подтвердите запрос Android. Для быстрого доступа добавьте плитку ReTunl VPN в настройках подключения.' : ' Когда появится статус «Подключено», вы увидите скорость и объём трафика.')],
    ['activity', 'Проверьте маршрут', 'В «Активности» раскройте строку программы, чтобы увидеть её подключения. Кнопка «+» рядом с соединением создаёт правило для сайта или приложения.'],
  ];
  return new Promise(resolve => {
    let index = 0;
    const body = h('div.guide', { 'aria-live': 'polite' });
    const back = h('button.btn', { onclick: () => { index--; draw(); } }, 'Назад');
    const next = h('button.btn.primary', { onclick: () => {
      if (index < steps.length - 1) { index++; draw(); return; }
      dl.close();
      if (!D().profiles.length) store.navigate('servers');
    } });
    const dl = dialog({
      title: 'Знакомство с ReTunl', body,
      actions: [h('button.btn.push-left', { onclick: () => dl.close() }, 'Пропустить'), back, next],
      onClose: () => {
        try { localStorage.setItem('guide-seen', '1'); } catch { /* storage disabled */ }
        resolve();
      },
    });
    function draw() {
      const [symbol, title, detail] = steps[index];
      body.replaceChildren(
        h('div.guide-step', icon(symbol), 'Шаг ' + (index + 1) + ' из ' + steps.length),
        h('h3', title), h('p.dlg-text', detail),
        h('div.guide-progress', { 'aria-hidden': 'true' }, steps.map((_, i) => h(i <= index ? 'span.done' : 'span'))));
      back.hidden = index === 0;
      next.textContent = index < steps.length - 1 ? 'Далее' : D().profiles.length ? 'Готово' : 'К серверам';
      if (index === 0) next.focus({ preventScroll: true });
    }
    draw();
  });
}
