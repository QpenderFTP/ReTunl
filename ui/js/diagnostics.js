import { h, icon, invoke, pageHead, banner } from './lib.js';
import { D, S, ST, store, activeProfile, needsLx, copyText, isWindows } from './store.js';
import { collisions } from './metrics.js';

let result, pending = false;
const label = { ok: 'В порядке', warn: 'Проверить', idle: 'Справка' };

function checks(probe, adapters) {
  const rows = [];
  const add = (title, state, detail, action, safe = detail) => rows.push({ title, state, detail, action, safe });
  const p = activeProfile();
  if (!p) add('Сервер', 'warn', 'Выберите сервер для проверки.', 'servers');
  else if (needsLx(p)) add('Ядро', 'warn', 'Для этого сервера нужно sing-box-lx. Скачайте его в разделе серверов.', 'servers');
  if (ST().phase === 'failed' || ST().warnings?.length) {
    add('Запуск VPN', 'warn', 'Ядро сообщило о проблеме. Подробности доступны в журнале.', 'logs');
  }
  if (probe && p) {
    const { dns, samples, http_tested, http_ms, addresses } = probe;
    add('DNS сервера', dns == null ? 'idle' : dns ? 'ok' : 'warn',
      dns == null ? 'Указан IP или у профиля нет имени узла.' : dns ? 'Система определила адрес сервера.' :
        'Не удалось определить адрес. Проверьте имя сервера и системный DNS.', dns === false && 'servers');
    if (samples.length) {
      const ms = samples.filter(Number.isFinite);
      const lost = samples.length - ms.length;
      const avg = ms.length ? 'Среднее ' + Math.round(ms.reduce((a, b) => a + b, 0) / ms.length) + ' мс. ' : '';
      add('Отклик сервера', lost ? 'warn' : 'ok', avg + 'Без ответа ICMP — ' + lost + ' из ' + samples.length +
        (lost ? '. Сеть или сервер могут блокировать ping. Сверьтесь с проверкой VPN.' : '.'));
    }
    if (probe.valid_url === false) add('Запрос через VPN', 'warn',
      'Проверка пропущена. Укажите контрольный URL с https:// без логина и пароля в настройках.', 'settings');
    else if (!http_tested) add('Запрос через VPN', 'idle', ST().phase === 'running'
      ? 'Выбранный сервер не используется в текущей конфигурации.' : 'Подключите VPN и повторите тест.', 'overview');
    else add('Запрос через VPN', http_ms == null ? 'warn' : 'ok', http_ms == null ?
      'Контрольный URL не ответил через сервер. Проверьте URL в настройках или смените сервер.' :
      'Время ответа через выбранный сервер — ' + http_ms + ' мс.', http_ms == null && 'settings');
    const ip = addresses?.match(/^Вход (\S+) · Выход (\S+)$/);
    const same = ip && ip[1] !== '—' && ip[1] === ip[2];
    add('Внешний IP', same ? 'warn' : 'idle', addresses ? addresses + (same ?
      '. Адреса совпадают. Проверьте выбранный маршрут.' : ' · при подключении') :
      S().tray_ips ? 'Нет замера для текущего подключения.' : 'Для замера включите показ IP в трее и переподключитесь.',
      !addresses && 'settings', 'Адреса исключены из отчёта.');
  } else if (!probe) add('Сетевые тесты', 'warn', 'Проверка не завершилась. Запустите её ещё раз.');
  const dup = collisions(D().rules);
  add('Правила', dup.length ? 'warn' : 'ok', dup.length ?
    dup.slice(0, 5).map(d => '«' + d.second + '» ' + (d.conflict ? 'конфликтует с' : 'дублирует') +
      ' «' + d.first + '».').join(' ') + ' Проверьте порядок правил.' :
    'Среди включённых правил нет полностью совпадающих условий.', dup.length > 0 && 'rules',
    'Совпадений условий — ' + dup.length);
  const direct = S().dns.policy === 'direct';
  add('DNS и IPv6', direct ? 'warn' : 'idle',
    (direct ? 'DNS настроен напрямую. Если это нежелательно, измените политику DNS.' :
      S().dns.policy === 'remote' ? 'Выбран удалённый DNS.' : 'DNS следует маршруту по умолчанию.') +
    (S().ipv6 ? ' IPv6 включён.' : ' IPv6 выключен в ReTunl.') +
    ' Проверены настройки. Для выявления утечек нужен отдельный сетевой тест.', 'settings');
  if (isWindows()) {
    const other = adapters?.filter(a => a.up && a.tunnel && a.name !== S().tun.interface_name);
    add('Другие туннели', other?.length ? 'warn' : 'idle', !other ? 'Не удалось прочитать список адаптеров.' :
      other.length ? other.map(a => a.name).join(', ') + '. При сбоях проверьте маршруты других VPN.' :
      'Других активных туннельных адаптеров не найдено.', null, 'Активных сторонних адаптеров — ' + (other?.length ?? 'н/д'));
  }
  return rows;
}

function signature() {
  return JSON.stringify([ST().phase, ST().since, S().active_profile, S().dns.policy, S().ipv6,
    S().test_url, S().tray_ips, S().final_route, D().rules, activeProfile()?.outbound?.server]);
}
async function run() {
  if (pending) return;
  const start = signature();
  pending = true;
  store.navigate('diagnostics', true);
  try {
    const [probe, adapters] = await Promise.all([
      invoke('diagnose').catch(() => null), isWindows() && invoke('list_adapters').catch(() => null),
    ]);
    result = { start, rows: checks(probe, adapters), time: new Date().toLocaleTimeString('ru') };
  } finally {
    pending = false;
    if (store.page === 'diagnostics') store.navigate('diagnostics', true);
  }
}

export const diagnostics = {
  id: 'diagnostics', title: 'Диагностика', icon: 'diagnostics', statusRerender: true,
  render(root) {
    const p = activeProfile();
    root.append(pageHead('Диагностика', [
      h('button.btn.primary', { onclick: run, disabled: pending }, icon('refresh'), pending ? 'Проверяем…' : 'Проверить подключение'),
    ], 'Проверка не меняет правила и не отключает VPN.'));
    if (pending) return root.append(h('section.panel.metric-box', { role: 'status' },
      h('strong', 'Проверяем сервер и маршруты…'), h('div.progress', h('div.progress-bar.diagnostic-busy'))));
    if (!result || result.start !== signature()) {
      if (result) root.append(banner('warn', 'Настройки или подключение изменились', 'Запустите проверку снова.'));
      root.append(h('section.panel.metric-box',
        h('h2', p?.name || 'Сервер не выбран'),
        h('p.set-note', 'Проверим DNS сервера и трижды измерим отклик ICMP. При активном подключении отправим запрос через выбранный сервер на контрольный HTTPS-адрес из настроек.'),
        h('p.set-note', 'На устройстве проверим совпадения правил, параметры DNS и IPv6' + (isWindows() ? ' и активные туннельные адаптеры.' : '.')),
        !p && h('button.btn', { onclick: () => store.navigate('servers') }, 'Выбрать сервер')));
      return;
    }
    const { rows, time } = result;
    const issues = rows.filter(r => r.state === 'warn').length;
    const report = rows.map(r => [r.title, label[r.state], r.safe].join(' · ')).join('\n');
    root.append(h('div.diag-summary', h('strong', { role: 'status' }, time + ' · ' + (issues ? 'Требуют внимания — ' + issues : 'Проверка завершена')),
      h('button.btn.small', { onclick: () => copyText(report), title: 'Без IP, имён серверов, правил и адаптеров' }, icon('copy'), 'Копировать отчёт')),
      h('section.panel', rows.map(r => h('div.diag-row.' + r.state,
        h('span.diag-icon', r.state === 'ok' ? icon('check') : r.state === 'warn' ? '!' : 'i'),
        h('div', h('strong', r.title), h('div.set-note', r.detail)),
        r.action && h('button.btn.small', { onclick: () => store.navigate(r.action) },
          ({ rules: 'Правила', settings: 'Настройки', servers: 'Серверы', overview: 'Обзор', logs: 'Журнал' })[r.action])))));
  },
};
