import { h } from './lib.js';

const codes = new Set('ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cp cr cu cv cw cx cy cz de dg dj dk dm do dz ec ee eg eh er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu ic id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pc pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um un us uy uz va vc ve vg vi vn vu wf ws xk ye yt za zm zw'.toUpperCase().split(' '));
const names = new Map();
const display = new Intl.DisplayNames(['ru'], { type: 'region' });
for (const locale of ['ru', 'en']) {
  const regions = new Intl.DisplayNames([locale], { type: 'region' });
  for (const code of codes) names.set(regions.of(code).toLowerCase(), code);
}
for (const [code, aliases] of Object.entries({
  FR: 'paris|париж', DE: 'berlin|берлин|frankfurt|франкфурт', FI: 'helsinki|хельсинки',
  NL: 'amsterdam|амстердам|голландия', GB: 'uk|london|лондон', US: 'usa|сша|new york|нью йорк',
  RU: 'москва|moscow|рф', SE: 'stockholm|стокгольм', JP: 'tokyo|токио',
  PL: 'warsaw|варшава', TR: 'istanbul|стамбул', LV: 'riga|рига', EE: 'tallinn|таллин',
})) for (const alias of aliases.split('|')) names.set(alias, code);

const emoji = /[\u{1F1E6}-\u{1F1FF}]{2}/u;
export function countryCode(label) {
  const flag = label.match(emoji)?.[0];
  if (flag) {
    const code = [...flag].map(c => String.fromCharCode(c.codePointAt(0) - 0x1f1e6 + 65)).join('');
    if (codes.has(code)) return code;
  }
  const words = label.match(/[\p{L}]+/gu) || [];
  for (let i = 0; i < words.length; i++) {
    for (const len of [3, 2, 1]) {
      const code = names.get(words.slice(i, i + len).join(' ').toLowerCase());
      if (code) return code;
    }
    if (codes.has(words[i])) return words[i];
  }
  return null;
}

export function countryFlag(label) {
  const code = countryCode(label);
  return code && h('img.country-flag', { src: 'flags/' + code.toLowerCase() + '.svg', alt: display.of(code), title: display.of(code) });
}
export const nameBesideFlag = label => countryCode(label) ? label.replace(emoji, '').trim() : label;
