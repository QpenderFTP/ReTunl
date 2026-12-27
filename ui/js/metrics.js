// A snapshot contains cumulative session and connection counters. Only keep
// deltas observed between consecutive samples, never a lifetime total on resume.
export function dayKey(date) {
  const pad = x => String(x).padStart(2, '0');
  return [date.getFullYear(), pad(date.getMonth() + 1), pad(date.getDate())].join('-');
}

function recentDays(date, length) {
  return Array.from({ length }, (_, i) =>
    dayKey(new Date(date.getFullYear(), date.getMonth(), date.getDate() + i + 1 - length)));
}

const blank = () => ({ up: 0, down: 0 });
const add = (a, b) => { a.up += b.up; a.down += b.down; };
export const volume = a => a.up + a.down;
const byVolume = (a, b) => volume(b) - volume(a);
const LIMIT = 300;

export class Metrics {
  constructor(data = {}) {
    this.days = data.days || {};
    this.history = data.history || [];
    this.reset();
  }

  reset() {
    this.previous = null;
    this.live = new Map();
  }

  prune(date) {
    const days = new Set(recentDays(date, 30));
    for (const key of Object.keys(this.days)) if (!days.has(key)) delete this.days[key];
    this.history = this.history.filter(row => days.has(row.date));
  }

  sample({ status, traffic, connections }, date = new Date()) {
    if (!traffic || !connections || status.phase !== 'running') return this.reset();
    const key = dayKey(date);
    if (!this.days[key]) this.prune(date);
    const day = this.days[key] ||= {
      ...blank(), vpn: 0, direct: 0, apps: {}, hours: Array.from({ length: 24 }, blank),
    };
    const prev = this.previous;
    const { up_total: up, down_total: down } = traffic;
    const continuous = prev && prev.session === status.since && up >= prev.up && down >= prev.down
      && date - prev.at < 10000 && date >= prev.at;
    const delta = continuous ? { up: up - prev.up, down: down - prev.down } : blank();
    add(day, delta);
    add(day.hours[date.getHours()], delta);
    this.previous = { up, down, session: status.since, at: +date };

    const next = new Map();
    const fresh = [];
    let appCount = Object.keys(day.apps).length;
    for (const c of connections) {
      const id = c.id + '/' + c.start;
      const before = continuous && this.live.get(id);
      const app = (c.process || c.path?.split(/[\\/]/).pop() || 'Система').slice(0, 100);
      const route = c.outbound === 'direct' ? 'direct' : c.outbound ? 'vpn' : '';
      const row = before?.row || {
        date: key, at: +date, app, route, host: (c.host || c.ip || '—').slice(0, 255), port: c.port,
      };
      if (!before && fresh.length < LIMIT) fresh.push(row);
      next.set(id, { up: c.up, down: c.down, row });
      // Short-lived connections can disappear between samples. Never invent
      // their app or assign more bytes than the session actually transferred.
      if (!continuous) continue;
      const bytes = {
        up: Math.min(delta.up, Math.max(0, c.up - (before?.up || 0))),
        down: Math.min(delta.down, Math.max(0, c.down - (before?.down || 0))),
      };
      if (!volume(bytes)) continue;
      delta.up -= bytes.up;
      delta.down -= bytes.down;
      if (route) day[route] += volume(bytes);
      let name = ':' + app;
      if (!day.apps[name] && appCount >= 80) name = ':Другие';
      if (!day.apps[name]) { day.apps[name] = blank(); appCount++; }
      add(day.apps[name], bytes);
    }
    this.live = next;
    if (fresh.length) this.history = fresh.concat(this.history).slice(0, LIMIT);
  }

  summary(length, date = new Date()) {
    const keys = recentDays(date, length);
    const total = { ...blank(), vpn: 0, direct: 0 };
    const apps = new Map();
    const bars = keys.map(key => {
      const day = this.days[key];
      if (!day) return blank();
      add(total, day);
      for (const route of ['vpn', 'direct']) total[route] += day[route];
      for (const [name, bytes] of Object.entries(day.apps)) {
        if (!apps.has(name)) apps.set(name, { name: name.slice(1), ...blank() });
        add(apps.get(name), bytes);
      }
      return day;
    });
    return { total, apps: [...apps.values()].sort(byVolume), keys,
      bars: length === 1 ? bars[0].hours || Array.from({ length: 24 }, blank) : bars };
  }

  toJSON() { return { days: this.days, history: this.history }; }
}

// Only equivalent condition sets are a definite collision. Keep regexes,
// paths and rule-set URLs case-sensitive.
export function collisions(rules) {
  const seen = new Map();
  const result = [];
  for (const r of rules) {
    if (!r.enabled) continue;
    const fields = ['apps', 'domains', 'ips', 'ports', 'rule_sets']
      .map(k => [...new Set(r[k] || [])].sort());
    const key = JSON.stringify([!!r.match_all, r.network || '', fields]);
    const prior = seen.get(key);
    if (!prior) seen.set(key, r);
    else result.push({ first: prior.name, second: r.name,
      conflict: prior.route.kind !== r.route.kind || prior.route.id !== r.route.id });
  }
  return result;
}
