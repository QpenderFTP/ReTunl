// Local, in-memory evidence only. A timeout is not proof of a block.
const lifetime = 120000;
const maxEntries = 128;

function publicName(value) {
  const name = value?.toLowerCase().replace(/\.$/, '');
  if (!name || name.length > 253 || !/^(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]*$/.test(name)) return '';
  return /\.(local|localhost|lan|home|internal|localdomain|arpa|onion)$/.test(name) ? '' : name;
}

function local(ip) {
  return /^(0\.|10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i.test(ip || '');
}

export class Detector {
  entries = new Map();
  ignored = new Set();
  contexts = new Map();

  dismiss(name) {
    this.entries.delete(name);
    this.ignored.add(name);
    if (this.ignored.size > maxEntries) this.ignored.delete(this.ignored.values().next().value);
  }

  inspect(rows, lines, now = Date.now()) {
    const success = new Set();
    for (const [id, info] of this.contexts) if (now - info.at > 30000) this.contexts.delete(id);
    for (const [key, item] of this.entries) {
      for (const [id, at] of item.attempts) if (now - at > lifetime) item.attempts.delete(id);
      if (!item.attempts.size) this.entries.delete(key);
    }
    const fail = (name, id, process) => {
      if (!name || this.ignored.has(name) || !id) return;
      let item = this.entries.get(name);
      if (!item) {
        item = { name, attempts: new Map(), process: '' };
        this.entries.set(name, item);
        if (this.entries.size > maxEntries) this.entries.delete(this.entries.keys().next().value);
      }
      if (process) item.process = process;
      if (item.attempts.size < 10) item.attempts.set(id, now);
    };
    for (const l of lines) {
      if (l.source !== 'core') continue;
      // The core logs the process, destination and failure on separate lines.
      const id = l.text.match(/^\[(\d+)\s/)?.[1];
      const ctx = this.contexts.get(id) || { at: now };
      if (id && l.level.toUpperCase() !== 'ERROR') {
        const exe = l.text.match(/found process path: (.+?)(?:, user(?: id)?: .*)?$/);
        const pkg = l.text.match(/found package name: ([\w.]+)$/);
        const dest = l.text.match(/(?:inbound|outbound) connection to ([\w.-]+):\d+/);
        if (!exe && !pkg && !dest) continue;
        if (exe) ctx.process = exe[1].split(/[\\/]/).pop();
        if (pkg) ctx.process = pkg[1];
        if (dest) ctx.host = publicName(dest[1]) || ctx.host;
        this.contexts.set(id, ctx);
        if (this.contexts.size > 512) this.contexts.delete(this.contexts.keys().next().value);
        continue;
      }
      if (l.level.toUpperCase() !== 'ERROR') continue;
      const m = l.text.match(/open connection to (\[[^\]]+\]|[\w.-]+)(?::\d+)? using outbound\/direct\[direct\]:/i);
      if (!m || /cancel|network is unreachable|network is down/i.test(l.text)) continue;
      this.contexts.delete(id);
      const remote = m[1].replace(/^\[|\]$/g, '');
      if (remote.split(',').some(local)) continue;
      const host = publicName(remote) || ctx.host;
      if (!host && !/^[a-f0-9:.,]+$/i.test(remote)) continue;
      fail(host || (ctx.process && 'app:' + ctx.process), 'log-' + (id || l.seq), ctx.process);
    }
    for (const c of rows) {
      if (c.outbound !== 'direct' || c.network?.toLowerCase() !== 'tcp' || local(c.ip)) continue;
      const host = publicName(c.host);
      const process = c.process || '';
      if (!host && (!c.ip || (c.host && !/^[a-f0-9:.]+$/i.test(c.host)))) continue;
      const key = host || (process && 'app:' + process);
      if (!key) continue;
      if (c.down > 0) success.add(key);
      else if (c.up > 0 && now - Date.parse(c.start) >= 5000) fail(key, c.id, process);
    }
    for (const key of success) this.entries.delete(key);
    return [...this.entries.values()].filter(item => item.attempts.size >= 2).slice(-5).reverse();
  }
}
