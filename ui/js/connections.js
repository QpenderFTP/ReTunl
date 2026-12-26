// Group the filtered snapshot. Never reorder the live list used by the detector.
export function groupConnections(list, byApp, branch) {
  const groups = new Map();
  const recent = [...list].sort((a, b) => a.start < b.start ? 1 : a.start > b.start ? -1 : 0);
  for (const c of recent) {
    const name = c.path || c.process;
    const key = name ? 'app:' + name.toLowerCase() : byApp ? 'system' : 'unknown:' + c.id;
    let group = groups.get(key);
    if (!group) {
      group = { key, sample: c, connections: [], up: 0, down: 0, hosts: new Map(), routes: new Map() };
      groups.set(key, group);
    }
    group.connections.push(c);
    group.up += c.up;
    group.down += c.down;
    const host = c.host || c.ip;
    group.hosts.set(host, (group.hosts.get(host) || 0) + 1);
    const route = branch(c) === 'direct' ? 'direct' : c.outbound;
    if (!group.routes.has(route)) group.routes.set(route, c);
  }
  const result = [...groups.values()];
  if (byApp) result.sort((a, b) => (b.up + b.down) - (a.up + a.down));
  return result;
}
