import type { ExplorerHost, ExplorerResource, ExplorerViewSettings, InventoryRelationship } from './api';

export function groupExplorerHosts(
  hosts: ExplorerHost[],
  items: ExplorerResource[],
  groupBy: ExplorerViewSettings['groupBy'],
) {
  if (groupBy === 'host') return [{ name: '', hosts }];
  const subnets = new Map<string, Set<string>>();
  if (groupBy === 'subnet') {
    for (const { serverId, subnet } of items) {
      if (!subnet) continue;
      const prefixes = subnets.get(serverId) ?? new Set<string>();
      prefixes.add(subnet);
      subnets.set(serverId, prefixes);
    }
  }
  const groups = new Map<string, ExplorerHost[]>();
  for (const host of hosts) {
    const names = groupBy === 'environment' ? [host.environment ?? ''] : (subnets.get(host.id) ?? ['']);
    for (const name of names) {
      const members = groups.get(name) ?? [];
      members.push(host);
      groups.set(name, members);
    }
  }
  return Array.from(groups, ([name, hosts]) => ({ name, hosts })).sort(
    (a, b) => Number(!a.name) - Number(!b.name) || a.name.localeCompare(b.name),
  );
}

export const explorerLayers: Record<string, readonly string[]> = {
  network: ['host', 'interface', 'address', 'route', 'gateway_address', 'resolver', 'port'],
  runtime: [
    'host',
    'container',
    'service',
    'docker_network',
    'docker_image',
    'docker_volume',
    'compose_project',
    'port',
  ],
  storage: ['host', 'block_device', 'mount', 'docker_volume', 'container'],
  proxy: ['host', 'proxy_route', 'proxy_upstream', 'tls_certificate', 'port', 'container', 'service'],
};

export function observedLinks(items: ExplorerResource[], links: InventoryRelationship[]) {
  const nodes = new Map(items.map((item) => [item.id, item]));
  return links.filter((link) => {
    const source = nodes.get(link.sourceId),
      target = nodes.get(link.targetId);
    return source && target && source.serverId === link.serverId && target.serverId === link.serverId;
  });
}

export function layoutObserved(items: ExplorerResource[], links: InventoryRelationship[], page = 0) {
  const offset = Math.max(0, Math.trunc(page)) * 80;
  const bounded = [...items]
    .sort((a, b) =>
      `${a.kind === 'host' ? '0' : '1'}:${a.kind}:${a.displayName}:${a.id}`.localeCompare(
        `${b.kind === 'host' ? '0' : '1'}:${b.kind}:${b.displayName}:${b.id}`,
      ),
    )
    .slice(offset, offset + 80);
  const allLinks = observedLinks(bounded, links);
  const safeLinks = allLinks.slice(0, 300);
  const ordered = [...bounded].sort((a, b) =>
    `${a.kind}:${a.displayName}:${a.id}`.localeCompare(`${b.kind}:${b.displayName}:${b.id}`),
  );
  const incoming = new Set(safeLinks.map((link) => link.targetId));
  const depths = new Map<string, number>();
  const roots = ordered.filter((item) => item.kind === 'host' || !incoming.has(item.id));
  for (const root of roots) depths.set(root.id, 0);
  for (let depth = 0; depth < 4; depth++) {
    for (const link of safeLinks) {
      if (depths.get(link.sourceId) === depth && !depths.has(link.targetId))
        depths.set(link.targetId, depth + 1);
    }
  }
  const rows = [0, 0, 0, 0, 0];
  const nodes = ordered.map((item) => {
    const column = Math.min(depths.get(item.id) ?? 0, 4);
    return { ...item, x: 95 + column * 200, y: 45 + rows[column]!++ * 62 };
  });
  const positions = new Map(nodes.map((node) => [node.id, node]));
  return {
    nodes,
    links: safeLinks.map((link) => ({
      ...link,
      from: positions.get(link.sourceId)!,
      to: positions.get(link.targetId)!,
    })),
    height: Math.max(240, ...rows.map((count) => count * 62 + 40)),
    limited: items.length > bounded.length || allLinks.length > safeLinks.length,
  };
}

export function explorerName(resource: Pick<ExplorerResource, 'displayName' | 'dataState' | 'annotations'>) {
  return resource.dataState === 'retired'
    ? resource.displayName
    : resource.annotations?.label || resource.displayName;
}
