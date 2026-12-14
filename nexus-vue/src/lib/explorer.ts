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
  network: [
    'host',
    'interface',
    'address',
    'route',
    'gateway_address',
    'resolver',
    'network_neighbor',
    'proxmox_nic',
    'proxmox_bridge',
    'opnsense_appliance',
    'opnsense_interface',
    'opnsense_address',
    'opnsense_route',
    'opnsense_dns_record',
    'opnsense_dhcp_lease',
    'opnsense_firewall_rule',
    'pfsense_dns_resolver',
    'pfsense_dns_record',
    'pfsense_dhcp_lease',
    'pfsense_active_rule',
    'pihole_appliance',
    'pihole_dns_record',
    'adguard_appliance',
    'adguard_dns_rewrite',
    'powerdns_appliance',
    'powerdns_zone',
    'powerdns_dns_record',
    'tailnet',
    'tailnet_device',
    'tailnet_client',
    'tailnet_peer',
    'port',
  ],
  virtualization: [
    'host',
    'proxmox_node',
    'proxmox_qemu',
    'proxmox_lxc',
    'proxmox_storage',
    'proxmox_nic',
    'proxmox_disk',
    'proxmox_bridge',
    'proxmox_snapshot',
  ],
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
  storage: ['host', 'block_device', 'mount', 'docker_volume', 'container', 'proxmox_storage', 'proxmox_disk'],
  proxy: ['host', 'proxy_route', 'proxy_upstream', 'tls_certificate', 'port', 'container', 'service'],
  applications: [
    'host',
    'compose_project',
    'container',
    'service',
    'docker_image',
    'docker_network',
    'docker_volume',
    'proxy_route',
    'proxy_upstream',
    'tls_certificate',
  ],
};

const applicationLinks = new Set([
  'runs',
  'manages',
  'belongs_to_project',
  'uses_image',
  'attached_to_network',
  'mounts_volume',
  'has_configured_route',
  'uses_configured_upstream',
  'has_certificate_candidate',
]);

export function observedLinks(
  items: ExplorerResource[],
  links: InventoryRelationship[],
  layer: ExplorerViewSettings['layer'] = 'all',
) {
  const nodes = new Map(items.map((item) => [item.id, item]));
  return links.filter((link) => {
    if (layer === 'applications' && !applicationLinks.has(link.kind)) return false;
    const source = nodes.get(link.sourceId),
      target = nodes.get(link.targetId);
    return source && target && source.serverId === link.serverId && target.serverId === link.serverId;
  });
}

export const topologyPageSize = 80;
const topologyNeighborLimit = 20;

export function layoutObserved(
  items: ExplorerResource[],
  links: InventoryRelationship[],
  page = 0,
  kind = '',
) {
  const sorted = [...items].sort((a, b) =>
    `${a.kind === 'host' ? '0' : '1'}:${a.kind}:${a.displayName}:${a.id}`.localeCompare(
      `${b.kind === 'host' ? '0' : '1'}:${b.kind}:${b.displayName}:${b.id}`,
    ),
  );
  const matching = kind ? sorted.filter((item) => item.kind === kind) : sorted;
  const pageSize = kind ? topologyPageSize - topologyNeighborLimit : topologyPageSize;
  const pageCount = Math.max(1, Math.ceil(matching.length / pageSize));
  const offset = Math.min(pageCount - 1, Math.max(0, Math.trunc(page))) * pageSize;
  const bounded = matching.slice(offset, offset + pageSize);
  let candidates = links;
  let neighborsOmitted = false;
  if (kind) {
    const focused = new Set(bounded.map((item) => item.id));
    candidates = observedLinks(items, links).filter(
      (link) => focused.has(link.sourceId) || focused.has(link.targetId),
    );
    const adjacent = new Set(candidates.flatMap((link) => [link.sourceId, link.targetId]));
    const neighbors = sorted.filter((item) => item.kind !== kind && adjacent.has(item.id));
    neighborsOmitted = neighbors.length > topologyNeighborLimit;
    bounded.push(...neighbors.slice(0, topologyNeighborLimit));
  }
  const allLinks = observedLinks(bounded, candidates);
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
    pageCount,
    limited: pageCount > 1 || neighborsOmitted || allLinks.length > safeLinks.length,
  };
}

export function explorerName(resource: Pick<ExplorerResource, 'displayName' | 'dataState' | 'annotations'>) {
  return resource.dataState === 'retired'
    ? resource.displayName
    : resource.annotations?.label || resource.displayName;
}
