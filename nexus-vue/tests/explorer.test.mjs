import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import ts from 'typescript';

const source = readFileSync(new URL('../src/lib/explorer.ts', import.meta.url), 'utf8');
const code = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { groupExplorerHosts, layoutObserved, observedLinks } = await import(
  `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`
);
const item = (id, serverId = 'one', kind = 'container') => ({ id, serverId, kind, displayName: id });
const link = (id, from, to, serverId = 'one') => ({ id, sourceId: from, targetId: to, serverId });

test('host grouping preserves multiple observed subnets and separates hosts without evidence', () => {
  const hosts = [
    { id: 'one', environment: 'staging' },
    { id: 'two' },
    { id: 'three', environment: 'staging' },
  ];
  const items = [
    { serverId: 'one', subnet: '10.0.0.0/24' },
    { serverId: 'one', subnet: '2001:db8::/64' },
    { serverId: 'one', subnet: '10.0.0.0/24' },
    { serverId: 'three', subnet: '10.0.0.0/24' },
  ];
  assert.deepEqual(groupExplorerHosts(hosts, items, 'host'), [{ name: '', hosts }]);
  assert.deepEqual(groupExplorerHosts(hosts, items, 'environment'), [
    { name: 'staging', hosts: [hosts[0], hosts[2]] },
    { name: '', hosts: [hosts[1]] },
  ]);
  assert.deepEqual(groupExplorerHosts(hosts, items, 'subnet'), [
    { name: '10.0.0.0/24', hosts: [hosts[0], hosts[2]] },
    { name: '2001:db8::/64', hosts: [hosts[0]] },
    { name: '', hosts: [hosts[1]] },
  ]);
});

test('topology uses observed same-host endpoints without deriving identity from labels', () => {
  const nodes = [item('host', 'one', 'host'), item('a'), item('b', 'two')];
  const links = [link('valid', 'host', 'a'), link('foreign', 'a', 'b'), link('missing', 'a', 'absent')];
  assert.deepEqual(
    observedLinks(nodes, links).map((edge) => edge.id),
    ['valid'],
  );
  assert.deepEqual(observedLinks(nodes, []), []);
  const graph = layoutObserved(nodes, links);
  assert.deepEqual(graph.nodes.map((node) => node.id).sort(), ['a', 'b', 'host']);
  assert.equal(graph.links.length, 1);
  assert.equal(graph.links[0].from.id, 'host');
  assert.equal(graph.links[0].to.id, 'a');
});

test('layout handles cycles, preserves inputs and remains deterministic across ordering', () => {
  const nodes = [item('c'), item('a'), item('b')];
  const links = [link('one', 'a', 'b'), link('two', 'b', 'a')];
  const before = globalThis.structuredClone({ nodes, links });
  const first = layoutObserved(nodes, links);
  const second = layoutObserved([...nodes].reverse(), links);
  assert.deepEqual(first, second);
  assert.deepEqual({ nodes, links }, before);
  assert.ok(first.nodes.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)));
});

test('the application layer keeps recorded dependencies on the authorized host', () => {
  const nodes = [
    item('host', 'one', 'host'),
    item('app'),
    item('project', 'one', 'compose_project'),
    item('volume', 'one', 'docker_volume'),
    item('other-volume', 'two', 'docker_volume'),
  ];
  const evidence = { confidence: 'observed' };
  const links = [
    { ...link('project', 'app', 'project'), kind: 'belongs_to_project', evidence },
    { ...link('volume', 'app', 'volume'), kind: 'mounts_volume' },
    { ...link('inventory', 'host', 'volume'), kind: 'has_docker_volume' },
    { ...link('foreign', 'app', 'other-volume'), kind: 'mounts_volume' },
  ];
  assert.deepEqual(observedLinks(nodes, links, 'applications'), links.slice(0, 2));
  assert.deepEqual(observedLinks(nodes, links, 'all'), links.slice(0, 3));
});

test('large graphs are bounded and never render edges to omitted nodes', () => {
  const nodes = Array.from({ length: 400 }, (_, index) => item(String(index)));
  const links = nodes.slice(1).map((node, index) => link(String(index), '0', node.id));
  const graph = layoutObserved(nodes, links);
  assert.equal(graph.nodes.length, 80);
  assert.equal(graph.limited, true);
  assert.ok(graph.links.every((edge) => graph.nodes.includes(edge.from) && graph.nodes.includes(edge.to)));
  const pages = Array.from({ length: 5 }, (_, page) => layoutObserved(nodes, links, page));
  assert.equal(new Set(pages.flatMap((page) => page.nodes.map((node) => node.id))).size, 400);
  assert.deepEqual(layoutObserved(nodes, links, -1), graph);
});

test('type focus keeps bounded same-host neighbors and pages through every matching resource', () => {
  const containers = Array.from({ length: 61 }, (_, index) => item(`app-${String(index).padStart(2, '0')}`));
  const volumes = Array.from({ length: 21 }, (_, index) =>
    item(`volume-${String(index).padStart(2, '0')}`, 'one', 'docker_volume'),
  );
  const unrelated = item('unrelated', 'one', 'docker_volume');
  const foreign = item('foreign', 'two', 'docker_volume');
  const nodes = [...containers, ...volumes, unrelated, foreign];
  const links = [
    ...volumes.map((volume) => link(volume.id, containers[0].id, volume.id)),
    link('late', volumes[20].id, containers[60].id),
    link('volume-to-volume', volumes[0].id, volumes[1].id),
    link('foreign', containers[0].id, foreign.id),
  ];
  const first = layoutObserved(nodes, links, 0, 'container');
  assert.equal(first.pageCount, 2);
  assert.equal(first.nodes.length, 80);
  assert.equal(first.links.length, 20);
  assert.ok(!first.nodes.some((node) => [unrelated.id, foreign.id, volumes[20].id].includes(node.id)));
  assert.ok(first.links.every((edge) => edge.from.id === containers[0].id));
  const second = layoutObserved(nodes, links, 1, 'container');
  assert.deepEqual(
    second.nodes.map((node) => node.id),
    [containers[60].id, volumes[20].id],
  );
  assert.deepEqual(
    second.links.map((edge) => edge.id),
    ['late'],
  );
  assert.equal(layoutObserved(nodes, links, 0, 'service').nodes.length, 0);
});
