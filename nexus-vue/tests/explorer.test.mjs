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
