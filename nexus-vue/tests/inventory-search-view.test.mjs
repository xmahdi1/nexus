import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileScript, parse } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';

test('inventory search isolates queries, preserves host matches and rejects obsolete or revoked replies', async () => {
  const cleanup = [],
    pending = [];
  const grants = vue.ref(
    new Set(['one', 'two'].flatMap((id) => [`${id}:inventory.read`, `${id}:servers.read`])),
  );
  globalThis.__inventorySearch = {
    vue: {
      ...vue,
      onMounted() {},
      onUnmounted(fn) {
        cleanup.push(fn);
      },
    },
    featureFlags: vue.ref({ github: true, ansible: true }),
    can: (permission, id) => grants.value.has(`${id}:${permission}`),
    canAny: (permission) => [...grants.value].some((value) => value.endsWith(':' + permission)),
    verifySession: async () => true,
    api: { inventory: { search: (options) => new Promise((resolve) => pending.push({ options, resolve })) } },
  };
  const mod = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const modules = {
    vue: mod(
      'export const {defineComponent,computed,onMounted,onUnmounted,ref}=globalThis.__inventorySearch.vue',
    ),
    '@/lib/api': mod('export const api=globalThis.__inventorySearch.api'),
    '@/lib/features': mod('export const featureFlags=globalThis.__inventorySearch.featureFlags'),
    '@/lib/auth': mod('export const {can,canAny,verifySession}=globalThis.__inventorySearch'),
    '@/components/AppLayout.vue': mod('export default {}'),
    '@/components/InventoryDocumentation.vue': mod('export default {}'),
    '@/components/InventorySavedSearches.vue': mod('export default {}'),
    '@/components/ui/Button.vue': mod('export default {}'),
  };
  const { descriptor } = parse(
    readFileSync(new URL('../src/views/InventorySearchView.vue', import.meta.url), 'utf8'),
  );
  let code = ts.transpileModule(compileScript(descriptor, { id: 'inventory-search-fixture' }).content, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  for (const [name, target] of Object.entries(modules))
    code = code.replaceAll(`'${name}'`, JSON.stringify(target));
  const scope = vue.effectScope();
  const component = (await import(mod(code))).default;
  const model = scope.run(() => component.setup({}, { expose() {} }));
  const settle = async () => {
    await vue.nextTick();
    await Promise.resolve();
    await Promise.resolve();
  };
  const page = (name, matched = true) => ({
    query: name,
    items: [{ id: name, serverId: 'one', displayName: name, matchedFields: ['name'] }],
    hosts: [{ id: 'one', name: 'One', sources: [], matchedFields: matched ? ['host name'] : [] }],
    relationships: [{ id: name + '-link', serverId: 'one', sourceId: name, targetId: 'neighbor' }],
    repositories: [
      {
        id: name + '-repo',
        serverId: 'one',
        owner: 'example',
        name,
        matchedFields: ['repository'],
        imports: [
          {
            projectId: 'project',
            projectName: 'Recorded project',
            revisionId: 'revision',
            commitSha: 'c'.repeat(40),
            createdAt: '2026-11-30T00:00:00Z',
          },
        ],
        importsLimited: true,
      },
      {
        id: name + '-hidden',
        serverId: 'two',
        owner: 'hidden',
        name: 'hidden',
        imports: [],
        importsLimited: false,
      },
    ],
    next: 'continuation',
    unsupportedKinds: 0,
    linksLimited: false,
  });
  try {
    model.enabled.value = true;
    model.query.value = 'old';
    const old = model.search();
    await settle();
    model.query.value = 'new';
    const current = model.search();
    await settle();
    pending[0].resolve(page('old'));
    await old;
    assert.deepEqual(model.visible.value, []);
    pending[1].resolve(page('new'));
    await current;
    assert.equal(model.visible.value[0].id, 'new');
    assert.equal(model.matchedHosts.value.length, 1);
    assert.deepEqual(model.visibleRepositories.value, [], 'repository permission was bypassed');
    grants.value.add('one:github.actions.read');
    await settle();
    // A fresh query is required after gaining a module permission.
    model.repositories.value = page('new').repositories;
    assert.equal(model.visibleRepositories.value.length, 1);
    assert.deepEqual(model.visibleRepositories.value[0].imports, []);
    assert.equal(model.visibleRepositories.value[0].importsLimited, false);
    grants.value.add('one:ansible.projects.read');
    await settle();
    assert.equal(model.visibleRepositories.value[0].imports.length, 1);
    globalThis.__inventorySearch.featureFlags.value.ansible = false;
    await settle();
    assert.deepEqual(model.visibleRepositories.value[0].imports, []);
    globalThis.__inventorySearch.featureFlags.value.github = false;
    await settle();
    assert.equal(model.visibleRepositories.value.length, 0);
    globalThis.__inventorySearch.featureFlags.value.github = true;
    await settle();

    const more = model.search(true);
    await settle();
    assert.deepEqual(pending[2].options, { q: 'new', cursor: 'continuation' });
    pending[2].resolve(page('next', false));
    await more;
    assert.deepEqual(
      model.visible.value.map((item) => item.id),
      ['new', 'next'],
    );
    assert.deepEqual(model.matchedHosts.value[0].matchedFields, ['host name']);

    const tagPage = {
      ...page('tag'),
      items: [
        {
          id: 'tag-only',
          serverId: 'one',
          displayName: 'Tag match',
          matchedFields: ['report tag'],
          reportTags: 'private-report-tag',
        },
      ],
      hosts: [
        {
          id: 'one',
          name: 'One',
          sources: [],
          matchedFields: ['report tag'],
          reportTags: 'private-host-tag',
        },
      ],
      repositories: [],
    };
    grants.value.add('one:inventory.export');
    model.items.value = tagPage.items;
    model.hosts.value = tagPage.hosts;
    model.repositories.value = [];
    model.selection.value = 'tag-only';
    await settle();
    assert.equal(model.visible.value[0].reportTags, 'private-report-tag');
    assert.equal(model.matchedHosts.value.length, 1);
    grants.value.delete('one:inventory.export');
    await settle();
    assert.deepEqual(model.visible.value, []);
    assert.deepEqual(model.visibleHosts.value, [], 'tag-only parent association remained visible');
    assert.equal(model.hasResults.value, false);
    assert.equal(model.inspected.value, undefined);

    grants.value.add('one:inventory.export');
    model.query.value = 'tag';
    const staleTags = model.search();
    await settle();
    grants.value.delete('one:inventory.export');
    pending[3].resolve(tagPage);
    await staleTags;
    assert.deepEqual(model.items.value, []);
    assert.deepEqual(model.visibleHosts.value, []);
    assert.equal(model.hosts.value[0].reportTags, undefined, 'late private host tag was stored');
    model.items.value = page('new').items;
    model.hosts.value = page('new').hosts;
    model.repositories.value = page('new').repositories;
    model.relationships.value = page('new').relationships;

    model.selection.value = 'new';
    grants.value.delete('one:inventory.read');
    await settle();
    assert.deepEqual(model.visible.value, []);
    assert.deepEqual(model.visibleHosts.value, []);
    assert.deepEqual(model.visibleLinks.value, []);
    assert.deepEqual(model.visibleRepositories.value, []);
    assert.equal(model.inspected.value, undefined);
    const revoked = model.search();
    await settle();
    pending[4].resolve(page('revoked'));
    await revoked;
    assert.deepEqual(model.items.value, []);
    assert.deepEqual(model.hosts.value, []);

    const closing = model.search();
    await settle();
    for (const fn of cleanup) fn();
    pending[5].resolve(page('late'));
    await closing;
    assert.deepEqual(model.items.value, []);
  } finally {
    scope.stop();
    delete globalThis.__inventorySearch;
  }
});
