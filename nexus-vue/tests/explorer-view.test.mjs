import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileScript, parse } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';

test('Explorer discards replies from old hosts, revoked scopes and unmounted views', async () => {
  const cleanup = [],
    pending = [];
  const grants = vue.ref(
    new Set(['one', 'two'].flatMap((id) => [`${id}:inventory.read`, `${id}:servers.read`])),
  );
  globalThis.__explorerView = {
    vue: {
      ...vue,
      onMounted() {},
      onUnmounted(fn) {
        cleanup.push(fn);
      },
      useId: () => 'fixture',
    },
    can: (permission, id) => grants.value.has(`${id}:${permission}`),
    canAny: (permission) => [...grants.value].some((value) => value.endsWith(':' + permission)),
    verifySession: async () => true,
    api: {
      inventory: { explorer: (options) => new Promise((resolve) => pending.push({ options, resolve })) },
    },
  };
  const mod = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const transpile = (value) =>
    ts.transpileModule(value, {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    }).outputText;
  const helper = mod(transpile(readFileSync(new URL('../src/lib/explorer.ts', import.meta.url), 'utf8')));
  const modules = {
    vue: mod(
      'export const {defineComponent,computed,onMounted,onUnmounted,ref,useId,watch}=globalThis.__explorerView.vue',
    ),
    '@/lib/api': mod('export const api=globalThis.__explorerView.api'),
    '@/lib/auth': mod('export const {can,canAny,verifySession}=globalThis.__explorerView'),
    '@/lib/explorer': helper,
    '@/components/AppLayout.vue': mod('export default {}'),
    '@/components/InventoryImpact.vue': mod('export default {}'),
    '@/components/InfrastructureMap.vue': mod('export default {}'),
    '@/components/InventoryDocumentation.vue': mod('export default {}'),
    '@/components/ExplorerAnnotations.vue': mod('export default {}'),
    '@/components/ExplorerSavedViews.vue': mod('export default {}'),
    '@/components/ui/Button.vue': mod('export default {}'),
  };
  const { descriptor } = parse(
    readFileSync(new URL('../src/views/ExplorerView.vue', import.meta.url), 'utf8'),
  );
  let code = transpile(compileScript(descriptor, { id: 'explorer-view-fixture' }).content);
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
  const page = (id) => ({
    items: [{ id: 'resource-' + id, serverId: id, kind: 'host', displayName: id }],
    hosts: [{ id, name: id, sources: [] }],
    relationships: [],
    next: '',
    hostsNext: '',
    linksLimited: false,
  });
  try {
    model.enabled.value = true;
    const first = model.load();
    await settle();
    assert.equal(pending.length, 1);
    model.serverId.value = 'two';
    await settle();
    assert.equal(pending.length, 2);
    pending[0].resolve(page('one'));
    await first;
    assert.deepEqual(model.items.value, []);
    pending[1].resolve(page('two'));
    await settle();
    assert.equal(model.items.value[0].serverId, 'two');

    const refresh = model.load();
    await settle();
    grants.value.delete('two:inventory.read');
    pending[2].resolve(page('two'));
    await refresh;
    assert.deepEqual(model.items.value, []);
    assert.deepEqual(model.visibleHosts.value, []);

    model.serverId.value = 'one';
    await settle();
    for (const fn of cleanup) fn();
    pending[3].resolve(page('one'));
    await settle();
    assert.deepEqual(model.items.value, []);
  } finally {
    scope.stop();
    delete globalThis.__explorerView;
  }
});
