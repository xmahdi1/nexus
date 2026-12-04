import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileScript, parse } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';

test('shared inventory filters groups and rejects revoked or unmounted metadata replies', async () => {
  const cleanup = [],
    pending = [];
  const grants = vue.ref(
    new Set(
      ['one', 'two'].flatMap((id) => [`${id}:inventory.read`, `${id}:servers.read`]).concat(':groups.read'),
    ),
  );
  const route = vue.reactive({ query: { server: 'one' } });
  let groupReads = 0;
  globalThis.__inventoryWorkspace = {
    vue: {
      ...vue,
      onMounted() {},
      onUnmounted(fn) {
        cleanup.push(fn);
      },
    },
    route,
    router: {
      replace(next) {
        route.query = next.query;
      },
    },
    featureFlags: vue.ref({ inventory: true }),
    toolEnabled: () => true,
    can: (permission, id = '') => grants.value.has(`${id}:${permission}`),
    canAny: (permission) => [...grants.value].some((value) => value.endsWith(':' + permission)),
    verifySession: async () => true,
    api: {
      features: async () => ({ inventory: true }),
      servers: { list: () => new Promise((resolve) => pending.push(resolve)) },
      access: {
        groups: async () => {
          groupReads++;
          return [
            { id: 'group', name: 'Visible group', serverIds: ['one', 'hidden'] },
            { id: 'hidden-group', name: 'Hidden group', serverIds: ['hidden'] },
          ];
        },
      },
    },
  };
  const mod = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const modules = {
    vue: mod(
      'export const {defineComponent,computed,onMounted,onUnmounted,ref,watch}=globalThis.__inventoryWorkspace.vue',
    ),
    'vue-router': mod(
      'export const useRoute=()=>globalThis.__inventoryWorkspace.route; export const useRouter=()=>globalThis.__inventoryWorkspace.router',
    ),
    '@/lib/api': mod('export const api=globalThis.__inventoryWorkspace.api'),
    '@/lib/auth': mod('export const {can,canAny,verifySession}=globalThis.__inventoryWorkspace'),
    '@/lib/features': mod('export const featureFlags=globalThis.__inventoryWorkspace.featureFlags'),
    '@/lib/tool-preferences': mod('export const toolEnabled=globalThis.__inventoryWorkspace.toolEnabled'),
    '@/components/AppLayout.vue': mod('export default {}'),
    '@/components/InventoryTab.vue': mod('export default {}'),
    '@/components/ui/Button.vue': mod('export default {}'),
  };
  const { descriptor } = parse(
    readFileSync(new URL('../src/views/InventoryView.vue', import.meta.url), 'utf8'),
  );
  let code = ts.transpileModule(compileScript(descriptor, { id: 'inventory-workspace-fixture' }).content, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  for (const [name, target] of Object.entries(modules))
    code = code.replaceAll(`'${name}'`, JSON.stringify(target));
  const scope = vue.effectScope();
  const component = (await import(mod(code))).default;
  const model = scope.run(() => component.setup({}, { expose() {} }));
  const settle = async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve();
    await vue.nextTick();
  };
  const rows = ['one', 'two', 'hidden'].map((id) => ({ id, name: id }));
  try {
    let request = model.load();
    await settle();
    pending.shift()(rows);
    await request;
    assert.deepEqual(
      model.choices.value.map((host) => host.id),
      ['one', 'two'],
    );
    assert.equal(model.focused.value.id, 'one');
    assert.deepEqual(
      model.visibleGroups.value.map((group) => [group.id, group.serverIds]),
      [['group', ['one']]],
    );
    model.filter('', 'group');
    assert.equal(model.focused.value, undefined, 'changing groups must close the old host panel');
    assert.deepEqual(
      model.choices.value.map((host) => host.id),
      ['one'],
    );
    model.filter('two');
    assert.equal(model.focused.value, undefined, 'a URL cannot bypass the group filter');
    model.filter('one');
    request = model.load();
    await settle();
    grants.value.delete('one:servers.read');
    assert.equal(model.focused.value, undefined, 'host visibility requires both permissions');
    pending.shift()(rows);
    await request;
    assert.deepEqual(
      model.servers.value.map((host) => host.id),
      ['two'],
    );
    assert.deepEqual(model.visibleGroups.value, []);
    request = model.load();
    await settle();
    grants.value.delete(':groups.read');
    pending.shift()(rows);
    await request;
    assert.deepEqual(model.servers.value, [], 'a reply crossing revocation was accepted');
    const previousReads = groupReads;
    request = model.load();
    await settle();
    pending.shift()(rows);
    await request;
    assert.equal(groupReads, previousReads, 'group metadata requested without its role');
    assert.deepEqual(model.groups.value, []);
    request = model.load();
    await settle();
    globalThis.__inventoryWorkspace.featureFlags.value.inventory = false;
    pending.shift()(rows);
    await request;
    assert.deepEqual(model.servers.value, [], 'disabled workspace accepted a late response');
    globalThis.__inventoryWorkspace.featureFlags.value.inventory = true;
    request = model.load();
    await settle();
    cleanup.forEach((fn) => fn());
    pending.shift()(rows);
    await request;
    assert.deepEqual(model.servers.value, []);
  } finally {
    scope.stop();
    delete globalThis.__inventoryWorkspace;
  }
});
