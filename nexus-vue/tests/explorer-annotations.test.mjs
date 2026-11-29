import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileScript, parse } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';

test('Annotation editor drops old-resource and revoked replies and preserves a conflicting draft', async () => {
  const cleanup = [],
    pending = [],
    events = [];
  const grants = vue.ref(new Set(['servers.read', 'inventory.read', 'inventory.edit']));
  const queue = (...input) => new Promise((resolve, reject) => pending.push({ input, resolve, reject }));
  globalThis.__annotationFixture = {
    vue: {
      ...vue,
      onUnmounted(fn) {
        cleanup.push(fn);
      },
    },
    can: (permission) => grants.value.has(permission),
    verifySession: async () => true,
    api: { inventory: { saveResourceLabel: queue, pinResource: queue, annotations: queue } },
  };
  const mod = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const modules = {
    vue: mod(
      'export const {defineComponent,computed,onUnmounted,ref,watch}=globalThis.__annotationFixture.vue',
    ),
    '@/lib/api': mod('export const api=globalThis.__annotationFixture.api'),
    '@/lib/auth': mod('export const {can,verifySession}=globalThis.__annotationFixture'),
    '@/components/ui/Button.vue': mod('export default {}'),
  };
  const { descriptor } = parse(
    readFileSync(new URL('../src/components/ExplorerAnnotations.vue', import.meta.url), 'utf8'),
  );
  let code = ts.transpileModule(compileScript(descriptor, { id: 'annotation-fixture' }).content, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  for (const [name, target] of Object.entries(modules))
    code = code.replaceAll(`'${name}'`, JSON.stringify(target));
  const component = (await import(mod(code))).default;
  const resource = (id) => ({
    id,
    serverId: 'dev',
    dataState: 'fresh',
    annotations: { label: '', revision: 0, pinned: false },
  });
  const props = vue.reactive({ resource: resource('one') });
  const scope = vue.effectScope();
  const model = scope.run(() =>
    component.setup(props, { expose() {}, emit: (...event) => events.push(event) }),
  );
  const settle = async () => {
    await vue.nextTick();
    await Promise.resolve();
  };
  try {
    model.label.value = 'Draft label';
    const stale = model.update('label');
    await settle();
    assert.deepEqual(pending[0].input, ['dev', 'one', 'Draft label', 0]);
    props.resource = resource('two');
    await settle();
    pending[0].resolve({ label: 'Old reply', revision: 1, pinned: false });
    await stale;
    assert.deepEqual(events, []);
    assert.equal(model.label.value, '');

    model.label.value = 'Keep this draft';
    const conflict = model.update('label');
    await settle();
    pending[1].reject(new Error('The label changed. Refresh before editing.'));
    await conflict;
    assert.equal(model.label.value, 'Keep this draft');
    assert.match(model.error.value, /label changed/);

    grants.value.delete('inventory.edit');
    await model.update('label');
    assert.equal(pending.length, 2, 'viewer submitted a label edit');
    const pin = model.update('pin');
    await settle();
    assert.deepEqual(pending[2].input, ['dev', 'two', true]);
    grants.value.delete('inventory.read');
    pending[2].resolve({ label: 'Hidden label', revision: 2, pinned: true });
    await pin;
    assert.deepEqual(events, [], 'revoked reply reached the parent');
    assert.equal(model.allowed.value, false);

    grants.value.add('inventory.read');
    const unmounted = model.update('refresh');
    await settle();
    for (const fn of cleanup) fn();
    pending[3].resolve({ label: 'After unmount', revision: 3, pinned: false });
    await unmounted;
    assert.deepEqual(events, []);
  } finally {
    scope.stop();
    delete globalThis.__annotationFixture;
  }
});
