import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileScript, parse } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';

test('Impact preview rejects stale, foreign, revoked and unmounted replies', async () => {
  const cleanup = [],
    pending = [];
  const grants = vue.ref(new Set(['servers.read', 'inventory.read']));
  globalThis.__impactFixture = {
    vue: { ...vue, onUnmounted: (fn) => cleanup.push(fn) },
    can: (permission) => grants.value.has(permission),
    verifySession: async () => true,
    api: {
      inventory: {
        impact: (...input) => new Promise((resolve, reject) => pending.push({ input, resolve, reject })),
      },
    },
  };
  const mod = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const modules = {
    vue: mod('export const {defineComponent,computed,onUnmounted,ref,watch}=globalThis.__impactFixture.vue'),
    '@/lib/api': mod('export const api=globalThis.__impactFixture.api'),
    '@/lib/auth': mod('export const {can,verifySession}=globalThis.__impactFixture'),
    '@/lib/explorer': mod('export const explorerName=resource=>resource.displayName'),
    '@/components/ui/Button.vue': mod('export default {}'),
  };
  const { descriptor } = parse(
    readFileSync(new URL('../src/components/InventoryImpact.vue', import.meta.url), 'utf8'),
  );
  let code = ts.transpileModule(compileScript(descriptor, { id: 'impact-fixture' }).content, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  for (const [name, target] of Object.entries(modules))
    code = code.replaceAll(`'${name}'`, JSON.stringify(target));
  const component = (await import(mod(code))).default;
  const props = vue.reactive({ serverId: 'dev', resourceId: 'one' });
  const scope = vue.effectScope();
  const model = scope.run(() => component.setup(props, { expose() {} }));
  const settle = async () => {
    await vue.nextTick();
    await Promise.resolve();
  };
  const result = (id, serverId = 'dev') => ({
    resource: { id, serverId },
    items: [],
    next: '',
    warnings: [],
  });
  try {
    const old = model.load();
    await settle();
    assert.deepEqual(pending[0].input, ['dev', 'one', '']);
    props.resourceId = 'two';
    await settle();
    pending[0].resolve(result('one'));
    await old;
    assert.equal(model.page.value, null);

    const foreign = model.load();
    await settle();
    pending[1].resolve(result('two', 'prod'));
    await foreign;
    assert.equal(model.page.value, null);
    assert.match(model.error.value, /do not match/);

    const first = model.load();
    await settle();
    pending[2].resolve({
      ...result('two'),
      next: 'cursor',
      warnings: ['more_relationships', 'relationship_stale'],
    });
    await first;
    const more = model.load(true);
    await settle();
    assert.deepEqual(pending[3].input, ['dev', 'two', 'cursor']);
    pending[3].resolve(result('two'));
    await more;
    assert.deepEqual(
      model.page.value.warnings,
      ['relationship_stale'],
      'finished paging kept a false more-results warning',
    );

    const revoked = model.load();
    await settle();
    grants.value.delete('inventory.read');
    await settle();
    pending[4].resolve(result('two'));
    await revoked;
    assert.equal(model.page.value, null);
    assert.deepEqual(model.items.value, []);
    await model.load();
    assert.equal(pending.length, 5, 'revoked scope made a new request');

    grants.value.add('inventory.read');
    await settle();
    const unmounted = model.load();
    await settle();
    for (const fn of cleanup) fn();
    pending[5].resolve(result('two'));
    await unmounted;
    assert.equal(model.page.value, null);
  } finally {
    scope.stop();
    delete globalThis.__impactFixture;
  }
});
