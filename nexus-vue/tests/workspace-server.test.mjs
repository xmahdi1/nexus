import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { computed, effectScope, reactive, ref } from 'vue';
import ts from 'typescript';

test('workspace links retain the requested server and clear it immediately when access changes', async () => {
  const permissions = ref(new Set(['one', 'two']));
  const route = reactive({ query: { server: 'one', operation: 'old-operation' } });
  let release;
  let dispose;
  globalThis.__workspaceServer = {
    computed,
    ref,
    route,
    onUnmounted: (callback) => (dispose = callback),
    router: {
      replace(next) {
        Object.assign(route, next);
      },
    },
    api: {
      servers: { list: () => new Promise((resolve) => (release = resolve)) },
    },
    can: (_permission, id) => permissions.value.has(id),
    canAny: () => true,
  };
  const asModule = (value) => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
  const dependencies = {
    vue: 'export const {computed,ref,onUnmounted}=globalThis.__workspaceServer; export function onMounted() {}',
    'vue-router':
      'export const useRoute=()=>globalThis.__workspaceServer.route; export const useRouter=()=>globalThis.__workspaceServer.router',
    '@/lib/auth': 'export const {can,canAny}=globalThis.__workspaceServer',
    '@/lib/api': 'export const {api}=globalThis.__workspaceServer',
  };
  let code = ts.transpileModule(
    readFileSync(new URL('../src/composables/useWorkspaceServer.ts', import.meta.url), 'utf8'),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
  ).outputText;
  for (const [name, replacement] of Object.entries(dependencies))
    code = code.replaceAll(`'${name}'`, JSON.stringify(asModule(replacement)));
  const scope = effectScope();
  try {
    const { useWorkspaceServer } = await import(asModule(code));
    const workspace = scope.run(() => useWorkspaceServer(() => true));
    const request = workspace.load();
    assert.equal(workspace.selected.value, '');
    release([{ id: 'one' }, { id: 'two' }, { id: 'hidden' }]);
    await request;
    assert.equal(workspace.selected.value, 'one');
    permissions.value.delete('one');
    assert.equal(workspace.selected.value, '', 'do not switch a revoked deep link to another host');
    assert.equal(workspace.unavailable.value, true);
    workspace.selected.value = 'two';
    assert.deepEqual(route.query, { server: 'two' }, 'the previous operation must stay scoped to its host');
    assert.equal(workspace.selected.value, 'two');
    const late = workspace.load();
    dispose();
    release([]);
    await late;
    assert.equal(workspace.choices.value.length, 1, 'ignore responses after unmount');
  } finally {
    scope.stop();
    delete globalThis.__workspaceServer;
  }
});
