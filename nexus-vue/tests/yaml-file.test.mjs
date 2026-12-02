import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parse, compileScript } from '@vue/compiler-sfc';
import * as vue from 'vue';
import ts from 'typescript';
test('Code Editor preserves file scope, rejects unsafe opens and prevents stale reveals', async () => {
  const grants = vue.ref(
    new Set(['compose.read', 'compose.write', 'files.read', 'files.write', 'secrets.use', 'secrets.reveal']),
  );
  let finish;
  const cleanup = [];
  globalThis.__yamlFile = {
    vue: {
      ...vue,
      onUnmounted(fn) {
        cleanup.push(fn);
      },
    },
    can: (p) => grants.value.has(p),
    useConfirm: () => ({ confirm: async () => true }),
    assist: {
      formats: { yaml: 'YAML', compose: 'Compose' },
      isYamlFormat: (format) => ['yaml', 'compose'].includes(format),
      detectCodeFormat: (path, content = '') =>
        path.includes('compose') || content.includes('services:') ? 'compose' : 'yaml',
      isComposeDocument: () => true,
      codeIssues: () => [],
    },
    api: {
      compose: {
        read: () =>
          new Promise((resolve) => {
            finish = resolve;
          }),
      },
      files: {
        preview: async () => ({
          content: 'incomplete',
          truncated: true,
          binary: false,
        }),
      },
    },
  };
  const stub = (code) => `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
  const modules = {
    vue: stub('export const {defineComponent,computed,onUnmounted,ref,watch}=globalThis.__yamlFile.vue'),
    '@/lib/api': stub('export const api=globalThis.__yamlFile.api'),
    '@/lib/auth': stub('export const can=globalThis.__yamlFile.can'),
    '@/composables/useConfirm': stub('export const useConfirm=globalThis.__yamlFile.useConfirm'),
    '@/lib/yaml-assist': stub('export const {isComposeDocument}=globalThis.__yamlFile.assist'),
    '@/lib/code-assist': stub(
      'export const {formats,detectCodeFormat,codeIssues,isYamlFormat}=globalThis.__yamlFile.assist',
    ),
  };
  for (const name of ['ui/Button', 'ui/Input', 'CodeTextEditor'])
    modules[`@/components/${name}.vue`] = stub('export default {}');
  const { descriptor } = parse(
    readFileSync(new URL('../src/components/CodeFileTab.vue', import.meta.url), 'utf8'),
  );
  let compiled = ts.transpileModule(compileScript(descriptor, { id: 'yaml-file-fixture' }).content, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
  for (const [name, value] of Object.entries(modules))
    compiled = compiled.replaceAll(`'${name}'`, JSON.stringify(value));
  const component = (await import(stub(compiled))).default,
    scope = vue.effectScope();
  try {
    const state = scope.run(() =>
      component.setup({ serverId: 'build', supervision: false, operate: async () => {} }, { expose() {} }),
    );
    const loading = state.open();
    await Promise.resolve();
    assert.equal(typeof finish, 'function');
    grants.value.delete('compose.read');
    await vue.nextTick();
    finish({ content: 'private: value' });
    await loading;
    assert.equal(state.content.value, '');
    assert.equal(state.loadedPath.value, '');
    state.path.value = '/opt/config.yaml';
    await state.open();
    assert.match(state.error.value, /Truncated/);
    assert.equal(state.loadedPath.value, '');
    grants.value.add('compose.read');
    await vue.nextTick();
    let composeReads = 0,
      fileReads = 0;
    globalThis.__yamlFile.api.compose.read = async () => {
      composeReads++;
      return { content: 'services:\n  app:\n    image: nginx\n' };
    };
    globalThis.__yamlFile.api.files.preview = async () => {
      fileReads++;
      return {
        content: 'apiVersion: apps/v1\nkind: Deployment\n',
        truncated: false,
        binary: false,
      };
    };
    state.path.value = '/opt/compose.yml';
    await state.open();
    assert.equal(composeReads, 1);
    state.path.value = '/opt/deployment.yaml';
    await state.open();
    assert.equal(composeReads, 1, 'old Compose contents must not choose transport for a new path');
    assert.equal(fileReads, 1);
    assert.equal(state.loadedTransport.value, 'files');
    assert.equal(state.loadedPath.value, '/opt/deployment.yaml');
    let writes = 0;
    globalThis.__yamlFile.api.files.write = async () => {
      writes++;
      throw new Error('Lost write acknowledgement');
    };
    state.content.value += 'metadata: {name: api}\n';
    await state.save();
    assert.equal(writes, 1);
    assert.equal(state.writeUnconfirmed.value, true);
    await state.save();
    assert.equal(writes, 1, 'uncertain save must require reopening');
    await state.open();
    assert.equal(state.writeUnconfirmed.value, false);
    state.content.value += 'metadata: {name: api}\n';
    globalThis.__yamlFile.api.files.preview = async () => ({
      content: 'changed: elsewhere\n',
      truncated: false,
      binary: false,
    });
    await state.save();
    assert.equal(writes, 1, 'remote change must prevent overwrite');
    assert.match(state.error.value, /remote file changed/);

    for (const unsafe of [
      '/opt/../etc/config',
      '/opt/config\u0000.txt',
      '/opt/file\n.txt',
      'relative.py',
      '/opt/',
    ]) {
      state.path.value = unsafe;
      await state.open();
      assert.match(state.error.value, /absolute file path/);
    }
    let source = 'print("hello")\n';
    globalThis.__yamlFile.api.files.preview = async () => ({
      content: source,
      truncated: false,
      binary: false,
    });
    state.path.value = '/opt/app.py';
    state.format.value = 'compose';
    await state.open();
    assert.equal(
      state.loadedTransport.value,
      'files',
      'manual format cannot use Compose permissions for source code',
    );
    assert.equal(state.deployable.value, false, 'source files cannot be deployed as Compose');
    state.content.value += 'print("edited")\n';
    grants.value.delete('files.write');
    assert.equal(state.writable.value, false);
    await state.save();
    assert.equal(writes, 1, 'write revocation must prevent a save');
    grants.value.add('files.write');
    globalThis.__yamlFile.api.files.write = async (_server, _path, content) => {
      writes++;
      source = content;
    };
    await state.save();
    assert.equal(writes, 2);
    assert.equal(source, 'print("hello")\nprint("edited")\n');
    globalThis.__yamlFile.api.files.preview = async () => ({
      content: 'x'.repeat(262145),
      truncated: false,
      binary: false,
    });
    await state.open();
    assert.match(state.error.value, /256 KiB/);
    globalThis.__yamlFile.api.files.preview = async () => ({
      content: 'binary',
      truncated: false,
      binary: true,
    });
    await state.open();
    assert.match(state.error.value, /UTF-8 text/);
    grants.value.delete('files.read');
    await vue.nextTick();
    assert.equal(state.content.value, '');
    assert.equal(state.loadedPath.value, '');
  } finally {
    for (const dispose of cleanup) dispose();
    scope.stop();
    delete globalThis.__yamlFile;
  }
});
