import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './load-lib.mjs';
import { EditorState } from '@codemirror/state';
import { CompletionContext, nextSnippetField, prevSnippetField } from '@codemirror/autocomplete';
import { history, undo } from '@codemirror/commands';
import { indentUnit, syntaxTree } from '@codemirror/language';

const assist = await import(await load('code-assist'));
const { languageSupport } = await import(await load('code-languages'));
async function completion(format, doc) {
  const state = EditorState.create({ doc, extensions: [await languageSupport(assist.codeLanguage(format))] });
  return assist.codeCompletions(new CompletionContext(state, doc.length, true), format);
}

test('file names choose language without treating source strings as YAML', () => {
  const cases = [
    ['/etc/nginx/sites-available/app', 'nginx'],
    ['/etc/nginx/nginx.conf', 'nginx'],
    ['/etc/caddy/Caddyfile', 'caddy'],
    ['/opt/site.caddy', 'caddy'],
    ['/opt/main.py', 'python'],
    ['/opt/Main.java', 'java'],
    ['/opt/App.tsx', 'typescript'],
    ['/opt/app.mjs', 'javascript'],
    ['/opt/settings.json', 'json'],
    ['/opt/run.sh', 'shell'],
    ['/opt/notes.txt', 'text'],
    ['/opt/docker-compose.yaml', 'compose'],
    ['/opt/.github/workflows/ci.yml', 'github'],
  ];
  for (const [path, format] of cases) assert.equal(assist.detectCodeFormat(path), format);
  assert.equal(assist.detectCodeFormat('/opt/run', '#!/bin/sh\n'), 'shell');
  assert.equal(assist.detectCodeFormat('/opt/app.py', 'services:\n'), 'python');
  assert.equal(assist.detectCodeFormat('/opt/deployment.yml', 'apiVersion: v1\nkind: Pod\n'), 'kubernetes');
});

test('nginx and Caddy snippets respect blocks, comments, strings and syntax', async () => {
  const cases = [
    ['nginx', '', 'server {'],
    ['nginx', 'http {\n', 'server {'],
    ['nginx', 'server {\n', 'location / {'],
    ['nginx', 'server {\n location / {\n', 'proxy_pass'],
    ['caddy', '', 'example.com {'],
    ['caddy', 'example.com {\n', 'reverse_proxy'],
    ['caddy', 'example.com {\n handle /api/* {\n', 'reverse_proxy'],
    ['caddy', '# A site\nexample.com {\n', 'reverse_proxy'],
  ];
  for (const [format, prefix, expected] of cases) {
    const result = await completion(format, prefix + '!reverseproxy');
    assert.equal(result?.options.length, 1, format + prefix);
    assert.ok(result.options[0].info.startsWith(expected));
  }
  for (const [format, prefix] of [
    ['nginx', '# '],
    ['nginx', 'server {\n set $value "'],
    ['nginx', 'upstream app {\n'],
    ['nginx', 'server {\n if ($request_method) {\n'],
    ['caddy', '{\n'],
    ['caddy', 'example.com {\n reverse_proxy app:3000 {\n'],
    ['caddy', '# '],
    ['caddy', 'example.com {\n respond "'],
    ['caddy', 'example.com {\n respond <<BODY\n'],
    ['python', '# '],
    ['python', 'value = """\n'],
    ['java', '/*\n'],
    ['javascript', 'const value = `\n'],
    ['shell', 'echo "'],
  ])
    assert.equal((await completion(format, prefix + '!reverseproxy'))?.options.length ?? 0, 0, prefix);
  assert.equal(
    (await completion('python', '!reverseproxy'))?.options.some((x) => x.label === '!reverseproxy'),
    false,
  );
  assert.equal(
    assist.codeSnippets('caddy', 'example.com {\n header X-From {remote_host}\n')[0].detail,
    'Reverse proxy',
  );
});

test('actual CodeMirror insertion supports fields, back-tab and one-step undo', async () => {
  for (const format of ['nginx', 'caddy', 'python', 'java', 'javascript', 'typescript', 'json', 'shell']) {
    const label = ['nginx', 'caddy'].includes(format)
      ? '!reverseproxy'
      : format === 'python'
        ? '!function'
        : format === 'json'
          ? '!object'
          : format === 'shell'
            ? '!script'
            : '!class';
    let state = EditorState.create({ doc: label, extensions: [history(), indentUnit.of('  ')] });
    const target = {
      get state() {
        return state;
      },
      dispatch(transaction) {
        state = transaction.state;
      },
    };
    const result = await completion(format, label);
    const option = result.options.find((item) => item.label === label);
    option.apply(target, option, result.from, label.length);
    assert.doesNotMatch(state.doc.toString(), /#\{|!reverseproxy|!class/);
    if (format !== 'shell') {
      const first = state.selection.main;
      assert.ok(first.to > first.from);
      assert.equal(nextSnippetField(target), true);
      if (format !== 'java' && format !== 'javascript' && format !== 'typescript') {
        assert.equal(prevSnippetField(target), true);
        assert.equal(state.selection.main.from, first.from);
      }
    }
    assert.equal(undo(target), true);
    assert.equal(state.doc.toString(), label);
  }
});

test('language packs parse source; YAML assistance and bounded validation remain', async () => {
  for (const [format, doc] of [
    ['python', 'def example():\n    return "hello"'],
    ['java', 'class Example {}'],
    ['javascript', 'const answer = 42;'],
    ['typescript', 'const answer: number = 42;'],
    ['json', '{"answer":42}'],
    ['yaml', 'answer: 42'],
    ['shell', '# comment\necho hello'],
    ['nginx', '# comment\nserver { listen 80; }'],
    ['caddy', '# comment\nexample.com {\n respond "hello"\n}'],
  ]) {
    const state = EditorState.create({ doc, extensions: [await languageSupport(format)] });
    assert.ok(syntaxTree(state).length > 0, format);
  }
  const yaml = await completion('compose', 'services:\n  web:\n    im');
  assert.ok(yaml.options.some((item) => item.label === 'image'));
  assert.ok(assist.codeIssues('text', 'services: [', '/opt/compose.yml').length);
  assert.match(assist.codeIssues('json', '{"secret":"private-value",}')[0].message, /Invalid JSON/);
  assert.doesNotMatch(
    JSON.stringify(assist.codeIssues('json', '{"secret":"private-value",}')),
    /private-value/,
  );
  assert.ok(assist.codeIssues('python', 'é'.repeat(131073))[0].message.includes('256 KiB'));
  assert.deepEqual(assist.codeIssues('python', 'print("hello")'), []);
});

test('shortcuts open on bang; Java and proxy keyword completion stays out of strings', async () => {
  const snippets = await completion('python', '!');
  assert.ok(snippets.options.some((option) => option.label === '!function'));
  for (const [language, prefix, keyword] of [
    ['java', 'pub', 'public'],
    ['nginx', 'server {\n loc', 'location'],
    ['caddy', 'example.com {\n rev', 'reverse_proxy'],
    ['shell', 'exp', 'export'],
  ]) {
    assert.ok((await completion(language, prefix)).options.some((option) => option.label === keyword));
    assert.equal(await completion(language, '"' + prefix), null);
  }
});

test('an empty main nginx.conf gets a complete configuration; existing blocks keep their context', () => {
  const snippet = assist.codeSnippets('nginx', '!reverseproxy', '/etc/nginx/nginx.conf')[0];
  assert.ok(snippet.template.startsWith('events {}\n\nhttp {'));
  assert.deepEqual(
    assist.codeSnippets('nginx', 'events {}\nhttp {}\n!reverseproxy', '/etc/nginx/nginx.conf'),
    [],
  );
  assert.equal(
    assist.codeSnippets('nginx', 'http {\n!reverseproxy', '/etc/nginx/nginx.conf')[0].detail,
    'Server block in http context',
  );
});
