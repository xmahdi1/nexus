// Parse the editor's actual expansions with real nginx and Caddy, without networking.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { load, resolvePackage } from '../nexus-vue/tests/load-lib.mjs';
const { codeCompletions } = await import(await load('code-assist'));
const { EditorState } = await import(resolvePackage('@codemirror/state'));
const { CompletionContext } = await import(resolvePackage('@codemirror/autocomplete'));
const image = process.argv[2] || 'nexus:disposable-ssh-lab';
if (!/^[a-zA-Z0-9][a-zA-Z0-9._:/@-]+$/.test(image)) throw new Error('Invalid local image');
function docker(args, input) {
  return execFileSync('docker', ['--host', 'unix:///var/run/docker.sock', ...args], {
    input,
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 65536,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}
const container = docker([
  'run',
  '-d',
  '--rm',
  '--network',
  'none',
  '--read-only',
  '--cap-drop',
  'ALL',
  '--security-opt',
  'no-new-privileges',
  '--pids-limit',
  '32',
  '--memory',
  '128m',
  '--cpus',
  '1',
  '--tmpfs',
  '/tmp:rw,noexec,nosuid,size=8m',
  '--entrypoint',
  '/bin/sh',
  image,
  '-c',
  'sleep infinity',
]).trim();
function expand(format, prefix, path = '') {
  let state = EditorState.create({ doc: prefix + '!reverseproxy' });
  const result = codeCompletions(new CompletionContext(state, state.doc.length, true), format, path);
  const item = result.options[0];
  item.apply(
    {
      get state() {
        return state;
      },
      dispatch(transaction) {
        state = transaction.state;
      },
    },
    item,
    result.from,
    state.doc.length,
  );
  return state.doc.toString();
}
try {
  for (const [prefix, suffix] of [
    ['', ''],
    ['server {\n', '}'],
    ['server {\n location / {\n', '}\n}'],
  ]) {
    const config =
      'user root; pid /tmp/nginx.pid; error_log stderr; events {} http { access_log off; client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fastcgi; uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;\n' +
      expand('nginx', prefix) +
      suffix +
      '\n}';
    docker(['exec', '-i', container, 'sh', '-c', 'cat > /tmp/nginx.conf'], config);
    docker(['exec', container, 'nginx', '-t', '-c', '/tmp/nginx.conf']);
  }
  const global =
    'user root; pid /tmp/nginx.pid; error_log stderr;\n' +
    expand('nginx', '', '/etc/nginx/nginx.conf').replace(
      'http {',
      'http { access_log off; client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fastcgi; uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;',
    );
  docker(['exec', '-i', container, 'sh', '-c', 'cat > /tmp/nginx.conf'], global);
  docker(['exec', container, 'nginx', '-t', '-c', '/tmp/nginx.conf']);
  for (const [prefix, suffix] of [
    ['', ''],
    ['example.com {\n', '}'],
    ['example.com {\n handle /api/* {\n', '}\n}'],
  ]) {
    const config = '{\n admin off\n auto_https off\n}\n' + expand('caddy', prefix) + suffix;
    docker(['exec', '-i', container, 'sh', '-c', 'cat > /tmp/Caddyfile'], config);
    docker(['exec', container, 'caddy', 'validate', '--config', '/tmp/Caddyfile', '--adapter', 'caddyfile']);
    assert.ok(config.includes('header_up X-Real-IP {remote_host}'));
  }
  console.log('Seven editor reverse-proxy expansions passed real nginx/Caddy validation. Network disabled.');
} finally {
  docker(['rm', '-f', container]);
}
