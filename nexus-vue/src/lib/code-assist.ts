import { snippetCompletion, type CompletionContext, type CompletionResult } from '@codemirror/autocomplete';
import { syntaxTree } from '@codemirror/language';
import {
  detectYamlProfile,
  profiles,
  yamlIssues,
  yamlKeys,
  yamlValues,
  type YamlIssue,
  type YamlProfile,
} from './yaml-assist';

export type CodeLanguage =
  'yaml' | 'nginx' | 'caddy' | 'python' | 'java' | 'javascript' | 'typescript' | 'json' | 'shell' | 'text';
export type CodeFormat = CodeLanguage | YamlProfile;
export const formats: Record<CodeFormat, string> = {
  ...profiles,
  nginx: 'nginx',
  caddy: 'Caddy',
  python: 'Python',
  java: 'Java',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  json: 'JSON',
  shell: 'Shell',
  text: 'Plain text',
};
export function isYamlFormat(format: CodeFormat): format is YamlProfile {
  return Object.hasOwn(profiles, format);
}
export function codeLanguage(format: CodeFormat): CodeLanguage {
  return isYamlFormat(format) ? 'yaml' : format;
}
export function detectCodeFormat(path: string, text = ''): CodeFormat {
  const name = path.split('/').at(-1)?.toLowerCase() ?? '';
  if (/\.ya?ml$/i.test(name)) return detectYamlProfile(path, text);
  if (name === 'caddyfile' || /\.caddy$/i.test(name) || /\/caddy\//i.test(path)) return 'caddy';
  if (name === 'nginx.conf' || /\/nginx\/|\/sites-(?:available|enabled)\//i.test(path)) return 'nginx';
  if (/\.py[iw]?$/.test(name)) return 'python';
  if (/\.java$/.test(name)) return 'java';
  if (/\.[cm]?tsx?$/.test(name)) return 'typescript';
  if (/\.[cm]?jsx?$/.test(name)) return 'javascript';
  if (/\.json$/.test(name)) return 'json';
  if (/\.(?:sh|bash|zsh)$/.test(name) || /^#!.*\b(?:ba|z|da)?sh\b/.test(text)) return 'shell';
  return 'text';
}
export function codeIssues(format: CodeFormat, text: string, path = ''): YamlIssue[] {
  if (new TextEncoder().encode(text).length > 262144)
    return [{ from: 0, to: 1, severity: 'error', message: 'Editor limit: 256 KiB. Use a smaller file.' }];
  if (isYamlFormat(format) || /\.ya?ml$/i.test(path)) return yamlIssues(text);
  if (format !== 'json') return [];
  try {
    JSON.parse(text);
    return [];
  } catch {
    return [{ from: 0, to: Math.min(text.length, 1), severity: 'error', message: 'Invalid JSON syntax.' }];
  }
}

interface Context {
  blocked: boolean;
  blocks: string[];
}
// Completion must also work while the document contains an unfinished shortcut.
function contextBefore(text: string, language: CodeLanguage): Context {
  if (text.length > 262144) return { blocked: true, blocks: [] };
  const blocks: string[] = [];
  const hashComments = ['yaml', 'nginx', 'caddy', 'python', 'shell'].includes(language);
  const slashComments = ['java', 'javascript', 'typescript', 'json'].includes(language);
  let quote = '',
    comment = '',
    segment = '',
    heredoc = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (heredoc) {
      const end = text.indexOf('\n', i);
      if (text.slice(i, end < 0 ? text.length : end).trim() === heredoc) heredoc = '';
      if (end < 0) break;
      i = end;
      continue;
    }
    if (comment === 'line') {
      if (c === '\n') {
        comment = '';
        if (language === 'caddy') segment = '';
      }
      continue;
    }
    if (comment === 'block') {
      if (text.startsWith('*/', i)) {
        comment = '';
        i++;
      }
      continue;
    }
    if (quote) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (text.startsWith(quote, i)) {
        i += quote.length - 1;
        quote = '';
      }
      continue;
    }
    if (hashComments && c === '#') {
      comment = 'line';
      continue;
    }
    if (slashComments && text.startsWith('//', i)) {
      comment = 'line';
      i++;
      continue;
    }
    if (slashComments && text.startsWith('/*', i)) {
      comment = 'block';
      i++;
      continue;
    }
    if (c === '"' || c === "'" || c.charCodeAt(0) === 96) {
      quote = language === 'python' && text.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      i += quote.length - 1;
      continue;
    }
    if (language === 'caddy' && text.startsWith('<<', i)) {
      const marker = /^<<([A-Za-z_][\w-]*)[ \t]*\r?\n/.exec(text.slice(i));
      if (marker) {
        heredoc = marker[1]!;
        i += marker[0].length - 1;
        continue;
      }
    }
    if (language !== 'nginx' && language !== 'caddy') continue;
    const placeholder =
      language === 'caddy'
        ? /^\{[A-Za-z_$][^{}\s]*\}/.exec(text.slice(i))
        : /^\$\{[\w]+\}/.exec(text.slice(i));
    if (placeholder) {
      i += placeholder[0].length - 1;
      continue;
    }
    if (c === '{') {
      blocks.push(segment.trim().split(/\s+/)[0] ?? '');
      segment = '';
    } else if (c === '}') {
      if (!blocks.length) return { blocked: true, blocks };
      blocks.pop();
      segment = '';
    } else if (c === ';' || (language === 'caddy' && c === '\n')) {
      segment = '';
    } else segment += c;
  }
  return { blocked: !!(quote || comment || heredoc), blocks };
}
interface CodeSnippet {
  label: string;
  detail: string;
  template: string;
}
const nginxProxy =
  'proxy_pass http://#{1:127.0.0.1:3000};\nproxy_http_version 1.1;\nproxy_set_header Host $host;\nproxy_set_header X-Forwarded-Proto $scheme;\nproxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $remote_addr;';
const caddyProxy = 'reverse_proxy #{1:127.0.0.1:3000} {\n\theader_up X-Real-IP {remote_host}\n}';
const common: Partial<Record<CodeLanguage, CodeSnippet[]>> = {
  python: [
    { label: '!function', detail: 'Function', template: 'def #{1:function_name}(#{2:args}):\n\t#{0:pass}' },
    {
      label: '!class',
      detail: 'Class',
      template: 'class #{1:Example}:\n\tdef __init__(self):\n\t\t#{0:pass}',
    },
  ],
  java: [
    { label: '!class', detail: 'Class', template: 'public class #{1:Example} {\n\t#{0}\n}' },
    {
      label: '!main',
      detail: 'Main method',
      template: 'public static void main(String[] args) {\n\t#{0}\n}',
    },
  ],
  javascript: [
    {
      label: '!function',
      detail: 'Function',
      template: 'function #{1:functionName}(#{2:args}) {\n\t#{0}\n}',
    },
    { label: '!class', detail: 'Class', template: 'class #{1:Example} {\n\t#{0}\n}' },
  ],
  shell: [{ label: '!script', detail: 'Shell script', template: '#!/bin/sh\nset -eu\n\n#{0}' }],
  json: [{ label: '!object', detail: 'Object', template: '{\n\t"#{1:key}": "#{2:value}"\n}#{0}' }],
};
export function codeSnippets(language: CodeLanguage, before: string, path = ''): CodeSnippet[] {
  const context = contextBefore(before, language);
  if (context.blocked) return [];
  if (language === 'nginx') {
    if (!context.blocks.length && /(?:^|\/)nginx\.conf$/i.test(path)) {
      const existing = before
        .replace(/![\w-]*$/, '')
        .replace(/^\s*#.*$/gm, '')
        .trim();
      if (existing) return [];
      const server = codeSnippets(language, before)[0]!.template;
      return [
        {
          label: '!reverseproxy',
          detail: 'nginx configuration',
          template:
            'events {}\n\nhttp {\n\t' +
            server.replace(/\n#\{0\}$/, '').replaceAll('\n', '\n\t') +
            '\n}\n#{0}',
        },
      ];
    }
    const last = context.blocks.at(-1);
    if (last === 'location')
      return [{ label: '!reverseproxy', detail: 'Proxy directives', template: nginxProxy + '\n#{0}' }];
    if (last === 'server')
      return [
        {
          label: '!reverseproxy',
          detail: 'Proxy location',
          template: 'location / {\n\t' + nginxProxy.replaceAll('\n', '\n\t') + '\n}\n#{0}',
        },
      ];
    if (last && last !== 'http') return [];
    return [
      {
        label: '!reverseproxy',
        detail: 'Server block in http context',
        template:
          'server {\n\tlisten #{2:80};\n\tserver_name #{3:example.com};\n\tlocation / {\n\t\t' +
          nginxProxy.replaceAll('\n', '\n\t\t') +
          '\n\t}\n}\n#{0}',
      },
    ];
  }
  if (language === 'caddy') {
    if (!context.blocks.length)
      return [
        {
          label: '!reverseproxy',
          detail: 'Reverse proxy site',
          template: '#{2:example.com} {\n\t' + caddyProxy.replaceAll('\n', '\n\t') + '\n}\n#{0}',
        },
      ];
    if (
      (context.blocks.length === 1 && context.blocks[0]) ||
      ['handle', 'handle_path', 'route'].includes(context.blocks.at(-1) ?? '')
    )
      return [{ label: '!reverseproxy', detail: 'Reverse proxy', template: caddyProxy + '\n#{0}' }];
    return [];
  }
  return common[language === 'typescript' ? 'javascript' : language] ?? [];
}
const keywords: Partial<Record<CodeLanguage, string[]>> = {
  java: 'public private protected static final abstract class interface record extends implements package import new return void boolean int long double String throws throw if else for while try catch finally true false null'.split(
    ' ',
  ),
  nginx:
    'http events server upstream include listen server_name location proxy_pass proxy_http_version proxy_set_header return root index try_files ssl_certificate ssl_certificate_key access_log error_log'.split(
      ' ',
    ),
  caddy:
    'reverse_proxy file_server root respond handle handle_path route header redir tls log encode import'.split(
      ' ',
    ),
  shell:
    'if then else elif fi case esac for while do done in function echo printf export local read set'.split(
      ' ',
    ),
  json: ['true', 'false', 'null'],
};
export function codeCompletions(
  context: CompletionContext,
  format: CodeFormat,
  path = '',
): CompletionResult | null {
  const language = codeLanguage(format);
  const before = context.state.sliceDoc(0, context.pos);
  if (contextBefore(before, language).blocked) return null;
  for (
    let node = syntaxTree(context.state).resolveInner(Math.max(0, context.pos - 1));
    node;
    node = node.parent!
  ) {
    if (/string|comment/i.test(node.name)) return null;
  }
  const line = context.state.doc.lineAt(context.pos);
  const prefix = context.state.sliceDoc(line.from, context.pos);
  const shortcut = context.matchBefore(/![\w-]*/);
  if (shortcut && prefix.trim() === shortcut.text)
    return {
      from: shortcut.from,
      options: codeSnippets(language, before, path).map(({ template, ...item }) =>
        snippetCompletion(template, {
          ...item,
          type: 'text',
          info: template.replace(/#\{\d+:?([^}]*)\}/g, '$1'),
        }),
      ),
      validFor: /^![\w-]*$/,
    };
  if (!isYamlFormat(format)) {
    const word = context.matchBefore(/[A-Za-z_][\w-]*/);
    if (word && keywords[language])
      return {
        from: word.from,
        options: keywords[language]!.map((label) => ({ label, type: 'keyword' })),
        validFor: /^[\w-]*$/,
      };
    if (!context.explicit || prefix.trim()) return null;
    const options = codeSnippets(language, before, path).map(({ template, ...item }) =>
      snippetCompletion(template, { ...item, type: 'text' }),
    );
    return options.length ? { from: context.pos, options } : null;
  }
  const word = context.matchBefore(/[\w./@-]*/);
  if (!word || (!context.explicit && word.from === word.to)) return null;
  const values = yamlValues(format, prefix);
  if (prefix.includes(':') && !values.length) return null;
  const keys = values.length ? values : yamlKeys(format, before);
  return {
    from: word.from,
    options: keys.map((label) => ({
      label,
      type: values.length ? 'enum' : 'property',
      apply: values.length ? label : label + ': ',
      detail: values.length ? 'value' : format + ' key',
    })),
    validFor: /^[\w./@-]*$/,
  };
}
