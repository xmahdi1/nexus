import { StreamLanguage } from '@codemirror/language';
import type { Extension } from '@codemirror/state';
import type { CodeLanguage } from './code-assist';

const caddy = StreamLanguage.define({
  startState: () => ({ quote: '', heredoc: '', first: true }),
  token(stream, state) {
    if (stream.sol()) state.first = true;
    if (state.heredoc) {
      if (stream.string.trim() === state.heredoc) state.heredoc = '';
      stream.skipToEnd();
      return 'string';
    }
    if (stream.eatSpace()) return null;
    if (state.quote) {
      while (!stream.eol()) {
        const c = stream.next();
        if (c === '\\') stream.next();
        else if (c === state.quote) {
          state.quote = '';
          break;
        }
      }
      return 'string';
    }
    if (stream.peek() === '#') {
      stream.skipToEnd();
      return 'comment';
    }
    const marker = stream.match(/^<<([A-Za-z_][\w-]*)$/);
    if (marker && typeof marker !== 'boolean') {
      state.heredoc = marker[1]!;
      return 'string';
    }
    const first = state.first;
    state.first = false;
    const c = stream.peek();
    if (c === '"' || c === "'" || c?.charCodeAt(0) === 96) {
      state.quote = stream.next()!;
      return 'string';
    }
    if (stream.match(/^\{[A-Za-z_$][^{}\s]*\}/) || stream.match(/^@[\w-]+/)) return 'variableName';
    if (stream.match(/^[{}]/)) return 'operator';
    if (stream.match(/^[0-9]+(?:\.[0-9]+)*\b/)) return 'number';
    if (stream.match(/^[^\s{}#"'\x60]+/)) return first ? 'keyword' : null;
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: '#' } },
});
export async function languageSupport(language: CodeLanguage): Promise<Extension> {
  switch (language) {
    case 'yaml':
      return (await import('@codemirror/lang-yaml')).yaml();
    case 'python':
      return (await import('@codemirror/lang-python')).python();
    case 'java':
      return (await import('@codemirror/lang-java')).java();
    case 'javascript':
    case 'typescript':
      return (await import('@codemirror/lang-javascript')).javascript({
        typescript: language === 'typescript',
        jsx: true,
      });
    case 'json':
      return (await import('@codemirror/lang-json')).json();
    case 'nginx':
      return StreamLanguage.define((await import('@codemirror/legacy-modes/mode/nginx')).nginx);
    case 'shell':
      return StreamLanguage.define((await import('@codemirror/legacy-modes/mode/shell')).shell);
    case 'caddy':
      return caddy;
    default:
      return [];
  }
}
