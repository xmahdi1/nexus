import { readFileSync } from 'node:fs';
import ts from 'typescript';

const cache = new Map();
export async function load(name) {
  if (cache.has(name)) return cache.get(name);
  let source = ts.transpileModule(
    readFileSync(new URL('../src/lib/' + name + '.ts', import.meta.url), 'utf8'),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
  ).outputText;
  const imports = [...source.matchAll(/(?:from\s+|import\()(['"])([^'"]+)\1/g)];
  for (const [, quote, specifier] of imports) {
    const resolved = specifier.startsWith('./')
      ? await load(specifier.slice(2))
      : import.meta.resolve(specifier);
    source = source.replaceAll(quote + specifier + quote, JSON.stringify(resolved));
  }
  const url = `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
  cache.set(name, url);
  return url;
}

export function resolvePackage(name) {
  return import.meta.resolve(name);
}
