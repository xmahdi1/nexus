import { readFileSync } from 'node:fs';
import ts from 'typescript';

const source = readFileSync(new URL('../src/lib/features.ts', import.meta.url), 'utf8');
const code = ts
  .transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } })
  .outputText.replaceAll("'vue'", JSON.stringify(import.meta.resolve('vue')));
export const featuresModuleURL = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
