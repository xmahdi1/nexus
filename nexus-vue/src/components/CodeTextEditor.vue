<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { EditorState, Compartment } from '@codemirror/state';
import {
  EditorView,
  keymap,
  drawSelection,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
} from '@codemirror/view';
import {
  foldGutter,
  indentOnInput,
  bracketMatching,
  syntaxHighlighting,
  HighlightStyle,
  indentUnit,
} from '@codemirror/language';
import { history, historyKeymap, defaultKeymap, indentWithTab } from '@codemirror/commands';
import { autocompletion, completionKeymap, startCompletion } from '@codemirror/autocomplete';
import { linter, lintGutter } from '@codemirror/lint';
import { tags } from '@lezer/highlight';
import { codeCompletions, codeIssues, codeLanguage, type CodeFormat } from '@/lib/code-assist';
import { languageSupport } from '@/lib/code-languages';
const props = withDefaults(
  defineProps<{
    modelValue: string;
    format: CodeFormat;
    path?: string;
    readonly?: boolean;
    label?: string;
  }>(),
  { readonly: false, label: 'File content', path: '' },
);
const emit = defineEmits<{ 'update:modelValue': [string] }>(),
  host = ref<HTMLElement>(),
  readOnly = new Compartment(),
  language = new Compartment(),
  loading = ref(true),
  languageError = ref('');
let languageGeneration = 0;
let view: EditorView | undefined;
const completionSource = (context: Parameters<typeof codeCompletions>[0]) =>
  props.readonly || loading.value ? null : codeCompletions(context, props.format, props.path);
function suggest() {
  if (view && !props.readonly && !loading.value) {
    view.focus();
    startCompletion(view);
  }
}
defineExpose({ suggest });
onMounted(() => {
  view = new EditorView({
    parent: host.value,
    state: EditorState.create({
      doc: props.modelValue,
      extensions: [
        lineNumbers(),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        foldGutter(),
        history(),
        bracketMatching(),
        indentOnInput(),
        indentUnit.of('  '),
        language.of([]),
        EditorState.allowMultipleSelections.of(true),
        EditorState.lineSeparator.of(props.modelValue.includes('\r\n') ? '\r\n' : '\n'),
        drawSelection(),
        lintGutter(),
        readOnly.of([EditorState.readOnly.of(props.readonly), EditorView.editable.of(!props.readonly)]),
        keymap.of([...completionKeymap, ...defaultKeymap, ...historyKeymap, indentWithTab]),
        syntaxHighlighting(
          HighlightStyle.define([
            {
              tag: [tags.propertyName, tags.labelName],
              color: 'var(--primary)',
            },
            {
              tag: [tags.string, tags.special(tags.string)],
              color: 'light-dark(#166534,#86efac)',
            },
            {
              tag: [tags.bool, tags.number, tags.null],
              color: 'light-dark(#7c3aed,#c4b5fd)',
            },
            { tag: tags.comment, color: 'var(--muted-foreground)' },
            { tag: tags.keyword, color: 'light-dark(#b45309,#fbbf24)' },
          ]),
        ),
        EditorView.theme({
          '&': {
            fontSize: '13px',
            backgroundColor: 'var(--card)',
            color: 'var(--foreground)',
          },
          '.cm-content': {
            fontFamily: 'ui-monospace,monospace',
            minHeight: '380px',
          },
          '.cm-scroller': { overflow: 'auto', maxHeight: '65vh' },
          '.cm-gutters': {
            backgroundColor: 'var(--muted)',
            color: 'var(--muted-foreground)',
            border: 'none',
          },
          '.cm-activeLine': {
            backgroundColor: 'color-mix(in srgb, var(--muted) 35%, transparent)',
          },
          '.cm-tooltip': {
            backgroundColor: 'var(--popover)',
            color: 'var(--popover-foreground)',
            border: '1px solid var(--border)',
          },
          '.cm-cursor': { borderLeftColor: 'var(--foreground)' },
          '&.cm-focused': {
            outline: '2px solid var(--ring)',
            outlineOffset: '-2px',
          },
        }),
        EditorView.contentAttributes.of({
          'aria-label': props.label,
          'aria-multiline': 'true',
          spellcheck: 'false',
          autocomplete: 'off',
        }),
        linter((editor) =>
          codeIssues(props.format, editor.state.doc.toString(), props.path).map((issue) => ({
            ...issue,
            from: Math.min(issue.from, editor.state.doc.length),
            to: Math.min(Math.max(issue.from, issue.to), editor.state.doc.length),
          })),
        ),
        autocompletion(),
        EditorState.languageData.of(() => [
          {
            autocomplete: completionSource,
          },
        ]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) emit('update:modelValue', update.state.sliceDoc());
        }),
      ],
    }),
  });
  void configureLanguage();
});
async function configureLanguage() {
  const version = ++languageGeneration;
  loading.value = true;
  languageError.value = '';
  view?.dispatch({ effects: language.reconfigure([]) });
  try {
    const support = await languageSupport(codeLanguage(props.format));
    if (view && version === languageGeneration) view.dispatch({ effects: language.reconfigure(support) });
  } catch {
    if (view && version === languageGeneration)
      languageError.value = 'Language support could not load. Reopen this file to retry.';
  } finally {
    if (view && version === languageGeneration) loading.value = false;
  }
}
watch(() => props.format, configureLanguage);
watch(
  () => props.modelValue,
  (value) => {
    if (view && value !== view.state.sliceDoc())
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: value },
      });
  },
);
watch(
  () => props.readonly,
  (value) =>
    view?.dispatch({
      effects: readOnly.reconfigure([EditorState.readOnly.of(value), EditorView.editable.of(!value)]),
    }),
);
onUnmounted(() => {
  languageGeneration++;
  view?.destroy();
  view = undefined;
});
</script>
<template>
  <div :aria-busy="loading">
    <p v-if="languageError" role="alert" class="text-sm text-destructive">{{ languageError }}</p>
    <div ref="host" class="overflow-hidden rounded-lg border" />
  </div>
</template>
