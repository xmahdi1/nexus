<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type InventoryDocument } from '@/lib/api';
import { can } from '@/lib/auth';
import {
  documentMetadata,
  documentMetadataFields,
  documentSections,
  documentSectionFields,
} from '@/lib/inventory-document';
import InventoryDocumentHistory from './InventoryDocumentHistory.vue';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string; resourceId?: string }>();
const title = computed(() => (props.resourceId ? 'Asset report' : 'Infrastructure documentation'));
const report = ref<InventoryDocument | null>(null);
const notes = ref('');
const savedNotes = ref('');
const metadata = ref(documentMetadata());
const savedMetadata = ref(documentMetadata());
const sections = ref(documentSections());
const savedSections = ref(documentSections());
const revision = ref(0);
const busy = ref(false);
const error = ref('');
const canExport = computed(
  () =>
    can('inventory.read', props.serverId) &&
    can('inventory.export', props.serverId) &&
    (!props.resourceId || can('servers.read', props.serverId)),
);
const canEdit = computed(() => can('inventory.edit', props.serverId));
const dirty = computed(
  () =>
    notes.value !== savedNotes.value ||
    documentMetadataFields.some((field) => metadata.value[field.key] !== savedMetadata.value[field.key]) ||
    documentSectionFields.some(({ key }) => sections.value[key] !== savedSections.value[key]),
);
let generation = 0;

function reset() {
  generation++;
  report.value = null;
  notes.value = '';
  savedNotes.value = '';
  metadata.value = documentMetadata();
  savedMetadata.value = documentMetadata();
  sections.value = documentSections();
  savedSections.value = documentSections();
  revision.value = 0;
  busy.value = false;
  error.value = '';
}

watch([() => props.serverId, () => props.resourceId, canExport, canEdit], reset, { flush: 'sync' });
onUnmounted(reset);

function current(version: number) {
  return version === generation && canExport.value;
}

async function refresh(discardDraft = false) {
  if (busy.value || !canExport.value) return;
  const version = generation;
  busy.value = true;
  error.value = '';
  try {
    const result = await api.inventory.document(props.serverId, props.resourceId);
    if (!current(version)) return;
    report.value = result;
    if (discardDraft || !dirty.value) {
      notes.value = savedNotes.value = result.manual.notes;
      metadata.value = documentMetadata(result.manual.metadata);
      savedMetadata.value = documentMetadata(result.manual.metadata);
      sections.value = documentSections(result.manual.sections);
      savedSections.value = documentSections(result.manual.sections);
      revision.value = result.manual.revision;
    }
  } catch (cause) {
    if (current(version)) {
      report.value = null;
      error.value = cause instanceof Error ? cause.message : 'Could not load the report.';
    }
  } finally {
    if (current(version)) busy.value = false;
  }
}

async function save() {
  if (busy.value || !dirty.value || !canEdit.value || !canExport.value) return;
  const version = generation;
  busy.value = true;
  error.value = '';
  try {
    const result = await api.inventory.saveNotes(
      props.serverId,
      { notes: notes.value, revision: revision.value, metadata: metadata.value, sections: sections.value },
      props.resourceId,
    );
    if (!current(version)) return;
    notes.value = savedNotes.value = result.notes;
    metadata.value = documentMetadata(result.metadata);
    savedMetadata.value = documentMetadata(result.metadata);
    sections.value = documentSections(result.sections);
    savedSections.value = documentSections(result.sections);
    revision.value = result.revision;
    report.value = null;
  } catch (cause) {
    if (current(version)) error.value = cause instanceof Error ? cause.message : 'Could not save notes.';
    return;
  } finally {
    if (current(version)) busy.value = false;
  }
  if (current(version)) await refresh();
}

function download(format: 'md' | 'json') {
  if (!canExport.value || !report.value) return;
  const markdown = format === 'md';
  const text = markdown ? report.value.markdown : JSON.stringify(report.value, null, 2);
  const url = URL.createObjectURL(
    new Blob([text], { type: markdown ? 'text/markdown' : 'application/json' }),
  );
  const link = document.createElement('a');
  link.href = url;
  link.download =
    (props.resourceId ? `nexus-asset-${props.resourceId.slice(0, 12)}` : 'nexus-inventory') + '.' + format;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>

<template>
  <section v-if="canExport" class="space-y-3 rounded-md border p-3" :aria-label="title">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-medium">{{ title }}</h3>
      <Button variant="outline" :disabled="busy" @click="refresh()">
        {{ report ? 'Refresh report' : 'Generate report' }}
      </Button>
    </div>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <template v-if="report">
      <section v-if="report.context" aria-label="Related inventory" class="space-y-1 text-sm">
        <p>{{ report.context.scope }}</p>
        <p>
          {{ report.context.resources.length }} related resources ·
          {{ report.context.relationships.length }} recorded relationships
        </p>
        <p v-if="report.context.limited" class="text-muted-foreground">
          This context is incomplete. The report includes up to 100 relationships.
        </p>
      </section>
      <div v-if="canEdit" class="space-y-2">
        <fieldset :disabled="busy" class="space-y-3">
          <legend class="text-sm font-medium">Manual report details</legend>
          <p class="text-xs text-muted-foreground">
            Descriptive labels, saved with your notes. They do not change access or manage these resources.
          </p>
          <div class="grid gap-3 sm:grid-cols-2">
            <label v-for="field in documentMetadataFields" :key="field.key" class="block text-sm"
              >{{ field.label }}
              <textarea
                v-if="field.key === 'purpose'"
                v-model="metadata[field.key]"
                :maxlength="field.limit"
                rows="2"
                class="mt-1 block w-full rounded-md border bg-background p-2 text-sm"
              />
              <input
                v-else
                v-model="metadata[field.key]"
                :maxlength="field.limit"
                class="mt-1 block w-full rounded-md border bg-background p-2 text-sm"
              />
            </label>
          </div>
        </fieldset>
        <label class="block text-sm font-medium">
          Manual notes
          <textarea
            v-model="notes"
            :disabled="busy"
            maxlength="32768"
            rows="5"
            class="mt-1 block w-full rounded-md border bg-background p-2 text-sm"
            placeholder="Runbook steps and general notes"
          />
        </label>
        <details class="rounded-md border p-3">
          <summary class="cursor-pointer text-sm font-medium">More report sections</summary>
          <fieldset :disabled="busy" class="mt-3 grid gap-3 sm:grid-cols-2">
            <label v-for="field in documentSectionFields" :key="field.key" class="block text-sm">
              {{ field.label }}
              <textarea
                v-model="sections[field.key]"
                maxlength="8192"
                rows="3"
                class="mt-1 block w-full rounded-md border bg-background p-2 text-sm"
              />
            </label>
          </fieldset>
        </details>
        <p v-if="dirty" class="text-sm text-muted-foreground">The report includes the last saved notes.</p>
        <div class="flex flex-wrap gap-2">
          <Button :disabled="busy || !dirty" @click="save">Save notes</Button>
          <Button v-if="dirty" variant="outline" :disabled="busy" @click="refresh(true)"
            >Discard draft and reload</Button
          >
        </div>
      </div>
      <InventoryDocumentHistory
        v-if="report.manual.revision > 0"
        :key="report.manual.revision"
        :server-id="serverId"
        :resource-id="resourceId"
        :current="report.manual"
      />
      <div class="flex flex-wrap gap-2">
        <Button variant="outline" :disabled="busy" @click="download('md')">Download Markdown</Button>
        <Button variant="outline" :disabled="busy" @click="download('json')">Download JSON</Button>
      </div>
      <details>
        <summary class="cursor-pointer text-sm">View report text</summary>
        <pre
          class="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs"
          >{{ report.markdown }}</pre>
      </details>
    </template>
  </section>
</template>
