<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue';
import {
  api,
  type InventoryDocumentNotes,
  type InventoryDocumentRevision,
  type InventoryDocumentRevisionInfo,
} from '@/lib/api';
import { textDiff } from '@/lib/text-diff';
import { manualDocumentText } from '@/lib/inventory-document';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string; resourceId?: string; current: InventoryDocumentNotes }>();
const entries = ref<InventoryDocumentRevisionInfo[]>([]);
const selected = ref<InventoryDocumentRevision>();
const before = ref<number>();
const loaded = ref(false);
const busy = ref(false);
const error = ref('');
let mounted = true;
onBeforeUnmount(() => {
  mounted = false;
});

const diff = computed(() => {
  if (!selected.value) return '';
  return textDiff(manualDocumentText(selected.value), manualDocumentText(props.current), {
    before: `Revision ${selected.value.revision}`,
    after: `Saved revision ${props.current.revision}`,
  });
});

async function load(query: { before?: number; revision?: number } = {}) {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  if (query.revision) selected.value = undefined;
  try {
    const result = await api.inventory.documentHistory(props.serverId, props.resourceId, query);
    if (!mounted) return;
    if (query.revision) {
      selected.value = result.selected;
    } else {
      entries.value = query.before ? [...entries.value, ...result.items] : result.items;
      before.value = result.before;
      loaded.value = true;
    }
  } catch (cause) {
    if (!mounted) return;
    if (cause instanceof Error && 'status' in cause && (cause.status === 403 || cause.status === 404)) {
      entries.value = [];
      selected.value = undefined;
      before.value = undefined;
      loaded.value = false;
    }
    error.value = cause instanceof Error ? cause.message : 'Could not load note history.';
  } finally {
    if (mounted) busy.value = false;
  }
}

function open(event: Event) {
  if ((event.target as HTMLDetailsElement).open && !loaded.value) void load();
}
</script>

<template>
  <details @toggle="open">
    <summary class="cursor-pointer text-sm">Note history</summary>
    <div class="mt-2 space-y-2 text-sm">
      <p v-if="busy" role="status">Loading note history…</p>
      <p v-if="error" role="alert" class="text-destructive">{{ error }}</p>
      <Button v-if="error && !loaded && !busy" variant="outline" @click="load()">Retry history</Button>
      <ul v-if="entries.length" class="space-y-1">
        <li v-for="entry in entries" :key="entry.revision" class="flex flex-wrap items-center gap-x-3">
          <span>Revision {{ entry.revision }} · {{ new Date(entry.updatedAt).toLocaleString() }}</span>
          <span v-if="entry.revision === current.revision" class="text-muted-foreground">Current report</span>
          <button
            v-else-if="entry.revision < current.revision"
            type="button"
            class="text-primary underline disabled:opacity-50"
            :disabled="busy"
            @click="load({ revision: entry.revision })"
          >
            Compare revision {{ entry.revision }}
          </button>
          <span v-else class="text-muted-foreground">Refresh the report to compare this revision</span>
        </li>
      </ul>
      <p v-if="loaded && !entries.length" class="text-muted-foreground">No saved revisions.</p>
      <Button v-if="before" variant="outline" :disabled="busy" @click="load({ before })"
        >Load older revisions</Button
      >
      <template v-if="selected">
        <p v-if="!diff">These revisions have identical manual sections.</p>
        <pre
          v-else
          aria-label="Note changes"
          class="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs"
          >{{ diff }}</pre>
        <details>
          <summary class="cursor-pointer">Read revision {{ selected.revision }}</summary>
          <pre
            class="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs"
            >{{ manualDocumentText(selected) }}</pre>
        </details>
      </template>
    </div>
  </details>
</template>
