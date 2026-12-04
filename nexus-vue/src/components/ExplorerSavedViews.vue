<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue';
import { api, type ExplorerViewSettings, type SavedExplorerView } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{ settings: ExplorerViewSettings }>();
const emit = defineEmits<{ open: [settings: ExplorerViewSettings] }>();
const views = ref<SavedExplorerView[]>([]);
const name = ref('');
const selection = ref('');
const error = ref('');
const busy = ref<'loading' | 'saving' | 'removing' | ''>('');
const loaded = ref(false);
const selected = computed(() => views.value.find((view) => view.id === selection.value));
let active = true;

function available(view: SavedExplorerView): view is Exclude<SavedExplorerView, { unavailable: true }> {
  return (
    !view.unavailable &&
    (!view.serverId || (can('servers.read', view.serverId) && can('inventory.read', view.serverId)))
  );
}

async function run(operation: Exclude<typeof busy.value, ''>, action: () => Promise<void>) {
  if (busy.value) return;
  busy.value = operation;
  error.value = '';
  try {
    await action();
  } catch (cause) {
    if (active) error.value = cause instanceof Error ? cause.message : 'Saved views unavailable.';
  } finally {
    if (active) busy.value = '';
  }
}

function load(event: Event) {
  if (!(event.currentTarget as HTMLDetailsElement).open) return;
  void run('loading', async () => {
    const results = await api.inventory.explorerViews();
    if (!active) return;
    views.value = results;
    loaded.value = true;
    if (!results.some((view) => view.id === selection.value)) selection.value = '';
  });
}

function save() {
  void run('saving', async () => {
    const view = await api.inventory.saveExplorerView(name.value.trim(), props.settings);
    if (!active) return;
    views.value = [...views.value, view];
    selection.value = view.id;
    name.value = '';
  });
}

function openView() {
  if (selected.value && available(selected.value)) emit('open', selected.value);
}

function remove() {
  const id = selection.value;
  if (!id) return;
  void run('removing', async () => {
    await api.inventory.deleteExplorerView(id);
    if (!active) return;
    views.value = views.value.filter((view) => view.id !== id);
    selection.value = '';
  });
}

onBeforeUnmount(() => {
  active = false;
});
</script>

<template>
  <details class="border rounded-lg p-3 space-y-3" @toggle="load">
    <summary class="cursor-pointer text-sm font-medium">Saved Explorer views</summary>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div class="flex flex-wrap items-end gap-2">
      <label class="text-sm space-y-1">
        Saved view
        <select
          v-model="selection"
          aria-label="Saved view"
          :disabled="!!busy"
          class="block border rounded-md bg-background p-2 max-w-64"
        >
          <option value="">Choose a view</option>
          <option v-for="view in views" :key="view.id" :value="view.id">
            {{ available(view) ? view.name : 'Unavailable view' }}
          </option>
        </select>
      </label>
      <Button variant="outline" :disabled="!!busy || !selected || !available(selected)" @click="openView"
        >Open view</Button
      >
      <Button variant="outline" :disabled="!!busy || !selected" @click="remove">Remove view</Button>
    </div>
    <form class="flex flex-wrap items-end gap-2" @submit.prevent="save">
      <label class="text-sm space-y-1">
        View name
        <input
          v-model="name"
          :disabled="!loaded || busy === 'saving'"
          maxlength="80"
          class="block border rounded-md bg-background p-2"
        />
      </label>
      <Button type="submit" :disabled="!!busy || !loaded || !name.trim()">Save current view</Button>
    </form>
  </details>
</template>
