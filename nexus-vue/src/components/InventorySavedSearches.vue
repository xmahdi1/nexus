<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue';
import { api, type SavedInventorySearch } from '@/lib/api';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{ query: string }>();
const emit = defineEmits<{ open: [query: string] }>();
const searches = ref<SavedInventorySearch[]>([]);
const selectedId = ref('');
const name = ref('');
const busy = ref(false);
const loaded = ref(false);
const error = ref('');
const selected = computed(() => searches.value.find((search) => search.id === selectedId.value));
let active = true;

async function run(action: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  try {
    await action();
  } catch (cause) {
    if (active) error.value = cause instanceof Error ? cause.message : 'Saved searches unavailable.';
  } finally {
    if (active) busy.value = false;
  }
}

function load(event: Event) {
  if (!(event.currentTarget as HTMLDetailsElement).open) return;
  void run(async () => {
    loaded.value = false;
    searches.value = [];
    const saved = await api.inventory.savedSearches();
    if (!active) return;
    searches.value = saved;
    loaded.value = true;
    if (!selected.value) selectedId.value = '';
  });
}

function save() {
  const title = name.value.trim();
  const query = props.query.trim();
  if (!loaded.value || !title || !query) return;
  void run(async () => {
    const saved = await api.inventory.saveSearch(title, query);
    if (!active) return;
    searches.value = [...searches.value, saved];
    selectedId.value = saved.id;
    name.value = '';
  });
}

function remove() {
  const id = selected.value?.id;
  if (!id) return;
  void run(async () => {
    await api.inventory.deleteSearch(id);
    if (!active) return;
    searches.value = searches.value.filter((search) => search.id !== id);
    selectedId.value = '';
  });
}

onBeforeUnmount(() => {
  active = false;
});
</script>

<template>
  <details class="border rounded-lg p-3 space-y-3" @toggle="load">
    <summary class="cursor-pointer text-sm font-medium">Saved searches</summary>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div class="flex flex-wrap items-end gap-2">
      <label class="text-sm space-y-1">
        Saved search
        <select
          v-model="selectedId"
          aria-label="Saved search"
          :disabled="busy"
          class="block max-w-64 border rounded-md bg-background p-2"
        >
          <option value="">Choose a search</option>
          <option v-for="search in searches" :key="search.id" :value="search.id">{{ search.name }}</option>
        </select>
      </label>
      <Button
        variant="outline"
        :disabled="busy || !selected"
        @click="selected && emit('open', selected.query)"
      >
        Run saved search
      </Button>
      <Button variant="outline" :disabled="busy || !selected" @click="remove">Remove saved search</Button>
    </div>
    <form class="flex flex-wrap items-end gap-2" @submit.prevent="save">
      <label class="text-sm space-y-1">
        Search name
        <input
          v-model="name"
          :disabled="!loaded || busy"
          maxlength="80"
          class="block border rounded-md bg-background p-2"
        />
      </label>
      <Button type="submit" :disabled="busy || !loaded || !name.trim() || !props.query.trim()">
        Save search
      </Button>
    </form>
  </details>
</template>
