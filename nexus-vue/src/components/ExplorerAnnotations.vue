<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type ExplorerResource, type ResourceAnnotations } from '@/lib/api';
import { can, verifySession } from '@/lib/auth';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{ resource: ExplorerResource }>();
const emit = defineEmits<{ changed: [id: string, value: ResourceAnnotations] }>();
const label = ref(''),
  busy = ref(false),
  error = ref('');
let generation = 0;
const allowed = computed(
  () =>
    props.resource.dataState !== 'retired' &&
    can('servers.read', props.resource.serverId) &&
    can('inventory.read', props.resource.serverId),
);
const editable = computed(() => allowed.value && can('inventory.edit', props.resource.serverId));
watch(
  () => props.resource,
  (resource, previous) => {
    generation++;
    if (
      resource.id !== previous?.id ||
      resource.annotations?.revision !== previous.annotations?.revision ||
      resource.annotations?.label !== previous.annotations?.label
    )
      label.value = resource.annotations?.label ?? '';
    error.value = '';
    busy.value = false;
  },
  { immediate: true },
);
onUnmounted(() => {
  generation++;
});

async function update(action: 'pin' | 'label' | 'refresh') {
  if (busy.value || !allowed.value || (action === 'label' && !editable.value)) return;
  const version = generation,
    resource = props.resource;
  busy.value = true;
  error.value = '';
  try {
    if (!(await verifySession()) || !allowed.value || (action === 'label' && !editable.value))
      throw new Error('Inventory access is no longer available.');
    if (version !== generation) return;
    const value =
      action === 'pin'
        ? await api.inventory.pinResource(resource.serverId, resource.id, !resource.annotations?.pinned)
        : action === 'label'
          ? await api.inventory.saveResourceLabel(
              resource.serverId,
              resource.id,
              label.value,
              resource.annotations?.revision ?? 0,
            )
          : await api.inventory.annotations(resource.serverId, resource.id);
    if (version !== generation || !allowed.value) return;
    emit('changed', resource.id, value);
  } catch (cause) {
    if (version === generation && allowed.value)
      error.value = cause instanceof Error ? cause.message : 'Annotations unavailable.';
  } finally {
    if (version === generation) busy.value = false;
  }
}
</script>

<template>
  <section v-if="allowed" aria-label="Resource annotations" class="border rounded-md p-3 space-y-3">
    <div class="flex flex-wrap items-center gap-2">
      <Button
        variant="outline"
        :disabled="busy"
        :aria-pressed="!!resource.annotations?.pinned"
        @click="update('pin')"
      >
        {{ resource.annotations?.pinned ? 'Unpin for me' : 'Pin for me' }}
      </Button>
      <span class="text-xs text-muted-foreground">Pins are private to your account.</span>
    </div>
    <form v-if="editable" class="space-y-2" @submit.prevent="update('label')">
      <label class="block text-sm space-y-1"
        >Shared display label
        <input
          v-model="label"
          aria-label="Shared display label"
          maxlength="128"
          class="block w-full border rounded-md bg-background p-2"
          :disabled="busy"
        />
      </label>
      <p class="text-xs text-muted-foreground">
        Visible to people with inventory access. The observed name stays unchanged.
      </p>
      <Button :disabled="busy || label === (resource.annotations?.label ?? '')" type="submit"
        >Save label</Button
      >
    </form>
    <p v-else-if="resource.annotations?.label" class="text-sm">
      Shared display label: {{ resource.annotations.label }}
    </p>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <Button v-if="error" variant="outline" :disabled="busy" @click="update('refresh')"
      >Refresh annotations</Button
    >
  </section>
</template>
