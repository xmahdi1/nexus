<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type InventoryImpactPage, type InventoryImpactItem } from '@/lib/api';
import { can, verifySession } from '@/lib/auth';
import { explorerName } from '@/lib/explorer';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{ serverId: string; resourceId: string }>();
const page = ref<InventoryImpactPage | null>(null),
  items = ref<InventoryImpactItem[]>([]);
const busy = ref(false),
  error = ref('');
const readable = computed(() => can('servers.read', props.serverId) && can('inventory.read', props.serverId));
let generation = 0,
  alive = true;
const warnings: Record<string, string> = {
  kind_unsupported: 'Dependency directions are not defined for this resource type.',
  resource_retired:
    'This resource is retired. Its old relationships are not treated as current dependencies.',
  resource_stale: 'The selected resource observation is stale.',
  collection_missing: 'No completion time is available for the latest collection.',
  collection_stale: 'The latest collection is outside the freshness window.',
  collection_incomplete: 'The latest collection did not complete successfully for every source.',
  source_unavailable: 'Some relevant collectors have missing or unsuccessful results.',
  source_stale: 'Some relevant collector results are stale.',
  unclassified_relationships:
    'Some recorded relationships do not establish a supported dependency direction.',
  retired_relationships: 'Retired relationships or resources were omitted.',
  relationship_stale: 'Some dependency relationships are stale.',
  dependent_stale: 'Some dependent resource observations are stale.',
  provenance_unavailable: 'Some relationships lack verified collector provenance.',
  more_relationships: 'More dependency relationships exist beyond this page.',
};
function clear() {
  generation++;
  page.value = null;
  items.value = [];
  error.value = '';
  busy.value = false;
}
watch(() => [props.serverId, props.resourceId, readable.value], clear);
onUnmounted(() => {
  alive = false;
  clear();
});

async function load(more = false) {
  if (busy.value || !readable.value || (more && !page.value?.next)) return;
  if (!more) clear();
  const version = generation,
    server = props.serverId,
    resource = props.resourceId;
  busy.value = true;
  error.value = '';
  try {
    if (!(await verifySession()) || !readable.value)
      throw new Error('Inventory access is no longer available.');
    if (!alive || version !== generation) return;
    const result = await api.inventory.impact(server, resource, more ? page.value?.next : '');
    if (!alive || version !== generation || !readable.value) return;
    if (
      result.resource.id !== resource ||
      result.resource.serverId !== server ||
      result.items.some(
        (item) =>
          item.dependent.serverId !== server ||
          item.relationship.serverId !== server ||
          !(
            (item.relationship.sourceId === resource && item.relationship.targetId === item.dependent.id) ||
            (item.relationship.targetId === resource && item.relationship.sourceId === item.dependent.id)
          ),
      )
    )
      throw new Error('Dependency observations do not match this resource.');
    items.value = [
      ...new Map(
        [...(more ? items.value : []), ...result.items].map((item) => [item.relationship.id, item]),
      ).values(),
    ].slice(0, 200);
    page.value = {
      ...result,
      warnings: [
        ...new Set([
          ...(more ? (page.value?.warnings.filter((warning) => warning !== 'more_relationships') ?? []) : []),
          ...result.warnings,
        ]),
      ],
    };
  } catch (cause) {
    if (alive && version === generation) {
      clear();
      error.value = cause instanceof Error ? cause.message : 'Impact preview unavailable.';
    }
  } finally {
    if (alive && version === generation) busy.value = false;
  }
}
</script>

<template>
  <section v-if="readable" aria-label="Impact preview" class="border rounded-md p-3 space-y-3">
    <h3 class="font-medium">Direct impact preview</h3>
    <p class="text-sm text-muted-foreground">
      Potential dependents from stored relationships on this host. This does not predict whether a specific
      change will cause an outage.
    </p>
    <p class="text-xs text-muted-foreground">
      Other hosts, indirect dependencies and unobserved applications are outside this preview.
    </p>
    <Button variant="outline" :disabled="busy" @click="load()">{{
      page ? 'Refresh impact preview' : 'Load impact preview'
    }}</Button>
    <p v-if="busy" role="status" class="text-sm">Loading dependency observations…</p>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <template v-if="page">
      <p class="text-sm">
        {{ items.length }} loaded dependency relationships · latest collection {{ page.collectionStatus }}
      </p>
      <p v-if="page.collectedAt" class="text-xs text-muted-foreground">
        Collected {{ new Date(page.collectedAt).toLocaleString() }} · freshness window
        {{ page.freshnessMinutes }} min
      </p>
      <ul
        v-if="page.warnings.length"
        aria-label="Impact limitations"
        class="text-sm space-y-1 border rounded-md p-3"
      >
        <li v-for="warning in page.warnings" :key="warning">
          {{ warnings[warning] ?? 'Some dependency evidence is unavailable.' }}
        </li>
      </ul>
      <ul aria-label="Direct dependents" class="space-y-2">
        <li
          v-for="item in items"
          :key="item.relationship.id"
          class="border rounded-md p-3 space-y-1 text-sm break-words"
        >
          <h4 class="font-medium">{{ explorerName(item.dependent) }}</h4>
          <p v-if="item.dependent.annotations?.label" class="text-xs">
            Observed name: {{ item.dependent.displayName }}
          </p>
          <p>
            {{ item.dependent.kind }} ·
            {{ item.basis === 'containment' ? 'Contained resource' : 'Configuration reference' }} ·
            {{ item.relationship.kind }}
          </p>
          <p>Resource {{ item.dependent.dataState }} · relationship {{ item.relationship.dataState }}</p>
          <p class="text-xs">
            {{ item.relationship.source }} ·
            {{
              item.relationship.evidence?.confidence === 'observed'
                ? 'Collector observation'
                : 'Unverified attribution'
            }}
            · verified {{ new Date(item.relationship.lastVerifiedAt).toLocaleString() }}
          </p>
          <p v-if="item.relationship.evidence?.description" class="text-sm">
            {{ item.relationship.evidence.description }}
          </p>
          <p v-if="item.relationship.evidence?.run" class="text-xs break-all">
            Collection run {{ item.relationship.evidence.run.id }} · {{ item.relationship.evidence.run.status
            }}<span v-if="item.relationship.evidence.run.sourceStatus">
              · {{ item.relationship.evidence.run.sourceStatus }}</span
            >
          </p>
        </li>
      </ul>
      <p v-if="!items.length" class="text-sm">
        No supported direct dependents were found in this window. This does not establish that changing this
        resource is safe.
      </p>
      <Button v-if="page.next && items.length < 200" variant="outline" :disabled="busy" @click="load(true)"
        >Load more dependencies</Button
      >
      <p v-else-if="page.next" class="text-sm">The preview is limited to 200 loaded relationships.</p>
      <details class="text-xs">
        <summary class="cursor-pointer">Collection coverage</summary>
        <ul class="mt-2 space-y-1">
          <li v-for="source in page.sources" :key="source.source">
            {{ source.source }} · {{ source.status }} · {{ new Date(source.collectedAt).toLocaleString() }}
          </li>
        </ul>
        <p v-if="!page.sources.length" class="mt-2">
          No relevant collector results are available for this preview.
        </p>
      </details>
    </template>
  </section>
</template>
