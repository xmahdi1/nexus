<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import {
  api,
  type ExplorerHost,
  type ExplorerResource,
  type ExplorerViewSettings,
  type InventoryRelationship,
  type ResourceAnnotations,
} from '@/lib/api';
import { can, canAny, verifySession } from '@/lib/auth';
import {
  explorerLayers,
  groupExplorerHosts,
  layoutObserved,
  observedLinks,
  explorerName,
  topologyPageSize,
} from '@/lib/explorer';
import AppLayout from '@/components/AppLayout.vue';
import ExplorerAnnotations from '@/components/ExplorerAnnotations.vue';
import ExplorerSavedViews from '@/components/ExplorerSavedViews.vue';
import InventoryImpact from '@/components/InventoryImpact.vue';
import InfrastructureMap from '@/components/InfrastructureMap.vue';
import InventoryDocumentation from '@/components/InventoryDocumentation.vue';
import Button from '@/components/ui/Button.vue';

const serverId = ref(''),
  layer = ref<ExplorerViewSettings['layer']>('all'),
  state = ref<ExplorerViewSettings['state']>('all');
const pinnedOnly = ref(false);
const view = ref<ExplorerViewSettings['mode']>('table');
const groupBy = ref<ExplorerViewSettings['groupBy']>('host');
const items = ref<ExplorerResource[]>([]),
  hosts = ref<ExplorerHost[]>([]);
const hostChoices = ref<ExplorerHost[]>([]);
const links = ref<InventoryRelationship[]>([]);
const next = ref(''),
  hostsNext = ref(''),
  linksLimited = ref(false);
const loading = ref(false),
  error = ref(''),
  enabled = ref(false);
const selected = ref(''),
  selectedLink = ref(''),
  zoom = ref(100);
const graphPage = ref(0);
const graphKind = ref('');
const arrow = `explorer-${useId()}`;
let generation = 0,
  alive = true,
  timer: ReturnType<typeof setInterval> | undefined;
const allowed = (id: string) => can('servers.read', id) && can('inventory.read', id);
const hostOptions = computed(() => {
  const options = hostChoices.value.filter((host) => allowed(host.id));
  const focused = visibleHosts.value.find((host) => host.id === serverId.value);
  return focused && !options.some((host) => host.id === focused.id) ? [...options, focused] : options;
});
const visibleHosts = computed(() => hosts.value.filter((host) => allowed(host.id)));
const hostNames = computed(() => new Map(visibleHosts.value.map((host) => [host.id, host.name])));
const scopedItems = computed(() => items.value.filter((item) => allowed(item.serverId)));
const hostSections = computed(() => {
  const hosts =
    groupBy.value === 'environment'
      ? visibleHosts.value.map((host) =>
          can('inventory.export', host.id) ? host : { ...host, environment: undefined },
        )
      : visibleHosts.value;
  return groupExplorerHosts(hosts, scopedItems.value, groupBy.value);
});
const visible = computed(() =>
  scopedItems.value.filter(
    (item) =>
      (layer.value === 'all' || explorerLayers[layer.value]?.includes(item.kind)) &&
      (state.value === 'all' || item.dataState === state.value) &&
      (!pinnedOnly.value || !!item.annotations?.pinned),
  ),
);
const visibleCounts = computed(() => {
  const counts = new Map<string, number>();
  for (const item of visible.value) counts.set(item.serverId, (counts.get(item.serverId) ?? 0) + 1);
  return counts;
});
const visibleLinks = computed(() => observedLinks(visible.value, links.value, layer.value));
const inspected = computed(() => visible.value.find((item) => item.id === selected.value));
const inspectedLink = computed(() => visibleLinks.value.find((link) => link.id === selectedLink.value));
const groups = computed(() =>
  visibleHosts.value.map((host) => ({
    host,
    kinds: [...new Set(visible.value.filter((item) => item.serverId === host.id).map((item) => item.kind))]
      .sort()
      .map((kind) => ({
        kind,
        items: visible.value.filter((item) => item.serverId === host.id && item.kind === kind),
      })),
  })),
);
const graphKinds = computed(() => {
  if (view.value !== 'graph' || !serverId.value) return [];
  return groups.value.find((group) => group.host.id === serverId.value)?.kinds ?? [];
});
const graph = computed(() =>
  layoutObserved(visible.value, visibleLinks.value, graphPage.value, graphKind.value),
);
watch(graphKinds, (kinds) => {
  if (graphKind.value && !kinds.some(({ kind }) => kind === graphKind.value)) graphKind.value = '';
});
watch(
  () => (view.value === 'graph' && serverId.value ? graph.value.pageCount : 1),
  (count) => {
    graphPage.value = Math.min(graphPage.value, count - 1);
  },
);
watch([layer, state], () => {
  graphKind.value = '';
  graphPage.value = 0;
});
watch(graphKind, () => {
  graphPage.value = 0;
});
const pageBound = computed(
  () => !!next.value || !!hostsNext.value || linksLimited.value || items.value.length >= 500,
);

function clear(keepChoices = false) {
  if (!keepChoices) hostChoices.value = [];
  generation++;
  items.value = [];
  hosts.value = [];
  links.value = [];
  next.value = '';
  hostsNext.value = '';
  linksLimited.value = false;
  selected.value = '';
  selectedLink.value = '';
  graphPage.value = 0;
  graphKind.value = '';
  error.value = '';
  loading.value = false;
}
function inspect(item: ExplorerResource) {
  selected.value = item.id;
  selectedLink.value = '';
}
function inspectLink(link: InventoryRelationship) {
  selectedLink.value = link.id;
  selected.value = '';
}
function merge<T extends { id: string }>(before: T[], after: T[]) {
  return [...new Map([...before, ...after].map((item) => [item.id, item])).values()];
}
async function load(mode: 'replace' | 'resources' | 'hosts' = 'replace') {
  if (loading.value || !enabled.value) return;
  if (mode === 'replace') clear(true);
  const version = generation,
    server = serverId.value;
  loading.value = true;
  try {
    if (!(await verifySession()) || !canAny('inventory.read') || (server && !allowed(server)))
      throw new Error('Inventory access is no longer available.');
    const page = await api.inventory.explorer({
      serverId: server,
      pinnedOnly: String(pinnedOnly.value),
      after: mode === 'resources' ? next.value : '',
      hostsAfter: mode === 'hosts' ? hostsNext.value : '',
    });
    if (!alive || version !== generation || server !== serverId.value) return;
    hostChoices.value = merge(
      hostChoices.value,
      page.hosts.filter((host) => allowed(host.id)),
    ).slice(0, 500);
    hosts.value = merge(
      hosts.value,
      page.hosts.filter((host) => allowed(host.id)),
    );
    if (mode !== 'hosts') {
      items.value = merge(
        mode === 'resources' ? items.value : [],
        page.items.filter((item) => allowed(item.serverId)),
      ).slice(0, 500);
      links.value = merge(
        mode === 'resources' ? links.value : [],
        page.relationships.filter((link) => allowed(link.serverId)),
      );
      next.value = page.next;
      linksLimited.value ||= page.linksLimited;
    }
    if (mode !== 'resources') hostsNext.value = page.hostsNext;
  } catch (cause) {
    if (alive && version === generation) {
      clear();
      error.value = cause instanceof Error ? cause.message : 'Explorer unavailable.';
    }
  } finally {
    if (alive && version === generation) loading.value = false;
  }
}
function annotationsChanged(id: string, value: ResourceAnnotations) {
  items.value = items.value.map((item) =>
    item.id === id && allowed(item.serverId) ? { ...item, annotations: value } : item,
  );
}
async function clearPins() {
  if (loading.value) return;
  try {
    if (!(await verifySession())) {
      clear();
      return;
    }
    await api.inventory.clearExplorerPins();
    if (alive) await load();
  } catch (cause) {
    if (alive) error.value = cause instanceof Error ? cause.message : 'Could not clear pins.';
  }
}
function focusHost(id: string) {
  serverId.value = id;
  selected.value = '';
}
function openSavedView(settings: ExplorerViewSettings) {
  if (settings.serverId && !allowed(settings.serverId)) return;
  view.value = settings.mode;
  layer.value = settings.layer;
  state.value = settings.state;
  groupBy.value = settings.groupBy;
  zoom.value = settings.zoom;
  pinnedOnly.value = settings.pinnedOnly ?? false;
  focusHost(settings.serverId);
  selectedLink.value = '';
  graphPage.value = 0;
  graphKind.value = '';
}
watch([serverId, pinnedOnly], () => {
  clear(true);
  void load();
});
watch(
  () => visibleHosts.value.map((host) => host.id).join(','),
  () => {
    if (selected.value && !inspected.value) selected.value = '';
    if (selectedLink.value && !inspectedLink.value) selectedLink.value = '';
  },
);
onMounted(async () => {
  try {
    enabled.value = (await api.features()).inventory;
    if (enabled.value && alive) await load();
  } catch {
    if (alive) error.value = 'Explorer unavailable.';
  }
  if (alive)
    timer = setInterval(async () => {
      if (!(await verifySession())) clear();
      hostChoices.value = hostChoices.value.filter((host) => allowed(host.id));
      hosts.value = hosts.value.filter((host) => allowed(host.id));
      items.value = items.value.filter((item) => allowed(item.serverId));
      links.value = links.value.filter((link) => allowed(link.serverId));
    }, 30_000);
});
onUnmounted(() => {
  alive = false;
  clear();
  if (timer) clearInterval(timer);
});
</script>

<template>
  <AppLayout>
    <div class="max-w-7xl mx-auto space-y-4">
      <div>
        <h1 class="text-2xl font-semibold">Infrastructure Explorer</h1>
        <p class="text-sm text-muted-foreground">Inspect registered hosts and their observed resources.</p>
      </div>
      <p v-if="error" role="alert" class="border rounded-lg p-3 text-destructive">{{ error }}</p>
      <p v-if="!enabled" class="text-muted-foreground">Inventory must be enabled to use the Explorer.</p>
      <template v-else>
        <div class="flex flex-wrap items-end gap-3">
          <label class="text-sm space-y-1"
            >Host
            <select
              v-model="serverId"
              aria-label="Explorer host"
              class="block border rounded-md bg-background p-2 max-w-64"
            >
              <option value="">All permitted hosts</option>
              <option v-for="host in hostOptions" :key="host.id" :value="host.id">{{ host.name }}</option>
            </select></label
          >
          <label class="text-sm space-y-1"
            >Layer
            <select
              v-model="layer"
              aria-label="Explorer layer"
              class="block border rounded-md bg-background p-2"
            >
              <option value="all">All observations</option>
              <option value="network">L3 network</option>
              <option value="virtualization">Virtualization</option>
              <option value="runtime">Runtime and services</option>
              <option value="applications">Application dependencies</option>
              <option value="storage">Storage</option>
              <option value="proxy">Proxy and TLS</option>
            </select></label
          >
          <label class="text-sm space-y-1"
            >State
            <select
              v-model="state"
              aria-label="Explorer state"
              class="block border rounded-md bg-background p-2"
            >
              <option value="all">All states</option>
              <option value="fresh">Fresh</option>
              <option value="stale">Stale</option>
              <option value="retired">Retired</option>
            </select></label
          >
          <label class="text-sm flex items-center gap-2"
            ><input v-model="pinnedOnly" type="checkbox" aria-label="My pinned resources" /> My pinned
            resources</label
          >
          <Button v-if="pinnedOnly" :disabled="loading" variant="outline" @click="clearPins"
            >Clear my pins</Button
          >
          <Button :disabled="loading" @click="load()">Refresh</Button>
          <Button
            v-if="hostsNext && hostChoices.length < 500"
            :disabled="loading"
            variant="outline"
            @click="load('hosts')"
            >More hosts</Button
          >
        </div>
        <div class="flex flex-wrap items-center gap-2" aria-label="Explorer views">
          <Button
            v-for="mode in ['table', 'tree', 'graph'] as const"
            :key="mode"
            :aria-pressed="view === mode"
            :variant="view === mode ? 'default' : 'outline'"
            @click="view = mode"
            >{{ mode[0]!.toUpperCase() + mode.slice(1) }}</Button
          >
          <span class="text-sm text-muted-foreground"
            >{{ visible.length }} loaded resources · {{ visibleLinks.length }} loaded links</span
          >
        </div>
        <ExplorerSavedViews
          v-if="canAny('servers.read') && canAny('inventory.read')"
          :settings="{ serverId, mode: view, layer, state, groupBy, zoom, pinnedOnly }"
          @open="openSavedView"
        />
        <p class="text-xs text-muted-foreground">
          Filters apply to the loaded window. Discovery links describe observed configuration, not verified
          physical wiring or reachability.
        </p>
        <p v-if="pageBound" role="status" class="text-sm border rounded-md p-3">
          This is a limited window. Some resources or links are not loaded. Narrow the host selection or load
          another page.
        </p>
        <p v-if="loading" role="status">Loading observations…</p>
        <div v-if="view === 'table'" class="overflow-x-auto rounded-lg border">
          <table class="w-full text-sm">
            <thead>
              <tr class="border-b text-left">
                <th class="p-3">Resource</th>
                <th class="p-3">Host</th>
                <th class="p-3">Kind</th>
                <th class="p-3">State</th>
                <th class="p-3">Verified</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in visible" :key="item.id" class="border-b last:border-0">
                <td class="p-3">
                  <button
                    class="text-primary text-left break-all underline underline-offset-4"
                    @click="inspect(item)"
                  >
                    {{ explorerName(item) }}
                  </button>
                  <span v-if="item.annotations?.pinned && item.dataState !== 'retired'" class="ml-2 text-xs"
                    >Pinned</span
                  >
                  <span
                    v-if="item.annotations?.label && item.dataState !== 'retired'"
                    class="block text-xs text-muted-foreground"
                    >Observed: {{ item.displayName }}</span
                  >
                </td>
                <td class="p-3">{{ hostNames.get(item.serverId) }}</td>
                <td class="p-3">{{ item.kind }}</td>
                <td class="p-3">{{ item.dataState }}</td>
                <td class="p-3 whitespace-nowrap">{{ new Date(item.lastVerifiedAt).toLocaleString() }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else-if="view === 'tree'" class="space-y-2">
          <details v-for="group in groups" :key="group.host.id" class="border rounded-lg p-3" open>
            <summary class="cursor-pointer font-medium">
              {{ group.host.name }} · {{ group.host.collectionStatus }}
            </summary>
            <details v-for="kind in group.kinds" :key="kind.kind" class="ml-4 my-2" open>
              <summary class="cursor-pointer text-sm">
                {{ kind.kind }} ({{ kind.items.length }} loaded)
              </summary>
              <ul class="ml-4 space-y-1">
                <li v-for="item in kind.items" :key="item.id">
                  <button class="text-primary text-sm break-all underline" @click="inspect(item)">
                    {{ explorerName(item) }} · {{ item.dataState }}
                  </button>
                </li>
              </ul>
            </details>
            <p v-if="!group.kinds.length" class="text-sm text-muted-foreground mt-2">
              No matching observations loaded.
            </p>
          </details>
        </div>
        <div v-else class="border rounded-lg p-3 space-y-3">
          <template v-if="!serverId">
            <p class="text-sm">Choose a host group to expand its observed links.</p>
            <label class="text-sm space-y-1">
              Group hosts by
              <select
                v-model="groupBy"
                aria-label="Group hosts by"
                class="block border rounded-md bg-background p-2"
              >
                <option value="host">Host</option>
                <option value="environment">Report environment</option>
                <option value="subnet">Observed subnet</option>
              </select>
            </label>
            <p v-if="groupBy === 'subnet'" class="text-xs text-muted-foreground">
              Subnets come from loaded address observations. A host can appear in several subnets.
            </p>
            <section v-for="section in hostSections" :key="section.name" class="space-y-2">
              <h2 v-if="groupBy !== 'host'" class="text-sm font-medium">
                {{
                  section.name || (groupBy === 'environment' ? 'Environment unavailable' : 'No loaded subnet')
                }}
              </h2>
              <div class="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-4 gap-3">
                <button
                  v-for="host in section.hosts"
                  :key="host.id"
                  class="border rounded-lg text-left p-3 hover:bg-accent"
                  @click="focusHost(host.id)"
                >
                  <span class="block font-medium break-all">{{ host.name }}</span><span
                    class="text-xs text-muted-foreground"
                  >
                    {{ visibleCounts.get(host.id) ?? 0 }} loaded · {{ host.collectionStatus }}
                  </span>
                </button>
              </div>
            </section>
          </template>
          <template v-else>
            <label
              v-if="graphKind || graphKinds.length > 1 || visible.length > topologyPageSize"
              class="text-sm space-y-1"
            >
              Focus graph by resource type
              <select
                v-model="graphKind"
                aria-label="Focus graph by resource type"
                class="block border rounded-md bg-background p-2"
              >
                <option value="">All matching types</option>
                <option v-for="{ kind, items } in graphKinds" :key="kind" :value="kind">
                  {{ kind.replaceAll('_', ' ') }} ({{ items.length }} loaded)
                </option>
              </select>
            </label>
            <label class="text-sm flex gap-3 items-center"
              >Zoom
              <input
                v-model.number="zoom"
                aria-label="Topology zoom"
                type="range"
                min="50"
                max="160"
                step="10"
              />{{ zoom }}%</label
            >
            <p class="text-xs text-muted-foreground">
              Scroll to pan. Focus a node or link and press Enter to inspect it.
            </p>
            <p v-if="graphKind" class="text-sm text-muted-foreground">
              This view includes directly linked resources of other types when they fit on the page.
            </p>
            <p v-if="graph.limited" role="status" class="text-sm">
              Each graph page shows up to 80 resources and 300 links between them. Links outside this page are
              omitted. Use the table or tree to inspect all loaded resources.
            </p>
            <div v-if="graph.pageCount > 1" class="flex flex-wrap items-center gap-2">
              <Button variant="outline" :disabled="graphPage === 0" @click="graphPage--"
                >Previous graph page</Button
              >
              <span class="text-sm">Page {{ graphPage + 1 }} of {{ graph.pageCount }}</span>
              <Button variant="outline" :disabled="graphPage + 1 >= graph.pageCount" @click="graphPage++"
                >Next graph page</Button
              >
            </div>
            <div
              tabindex="0"
              role="region"
              aria-label="Observed topology, scroll to pan"
              class="overflow-auto max-h-[65vh] border rounded-md"
            >
              <svg
                :width="(1000 * zoom) / 100"
                :height="(graph.height * zoom) / 100"
                :viewBox="`0 0 1000 ${graph.height}`"
                role="group"
                aria-label="Observed resource relationships"
              >
                <defs>
                  <marker
                    :id="arrow"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="5"
                    markerHeight="5"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor" />
                  </marker>
                </defs>
                <g
                  v-for="link in graph.links"
                  :key="link.id"
                  tabindex="0"
                  role="button"
                  :aria-label="`Inspect link ${link.sourceName} ${link.kind} ${link.targetName}`"
                  class="cursor-pointer text-muted-foreground focus:text-primary"
                  @click="inspectLink(link)"
                  @keydown.enter="inspectLink(link)"
                  @keydown.space.prevent="inspectLink(link)"
                >
                  <line
                    :x1="link.from.x"
                    :y1="link.from.y"
                    :x2="link.to.x"
                    :y2="link.to.y"
                    stroke="transparent"
                    stroke-width="14"
                  />
                  <line
                    :x1="link.from.x"
                    :y1="link.from.y"
                    :x2="link.to.x"
                    :y2="link.to.y"
                    stroke="currentColor"
                    stroke-width="2"
                    :stroke-dasharray="link.dataState === 'fresh' ? '' : '5 4'"
                    :marker-end="`url(#${arrow})`"
                  />
                  <title>{{ link.kind }} · {{ link.source }} · {{ link.dataState }}</title>
                </g>
                <g
                  v-for="node in graph.nodes"
                  :key="node.id"
                  tabindex="0"
                  role="button"
                  :aria-label="`Inspect ${explorerName(node)}`"
                  class="cursor-pointer"
                  @click="inspect(node)"
                  @keydown.enter="inspect(node)"
                  @keydown.space.prevent="inspect(node)"
                >
                  <rect
                    :x="node.x - 80"
                    :y="node.y - 20"
                    width="160"
                    height="40"
                    rx="7"
                    fill="var(--color-card, var(--card))"
                    stroke="currentColor"
                    :stroke-dasharray="node.dataState === 'fresh' ? '' : '5 4'"
                  />
                  <text :x="node.x" :y="node.y - 1" text-anchor="middle" fill="currentColor" font-size="11">
                    {{
                      explorerName(node).length > 23
                        ? explorerName(node).slice(0, 20) + '…'
                        : explorerName(node)
                    }}
                  </text>
                  <text :x="node.x" :y="node.y + 13" text-anchor="middle" fill="currentColor" font-size="9">
                    {{ node.annotations?.pinned && node.dataState !== 'retired' ? '★ ' : ''
                    }}{{ node.kind }} · {{ node.dataState }}
                  </text>
                  <title>{{ node.displayName }} · {{ node.source }}</title>
                </g>
              </svg>
            </div>
          </template>
        </div>
        <p v-if="!visible.length && !loading" class="text-sm text-muted-foreground">
          No matching observations. Collect data from
          <RouterLink
            :to="{ path: '/inventory', query: serverId ? { server: serverId } : {} }"
            class="underline"
            >Inventory</RouterLink
          >.
        </p>
        <Button
          v-if="next && items.length < 500"
          :disabled="loading"
          variant="outline"
          @click="load('resources')"
          >Load more resources</Button
        >
        <section
          v-if="inspected || inspectedLink"
          aria-label="Resource inspection"
          class="border rounded-lg p-4 space-y-2 break-words"
        >
          <template v-if="inspected"
            ><h2 class="font-semibold">{{ explorerName(inspected) }}</h2>
            <p v-if="inspected.annotations?.label && inspected.dataState !== 'retired'" class="text-sm">
              Observed name: {{ inspected.displayName }}
            </p>
            <p class="text-sm">
              {{ hostNames.get(inspected.serverId) }} · {{ inspected.kind }} · {{ inspected.dataState }}
            </p>
            <p class="text-sm">
              Observed by {{ inspected.source }} · {{ new Date(inspected.lastVerifiedAt).toLocaleString() }}
            </p>
            <p class="text-xs text-muted-foreground break-all">
              Resource {{ inspected.id }} · Run {{ inspected.lastRunId }}
            </p>
            <pre class="text-xs bg-muted rounded-md p-3 overflow-x-auto max-h-80">{{
              JSON.stringify(inspected.details, null, 2)
            }}</pre>
            <ul class="text-sm space-y-1" aria-label="Loaded observed links">
              <li
                v-for="link in visibleLinks.filter(
                  (link) => link.sourceId === inspected?.id || link.targetId === inspected?.id,
                )"
                :key="link.id"
              >
                <button class="text-primary underline break-all" @click="inspectLink(link)">
                  {{ link.sourceName }} → {{ link.targetName }} · {{ link.kind }}
                </button>
              </li>
            </ul>
            <InventoryImpact :server-id="inspected.serverId" :resource-id="inspected.id" />
            <InfrastructureMap
              v-if="inspected.dataState !== 'retired'"
              :key="inspected.id"
              :server-id="inspected.serverId"
              :resource-id="inspected.id"
            />
            <ExplorerAnnotations :resource="inspected" @changed="annotationsChanged" />
            <InventoryDocumentation :server-id="inspected.serverId" :resource-id="inspected.id" />
            <RouterLink
              :to="`/servers/${encodeURIComponent(inspected.serverId)}`"
              class="text-sm text-primary underline"
              >Open host tools</RouterLink
            >
          </template>
          <template v-else-if="inspectedLink"
            ><h2 class="font-semibold">{{ inspectedLink.sourceName }} → {{ inspectedLink.targetName }}</h2>
            <p class="text-sm">
              {{ inspectedLink.kind }} · observed by {{ inspectedLink.source }} ·
              {{ inspectedLink.dataState }}
            </p>
            <p class="text-sm">Verified: {{ new Date(inspectedLink.lastVerifiedAt).toLocaleString() }}</p>
            <p class="text-sm">
              Evidence:
              {{
                inspectedLink.evidence?.confidence === 'observed'
                  ? 'Observed by collector'
                  : 'Unverified attribution'
              }}. Freshness is shown separately above.
            </p>
            <p v-if="inspectedLink.evidence?.description" class="text-sm">
              {{ inspectedLink.evidence.description }}
            </p>
            <div v-if="inspectedLink.evidence?.run" class="text-sm space-y-1">
              <p class="break-all">
                Collection run {{ inspectedLink.evidence.run.id }} · {{ inspectedLink.evidence.run.status }}
              </p>
              <p>Started {{ new Date(inspectedLink.evidence.run.startedAt).toLocaleString() }}</p>
              <p v-if="inspectedLink.evidence.run.finishedAt">
                Finished {{ new Date(inspectedLink.evidence.run.finishedAt).toLocaleString() }}
              </p>
              <p v-if="inspectedLink.evidence.run.sourceStatus">
                Collector outcome: {{ inspectedLink.evidence.run.sourceStatus }}
              </p>
            </div>
            <p v-else class="text-xs text-muted-foreground">Matching collection provenance is unavailable.</p>
          </template>
          <Button
            variant="outline"
            @click="
              selected = '';
              selectedLink = '';
            "
            >Close inspection</Button
          >
        </section>
        <section aria-label="Collection evidence" class="space-y-2">
          <h2 class="font-medium">Collection evidence</h2>
          <details v-for="host in visibleHosts" :key="host.id" class="border rounded-md p-3 text-sm">
            <summary class="cursor-pointer">
              {{ host.name }} · {{ host.collectionStatus }} · freshness {{ host.freshnessMinutes }} min
            </summary>
            <p v-if="host.collectedAt" class="mt-2">
              Last collection: {{ new Date(host.collectedAt).toLocaleString() }}
            </p>
            <p v-if="host.collectionWarning">{{ host.collectionWarning }}</p>
            <ul class="mt-2 space-y-1">
              <li v-for="source in host.sources" :key="source.source">
                {{ source.source }} · {{ source.status }} ·
                {{ new Date(source.collectedAt).toLocaleString() }}
              </li>
            </ul>
          </details>
        </section>
      </template>
    </div>
  </AppLayout>
</template>
