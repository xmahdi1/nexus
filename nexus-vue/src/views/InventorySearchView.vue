<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import {
  api,
  type InventorySearchHost,
  type InventorySearchItem,
  type InventoryRelationship,
  type InventorySearchRepository,
} from '@/lib/api';
import { can, canAny, verifySession } from '@/lib/auth';
import { featureFlags } from '@/lib/features';
import AppLayout from '@/components/AppLayout.vue';
import InventoryDocumentation from '@/components/InventoryDocumentation.vue';
import InventorySavedSearches from '@/components/InventorySavedSearches.vue';
import Button from '@/components/ui/Button.vue';

const query = ref(''),
  activeQuery = ref('');
const enabled = ref(false),
  ready = ref(false),
  loading = ref(false),
  error = ref('');
const items = ref<InventorySearchItem[]>([]),
  hosts = ref<InventorySearchHost[]>([]);
const relationships = ref<InventoryRelationship[]>([]);
const repositories = ref<InventorySearchRepository[]>([]);
const next = ref(''),
  linksLimited = ref(false),
  unsupportedKinds = ref(0);
const selection = ref(''),
  searched = ref(false);
let alive = true,
  generation = 0,
  timer: ReturnType<typeof setInterval> | undefined;
const allowed = (id: string) => can('servers.read', id) && can('inventory.read', id);
function visibleItem(item: InventorySearchItem): InventorySearchItem | undefined {
  if (!allowed(item.serverId)) return;
  const exporting = can('inventory.export', item.serverId);
  const matchedFields = item.matchedFields.filter((field) => field !== 'report tag' || exporting);
  if (!matchedFields.length) return;
  return { ...item, matchedFields, reportTags: exporting ? item.reportTags : undefined };
}
function visibleHost(host: InventorySearchHost): InventorySearchHost {
  const exporting = can('inventory.export', host.id);
  return {
    ...host,
    matchedFields: host.matchedFields.filter((field) => field !== 'report tag' || exporting),
    reportTags: exporting ? host.reportTags : undefined,
  };
}
const visible = computed(() =>
  items.value.map(visibleItem).filter((item): item is InventorySearchItem => !!item),
);
const repositoryAllowed = (id: string) =>
  allowed(id) && can('github.actions.read', id) && featureFlags.value.github;
const visibleRepositories = computed(() =>
  repositories.value
    .filter((repo) => repositoryAllowed(repo.serverId))
    .map((repo) => {
      const importsAllowed = can('ansible.projects.read', repo.serverId) && featureFlags.value.ansible;
      return {
        ...repo,
        imports: importsAllowed ? repo.imports : [],
        importsLimited: importsAllowed && repo.importsLimited,
      };
    }),
);
const repositoryURL = (repo: InventorySearchRepository) =>
  `https://github.com/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.name)}`;
const visibleHosts = computed(() => {
  const parents = new Set([
    ...visible.value.map((item) => item.serverId),
    ...visibleRepositories.value.map((repo) => repo.serverId),
  ]);
  return hosts.value
    .filter((host) => allowed(host.id))
    .map(visibleHost)
    .filter((host) => host.matchedFields.length || parents.has(host.id));
});
const matchedHosts = computed(() => visibleHosts.value.filter((host) => host.matchedFields.length));
const hostNames = computed(() => new Map(visibleHosts.value.map((host) => [host.id, host.name])));
const inspected = computed(() => visible.value.find((item) => item.id === selection.value));
const visibleLinks = computed(() => relationships.value.filter((link) => allowed(link.serverId)));
const hasResults = computed(
  () => visible.value.length > 0 || matchedHosts.value.length > 0 || visibleRepositories.value.length > 0,
);
const atLimit = computed(
  () =>
    visible.value.length >= 200 ||
    matchedHosts.value.length >= 200 ||
    visibleRepositories.value.length >= 200,
);

function merge<T extends { id: string }>(before: T[], after: T[]) {
  return [...new Map([...before, ...after].map((item) => [item.id, item])).values()];
}
function clear() {
  generation++;
  items.value = [];
  repositories.value = [];
  hosts.value = [];
  relationships.value = [];
  next.value = '';
  selection.value = '';
  activeQuery.value = '';
  error.value = '';
  unsupportedKinds.value = 0;
  linksLimited.value = false;
  loading.value = false;
  searched.value = false;
}
function openSavedSearch(text: string) {
  query.value = text;
  void search();
}
async function search(more = false) {
  if (!enabled.value || (more && (loading.value || !next.value || atLimit.value))) return;
  const text = more ? activeQuery.value : query.value.trim();
  if (!text) {
    clear();
    return;
  }
  if (!more) clear();
  const version = generation;
  activeQuery.value = text;
  loading.value = true;
  try {
    if (!(await verifySession()) || !canAny('inventory.read') || !canAny('servers.read'))
      throw new Error('Inventory access is no longer available.');
    if (!alive || version !== generation) return;
    const page = await api.inventory.search({ q: text, cursor: more ? next.value : '' });
    if (!alive || version !== generation) return;
    const allowedHosts = page.hosts.filter((host) => allowed(host.id));
    const before = new Map(hosts.value.map((host) => [host.id, host]));
    hosts.value = merge(
      visibleHosts.value,
      allowedHosts.map((host) =>
        visibleHost({
          ...host,
          reportTags: host.reportTags ?? before.get(host.id)?.reportTags,
          matchedFields: [...new Set([...(before.get(host.id)?.matchedFields ?? []), ...host.matchedFields])],
        }),
      ),
    );
    items.value = merge(
      visible.value,
      page.items.map(visibleItem).filter((item): item is InventorySearchItem => !!item),
    ).slice(0, 200);
    relationships.value = merge(
      relationships.value,
      page.relationships.filter((link) => allowed(link.serverId)),
    );
    repositories.value = merge(
      repositories.value,
      (page.repositories ?? []).filter((repo) => repositoryAllowed(repo.serverId)),
    ).slice(0, 200);
    next.value = page.next;
    linksLimited.value ||= page.linksLimited;
    unsupportedKinds.value += page.unsupportedKinds;
    searched.value = true;
  } catch (cause) {
    if (alive && version === generation) {
      clear();
      error.value = cause instanceof Error ? cause.message : 'Search unavailable.';
    }
  } finally {
    if (alive && version === generation) loading.value = false;
  }
}
onMounted(async () => {
  try {
    const features = await api.features();
    if (alive) enabled.value = features.inventory;
  } catch {
    if (alive) error.value = 'Search unavailable.';
  }
  if (!alive) return;
  ready.value = true;
  timer = setInterval(async () => {
    if (!(await verifySession())) clear();
    if (!alive) return;
    items.value = visible.value;
    hosts.value = visibleHosts.value;
    relationships.value = relationships.value.filter((link) => allowed(link.serverId));
    repositories.value = repositories.value.filter((repo) => repositoryAllowed(repo.serverId));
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
    <div class="max-w-5xl mx-auto space-y-4">
      <div>
        <h1 class="text-2xl font-semibold">Infrastructure search</h1>
        <p class="text-sm text-muted-foreground">
          Find permitted hosts, observations, configured repositories and directly observed relationships.
        </p>
      </div>
      <p v-if="error" role="alert" class="border rounded-lg p-3 text-destructive">{{ error }}</p>
      <p v-if="ready && !enabled" class="text-muted-foreground">Inventory must be enabled to use search.</p>
      <template v-if="enabled">
        <form role="search" class="space-y-2" @submit.prevent="search()">
          <label for="inventory-query" class="block text-sm font-medium">Search inventory</label>
          <div class="flex flex-wrap gap-2">
            <input
              id="inventory-query"
              v-model="query"
              type="search"
              maxlength="256"
              autocomplete="off"
              placeholder="Domain, host, IP/CIDR, port, service, image, Compose project or repository"
              class="flex-1 min-w-0 border rounded-md bg-background px-3 py-2"
            />
            <Button type="submit" :disabled="!query.trim()">Search</Button>
          </div>
          <p class="text-xs text-muted-foreground">
            Text is matched literally, without resolving names or probing hosts. CIDR searches match observed
            addresses and intersecting routes. Results describe stored configuration, not verified
            reachability or safe impact.
          </p>
        </form>
        <InventorySavedSearches
          v-if="canAny('inventory.read') && canAny('servers.read')"
          :query="query"
          @open="openSavedSearch"
        />
        <p v-if="loading" role="status">Searching observations…</p>
        <template v-if="searched">
          <h2 class="font-medium break-words">Results for “{{ activeQuery }}”</h2>
          <p class="text-sm text-muted-foreground">
            {{ visible.length }} loaded resource matches · {{ matchedHosts.length }} loaded host matches
          </p>
          <p v-if="next" role="status" class="border rounded-md p-3 text-sm">
            This search is incomplete. Continue to check the remaining inventory; results follow inventory
            order.
          </p>
          <p v-if="unsupportedKinds || linksLimited" role="status" class="text-sm">
            Some resource types or related links were omitted. The displayed context is incomplete.
          </p>
          <p v-if="!hasResults && !loading" class="text-sm">
            {{
              next
                ? 'No matches in the checked observations. More inventory remains to be searched.'
                : 'No matches in the checked inventory.'
            }}
          </p>
          <section v-if="matchedHosts.length" aria-label="Matching registered hosts" class="space-y-2">
            <h3 class="font-medium">Registered hosts</h3>
            <article
              v-for="host in matchedHosts"
              :key="host.id"
              class="border rounded-lg p-3 space-y-1 break-words"
            >
              <RouterLink
                :to="`/servers/${encodeURIComponent(host.id)}`"
                class="font-medium text-primary underline"
                >{{ host.name }}</RouterLink
              >
              <p class="text-sm">{{ host.address }} · {{ host.collectionStatus }}</p>
              <p v-if="host.reportTags" class="text-sm">Report tags: {{ host.reportTags }}</p>
              <p class="text-xs text-muted-foreground">Matched {{ host.matchedFields.join(', ') }}</p>
            </article>
          </section>
          <section v-if="visible.length" aria-label="Matching observed resources" class="space-y-2">
            <h3 class="font-medium">Observed resources</h3>
            <article
              v-for="item in visible"
              :key="item.id"
              class="border rounded-lg p-3 space-y-2 break-words"
            >
              <button
                class="font-medium text-primary underline text-left break-all"
                @click="selection = item.id"
              >
                {{ item.displayName }}
              </button>
              <p class="text-sm">
                {{ hostNames.get(item.serverId) }} · {{ item.kind }} · {{ item.dataState }}
              </p>
              <p class="text-xs text-muted-foreground">
                Matched {{ item.matchedFields.join(', ') }} · observed by {{ item.source }} ·
                {{ new Date(item.lastVerifiedAt).toLocaleString() }}
              </p>
              <p v-if="item.sharedLabel" class="text-sm">Shared label: {{ item.sharedLabel }}</p>
              <p v-if="item.reportTags" class="text-sm">Report tags: {{ item.reportTags }}</p>
              <ul class="text-sm space-y-1" aria-label="Directly observed related resources">
                <li
                  v-for="link in visibleLinks.filter(
                    (link) => link.sourceId === item.id || link.targetId === item.id,
                  )"
                  :key="link.id"
                >
                  {{ link.sourceName }} → {{ link.targetName }} · {{ link.kind }} · {{ link.dataState }}
                </li>
              </ul>
            </article>
          </section>
          <section
            v-if="visibleRepositories.length"
            aria-label="Matching configured repositories"
            class="space-y-2"
          >
            <h3 class="font-medium">Configured GitHub repositories</h3>
            <p class="text-xs text-muted-foreground">
              Stored connection metadata. Search does not contact GitHub or read repository contents.
            </p>
            <p class="text-sm">{{ visibleRepositories.length }} loaded repository matches</p>
            <article
              v-for="repo in visibleRepositories"
              :key="repo.id"
              class="border rounded-lg p-3 space-y-2 break-words"
            >
              <a
                :href="repositoryURL(repo)"
                target="_blank"
                rel="noopener noreferrer"
                class="font-medium text-primary underline"
                >{{ repo.owner }}/{{ repo.name }}</a
              >
              <p class="text-sm">
                {{ repo.serverId ? hostNames.get(repo.serverId) : 'Shared GitHub' }} · configured
                {{ new Date(repo.createdAt).toLocaleString() }}
              </p>
              <p class="text-xs text-muted-foreground">Matched {{ repo.matchedFields.join(', ') }}</p>
              <details v-if="repo.imports.length || repo.importsLimited" class="text-sm">
                <summary class="cursor-pointer">Recorded Ansible imports</summary>
                <ul class="mt-2 space-y-2">
                  <li v-for="entry in repo.imports" :key="entry.revisionId">
                    {{ entry.projectName }} · commit
                    <span :title="entry.commitSha">{{ entry.commitSha.slice(0, 12) }}</span> · imported
                    {{ new Date(entry.createdAt).toLocaleString() }}
                  </li>
                </ul>
                <p v-if="repo.importsLimited" class="text-xs text-muted-foreground">
                  Additional recorded imports were omitted.
                </p>
              </details>
              <RouterLink
                v-if="repo.serverId"
                :to="`/servers/${encodeURIComponent(repo.serverId)}`"
                class="text-sm text-primary underline"
                >Open host tools</RouterLink
              >
              <RouterLink v-else to="/automation" class="text-sm text-primary underline"
                >Open Automation</RouterLink
              >
            </article>
          </section>
          <Button v-if="next && !atLimit" variant="outline" :disabled="loading" @click="search(true)"
            >Continue searching</Button
          >
          <p v-if="atLimit" role="status" class="text-sm">
            This view has reached its result limit. Refine the search to inspect other matches.
          </p>
          <section
            v-if="inspected"
            aria-label="Search resource inspection"
            class="border rounded-lg p-4 space-y-2 break-words"
          >
            <h3 class="font-semibold">{{ inspected.displayName }}</h3>
            <p class="text-sm">
              {{ inspected.kind }} · {{ inspected.dataState }} · {{ hostNames.get(inspected.serverId) }}
            </p>
            <p class="text-xs text-muted-foreground break-all">
              Resource {{ inspected.id }} · Run {{ inspected.lastRunId }}
            </p>
            <pre class="text-xs overflow-x-auto max-h-80 rounded-md bg-muted p-3">{{
              JSON.stringify(inspected.details, null, 2)
            }}</pre>
            <InventoryDocumentation :server-id="inspected.serverId" :resource-id="inspected.id" />
            <RouterLink
              :to="`/servers/${encodeURIComponent(inspected.serverId)}`"
              class="text-primary underline text-sm"
              >Open host tools</RouterLink
            >
            <Button variant="outline" @click="selection = ''">Close inspection</Button>
          </section>
          <section v-if="visibleHosts.length" aria-label="Search collection evidence" class="space-y-2">
            <h3 class="font-medium">Collection evidence</h3>
            <details v-for="host in visibleHosts" :key="host.id" class="border rounded-md p-3 text-sm">
              <summary class="cursor-pointer">
                {{ host.name }} · {{ host.collectionStatus }} · freshness {{ host.freshnessMinutes }} min
              </summary>
              <p v-if="host.collectedAt">
                Last collection: {{ new Date(host.collectedAt).toLocaleString() }}
              </p>
              <p v-if="host.collectionWarning">{{ host.collectionWarning }}</p>
              <ul>
                <li v-for="source in host.sources" :key="source.source">
                  {{ source.source }} · {{ source.status }}
                </li>
              </ul>
            </details>
          </section>
        </template>
      </template>
    </div>
  </AppLayout>
</template>
