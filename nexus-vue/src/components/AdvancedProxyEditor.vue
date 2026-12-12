<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  api,
  type AdvancedProxyInput,
  type AdvancedProxyReview,
  type AdvancedProxyRoute,
  type AdvancedProxyRule,
  type ProxyRule,
} from '@/lib/api';
import { textDiff } from '@/lib/text-diff';
import { useConfirm } from '@/composables/useConfirm';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';

const props = defineProps<{
  serverId: string;
  initial: AdvancedProxyRule;
  rule?: ProxyRule;
  action: AdvancedProxyInput['action'];
}>();
const emit = defineEmits<{ close: []; saved: [] }>();
const { confirm } = useConfirm();
const config = ref<AdvancedProxyRule>(JSON.parse(JSON.stringify(props.initial)));
const busy = ref(false);
const pending = ref(!!props.rule?.pending);
const pendingId = ref(props.rule?.id);
const error = ref('');
const reviewed = ref<AdvancedProxyReview>();
let alive = true;

const headers = ['cache-control', 'x-content-type-options', 'x-frame-options', 'referrer-policy'];
const body = computed<AdvancedProxyInput>(() => ({
  id: props.rule?.id,
  action: props.action,
  rule: {
    ...config.value,
    certificate: config.value.tls === 'certificate' ? config.value.certificate : undefined,
    routes: config.value.routes.map((route) => {
      if (route.redirect !== undefined) {
        return {
          path: route.path,
          match: route.match,
          redirect: route.redirect,
          redirectStatus: route.redirectStatus ?? 302,
        };
      }
      return {
        ...route,
        upstreams: route.upstreams?.map((address) => address.trim()).filter(Boolean),
        headers: Object.fromEntries(Object.entries(route.headers ?? {}).filter(([, value]) => value.trim())),
      };
    }),
  },
}));
const inputKey = computed(() => JSON.stringify(body.value));
const diff = computed(() => reviewed.value && textDiff(reviewed.value.before, reviewed.value.after));

watch(inputKey, () => {
  reviewed.value = undefined;
  error.value = '';
});
watch(
  () => config.value.engine,
  (engine) => {
    if (engine === 'nginx' && config.value.tls === 'automatic') config.value.tls = 'http';
    if (engine === 'nginx') {
      for (const route of config.value.routes) {
        if (route.health?.mode === 'active') route.health = undefined;
      }
    }
  },
);

function defaultRoute(path = ''): AdvancedProxyRoute {
  return {
    path,
    match: 'prefix',
    upstreams: [''],
    balance: 'round_robin',
    connectTimeout: 5,
    readTimeout: 30,
    headers: {},
  };
}

function chooseTarget(route: AdvancedProxyRoute, event: Event) {
  const redirect = (event.target as HTMLSelectElement).value === 'redirect';
  route.redirect = redirect ? '' : undefined;
  route.redirectStatus = redirect ? 302 : undefined;
}

function chooseHealth(route: AdvancedProxyRoute, event: Event) {
  const mode = (event.target as HTMLSelectElement).value;
  route.health =
    mode === 'active'
      ? { mode, path: '/health', interval: 30, failures: 1 }
      : mode === 'passive'
        ? { mode, interval: 30, failures: 1 }
        : undefined;
}

function changeHeader(route: AdvancedProxyRoute, key: string, value: string) {
  if (!route.headers) route.headers = {};
  route.headers[key] = value;
}

async function runAction(work: () => Promise<void>) {
  if (busy.value || !alive) return;
  busy.value = true;
  error.value = '';
  try {
    await work();
  } catch (cause) {
    if (alive) error.value = cause instanceof Error ? cause.message : 'The proxy settings are unavailable.';
  } finally {
    if (alive) busy.value = false;
  }
}

function review() {
  void runAction(async () => {
    const key = inputKey.value;
    reviewed.value = undefined;
    const result = await api.proxy.previewAdvanced(props.serverId, body.value);
    if (alive && key === inputKey.value) reviewed.value = result;
  });
}

async function apply() {
  const preview = reviewed.value;
  const key = inputKey.value;
  if (!preview || busy.value) return;
  const removing = props.action === 'delete';
  if (
    !(await confirm({
      title: removing ? 'Remove proxy rule?' : 'Apply proxy rule?',
      message: `Reload ${config.value.engine} for ${config.value.domain}?`,
      confirmText: removing ? 'Remove rule' : 'Apply rule',
      destructive: true,
    })) ||
    !alive ||
    reviewed.value !== preview ||
    key !== inputKey.value
  )
    return;
  void runAction(async () => {
    reviewed.value = undefined;
    try {
      await api.proxy.applyAdvanced(props.serverId, {
        ...body.value,
        id: preview.id,
        review: preview.review,
      });
    } catch (cause) {
      if (alive && (cause as { status?: number }).status === 502) {
        pending.value = true;
        pendingId.value = preview.id;
      }
      throw cause;
    }
    if (alive) emit('saved');
  });
}

function reconcile() {
  const id = pendingId.value;
  if (!id) return;
  void runAction(async () => {
    await api.proxy.reconcileAdvanced(props.serverId, id);
    if (alive) emit('saved');
  });
}

onMounted(() => {
  const rule = props.rule;
  if (rule?.advanced) {
    void runAction(async () => {
      const current = await api.proxy.advanced(props.serverId, rule.id);
      if (!alive) return;
      config.value = current.rule;
      pending.value = current.pending;
    });
  }
});
onUnmounted(() => {
  alive = false;
  reviewed.value = undefined;
});
</script>

<template>
  <div class="fixed inset-0 z-[200] flex items-end justify-center bg-black/60 sm:items-center sm:p-4">
    <section
      role="dialog"
      aria-modal="true"
      aria-label="Advanced proxy settings"
      class="max-h-[92vh] w-full max-w-3xl space-y-4 overflow-auto rounded-xl border bg-card p-5 shadow-xl"
    >
      <header class="flex items-center justify-between gap-3">
        <h2 class="text-lg font-semibold">
          {{ action === 'delete' ? 'Remove proxy rule' : 'Advanced proxy settings' }}
        </h2>
        <Button variant="outline" :disabled="busy" @click="emit('close')">Close</Button>
      </header>
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <div v-if="pending" class="space-y-2 rounded border p-3">
        <p>There is an unfinished change on the proxy host.</p>
        <Button variant="outline" :disabled="busy" @click="reconcile">Reconcile</Button>
      </div>
      <template v-else>
        <fieldset v-if="action !== 'delete'" :disabled="busy" class="space-y-4">
          <div class="grid gap-3 sm:grid-cols-3">
            <label class="text-sm">
              Domain
              <Input v-model="config.domain" placeholder="app.example.com" />
            </label>
            <label class="text-sm">
              Engine
              <select
                v-model="config.engine"
                :disabled="action !== 'create'"
                class="block w-full rounded border bg-background p-2"
              >
                <option value="nginx">nginx</option>
                <option value="caddy">Caddy</option>
              </select>
            </label>
            <label class="text-sm">
              TLS
              <select v-model="config.tls" class="block w-full rounded border bg-background p-2">
                <option value="http">HTTP</option>
                <option v-if="config.engine === 'caddy'" value="automatic">Automatic HTTPS</option>
                <option value="certificate">Existing certificate</option>
              </select>
            </label>
          </div>
          <label v-if="config.tls === 'certificate'" class="block text-sm">
            Certificate name
            <Input v-model="config.certificate" placeholder="app.example.com" />
            <span class="text-xs text-muted-foreground">{{
              config.engine === 'nginx' ? '/etc/letsencrypt/live/' : '/etc/caddy/certs/'
            }}</span>
          </label>
          <fieldset
            v-for="(route, index) in config.routes"
            :key="index"
            class="space-y-3 rounded-lg border p-3"
          >
            <legend class="px-1 text-sm font-medium">Path {{ index + 1 }}</legend>
            <div class="grid gap-3 sm:grid-cols-3">
              <label class="text-sm">Path <Input v-model="route.path" placeholder="/api" /></label>
              <label class="text-sm">
                Match
                <select v-model="route.match" class="block w-full rounded border bg-background p-2">
                  <option value="prefix">Path and descendants</option>
                  <option value="exact">Exact path</option>
                </select>
              </label>
              <label class="text-sm">
                Action
                <select
                  :value="route.redirect === undefined ? 'proxy' : 'redirect'"
                  class="block w-full rounded border bg-background p-2"
                  @change="chooseTarget(route, $event)"
                >
                  <option value="proxy">Proxy to upstream</option>
                  <option value="redirect">Redirect to another path</option>
                </select>
              </label>
            </div>
            <div v-if="route.redirect !== undefined" class="grid gap-3 sm:grid-cols-2">
              <label class="text-sm"
                >Redirect path <Input v-model="route.redirect" placeholder="/new-path"
              /></label>
              <label class="text-sm">
                Redirect status
                <select
                  v-model.number="route.redirectStatus"
                  class="block w-full rounded border bg-background p-2"
                >
                  <option v-for="code in [301, 302, 307, 308]" :key="code" :value="code">{{ code }}</option>
                </select>
              </label>
            </div>
            <template v-else>
              <label class="block text-sm">
                Upstreams
                <textarea
                  :value="route.upstreams?.join('\n')"
                  rows="2"
                  placeholder="127.0.0.1:8080"
                  class="block w-full rounded border bg-background p-2"
                  @input="route.upstreams = ($event.target as HTMLTextAreaElement).value.split('\n')"
                />
                <span class="text-xs text-muted-foreground">One host:port per line.</span>
              </label>
              <div class="grid gap-3 sm:grid-cols-3">
                <label class="text-sm">
                  Load balancing
                  <select v-model="route.balance" class="block w-full rounded border bg-background p-2">
                    <option value="round_robin">Round robin</option>
                    <option value="least_conn">Least connections</option>
                  </select>
                </label>
                <label class="text-sm">
                  Connect timeout (seconds)
                  <input
                    v-model.number="route.connectTimeout"
                    type="number"
                    min="1"
                    max="60"
                    class="block w-full rounded border bg-background p-2"
                  />
                </label>
                <label class="text-sm">
                  Read timeout (seconds)
                  <input
                    v-model.number="route.readTimeout"
                    type="number"
                    min="1"
                    max="3600"
                    class="block w-full rounded border bg-background p-2"
                  />
                </label>
              </div>
              <label class="flex items-center gap-2 text-sm"
                ><input v-model="route.webSocket" type="checkbox" /> WebSockets</label
              >
              <label class="block text-sm">
                Health checks
                <select
                  :value="route.health?.mode ?? ''"
                  class="block w-full rounded border bg-background p-2"
                  @change="chooseHealth(route, $event)"
                >
                  <option value="">Engine defaults</option>
                  <option value="passive">Passive</option>
                  <option v-if="config.engine === 'caddy'" value="active">Active</option>
                </select>
              </label>
              <div v-if="route.health" class="grid gap-3 sm:grid-cols-3">
                <label v-if="route.health.mode === 'active'" class="text-sm"
                  >Health path <Input v-model="route.health.path"
                /></label>
                <label class="text-sm">
                  {{ route.health.mode === 'active' ? 'Interval (seconds)' : 'Failure window (seconds)' }}
                  <input
                    v-model.number="route.health.interval"
                    type="number"
                    min="1"
                    max="300"
                    class="block w-full rounded border bg-background p-2"
                  />
                </label>
                <label v-if="route.health.mode === 'passive'" class="text-sm">
                  Failure threshold
                  <input
                    v-model.number="route.health.failures"
                    type="number"
                    min="1"
                    max="10"
                    class="block w-full rounded border bg-background p-2"
                  />
                </label>
              </div>
              <details class="text-sm">
                <summary class="cursor-pointer">Response headers</summary>
                <label v-for="name in headers" :key="name" class="mt-2 block">
                  {{ name }}
                  <Input
                    :model-value="route.headers?.[name] ?? ''"
                    @update:model-value="changeHeader(route, name, $event)"
                  />
                </label>
              </details>
            </template>
            <Button
              v-if="config.routes.length > 1"
              variant="ghost"
              size="sm"
              @click="config.routes.splice(index, 1)"
              >Remove path</Button
            >
          </fieldset>
          <Button
            variant="outline"
            :disabled="config.routes.length >= 12"
            @click="config.routes.push(defaultRoute())"
            >Add path</Button
          >
        </fieldset>
        <p v-else class="text-sm">Review the configuration that will be removed for {{ config.domain }}.</p>
        <Button variant="outline" :disabled="busy" @click="review">{{
          busy ? 'Checking the host…' : 'Preview configuration'
        }}</Button>
        <div v-if="reviewed" class="space-y-2">
          <p v-if="reviewed.certificate" class="text-sm">
            {{ reviewed.certificate.name }} expires
            {{ new Date(reviewed.certificate.expiresAt).toLocaleDateString() }}.
          </p>
          <pre
            aria-label="Proxy configuration diff"
            class="max-h-60 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 text-xs"
            >{{ diff }}</pre>
          <Button :disabled="busy" @click="apply">{{
            action === 'delete' ? 'Review removal' : 'Apply configuration'
          }}</Button>
        </div>
      </template>
    </section>
  </div>
</template>
