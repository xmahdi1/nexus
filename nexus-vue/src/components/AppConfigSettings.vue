<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import CodeTextEditor from '@/components/CodeTextEditor.vue';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';
import { useConfirm } from '@/composables/useConfirm';
import {
  api,
  type AppConfigInput,
  type AppConfigRevision,
  type AppConfigState,
  type AppVaultGrant,
  type DeployedApp,
} from '@/lib/api';
import { textDiff } from '@/lib/text-diff';

const props = defineProps<{ serverId: string; app: DeployedApp }>();
const emit = defineEmits<{ close: [] }>();
const { confirm } = useConfirm();
const state = ref<AppConfigState>();
const busy = ref(false);
const error = ref('');
const message = ref('');
const service = ref('');
const overrides = ref('');
const rollback = ref<AppConfigRevision>();
const replaceBindings = ref(false);
const bindings = ref<{ name: string; source: string }[]>([]);
const grants = ref<AppVaultGrant[]>([]);
const grant = ref({ path: '', field: '', version: 1 });
const password = ref('');
const preview = ref<{ before: string; after: string; review: string }>();
let alive = true;

const input = computed<AppConfigInput>(() => ({
  service: service.value,
  overrides: rollback.value ? '' : overrides.value,
  ...(rollback.value ? { rollback: rollback.value.id } : {}),
  ...(replaceBindings.value && !rollback.value
    ? {
        bindings: Object.fromEntries(
          bindings.value.map(({ name, source }) => [
            name.trim(),
            source.startsWith('vault:') ? { grant: source.slice(6) } : { stored: source.slice(7) },
          ]),
        ),
      }
    : {}),
}));
const inputKey = computed(() => JSON.stringify(input.value));
watch(inputKey, () => {
  preview.value = undefined;
  error.value = '';
});
watch(service, () => {
  replaceBindings.value = false;
  bindings.value = [];
});
watch(replaceBindings, (enabled) => {
  bindings.value = enabled
    ? Object.entries(state.value?.bindings[service.value] ?? {}).map(([name, source]) => ({
        name,
        source: source.grant ? 'vault:' + source.grant : 'stored:' + source.stored,
      }))
    : [];
});
const diff = computed(() => preview.value && textDiff(preview.value.before, preview.value.after));

async function refresh() {
  const result = await api.appConfig.read(props.serverId, props.app.id);
  if (!alive) return;
  state.value = result;
  if (!result.services.includes(service.value)) service.value = result.services[0] || '';
  if (result.vaultAvailable) {
    const current = await api.appConfig.grants(props.serverId, props.app.id);
    if (alive) grants.value = current;
  } else {
    grants.value = [];
  }
}

async function action(work: () => Promise<void>) {
  if (!alive || busy.value) return;
  busy.value = true;
  error.value = '';
  message.value = '';
  try {
    await work();
  } catch (cause) {
    if (alive) error.value = cause instanceof Error ? cause.message : 'App settings are unavailable.';
  } finally {
    if (alive) busy.value = false;
  }
}

function review() {
  void action(async () => {
    const key = inputKey.value;
    if (replaceBindings.value && !rollback.value) {
      const names = bindings.value.map((row) => row.name.trim());
      if (
        bindings.value.some((row) => !row.source || !row.name.trim()) ||
        new Set(names).size !== names.length
      )
        throw new Error('Choose a unique file name and source for each secret.');
    }
    const result = await api.appConfig.preview(props.serverId, props.app.id, input.value);
    if (alive && key === inputKey.value) preview.value = result;
  });
}

async function apply() {
  if (!preview.value || busy.value) return;
  const key = inputKey.value;
  const reviewed = preview.value;
  if (
    !(await confirm({
      title: rollback.value ? 'Roll back service configuration?' : 'Apply service configuration?',
      message: `Nexus will restart ${service.value} and wait for it to be ready.`,
      confirmText: rollback.value ? 'Roll back' : 'Apply',
      destructive: true,
    })) ||
    !alive ||
    preview.value !== reviewed ||
    key !== inputKey.value
  )
    return;
  void action(async () => {
    preview.value = undefined;
    try {
      await api.appConfig.apply(props.serverId, props.app.id, { ...input.value, review: reviewed.review });
    } catch (cause) {
      try {
        await refresh();
      } catch {
        // Keep the original operation error when the host is unreachable.
      }
      throw cause;
    }
    if (!alive) return;
    overrides.value = '';
    rollback.value = undefined;
    replaceBindings.value = false;
    bindings.value = [];
    await refresh();
    message.value = 'Service configuration applied.';
  });
}

function restore(row: AppConfigRevision) {
  service.value = row.service;
  rollback.value = row;
}

function reconcile() {
  void action(async () => {
    const result = await api.appConfig.reconcile(props.serverId, props.app.id);
    if (!alive) return;
    await refresh();
    message.value = `Configuration change reconciled as ${result.state}.`;
  });
}

function addGrant() {
  void action(async () => {
    const currentPassword = password.value;
    password.value = '';
    await api.appConfig.grant(props.serverId, props.app.id, { ...grant.value, password: currentPassword });
    if (!alive) return;
    grant.value = { path: '', field: '', version: 1 };
    await refresh();
  });
}

function revokeGrant(id: string) {
  void action(async () => {
    const currentPassword = password.value;
    password.value = '';
    await api.appConfig.revoke(props.serverId, props.app.id, id, currentPassword);
    if (!alive) return;
    preview.value = undefined;
    await refresh();
  });
}

onMounted(() => void action(refresh));
onUnmounted(() => {
  alive = false;
  password.value = '';
  overrides.value = '';
  preview.value = undefined;
});
</script>

<template>
  <div class="fixed inset-0 z-[200] flex items-end justify-center bg-black/60 sm:items-center sm:p-4">
    <section
      role="dialog"
      aria-modal="true"
      :aria-label="'Settings for ' + app.name"
      class="max-h-[92vh] w-full max-w-2xl space-y-4 overflow-auto rounded-xl border bg-card p-5 shadow-xl"
    >
      <header class="flex items-center justify-between gap-3">
        <h2 class="text-lg font-semibold">{{ app.name }} settings</h2>
        <Button variant="outline" :disabled="busy" @click="emit('close')">Close settings</Button>
      </header>
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <p v-if="message" role="status" class="text-sm">{{ message }}</p>
      <p v-if="busy" role="status" class="text-sm text-muted-foreground">Checking the app…</p>
      <template v-if="state">
        <div v-if="state.pending" class="space-y-2 rounded border p-3">
          <p>There is an unfinished change for {{ state.pending.service }}.</p>
          <Button variant="outline" :disabled="busy" @click="reconcile">Reconcile</Button>
        </div>
        <div v-else-if="state.services.length" class="space-y-3">
          <label class="block text-sm">
            Service
            <select
              v-model="service"
              class="block w-full rounded border bg-background p-2"
              :disabled="busy || !!rollback"
            >
              <option v-for="name in state.services" :key="name" :value="name">{{ name }}</option>
            </select>
          </label>
          <div v-if="rollback" class="flex items-center gap-2 text-sm">
            Restore the configuration before {{ new Date(rollback.createdAt).toLocaleString() }}
            <Button size="sm" variant="ghost" :disabled="busy" @click="rollback = undefined"
              >Cancel rollback</Button
            >
          </div>
          <template v-else>
            <p class="text-sm text-muted-foreground">
              Enter the Compose fields to change. Use a digest for image changes.
            </p>
            <CodeTextEditor
              v-model="overrides"
              format="yaml"
              label="Configuration overrides"
              :readonly="busy"
            />
            <label
              v-if="state.stored.length || grants.length || Object.keys(state.bindings[service] ?? {}).length"
              class="flex gap-2 text-sm"
            >
              <input v-model="replaceBindings" type="checkbox" :disabled="busy" />
              Replace this service’s secret files
            </label>
            <div v-if="replaceBindings" class="space-y-2">
              <p class="text-sm text-muted-foreground">The service reads these files from /run/secrets.</p>
              <div v-for="(binding, index) in bindings" :key="index" class="flex flex-wrap gap-2">
                <Input
                  v-model="binding.name"
                  aria-label="Secret file name"
                  placeholder="File name"
                  :disabled="busy"
                />
                <select
                  v-model="binding.source"
                  aria-label="Secret source"
                  class="rounded border bg-background p-2"
                  :disabled="busy"
                >
                  <option value="">Choose a source</option>
                  <option v-for="name in state.stored" :key="name" :value="'stored:' + name">
                    {{ name }}
                  </option>
                  <option v-for="item in grants" :key="item.id" :value="'vault:' + item.id">
                    {{ item.path }} · {{ item.field }} v{{ item.version }}
                  </option>
                </select>
                <Button variant="ghost" :disabled="busy" @click="bindings.splice(index, 1)">Remove</Button>
              </div>
              <Button
                variant="outline"
                :disabled="busy || bindings.length >= 16"
                @click="bindings.push({ name: '', source: '' })"
                >Add secret file</Button
              >
            </div>
          </template>
          <Button variant="outline" :disabled="busy" @click="review">Preview changes</Button>
          <div v-if="preview" class="space-y-2">
            <pre
              aria-label="Configuration changes"
              class="max-h-56 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 text-xs"
              >{{ diff }}</pre>
            <Button :disabled="busy" @click="apply">{{
              rollback ? 'Review rollback' : 'Apply changes'
            }}</Button>
          </div>
        </div>
        <p v-else class="text-sm text-muted-foreground">Start a managed service to edit its configuration.</p>
        <details v-if="state.history.length" class="border-t pt-3">
          <summary class="cursor-pointer">Configuration history</summary>
          <ul class="mt-2 space-y-2 text-sm">
            <li
              v-for="revision in state.history"
              :key="revision.id"
              class="flex items-center justify-between gap-2"
            >
              <span
                >{{ revision.service }} · {{ revision.state }} ·
                {{ new Date(revision.createdAt).toLocaleString() }}</span
              >
              <Button
                v-if="
                  state.canRollback &&
                  !state.pending &&
                  revision.state === 'applied' &&
                  state.services.includes(revision.service)
                "
                size="sm"
                variant="outline"
                :disabled="busy"
                @click="restore(revision)"
                >Restore previous</Button
              >
            </li>
          </ul>
        </details>
        <details v-if="state.vaultAvailable && state.canGrant" class="border-t pt-3">
          <summary class="cursor-pointer">Vault grants</summary>
          <div class="mt-3 space-y-2">
            <Input v-model="grant.path" aria-label="Vault path" placeholder="Vault path" :disabled="busy" />
            <Input v-model="grant.field" aria-label="Vault field" placeholder="Field" :disabled="busy" />
            <label class="block text-sm">
              Version
              <input
                v-model.number="grant.version"
                class="ml-2 rounded border bg-background p-1"
                type="number"
                min="1"
                :disabled="busy"
              />
            </label>
            <Input
              v-model="password"
              aria-label="Owner password"
              type="password"
              autocomplete="current-password"
              placeholder="Owner password"
              :disabled="busy"
            />
            <Button
              variant="outline"
              :disabled="busy || !grant.path || !grant.field || !password"
              @click="addGrant"
              >Grant access</Button
            >
            <ul class="space-y-2 text-sm">
              <li v-for="item in grants" :key="item.id" class="flex items-center justify-between gap-2">
                <span>{{ item.path }} · {{ item.field }} v{{ item.version }}</span>
                <Button variant="ghost" :disabled="busy || !password" @click="revokeGrant(item.id)"
                  >Revoke</Button
                >
              </li>
            </ul>
          </div>
        </details>
      </template>
    </section>
  </div>
</template>
