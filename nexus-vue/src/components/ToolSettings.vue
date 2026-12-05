<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { api, type ManagedTool, type ToolSettingsState } from '@/lib/api';
import { can } from '@/lib/auth';
import { toolCatalog, toolEnabled, setToolEnabled, resetTools } from '@/lib/tool-preferences';
import Button from '@/components/ui/Button.vue';

const state = ref<ToolSettingsState>();
const pending = ref(false),
  error = ref('');
const canManage = computed(() => can('settings.manage'));
const modules: { id: ManagedTool; label: string; description: string }[] = [
  { id: 'ansible', label: 'Ansible', description: 'Inventory, projects and playbook runs' },
  { id: 'github', label: 'GitHub', description: 'Connections, workflows and runner management' },
  { id: 'backups', label: 'Backups', description: 'Guided policies, schedules and recovery' },
  { id: 'vault', label: 'Vault', description: 'Vault connections and scoped secret access' },
  {
    id: 'inventory',
    label: 'Server inventory',
    description: 'Discovery, Explorer, search and infrastructure reports',
  },
];
async function load() {
  if (!canManage.value) return;
  try {
    state.value = await api.toolSettings.read();
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Tool settings unavailable.';
  }
}
async function change(tool: ManagedTool, enabled: boolean) {
  if (!state.value || pending.value || !canManage.value) return;
  pending.value = true;
  error.value = '';
  try {
    state.value = await api.toolSettings.update(tool, state.value.revision, enabled);
    if (enabled) setToolEnabled(tool, true);
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Could not save tool settings.';
    await load();
  } finally {
    pending.value = false;
  }
}
onMounted(load);
function runtimeMessage(tool: ManagedTool) {
  const status = state.value?.managed?.[tool];
  if (!status) return '';
  if (status.state === 'ready') return status.version ? `Ready · ${status.version}` : 'Ready';
  if (status.state === 'stopping') return tool === 'vault' ? 'Stopping' : 'Finishing active runs';
  if (status.state === 'disabled') return 'Off';
  if (status.reason === 'uninitialized') return 'Set up Vault';
  if (status.reason === 'sealed') return 'Sealed';
  if (status.state === 'preparing') return 'Preparing';
  if (status.reason === 'operation_uncertain') return 'Change unconfirmed. Refresh to check.';
  if (status.reason === 'health_check') return 'Health check failed';
  return 'Runtime unavailable';
}
</script>
<template>
  <section
    id="tools"
    aria-label="Tool settings"
    class="bg-card border rounded-xl p-5 sm:p-6 space-y-4 scroll-mt-4"
  >
    <h2 class="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Tools</h2>
    <section v-if="canManage" aria-label="Tool availability" class="space-y-3">
      <h3 class="font-medium">Available on this Nexus</h3>
      <p class="text-sm text-muted-foreground">
        Enable tools here without restarting Nexus. These choices apply to everyone; existing permissions
        still apply. Disabling a tool stops new work and keeps its saved configuration and history.
      </p>
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <Button v-if="error || state?.managed" variant="outline" :disabled="pending" @click="load"
        >Refresh tool settings</Button
      >
      <div class="grid sm:grid-cols-2 gap-3">
        <div v-for="tool in modules" :key="tool.id" class="border rounded p-3">
          <label class="flex items-start gap-3">
            <input
              type="checkbox"
              :checked="state?.tools[tool.id] ?? false"
              :disabled="pending || !state"
              :aria-label="'Enable ' + tool.label"
              @change="change(tool.id, ($event.target as HTMLInputElement).checked)"
            />
            <span
              ><span class="block text-sm font-medium">{{ tool.label }}</span
              ><span class="block text-xs text-muted-foreground">{{ tool.description }}</span
              ><span v-if="runtimeMessage(tool.id)" class="block text-xs mt-1" role="status">{{
                runtimeMessage(tool.id)
              }}</span></span
            >
          </label>
          <Button
            v-if="
              state?.managed?.[tool.id]?.state === 'degraded' && state.managed[tool.id]?.reason !== 'sealed'
            "
            size="sm"
            variant="outline"
            class="mt-2"
            :disabled="pending"
            @click="change(tool.id, state!.tools[tool.id])"
            >Apply {{ tool.label }} setting</Button
          >
          <RouterLink
            v-if="
              tool.id === 'vault' && state?.managed?.vault && state.tools.vault && can('integrations.manage')
            "
            class="inline-flex mt-2 text-sm underline"
            to="/vault"
            >Open Vault</RouterLink
          >
        </div>
      </div>
    </section>
    <div class="flex flex-wrap gap-2 justify-between items-center">
      <h3 class="font-medium">Personal navigation</h3>
      <Button variant="outline" @click="resetTools">Show all tools</Button>
    </div>
    <p class="text-sm text-muted-foreground">
      Choose which tools appear in navigation and server tabs. Saved for your account in this browser. Hiding
      a tool here does not change its availability for other users or stop running work.
    </p>
    <div class="grid sm:grid-cols-2 gap-3">
      <label v-for="tool in toolCatalog" :key="tool.id" class="flex items-start gap-3 border rounded p-3"
        ><input
          type="checkbox"
          :checked="toolEnabled(tool.id)"
          :aria-label="'Show ' + tool.label"
          @change="setToolEnabled(tool.id, ($event.target as HTMLInputElement).checked)"
        /><span
          ><span class="block text-sm font-medium">{{ tool.label }}</span
          ><span class="block text-xs text-muted-foreground">{{ tool.description }}</span></span
        ></label
      >
    </div>
  </section>
</template>
