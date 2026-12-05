<script setup lang="ts">
import { computed } from 'vue';
import { can } from '@/lib/auth';
import { toolEnabled } from '@/lib/tool-preferences';
import AppLayout from '@/components/AppLayout.vue';
import BackupsWorkspace from '@/components/BackupsWorkspace.vue';
import Button from '@/components/ui/Button.vue';
import { useWorkspaceServer } from '@/composables/useWorkspaceServer';

const local = computed(() => can('backups.nexus.manage') && can('backups.read'));
const { choices, selected, unavailable, error, load } = useWorkspaceServer(
  (id) => can('backups.read', id),
  () => local.value,
);
</script>
<template>
  <AppLayout
    ><div class="max-w-6xl mx-auto space-y-5">
      <div class="flex justify-between">
        <div>
          <h1 class="text-2xl font-semibold">Backups</h1>
          <p class="text-muted-foreground">Manage backups for Nexus and your servers.</p>
        </div>
        <Button variant="outline" @click="load">Refresh backup targets</Button>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-if="!toolEnabled('backups')">Enable Backups in Settings → Tools to show this workspace.</p>
      <template v-else
        ><label class="block text-sm"
          >Backup target<select
            v-model="selected"
            aria-label="Backup target"
            class="block w-full border rounded p-2 bg-background"
          >
            <option value="">Choose target</option>
            <option v-if="local" value="nexus">Nexus recovery data</option>
            <option v-for="server in choices" :key="server.id" :value="server.id">
              {{ server.name }} · {{ server.host }}
            </option>
          </select></label
        >
        <p v-if="!local && !choices.length" class="text-sm">
          Assign a scoped backup role to a registered server, or the global Nexus backup administrator role
          for Nexus recovery data.
        </p>
        <p v-else-if="unavailable" class="text-sm" role="status">That backup target is unavailable.</p>
        <BackupsWorkspace
          v-if="selected"
          :key="selected"
          :server-id="selected === 'nexus' ? undefined : selected"
          :server-name="selected === 'nexus' ? 'Nexus' : choices.find((s) => s.id === selected)?.name"
        />
      </template></div
  ></AppLayout>
</template>
