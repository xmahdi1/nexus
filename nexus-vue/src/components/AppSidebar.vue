<script setup lang="ts">
import type { Ref } from 'vue';
import { computed, inject, onMounted, onUnmounted, ref } from 'vue';
import { api } from '@/lib/api';
import { featureFlags } from '@/lib/features';
import { useRoute, useRouter } from 'vue-router';
import { useI18n } from 'vue-i18n';
import {
  Bookmark,
  Clock,
  Globe,
  LayoutDashboard,
  LogOut,
  Moon,
  Package,
  Search,
  Server,
  Settings as SettingsIcon,
  Shield,
  Sun,
} from '@lucide/vue';
import { toolEnabled } from '@/lib/tool-preferences';
import { can, canAny, signOut } from '@/lib/auth';
import { toast } from 'vue-sonner';
import { applyTheme, getTheme, type Theme } from '@/lib/theme';

const emit = defineEmits<{ close: [] }>();

const { t } = useI18n();
const router = useRouter();
const route = useRoute();
const collapsed = inject<Ref<boolean>>('sidebarCollapsed')!;

const theme = ref<Theme>(getTheme());
const inventoryEnabled = computed(() => featureFlags.value.inventory);
let featureTimer: ReturnType<typeof setInterval> | undefined;
async function refreshFeatures() {
  await api.features().catch(() => undefined);
}
onMounted(() => {
  void refreshFeatures();
  featureTimer = setInterval(refreshFeatures, 30_000);
});
onUnmounted(() => {
  if (featureTimer) clearInterval(featureTimer);
});

const navItems = computed(() => [
  { to: '/dashboard', label: t('nav.dashboard'), icon: LayoutDashboard },
  { to: '/servers', label: t('nav.servers'), icon: Server },
  ...(inventoryEnabled.value && toolEnabled('inventory') && canAny('inventory.read') && canAny('servers.read')
    ? [
        { to: '/inventory', label: 'Inventory', icon: Server },
        { to: '/explorer', label: 'Explorer', icon: Server },
        { to: '/search', label: 'Search', icon: Search },
      ]
    : []),
  ...(can('services.read') && toolEnabled('services')
    ? [{ to: '/services', label: 'Services', icon: Bookmark }]
    : []),
  ...(toolEnabled('apps') &&
  ((can('templates.read') && can('compose.read')) || (canAny('deployments.read') && canAny('servers.read')))
    ? [{ to: '/apps', label: 'Apps', icon: Package }]
    : []),
  ...(canAny('servers.read') &&
  ((toolEnabled('proxy') && canAny('proxy.read') && canAny('proxy.manage')) ||
    (toolEnabled('firewall') && canAny('firewall.read') && canAny('network.read')))
    ? [{ to: '/network', label: 'Networking', icon: Globe }]
    : []),
  ...((featureFlags.value.ansible &&
    toolEnabled('ansible') &&
    (canAny('ansible.inventory.read') || canAny('ansible.projects.read'))) ||
  (featureFlags.value.github &&
    toolEnabled('github') &&
    (canAny('github.actions.read') || canAny('github.organizations.read')))
    ? [{ to: '/automation', label: 'Automation', icon: Server }]
    : []),
  ...(featureFlags.value.backups && toolEnabled('backups') && canAny('backups.read')
    ? [{ to: '/backups', label: 'Backups', icon: Server }]
    : []),
  ...((((toolEnabled('tasks') || toolEnabled('cron')) && canAny('logs.read')) ||
    (featureFlags.value.operationSupervision && toolEnabled('operations'))) &&
  canAny('jobs.read') &&
  canAny('servers.read')
    ? [{ to: '/jobs', label: 'Jobs', icon: Clock }]
    : []),
  ...(featureFlags.value.managedVault &&
  featureFlags.value.vault &&
  toolEnabled('vault') &&
  can('settings.manage') &&
  can('integrations.manage')
    ? [{ to: '/vault', label: 'Vault', icon: Shield }]
    : []),
  { to: '/settings', label: t('nav.settings'), icon: SettingsIcon },
]);

function isActive(to: string) {
  return to === '/dashboard' ? route.path === '/dashboard' : route.path.startsWith(to);
}

function toggleTheme() {
  const next: Theme = theme.value === 'dark' ? 'light' : 'dark';
  theme.value = next;
  applyTheme(next);
}

async function handleLogout() {
  try {
    await signOut();
    router.push('/login');
  } catch {
    toast.error('Could not revoke this session. Check the connection and try signing out again.');
  }
}

function handleNav() {
  emit('close');
}
</script>

<template>
  <aside
    :class="[
      'flex flex-col h-dvh bg-sidebar border-r transition-all duration-200 shrink-0',
      collapsed ? 'w-14' : 'w-56',
    ]"
  >
    <div class="flex items-center gap-2 px-3 py-3 border-b h-12">
      <img src="/logo.svg" alt="Nexus" class="h-8 w-8 shrink-0 rounded-lg bg-white object-contain" />
      <div v-if="!collapsed" class="flex flex-col leading-tight overflow-hidden">
        <span class="text-sm font-semibold truncate">{{ t('app.name') }}</span>
        <span class="text-[10px] text-muted-foreground truncate">{{ t('app.tagline') }}</span>
      </div>
    </div>

    <nav class="flex-1 px-2 py-2 space-y-0.5 overflow-y-auto">
      <RouterLink
        v-for="item in navItems"
        :key="item.to"
        :to="item.to"
        :class="[
          'flex items-center gap-2 rounded-md px-2 py-2 text-sm font-medium transition-colors',
          isActive(item.to)
            ? 'bg-sidebar-accent text-sidebar-accent-foreground'
            : 'text-sidebar-foreground hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground',
        ]"
        @click="handleNav"
      >
        <component :is="item.icon" class="h-4 w-4 shrink-0" />
        <span v-if="!collapsed" class="truncate">{{ item.label }}</span>
      </RouterLink>
    </nav>

    <div class="border-t px-2 py-2 space-y-0.5 shrink-0">
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-2 py-2 text-sm text-sidebar-foreground hover:bg-sidebar-accent/50 transition-colors"
        @click="toggleTheme"
      >
        <Sun v-if="theme === 'dark'" class="h-4 w-4 shrink-0" />
        <Moon v-else class="h-4 w-4 shrink-0" />
        <span v-if="!collapsed">{{
          theme === 'dark' ? t('settings.themeLight') : t('settings.themeDark')
        }}</span>
      </button>
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-2 py-2 text-sm text-sidebar-foreground hover:bg-sidebar-accent/50 transition-colors"
        @click="handleLogout"
      >
        <LogOut class="h-4 w-4 shrink-0" />
        <span v-if="!collapsed">{{ t('nav.logout') }}</span>
      </button>
    </div>
  </aside>
</template>
