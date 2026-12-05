import { createRouter, createWebHistory } from 'vue-router';
import { verifySession, can, canAny } from '@/lib/auth';

const router = createRouter({
  history: createWebHistory(),
  scrollBehavior(to) {
    if (['#security', '#tools'].includes(to.hash))
      document.querySelector<HTMLElement>('main ' + to.hash)?.scrollIntoView({ block: 'start' });
    return false;
  },
  routes: [
    { path: '/welcome', component: () => import('@/views/WelcomeView.vue'), meta: { requiresAuth: true } },
    { path: '/', redirect: '/dashboard' },
    { path: '/join', component: () => import('@/views/AccountFlowView.vue') },
    { path: '/recover', component: () => import('@/views/AccountFlowView.vue') },
    { path: '/login', component: () => import('@/views/LoginView.vue') },
    {
      path: '/dashboard',
      component: () => import('@/views/DashboardView.vue'),
      meta: { requiresAuth: true },
    },
    { path: '/servers', component: () => import('@/views/ServersView.vue'), meta: { requiresAuth: true } },
    {
      path: '/inventory',
      component: () => import('@/views/InventoryView.vue'),
      meta: { requiresAuth: true },
    },
    { path: '/explorer', component: () => import('@/views/ExplorerView.vue'), meta: { requiresAuth: true } },
    {
      path: '/search',
      component: () => import('@/views/InventorySearchView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/servers/:id',
      component: () => import('@/views/ServerDetailView.vue'),
      meta: { requiresAuth: true },
    },
    { path: '/services', component: () => import('@/views/ServicesView.vue'), meta: { requiresAuth: true } },
    { path: '/apps', component: () => import('@/views/AppsView.vue'), meta: { requiresAuth: true } },
    { path: '/network', component: () => import('@/views/NetworkingView.vue'), meta: { requiresAuth: true } },
    { path: '/backups', component: () => import('@/views/BackupsView.vue'), meta: { requiresAuth: true } },
    { path: '/jobs', component: () => import('@/views/JobsView.vue'), meta: { requiresAuth: true } },
    { path: '/vault', component: () => import('@/views/ManagedVaultView.vue'), meta: { requiresAuth: true } },
    {
      path: '/automation',
      component: () => import('@/views/AutomationView.vue'),
      meta: { requiresAuth: true },
    },
    { path: '/settings', component: () => import('@/views/SettingsView.vue'), meta: { requiresAuth: true } },
    { path: '/:pathMatch(.*)*', component: () => import('@/views/NotFoundView.vue') },
  ],
});

router.beforeEach(async (to) => {
  if (!to.meta.requiresAuth && to.path !== '/login') return;
  const authenticated = await verifySession();
  if (to.meta.requiresAuth && !authenticated) return '/login';
  if (to.path === '/services' && authenticated && !can('services.read')) return '/dashboard';
  if (
    ['/inventory', '/explorer', '/search'].includes(to.path) &&
    authenticated &&
    (!canAny('inventory.read') || !canAny('servers.read'))
  )
    return '/dashboard';
  if (to.path === '/login' && authenticated) return '/dashboard';
});

export default router;
