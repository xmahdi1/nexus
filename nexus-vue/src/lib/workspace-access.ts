import { can } from './auth';
import { toolEnabled } from './tool-preferences';

export function canReadApps(server: string) {
  return toolEnabled('apps') && can('deployments.read', server) && can('secrets.use', server);
}

export function canReadProxy(server: string) {
  return (
    toolEnabled('proxy') &&
    can('proxy.read', server) &&
    can('proxy.manage', server) &&
    can('secrets.use', server)
  );
}

export function canReadFirewall(server: string) {
  return (
    toolEnabled('firewall') &&
    can('firewall.read', server) &&
    can('network.read', server) &&
    can('secrets.use', server)
  );
}

export function canReadCron(server: string) {
  return (
    toolEnabled('cron') && can('jobs.read', server) && can('logs.read', server) && can('secrets.use', server)
  );
}
