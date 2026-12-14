import {
  applyToolSettings,
  beginFeatureRead,
  failFeatureRead,
  featureSession,
  finishFeatureRead,
  type FeatureInput,
} from './features';

export type ManagedTool = 'ansible' | 'github' | 'backups' | 'vault' | 'inventory';
export interface ToolSettingsState {
  revision: number;
  tools: Record<ManagedTool | 'jobSupervision' | 'operationSupervision', boolean>;
  managed?: Partial<
    Record<ManagedTool, { requested: boolean; state: string; version: string; reason: string }>
  >;
}

export interface GitHubOrganization {
  id: string;
  serverId: string;
  login: string;
  organizationId: number;
  clientId: string;
  installationId: number;
  disabled: boolean;
  createdAt: string;
}
export interface GitHubOrganizationChange {
  id: string;
  connectionId: string;
  kind: 'registration' | 'runner_remove';
  state: string;
  resourceId: number;
  expiresAt: string | null;
  createdAt: string;
}
export interface GitHubOrganizationResult {
  change: GitHubOrganizationChange;
  credential: { token: string; expiresAt: string } | null;
  automaticRetryAllowed: false;
}
export interface GitHubWebhookInfo {
  configured: boolean;
  disabled: boolean;
  path: string;
  createdAt: string;
}
export interface GitHubRunObservation {
  connectionId: string;
  runId: number;
  runAttempt: number;
  workflowId: number;
  status: string;
  conclusion: string;
  headSha: string;
  sourceUpdatedAt: string;
  receivedAt: string;
}
export interface GitHubProviderRunner {
  id: number;
  name: string;
  os: string;
  status: 'online' | 'offline';
  busy: boolean;
  ephemeral: boolean;
  version: string;
  labels: Array<{ name: string; type: string }>;
}
export interface GitHubChange {
  id: string;
  connectionId: string;
  kind: 'runner_remove' | 'workflow_edit';
  state: string;
  phase: string;
  resourceId: number;
  branch: string;
  commitSha: string;
  pullNumber: number;
  createdAt: string;
}
export interface GitHubWorkflowFile {
  baseBranch: string;
  baseSha: string;
  blobSha: string;
  path: string;
  content: string;
  missing?: boolean;
}
export interface GitHubWorkflowEdit extends GitHubWorkflowFile {
  title: string;
  requestId: string;
}
export interface GitHubConnection {
  id: string;
  serverId: string;
  owner: string;
  name: string;
  repositoryId: number;
  clientId: string;
  installationId: number;
  disabled: boolean;
  createdAt: string;
}
export interface GitHubWorkflow {
  id: number;
  name: string;
  path: string;
  state: string;
}
export interface GitHubSubmission {
  id: string;
  connectionId: string;
  state: string;
  workflowId: number;
  ref: string;
  runId: number;
  createdAt: string;
}
export interface GitHubCancellation {
  id: string;
  connectionId: string;
  runId: number;
  runAttempt: number;
  state: string;
  createdAt: string;
}
export interface GitHubArtifact {
  id: number;
  name: string;
  size_in_bytes: number;
  expired: boolean;
  workflow_run: { id: number; repository_id: number };
}
export interface GitHubRun {
  run_attempt: number;
  id: number;
  workflow_id: number;
  status: string;
  conclusion: string | null;
  head_sha: string;
  head_branch: string;
  event: string;
}
export interface GitHubJob {
  id: number;
  run_id: number;
  name: string;
  status: string;
  conclusion: string | null;
}
export interface GitHubPipelineActivity {
  installed: boolean;
  runs: GitHubRun[];
  selected?: GitHubRun;
  jobs: (GitHubJob & {
    steps: { number: number; name: string; status: string; conclusion: string | null }[];
  })[];
}
export type BackupSourceKind =
  | 'nexus'
  | 'files'
  | 'sqlite'
  | 'docker-volume'
  | 'docker-bind'
  | 'postgres'
  | 'mysql'
  | 'mariadb'
  | 'mongodb';
export interface BackupDatabase {
  host?: string;
  port?: number;
  name?: string;
  user?: string;
  password?: string;
  containerEnvironment?: boolean;
}
export interface BackupSource {
  kind: BackupSourceKind;
  label: string;
  path?: string;
  containerId?: string;
  volume?: string;
  database?: BackupDatabase;
}
export interface BackupRepository {
  kind: 'local' | 's3';
  location: string;
  password: string;
  accessKey?: string;
  secretKey?: string;
  region?: string;
  sessionToken?: string;
  bucketLookup?: 'auto' | 'path' | 'dns';
}
export interface BackupTiming {
  mode: 'manual' | 'once' | 'interval';
  at?: string;
  intervalMinutes?: number;
}
export interface BackupDefinition {
  name: string;
  repository: BackupRepository;
  sources: BackupSource[];
  timing: BackupTiming;
  runtimeSeconds: number;
  exportLimitGiB: number;
  allowLiveFiles: boolean;
}
export interface BackupCandidate {
  id: string;
  source: BackupSource;
  consistency: string;
  state: string;
  note: string;
}
export interface BackupDiscovery {
  sources: BackupCandidate[];
  tools: Record<string, boolean>;
  truncated: boolean;
}
export interface BackupPolicy {
  id: string;
  serverId: string;
  name: string;
  actorId: string;
  mode: string;
  intervalMinutes: number;
  nextAt?: string;
  enabled: boolean;
  archived: boolean;
  lastRunId?: string;
  lastState: string;
  lastSuccessAt?: string;
  lastCheckAt?: string;
  lastRestoreAt?: string;
  createdAt: string;
  sourceKinds: string[];
  repositoryKind: string;
  repository: { kind: string; location: string; region?: string };
  sources: Array<Pick<BackupSource, 'kind' | 'label' | 'path' | 'containerId' | 'volume'>>;
}
export interface BackupRun extends SupervisedRun {
  action: string;
  policyId: string;
  stagingClean: boolean;
}
export interface BackupRetention {
  keepLast: number;
  inventoryDigest: string;
  removeIds: string[];
  keptCount: number;
  unclassifiedCount: number;
}
export interface BackupSettings {
  policyId?: string;
  keepLast: number;
  maxAgeMinutes: number;
  verifyAfterDays: number;
}
export interface BackupCoverage {
  scannedAt: string;
  truncated: boolean;
  watchGaps: boolean;
  items: Array<{
    candidate: BackupCandidate;
    state: string;
    policyIds: string[];
    lastSuccessAt?: string;
  }>;
}
export interface BackupHealth {
  observedAt: string;
  policies: Array<{
    policyId: string;
    name: string;
    state: string;
    settings: BackupSettings;
    issues: Array<{ code: string; severity: string }>;
    lastSuccessAt?: string;
    lastRestoreAt?: string;
  }>;
  alerts: Array<{
    id: string;
    policyId: string;
    code: string;
    severity: string;
    state: string;
    firstSeenAt: string;
    lastSeenAt: string;
    resolvedAt?: string;
  }>;
  coverage?: BackupCoverage;
}
export interface BackupResult {
  state: string;
  phase?: string;
  snapshotId?: string;
  files?: number;
  bytes?: number;
  snapshots?: Array<{ id: string; time: string }>;
  restorePath?: string;
  verified: boolean;
  retention?: BackupRetention;
}
export interface BackupObservation extends RunObservation {
  run: BackupRun;
  result?: BackupResult | null;
}
export type BackupAction = 'install' | 'init' | 'backup' | 'snapshots' | 'check' | 'restore' | 'verify';
export interface AnsibleProject {
  id: string;
  serverId: string;
  name: string;
  createdBy: string;
  createdAt: string;
  archived: boolean;
}
export interface AnsibleRevision {
  sourceConnectionId?: string;
  sourceRepositoryId?: number;
  sourceCommitSha?: string;
  id: string;
  projectId: string;
  serverId: string;
  digest: string;
  createdBy: string;
  createdAt: string;
}
export interface AnsibleVariable {
  name: string;
  kind: 'string' | 'integer' | 'boolean' | 'choice' | 'vault';
  required: boolean;
  choices?: string[];
}
export interface AnsibleCollectionLock {
  namespace: string;
  name: string;
  version: string;
  sha256: string;
}
export interface AnsibleProjectTemplate {
  id: string;
  serverId: string;
  name: string;
  digest: string;
  archived: boolean;
  createdAt: string;
}
export interface AnsibleBundle {
  collections?: AnsibleCollectionLock[];
  main: string;
  files: Record<string, string>;
  variables: AnsibleVariable[];
}
export interface AnsibleVaultReference {
  grantId?: string;
  serverId: string;
  mount: string;
  path: string;
  field: string;
  version: number;
}
export interface AnsibleVaultGrant {
  id: string;
  path: string;
  field: string;
  version: number;
}
export interface AnsiblePlanOptions {
  mode: 'syntax' | 'check' | 'apply';
  tags: string[];
  skipTags: string[];
  verbosity: number;
  timeoutSeconds: number;
  vaultPassword?: AnsibleVaultReference;
}
export interface AnsiblePlan {
  presetId?: string;
  id: string;
  projectId: string;
  revisionId: string;
  serverId: string;
  actorId: string;
  digest: string;
  state: string;
  approvedBy?: string;
  createdAt: string;
  expiresAt: string;
  approvedAt?: string;
}
export interface AnsiblePlanView extends AnsiblePlan {
  groupId: string;
  revisionDigest: string;
  targets: Array<{ serverId: string; host: string; user: string; port: number }>;
  variableNames: string[];
  variables?: Record<string, unknown>;
  options: AnsiblePlanOptions;
}
export interface RunnerProfile {
  url: string;
  name: string;
  labels: string[];
  group: string;
  lifetimeSeconds: number;
}
export interface AnsibleQueueEntry {
  id: string;
  serverId: string;
  planId: string;
  actorId: string;
  state: 'waiting' | 'admitted' | 'cancelled' | 'blocked' | 'expired';
  detail: string;
  afterRunId?: string;
  notBefore: string;
  expiresAt: string;
  createdAt: string;
  admittedAt?: string;
}
export interface AnsibleSchedule {
  id: string;
  serverId: string;
  name: string;
  presetId: string;
  actorId: string;
  intervalMinutes: number;
  nextAt: string;
  enabled: boolean;
  pendingPlanId?: string;
  lastState: string;
  createdAt: string;
}
export interface AnsiblePreset {
  id: string;
  serverId: string;
  name: string;
  digest: string;
  createdBy: string;
  createdAt: string;
  archived: boolean;
}
export interface AnsiblePresetSelection {
  name: string;
  projectId: string;
  revisionId: string;
  revisionDigest: string;
  groupId: string;
  serverIds: string[];
  options: AnsiblePlanOptions;
}
export interface AnsibleTaskResult {
  task: number;
  serverId: string;
  status: 'ok' | 'changed' | 'failed' | 'ignored' | 'unreachable' | 'skipped';
  startedMs: number;
  durationMs: number;
}
export interface AnsibleExecutionResult {
  stage?: string;
  state: string;
  exitCode: number;
  version: string;
  hosts: Record<string, Record<string, number>>;
  tasks: AnsibleTaskResult[];
  tasksTruncated: boolean;
}
export interface AnsibleRunObservation extends RunObservation {
  result?: AnsibleExecutionResult | null;
}
export interface AnsibleInventoryToken {
  id: string;
  groupId: string;
  createdAt: string;
  expiresAt: string;
}
export interface AnsibleInventoryPreview {
  revision: string;
  groups: Record<string, string>;
  inventory: {
    _meta: {
      hostvars: Record<
        string,
        { ansible_host: string; ansible_port: number; ansible_user: string; nexus_server_id: string }
      >;
    };
  };
}
export interface ResourceAnnotations {
  label: string;
  revision: number;
  pinned: boolean;
}
export interface InventoryRelationship {
  evidence?: {
    confidence: 'observed' | 'unknown';
    description?: string;
    run?: {
      id: string;
      status: string;
      startedAt: string;
      finishedAt: string | null;
      sourceStatus?: string;
      collectedAt?: string;
    };
  };
  id: string;
  serverId: string;
  sourceId: string;
  targetId: string;
  sourceName: string;
  targetName: string;
  kind: string;
  source: string;
  dataState: string;
  firstSeenAt: string;
  lastVerifiedAt: string;
}
export interface ExplorerResource {
  id: string;
  serverId: string;
  kind: string;
  displayName: string;
  source: string;
  lastRunId: string;
  dataState: string;
  lastVerifiedAt: string;
  details: unknown;
  subnet?: string;
  annotations?: ResourceAnnotations;
}
export type ImpactResource = Pick<
  ExplorerResource,
  'id' | 'serverId' | 'kind' | 'displayName' | 'dataState' | 'lastVerifiedAt' | 'annotations'
>;
export interface InventoryImpactItem {
  dependent: ImpactResource;
  relationship: InventoryRelationship;
  basis: 'containment' | 'reference';
}
export interface InventoryImpactPage {
  resource: ImpactResource;
  items: InventoryImpactItem[];
  next: string;
  supported: boolean;
  warnings: string[];
  sources: InventorySourceResult[];
  collectedAt: string | null;
  collectionStatus: string;
  freshnessMinutes: number;
}
export interface InfrastructureMap {
  root: string;
  resources: (ImpactResource & { depth: number; serverName: string; facts?: string })[];
  links: {
    from: string;
    to: string;
    kind: string;
    source: string;
    state: string;
    addressOnly?: boolean;
    proxmoxMatch?: boolean;
  }[];
  limited: boolean;
  addressLimited: boolean;
  markdown?: string;
}
export interface ExplorerHost {
  id: string;
  name: string;
  tags: string;
  environment?: string;
  collectionStatus: string;
  collectionWarning: string;
  collectedAt: string | null;
  freshnessMinutes: number;
  sources: InventorySourceResult[];
}
export interface ExplorerViewSettings {
  pinnedOnly?: boolean;
  serverId: string;
  mode: 'table' | 'tree' | 'graph';
  layer: 'all' | 'network' | 'virtualization' | 'runtime' | 'storage' | 'proxy' | 'applications';
  state: 'all' | 'fresh' | 'stale' | 'retired';
  groupBy: 'host' | 'environment' | 'subnet';
  zoom: number;
}
export type SavedExplorerView =
  | { id: string; unavailable: true }
  | (ExplorerViewSettings & { id: string; name: string; unavailable?: false });
export interface ExplorerPage {
  items: ExplorerResource[];
  hosts: ExplorerHost[];
  relationships: InventoryRelationship[];
  next: string;
  hostsNext: string;
  linksLimited: boolean;
}
export interface InventorySearchItem extends ExplorerResource {
  matchedFields: string[];
  sharedLabel?: string;
  reportTags?: string;
}
export interface InventorySearchHost extends ExplorerHost {
  address: string;
  matchedFields: string[];
  reportTags?: string;
}
export interface InventorySearchRepository {
  id: string;
  serverId: string;
  owner: string;
  name: string;
  repositoryId: number;
  url: string;
  createdAt: string;
  matchedFields: string[];
  imports: {
    projectId: string;
    projectName: string;
    revisionId: string;
    commitSha: string;
    createdAt: string;
  }[];
  importsLimited: boolean;
}
export interface SavedInventorySearch {
  id: string;
  name: string;
  query: string;
}

export interface InventorySearchPage {
  repositories: InventorySearchRepository[];
  query: string;
  items: InventorySearchItem[];
  hosts: InventorySearchHost[];
  relationships: InventoryRelationship[];
  next: string;
  scanned: number;
  unsupportedKinds: number;
  linksLimited: boolean;
}
export interface InventoryChange {
  id: number;
  serverId: string;
  runId: string;
  resourceId: string;
  kind: string;
  at: string;
  before?: { name: string; details: unknown };
  after?: { name: string; details: unknown };
}
export interface InventoryPolicyInput {
  enabled: boolean;
  passiveNeighbors: boolean;
  tailnetPeers?: boolean;
  pfsenseNetwork?: boolean;
  pfsenseSources?: {
    dns: boolean;
    unbound: boolean;
    keaIpv4: boolean;
    keaIpv6: boolean;
    filter: boolean;
  };
  intervalMinutes: number;
  freshnessMinutes: number;
  retentionDays: number;
  revision: number;
}
export interface InventoryPolicy extends InventoryPolicyInput {
  pfsenseNetwork: boolean;
  actorId: string;
  nextRunAt: string;
  failureCount: number;
  lastStatus: string;
  updatedAt: string;
}
export interface InventorySourceResult {
  runId: string;
  source: string;
  status: string;
  collectedAt: string;
}
export interface InventoryDocumentMetadata {
  summary: string;
  purpose: string;
  owner: string;
  environment: string;
  tags: string;
}
export interface InventoryDocumentNotes {
  notes: string;
  revision: number;
  metadata?: InventoryDocumentMetadata;
  sections?: InventoryDocumentSections;
}
export interface InventoryDocumentSections {
  accessNotes: string;
  maintenanceWindows: string;
  knownIssues: string;
  disasterRecovery: string;
}
export interface InventoryDocumentRevisionInfo {
  revision: number;
  updatedAt: string;
}
export interface InventoryDocumentRevision extends InventoryDocumentRevisionInfo {
  notes: string;
  metadata?: InventoryDocumentMetadata;
  sections?: InventoryDocumentSections;
}
export interface InventoryDocumentHistory {
  items: InventoryDocumentRevisionInfo[];
  before?: number;
  selected?: InventoryDocumentRevision;
}
export interface InventoryDocument {
  serverName: string;
  manual: InventoryDocumentNotes;
  resources: Array<{
    id: string;
    kind: string;
    displayName: string;
    source: string;
    dataState: string;
    lastVerifiedAt: string;
    details: unknown;
  }>;
  limited: boolean;
  context?: {
    scope: string;
    resources: InventoryDocument['resources'];
    relationships: InventoryRelationship[];
    limited: boolean;
  };
  collectionStatus?: string;
  collectionWarning?: string;
  markdown: string;
}
export interface AccountUser {
  id: string;
  username: string;
  displayName: string;
  email: string | null;
  status: string;
  admitted: boolean;
  mfaEnabled: boolean;
  recoveryRequired: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}
export interface RecoveryResult {
  ok: boolean;
  recoveryCodes: string[];
}
export interface MFAEnrollment {
  secret: string;
  uri: string;
  setupToken: string;
}
export interface InviteInput {
  username: string;
  displayName: string;
  email: string;
  roleId: string;
  scopeType: string;
  scopeId: string;
  expiresHours: number;
  currentPassword: string;
}
export interface DeviceSession {
  id: string;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  deviceLabel: string;
  clientIP: string;
}

export interface ProxmoxInventoryProfile {
  configured: boolean;
  cluster: boolean;
  guestTopology: boolean;
  guestSnapshots: boolean;
  customCa: boolean;
  node?: string;
  tlsName?: string;
  revision?: string;
}

export interface ProxmoxInventoryInput {
  node: string;
  cluster: boolean;
  guestTopology: boolean;
  guestSnapshots: boolean;
  tlsName: string;
  caPem: string;
  keepCa: boolean;
  tokenId: string;
  secret: string;
  revision?: string;
}

interface ApplianceInventoryProfile {
  configured: boolean;
  revision: string;
  address: string;
  port: number;
  tlsName: string;
  customCa: boolean;
}

export type OPNsenseInventoryProfile = ApplianceInventoryProfile & {
  unboundDns: boolean;
  keaIpv4: boolean;
  keaIpv6: boolean;
  firewallRules: boolean;
  dnsmasqDhcp: boolean;
};

export type OPNsenseInventoryInput = Omit<OPNsenseInventoryProfile, 'configured' | 'customCa'> & {
  caPem: string;
  keepCa: boolean;
  apiKey: string;
  apiSecret: string;
};

export type DNSApplianceProfile = ApplianceInventoryProfile & { zones?: string[] };
export type DNSApplianceProvider = 'pihole' | 'adguard' | 'powerdns';

export type DNSApplianceInput = Omit<DNSApplianceProfile, 'configured' | 'customCa'> & {
  caPem: string;
  keepCa: boolean;
  password: string;
  username?: string;
};

export type TailnetProvider = 'tailscale' | 'headscale';
export type TailnetProfile = ApplianceInventoryProfile & { tailnet: string; clientId: string };
export type TailnetInput = Pick<TailnetProfile, 'revision'> &
  Partial<Pick<TailnetProfile, 'address' | 'port' | 'tlsName' | 'tailnet' | 'clientId'>> & {
    caPem?: string;
    keepCa?: boolean;
    credential: string;
  };

export interface OperationInspection {
  id: string;
  state: string;
  action: string;
  actorId: string;
  serverId: string;
  resourceType: string;
  resourceId: string;
  startedAt: string;
  completedAt: string | null;
  remoteStateVerified: boolean;
  automaticRetryAllowed: boolean;
  guidance: string;
}

export interface VaultProfile {
  serverId?: string;
  port: number;
  tlsName: string;
  caPem: string;
  namespace: string;
}
export interface VaultConnection {
  configured: boolean;
  profile?: VaultProfile;
}
export interface VaultAccessInput {
  token: string;
  name?: string;
  paths?: string[];
}
export interface VaultAdminField {
  key: string;
  label: string;
  kind: string;
  required: boolean;
  choices?: string[];
}
export interface VaultAdminOperation {
  id: string;
  group: string;
  label: string;
  notice: string;
  fields: VaultAdminField[];
  permissions: string[];
  mutation: boolean;
  sensitive: boolean;
}
export interface VaultAdminResult {
  dataJson: string;
  revision?: string;
  redacted?: boolean;
  automaticRetryAllowed: false;
}
export interface VaultAccessResult {
  methods?: { path: string; type: string; description: string; defaultTTL?: number; maxTTL?: number }[];
  policies?: string[];
  name?: string;
  policy?: string;
  redacted?: boolean;
  capabilities?: Record<string, string[]>;
}
export interface VaultKVInput {
  token: string;
  mount: string;
  path: string;
  version?: number;
  dataJson?: string;
}

export interface VaultRestoreStatus {
  operationId?: string;
  state: 'idle' | 'submitted' | 'unconfirmed' | 'reviewed' | 'rejected';
}

export interface ManagedVaultConnection {
  id: string;
  serverId: string;
  workload: string;
  kind: 'systemd' | 'compose';
  appId?: string;
  path: string;
  state: 'preparing' | 'ready' | 'degraded' | 'revoked';
  revision: number;
  expiresAt: string;
  connected: boolean;
  cleanupPending: boolean;
}
export interface VaultComposeTarget {
  project: string;
  service: string;
  fingerprint: string;
}
export interface VaultKVResult {
  keys?: string[];
  metadata?: { version: number };
  dataJson?: string;
  automaticRetryAllowed: false;
}
export interface VaultObservation {
  health: { initialized: boolean; sealed: boolean; standby: boolean; status: number };
  mounts: { path: string; type: string; description: string; version: string }[];
  mountsStatus: string;
}

const BASE = '/api';

export interface ApiError {
  error: string;
  code: string;
}

export interface GeneratedKey {
  publicKey: string;
  privateKey: string;
}

export interface ConnectionTestResult {
  ok: boolean;
  latencyMs: number;
  error?: string;
}

export interface Server {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  publicKey: string;
  fingerprint: string;
  tags: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateServerInput {
  name: string;
  host: string;
  port: number;
  username: string;
  publicKey: string;
  privateKey: string;
}

export interface Process {
  pid: number;
  name: string;
  cpu: number;
  memory: number;
}

export interface Metrics {
  cpu: number;
  memTotal: number;
  memUsed: number;
  swapTotal: number;
  swapUsed: number;
  diskTotal: number;
  diskUsed: number;
  load1: number;
  load5: number;
  load15: number;
  netRxRate: number;
  netTxRate: number;
  uptime: string;
  os: string;
  kernel: string;
  processes: Process[];
}

export interface Container {
  id: string;
  name: string;
  image: string;
  status: 'running' | 'exited' | 'paused';
  state: string;
  ports: string;
  cpu: number;
  mem: string;
}

export interface FileEntry {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  modTime: string;
  mode: string;
}

export interface ProxyRule {
  id: string;
  serverId: string;
  domain: string;
  target: string;
  proxyType: 'nginx' | 'caddy';
  sslEnabled: boolean;
  createdAt: string;
  advanced?: boolean;
  pending?: boolean;
}

export interface AdvancedProxyRoute {
  path: string;
  match: 'exact' | 'prefix';
  upstreams?: string[];
  balance?: 'round_robin' | 'least_conn';
  connectTimeout?: number;
  readTimeout?: number;
  webSocket?: boolean;
  health?: { mode: 'active' | 'passive'; path?: string; interval: number; failures: number };
  headers?: Record<string, string>;
  redirect?: string;
  redirectStatus?: number;
}

export interface AdvancedProxyRule {
  engine: 'nginx' | 'caddy';
  domain: string;
  tls: 'http' | 'automatic' | 'certificate';
  certificate?: string;
  routes: AdvancedProxyRoute[];
}

export interface AdvancedProxyInput {
  id?: string;
  action: 'create' | 'update' | 'delete';
  rule: AdvancedProxyRule;
  review?: string;
}

export interface AdvancedProxyReview {
  id: string;
  before: string;
  after: string;
  review: string;
  certificate?: { name: string; expiresAt: string };
}

export interface Service {
  id: string;
  name: string;
  url: string;
  icon: string;
  description: string;
  category: string;
  color: string;
  sortOrder: number;
  createdAt: string;
}

export interface ServerStatus {
  serverId: string;
  name: string;
  host: string;
  tags: string;
  online: boolean;
  latencyMs: number;
  checkedAt: string;
  lastOnline: string;
}

export interface AlertConfig {
  id: string;
  telegramEnabled: boolean;
  telegramToken: string;
  telegramChatId: string;
  notifyServerDown: boolean;
  notifyServerUp: boolean;
  notifyContainer: boolean;
}

export interface ServerAlertConfig {
  id: string;
  cpuEnabled: boolean;
  cpuThreshold: number;
  ramEnabled: boolean;
  ramThreshold: number;
  diskEnabled: boolean;
  diskThreshold: number;
  sslEnabled: boolean;
  sslDaysBefore: number;
  updatedAt: string;
}

export interface TemplateVar {
  storedDefault?: boolean;
  name: string;
  label: string;
  description: string;
  default: string;
  required: boolean;
  type: 'string' | 'password' | 'number' | 'select';
  options?: string[];
}

export interface AppTemplate {
  setupKind?: string;
  id: string;
  name: string;
  description: string;
  icon: string;
  iconLight?: string;
  category: string;
  docUrl?: string;
  postDeploy?: string;
  vars: TemplateVar[];
  builtIn: boolean;
  compose?: string;
}

export interface DeployedApp {
  id: string;
  serverId: string;
  templateId: string;
  name: string;
  composePath: string;
  status: string;
  deployedAt: string;
}

export interface AppInstall {
  templateId: string;
  appName: string;
  variables: Record<string, string>;
  service?: string;
  overrides?: string;
  review?: string;
}

export interface AppInstallPreview {
  services: string[];
  before: string;
  after: string;
  changes: string[] | null;
  review: string;
}

export interface AppConfigRevision {
  id: string;
  service: string;
  state: string;
  createdAt: string;
}

export interface AppConfigState {
  services: string[];
  history: AppConfigRevision[];
  pending: AppConfigRevision | null;
  bindings: Record<string, NonNullable<AppConfigInput['bindings']>>;
  stored: string[];
  vaultAvailable: boolean;
  canGrant: boolean;
  canRollback: boolean;
}

export interface AppConfigInput {
  service: string;
  overrides: string;
  rollback?: string;
  bindings?: Record<string, { grant?: string; stored?: string }>;
  review?: string;
}

export interface AppVaultGrant {
  id: string;
  path: string;
  field: string;
  version: number;
}

export interface DeliveryPolicy {
  service: string;
  repository: string;
  composeRevision: string;
  requireSecondReviewer: boolean;
  revision: number;
  github: { repository: string; repositoryId: string; workflow: string; branch: string };
  githubTarget?: string;
  environment: string;
  requireHealth: boolean;
  requireAttestation: boolean;
}

export interface DeploymentProposal {
  id: string;
  service: string;
  composeRevision: string;
  image: string;
  submittedBy: string;
  approvedBy?: string;
  createdAt: string;
  approvedAt?: string;
  expiresAt: string;
  requireSecondReviewer: boolean;
  state: 'pending' | 'approved' | 'expired' | 'invalidated';
  canApprove: boolean;
  github: { repository: string; runId: string; runAttempt: string; commit: string };
  rollout?: InteractiveRun;
  sourceKind?: 'promotion' | 'rollback';
  environment?: string;
  requireHealth: boolean;
  requireAttestation: boolean;
}

export interface AppPipelineDraft {
  revision: number;
  checks: import('./app-pipeline').PipelineCheck[];
}

export interface AppDelivery {
  policy: DeliveryPolicy;
  needsRevision: boolean;
  proposals: DeploymentProposal[];
  userNames: Record<string, string>;
  pipeline: AppPipelineDraft;
}

export interface LoginEvent {
  id: number;
  ip: string;
  success: boolean;
  reason: string;
  createdAt: string;
}

export interface CronJob {
  index: number;
  schedule: string;
  command: string;
  raw: string;
}

export interface FirewallRule {
  number: number;
  to: string;
  action: string;
  from: string;
}

export interface OpenPort {
  protocol: string;
  port: string;
  address: string;
  process: string;
  cmdline?: string;
}

export interface FirewallStatus {
  status: string;
  available: boolean;
  rules: FirewallRule[];
  ports: OpenPort[];
}

export interface ScheduledTask {
  supervised: boolean;
  actorId: string;
  createdBy: string;
  id: string;
  serverId: string;
  name: string;
  command: string;
  intervalMinutes: number;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  lastOutput: string;
  lastStatus: string;
  createdAt: string;
}

export interface SupervisedRun {
  id: string;
  taskId: string;
  serverId: string;
  actorId: string;
  state: string;
  exitCode: number | null;
  truncated: boolean;
  artifactsRemoved: boolean;
  detail: string;
  createdAt: string;
  dispatchStartedAt: string | null;
  cancelRequestedAt: string | null;
  verifiedAt: string | null;
  finishedAt: string | null;
}
export interface AnsibleRun extends SupervisedRun {
  planId: string;
}
export interface RunObservation {
  run: SupervisedRun;
  observation: {
    state: string;
    verified: boolean;
    empty: boolean;
    exitCode: number | null;
    output: string;
    truncated: boolean;
    released: boolean;
    detail: string;
    noDispatch: boolean;
  };
  automaticRetryAllowed: false;
}
export type AnsibleEnvironmentAction =
  | 'ansible-environment-install'
  | 'ansible-environment-update'
  | 'ansible-environment-health'
  | 'ansible-environment-remove';
export type ServerOperation =
  | 'github-runner'
  | AnsibleEnvironmentAction
  | 'compose-up'
  | 'compose-down'
  | 'container-start'
  | 'container-stop'
  | 'container-restart'
  | 'container-remove';
export interface InteractiveRun extends SupervisedRun {
  kind: 'operation';
  action: ServerOperation | 'compose-approved-release';
  targetId: string;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  const archive = body instanceof Blob ? body : undefined;
  const form = body instanceof FormData ? body : undefined;
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      signal: AbortSignal.timeout(60_000),
      credentials: 'include',
      headers: body && !form ? { 'Content-Type': archive ? 'application/gzip' : 'application/json' } : {},
      body: form ?? archive ?? (body ? JSON.stringify(body) : undefined),
    });
  } catch (error) {
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method))
      throw Object.assign(
        new Error(
          'Request interrupted; the remote outcome may be uncertain. Inspect the target before retrying.',
        ),
        { code: 'remote_outcome_unknown', cause: error },
      );
    throw error;
  }
  try {
    return await decodeResponse<T>(res, path);
  } catch (error) {
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && !(error as { status?: number })?.status) {
      throw responseError(res, {
        error:
          'Response interrupted; the remote outcome may be uncertain. Inspect the target before retrying.',
        code: 'remote_outcome_unknown',
      });
    }
    throw error;
  }
}

async function downloadFile(path: string, method: 'GET' | 'POST' = 'GET', body?: object): Promise<Blob> {
  const response = await fetch(`${BASE}${path}`, {
    credentials: 'include',
    method,
    cache: 'no-store',
    signal: AbortSignal.timeout(60_000),
    headers: body && { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
  });
  if (!response.ok || (response.headers.get('content-type') ?? '').includes('text/html'))
    return decodeResponse<never>(response, path);
  const max = 64 * 1024 * 1024;
  if (Number(response.headers.get('content-length')) > max)
    throw new Error('Browser downloads are limited to 64 MiB.');
  const reader = response.body?.getReader();
  if (!reader) return new Blob([]);
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel();
        throw new Error('Browser downloads are limited to 64 MiB.');
      }
      chunks.push(new Uint8Array(value));
    }
  } finally {
    reader.releaseLock();
  }
  return new Blob(chunks, { type: 'application/octet-stream' });
}

async function decodeResponse<T>(res: Response, path: string): Promise<T> {
  if ((res.headers.get('content-type') ?? '').includes('text/html')) {
    window.dispatchEvent(new CustomEvent('nexus:connection-lost'));
    throw Object.assign(
      new Error('The access proxy returned an HTML page. Refresh the page and sign in to the proxy again.'),
      {
        code: 'upstream_html',
        status: res.status,
      },
    );
  }
  if (!res.ok) {
    let json: any = {};
    try {
      json = await res.json();
    } catch {
      // Non-JSON failures still use the HTTP status and safe default message.
    }
    if (
      res.status === 401 &&
      window.location.pathname !== '/login' &&
      ![
        '/auth/me',
        '/auth/permissions',
        '/auth/invitations/accept',
        '/auth/reset/info',
        '/auth/reset/password',
        '/auth/reset/mfa/setup',
        '/auth/reset/mfa/confirm',
        '/auth/mfa/recovery',
        '/auth/mfa/recovery-codes',
        '/auth/step-up',
        '/auth/login',
        '/auth/password',
        '/auth/mfa/verify',
        '/auth/mfa/setup',
        '/auth/mfa/enable',
        '/auth/mfa/disable',
      ].includes(path)
    ) {
      window.location.href = '/login';
    }
    throw responseError(res, json);
  }

  if (res.status === 204) return undefined as T;
  const data = await res.json();
  if (/^\/servers\/[^/]+\/compose\/(up|down)\?/.test(path) && data?.ok === false)
    throw responseError(res, data);
  return data as T;
}
function responseError(res: Response, data: any): Error {
  const candidate = res.headers.get('X-Operation-ID') ?? '';
  const operationId = /^[a-f0-9]{32}$/.test(candidate) ? candidate : '';
  const message =
    String(data.error ?? `HTTP ${res.status}`) +
    (operationId ? ` (operation ${operationId}; inspect audit and target state before retrying)` : '');
  return Object.assign(new Error(message), data, { message, operationId, status: res.status });
}

function githubBase(server: string) {
  return server ? `/servers/${encodeURIComponent(server)}/github` : '/automation/github';
}

function ansibleBase(server: string) {
  return server ? `/servers/${encodeURIComponent(server)}/ansible` : '/automation/ansible';
}

function backupBase(scope: string) {
  return scope ? '/servers/' + encodeURIComponent(scope) + '/backups' : '/backups/nexus';
}
function inventoryDocumentPath(serverId: string, resourceId?: string): string {
  const asset = resourceId ? `/resources/${encodeURIComponent(resourceId)}` : '';
  return `/servers/${encodeURIComponent(serverId)}/inventory${asset}/documentation`;
}

function appConfigPath(server: string, app: string) {
  return `/servers/${encodeURIComponent(server)}/apps/${encodeURIComponent(app)}/config`;
}

export const api = {
  githubOrganizations: {
    list: (sid: string) => request<GitHubOrganization[]>('GET', `${githubBase(sid)}/organizations`),
    create: (
      sid: string,
      input: {
        login: string;
        organizationId: number;
        clientId: string;
        installationId: number;
        privateKey: string;
      },
    ) => request<GitHubOrganization>('POST', `${githubBase(sid)}/organizations`, input),
    disable: (sid: string, id: string) =>
      request<void>('POST', `${githubBase(sid)}/organizations/${encodeURIComponent(id)}/disable`),
    history: (sid: string) =>
      request<GitHubOrganizationChange[]>('GET', `${githubBase(sid)}/organization-changes`),
    runners: (sid: string, id: string, page = 1) =>
      request<{ total_count: number; runners: GitHubProviderRunner[] }>(
        'POST',
        `${githubBase(sid)}/organizations/${encodeURIComponent(id)}/runners?page=${page}`,
      ),
    remove: (sid: string, id: string, requestId: string, runnerId: number, name: string) =>
      request<GitHubOrganizationResult>(
        'POST',
        `${githubBase(sid)}/organizations/${encodeURIComponent(id)}/runners/remove`,
        { requestId, runnerId, name },
      ),
    registration: (sid: string, id: string, requestId: string) =>
      request<GitHubOrganizationResult>(
        'POST',
        `${githubBase(sid)}/organizations/${encodeURIComponent(id)}/registration-token`,
        { requestId },
      ),
  },
  githubActions: {
    webhook: (sid: string, id: string) =>
      request<GitHubWebhookInfo>('GET', `${githubBase(sid)}/connections/${encodeURIComponent(id)}/webhook`),
    rotateWebhook: (sid: string, id: string) =>
      request<{ webhook: GitHubWebhookInfo; secret: string }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/webhook`,
      ),
    disableWebhook: (sid: string, id: string) =>
      request<void>('DELETE', `${githubBase(sid)}/connections/${encodeURIComponent(id)}/webhook`),
    webhookEvents: (sid: string, id: string) =>
      request<GitHubRunObservation[]>(
        'GET',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/events`,
      ),
    changes: (sid: string) => request<GitHubChange[]>('GET', `${githubBase(sid)}/changes`),
    providerRunners: (sid: string, id: string, page = 1) =>
      request<{ total_count: number; runners: GitHubProviderRunner[] }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/provider-runners?page=${page}`,
      ),
    removeProviderRunner: (sid: string, id: string, requestId: string, runnerId: number, name: string) =>
      request<{ change: GitHubChange; automaticRetryAllowed: false }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/provider-runners/remove`,
        { requestId, runnerId, name },
      ),
    workflowFile: (sid: string, id: string, branch: string, path: string, allowMissing = false) =>
      request<GitHubWorkflowFile>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/workflow-file`,
        { branch, path, ...(allowMissing ? { allowMissing } : {}) },
      ),
    workflowBranches: (sid: string, id: string) =>
      request<string[]>('POST', `${githubBase(sid)}/connections/${encodeURIComponent(id)}/workflow-branches`),
    publishWorkflow: (sid: string, id: string, input: GitHubWorkflowEdit) =>
      request<{ change: GitHubChange; automaticRetryAllowed: false }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/workflow-change`,
        input,
      ),
    run: (sid: string, id: string, run: number) =>
      request<GitHubRun>('POST', `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}`),
    artifacts: (sid: string, id: string, run: number, page = 1) =>
      request<{ total_count: number; artifacts: GitHubArtifact[] }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}/artifacts?page=${page}`,
      ),
    jobLog: (sid: string, id: string, run: number, job: number) =>
      request<{ content: string; redacted: false }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}/jobs/${job}/logs`,
      ),
    artifactDownload: (sid: string, id: string, run: number, artifact: number) =>
      downloadFile(
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}/artifacts/${artifact}/download`,
        'POST',
      ),
    cancellations: (sid: string) => request<GitHubCancellation[]>('GET', `${githubBase(sid)}/cancellations`),
    cancelRun: (sid: string, id: string, run: number, requestId: string, runAttempt: number) =>
      request<{ cancellation: GitHubCancellation; automaticRetryAllowed: false }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}/cancel`,
        { requestId, runAttempt },
      ),
    connections: (sid: string) => request<GitHubConnection[]>('GET', `${githubBase(sid)}/connections`),
    create: (
      sid: string,
      input: {
        owner: string;
        name: string;
        repositoryId: number;
        clientId: string;
        installationId: number;
        privateKey: string;
      },
    ) => request<GitHubConnection>('POST', `${githubBase(sid)}/connections`, input),
    disable: (sid: string, id: string) =>
      request<void>('POST', `${githubBase(sid)}/connections/${encodeURIComponent(id)}/disable`),
    workflows: (sid: string, id: string, page: number) =>
      request<{ total_count: number; workflows: GitHubWorkflow[] }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/workflows?page=${page}`,
      ),
    runs: (sid: string, id: string, page: number) =>
      request<{ total_count: number; workflow_runs: GitHubRun[] }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs?page=${page}`,
      ),
    pipelineActivity: (
      sid: string,
      id: string,
      data: { path: string; branch: string; pullRequests: boolean; runId?: number },
    ) =>
      request<GitHubPipelineActivity>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/pipeline-activity`,
        data,
      ),
    jobs: (sid: string, id: string, run: number, page: number) =>
      request<{ total_count: number; jobs: GitHubJob[] }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/runs/${run}/jobs?page=${page}`,
      ),
    history: (sid: string) => request<GitHubSubmission[]>('GET', `${githubBase(sid)}/dispatches`),
    dispatch: (
      sid: string,
      id: string,
      input: { requestId: string; workflowId: number; ref: string; inputs: Record<string, string | boolean> },
    ) =>
      request<{ submission: GitHubSubmission; automaticRetryAllowed: false }>(
        'POST',
        `${githubBase(sid)}/connections/${encodeURIComponent(id)}/dispatch`,
        input,
      ),
  },
  backups: {
    health: (scope: string) => request<BackupHealth>('GET', backupBase(scope) + '/health'),
    coverage: (scope: string, path: string, watchGaps: boolean) =>
      request<BackupCoverage>('POST', backupBase(scope) + '/coverage', { path, watchGaps }),
    saveSettings: (scope: string, id: string, settings: BackupSettings) =>
      request<void>('PUT', backupBase(scope) + '/policies/' + encodeURIComponent(id) + '/settings', {
        keepLast: settings.keepLast,
        maxAgeMinutes: settings.maxAgeMinutes,
        verifyAfterDays: settings.verifyAfterDays,
      }),
    retention: (
      scope: string,
      id: string,
      requestId: string,
      action: 'retention-preview' | 'retention-apply',
      previewRunId = '',
    ) =>
      request<BackupRun>('POST', backupBase(scope) + '/policies/' + encodeURIComponent(id) + '/runs', {
        requestId,
        action,
        previewRunId,
      }),
    policies: (scope: string) => request<BackupPolicy[]>('GET', backupBase(scope) + '/policies'),
    create: (scope: string, requestId: string, definition: BackupDefinition) =>
      request<BackupPolicy>('POST', backupBase(scope) + '/policies', { requestId, definition }),
    discover: (scope: string, path = '') =>
      request<BackupDiscovery>('POST', backupBase(scope) + '/discover', { path }),
    schedule: (scope: string, id: string, enabled: boolean) =>
      request<void>('POST', backupBase(scope) + '/policies/' + encodeURIComponent(id) + '/schedule', {
        enabled,
      }),
    archive: (scope: string, id: string) =>
      request<void>('POST', backupBase(scope) + '/policies/' + encodeURIComponent(id) + '/archive'),
    start: (scope: string, id: string, requestId: string, action: BackupAction, snapshotId = '') =>
      request<BackupRun>('POST', backupBase(scope) + '/policies/' + encodeURIComponent(id) + '/runs', {
        requestId,
        action,
        snapshotId,
      }),
    runs: (scope: string) => request<BackupRun[]>('GET', backupBase(scope) + '/runs'),
    inspect: (scope: string, id: string) =>
      request<BackupObservation>('POST', backupBase(scope) + '/runs/' + encodeURIComponent(id) + '/inspect'),
    cancel: (scope: string, id: string) =>
      request<BackupObservation>('POST', backupBase(scope) + '/runs/' + encodeURIComponent(id) + '/cancel'),
    cleanup: (scope: string, id: string) =>
      request<BackupObservation>('POST', backupBase(scope) + '/runs/' + encodeURIComponent(id) + '/cleanup'),
  },
  playbooks: {
    queue: (sid: string) => request<AnsibleQueueEntry[]>('GET', `${ansibleBase(sid)}/queue`),
    enqueue: (
      sid: string,
      pid: string,
      input: { requestId: string; afterRunId?: string; notBefore?: string },
    ) =>
      request<AnsibleQueueEntry>('POST', `${ansibleBase(sid)}/plans/${encodeURIComponent(pid)}/queue`, input),
    cancelQueue: (sid: string, id: string) =>
      request<void>('POST', `${ansibleBase(sid)}/queue/${encodeURIComponent(id)}/cancel`),
    schedules: (sid: string) => request<AnsibleSchedule[]>('GET', `${ansibleBase(sid)}/schedules`),
    createSchedule: (
      sid: string,
      input: { name: string; planId: string; intervalMinutes: number; firstAt?: string },
    ) => request<AnsibleSchedule>('POST', `${ansibleBase(sid)}/schedules`, input),
    setSchedule: (sid: string, id: string, enabled: boolean) =>
      request<void>('POST', `${ansibleBase(sid)}/schedules/${encodeURIComponent(id)}`, { enabled }),
    presets: (sid: string) => request<AnsiblePreset[]>('GET', `${ansibleBase(sid)}/presets`),
    createPreset: (sid: string, name: string, planId: string) =>
      request<AnsiblePreset>('POST', `${ansibleBase(sid)}/presets`, { name, planId }),
    presetContent: (sid: string, id: string) =>
      request<AnsiblePresetSelection>(
        'POST',
        `${ansibleBase(sid)}/presets/${encodeURIComponent(id)}/content`,
      ),
    archivePreset: (sid: string, id: string) =>
      request<void>('POST', `${ansibleBase(sid)}/presets/${encodeURIComponent(id)}/archive`),
    preparePreset: (
      sid: string,
      id: string,
      variables: Record<string, unknown>,
      vaultPassword?: AnsibleVaultReference,
    ) =>
      request<AnsiblePlanView>('POST', `${ansibleBase(sid)}/presets/${encodeURIComponent(id)}/prepare`, {
        variables,
        ...(vaultPassword ? { vaultPassword } : {}),
      }),
    templates: (sid: string) => request<AnsibleProjectTemplate[]>('GET', `${ansibleBase(sid)}/templates`),
    createTemplate: (sid: string, name: string, bundle: AnsibleBundle) =>
      request<AnsibleProjectTemplate>('POST', `${ansibleBase(sid)}/templates`, {
        name,
        bundle,
      }),
    templateContent: (sid: string, id: string) =>
      request<AnsibleBundle>('POST', `${ansibleBase(sid)}/templates/${encodeURIComponent(id)}/content`),
    archiveTemplate: (sid: string, id: string) =>
      request<void>('POST', `${ansibleBase(sid)}/templates/${encodeURIComponent(id)}/archive`),
    importRevision: (
      sid: string,
      pid: string,
      input: {
        sourceServerId?: string;
        connectionId: string;
        commitSha: string;
        main: string;
        paths: string[];
        variables: AnsibleVariable[];
        collections: AnsibleCollectionLock[];
      },
    ) =>
      request<AnsibleRevision>(
        'POST',
        `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/revisions/import`,
        input,
      ),
    runs: (sid: string) => request<AnsibleRun[]>('GET', `${ansibleBase(sid)}/runs`),
    run: (sid: string, plan: string, requestId: string, vaultTokens: Record<string, string>) =>
      request<{ run: AnsibleRun; error?: string; automaticRetryAllowed: false }>(
        'POST',
        `${ansibleBase(sid)}/plans/${encodeURIComponent(plan)}/run`,
        { requestId, vaultTokens },
      ),
    inspectRun: (sid: string, id: string) =>
      request<AnsibleRunObservation>('POST', `${ansibleBase(sid)}/runs/${encodeURIComponent(id)}/inspect`),
    cancelRun: (sid: string, id: string) =>
      request<RunObservation>('POST', `${ansibleBase(sid)}/runs/${encodeURIComponent(id)}/cancel`),
    releaseRun: (sid: string, id: string) =>
      request<RunObservation>('DELETE', `${ansibleBase(sid)}/runs/${encodeURIComponent(id)}/artifacts`),
    projects: (sid: string) => request<AnsibleProject[]>('GET', `${ansibleBase(sid)}/projects`),
    create: (sid: string, name: string) =>
      request<AnsibleProject>('POST', `${ansibleBase(sid)}/projects`, { name }),
    archive: (sid: string, pid: string) =>
      request<void>('POST', `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/archive`),
    revisions: (sid: string, pid: string) =>
      request<AnsibleRevision[]>('GET', `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/revisions`),
    publish: (sid: string, pid: string, bundle: AnsibleBundle) =>
      request<AnsibleRevision>(
        'POST',
        `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/revisions`,
        bundle,
      ),
    content: (sid: string, pid: string, rid: string) =>
      request<AnsibleBundle>(
        'POST',
        `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/revisions/${encodeURIComponent(rid)}/content`,
      ),
    plans: (sid: string) => request<AnsiblePlan[]>('GET', `${ansibleBase(sid)}/plans`),
    prepare: (
      sid: string,
      pid: string,
      input: {
        revisionId: string;
        revisionDigest: string;
        groupId: string;
        serverIds: string[];
        variables: Record<string, unknown>;
        options: AnsiblePlanOptions;
      },
    ) =>
      request<AnsiblePlanView>(
        'POST',
        `${ansibleBase(sid)}/projects/${encodeURIComponent(pid)}/plans`,
        input,
      ),
    reveal: (sid: string, id: string) =>
      request<AnsiblePlanView>('POST', `${ansibleBase(sid)}/plans/${encodeURIComponent(id)}/content`),
    approve: (sid: string, plan: AnsiblePlanView) =>
      request<AnsiblePlanView>('POST', `${ansibleBase(sid)}/plans/${encodeURIComponent(plan.id)}/approve`, {
        planDigest: plan.digest,
        revisionDigest: plan.revisionDigest,
      }),
    cancel: (sid: string, id: string) =>
      request<void>('POST', `${ansibleBase(sid)}/plans/${encodeURIComponent(id)}/cancel`),
  },

  runners: {
    list: (sid: string) =>
      request<Array<{ run: InteractiveRun; profile: RunnerProfile & { version: string } }>>(
        'GET',
        `/servers/${encodeURIComponent(sid)}/github/runners`,
      ),
    start: (sid: string, input: RunnerProfile & { requestId: string; registrationToken: string }) =>
      request<{ run: InteractiveRun; automaticRetryAllowed: false }>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/operations/github/runner/start`,
        input,
      ),
  },
  ansible: {
    vaultGrants: (project: string) =>
      request<{ grants: AnsibleVaultGrant[]; canManage: boolean }>(
        'GET',
        `/automation/ansible/projects/${encodeURIComponent(project)}/vault-grants`,
      ),
    grantVault: (
      project: string,
      input: { path: string; field: string; version: number; password: string },
    ) =>
      request<AnsibleVaultGrant>(
        'POST',
        `/automation/ansible/projects/${encodeURIComponent(project)}/vault-grants`,
        input,
      ),
    revokeVault: (project: string, grant: string, password: string) =>
      request<void>(
        'POST',
        `/automation/ansible/projects/${encodeURIComponent(project)}/vault-grants/${encodeURIComponent(grant)}/revoke`,
        { password },
      ),
    stageCollection: (archive: File) =>
      request<{ sha256: string }>('POST', '/automation/ansible/collections', archive),
    groups: () => request<Array<{ id: string; name: string }>>('GET', '/automation/ansible/groups'),
    preview: (groupId: string) =>
      request<AnsibleInventoryPreview>(
        'GET',
        `/automation/ansible/preview?groupId=${encodeURIComponent(groupId)}`,
      ),
    tokens: () => request<AnsibleInventoryToken[]>('GET', '/automation/ansible/tokens'),
    issue: (groupId: string, ttlSeconds: number) =>
      request<AnsibleInventoryToken & { token: string }>('POST', '/automation/ansible/tokens', {
        groupId,
        ttlSeconds,
      }),
    revoke: (id: string) => request<void>('DELETE', `/automation/ansible/tokens/${encodeURIComponent(id)}`),
  },
  operations: {
    start: (
      sid: string,
      action: ServerOperation,
      requestId: string,
      target: { path?: string; cid?: string },
    ) => {
      const compose = action.startsWith('compose-');
      const environment = action.startsWith('ansible-environment-');
      if (
        environment
          ? !!target.path || !!target.cid
          : compose
            ? !target.path || !!target.cid
            : !target.cid || !!target.path
      )
        throw new Error('Choose one valid operation target.');
      const suffix = environment
        ? 'ansible/environment/' + action.slice('ansible-environment-'.length)
        : compose
          ? 'compose/' + action.slice('compose-'.length)
          : 'containers/' + encodeURIComponent(target.cid!) + '/' + action.slice('container-'.length);
      return request<{ run: InteractiveRun; automaticRetryAllowed: false }>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/operations/${suffix}`,
        { requestId, ...(compose ? { path: target.path } : {}) },
      );
    },
    list: (sid: string) =>
      request<InteractiveRun[]>('GET', `/servers/${encodeURIComponent(sid)}/operations/runs`),
    read: (sid: string, id: string) =>
      request<RunObservation>(
        'GET',
        `/servers/${encodeURIComponent(sid)}/operations/runs/${encodeURIComponent(id)}`,
      ),
    inspect: (sid: string, id: string) =>
      request<RunObservation>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/operations/runs/${encodeURIComponent(id)}/inspect`,
      ),
    cancel: (sid: string, id: string) =>
      request<RunObservation>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/operations/runs/${encodeURIComponent(id)}/cancel`,
      ),
    release: (sid: string, id: string) =>
      request<RunObservation>(
        'DELETE',
        `/servers/${encodeURIComponent(sid)}/operations/runs/${encodeURIComponent(id)}/artifacts`,
      ),
  },
  vault: {
    operations: (id: string) =>
      request<{ operations: VaultAdminOperation[]; supportedEdition: string; namespaces: boolean }>(
        'GET',
        `/servers/${encodeURIComponent(id)}/vault/admin/operations`,
      ),
    admin: (
      id: string,
      action: string,
      input: { token: string; params: Record<string, unknown>; confirmation?: string },
    ) =>
      request<VaultAdminResult>(
        'POST',
        `/servers/${encodeURIComponent(id)}/vault/admin/${encodeURIComponent(action)}`,
        input,
      ),
    access: (id: string, action: 'auth' | 'policies' | 'policy' | 'capabilities', input: VaultAccessInput) =>
      request<VaultAccessResult>('POST', `/servers/${encodeURIComponent(id)}/vault/access/${action}`, input),
    kv: (id: string, action: 'list' | 'metadata' | 'read' | 'write', input: VaultKVInput) =>
      request<VaultKVResult>('POST', `/servers/${encodeURIComponent(id)}/vault/kv/${action}`, input),
    read: (id: string) => request<VaultConnection>('GET', `/servers/${encodeURIComponent(id)}/vault`),
    save: (id: string, profile: VaultProfile) =>
      request<{ ok: boolean }>('PUT', `/servers/${encodeURIComponent(id)}/vault`, profile),
    remove: (id: string) => request<void>('DELETE', `/servers/${encodeURIComponent(id)}/vault`),
    inspect: (id: string, token: string) =>
      request<VaultObservation>('POST', `/servers/${encodeURIComponent(id)}/vault/inspect`, { token }),
  },
  version: () =>
    request<{ version: string; commit?: string; built?: string; os: string; arch: string }>(
      'GET',
      '/version',
    ),
  features: async () => {
    const ticket = beginFeatureRead();
    try {
      return finishFeatureRead(ticket, await request<FeatureInput>('GET', '/features'));
    } catch (error) {
      failFeatureRead(ticket);
      throw error;
    }
  },
  vaultSetup: {
    status: () => request<{ confirmed: boolean }>('GET', '/vault/setup'),
    bootstrap: (password: string) =>
      request<{ operationId: string; recovery: { keys_base64: string[] } }>('POST', '/vault/setup', {
        password,
      }),
    confirm: (password: string, operationId: string) =>
      request<void>('POST', '/vault/recovery-confirm', { password, operationId }),
    unseal: (password: string, first: string, second: string) =>
      request<void>('POST', '/vault/unseal', { password, first, second }),
    snapshot: (password: string) => downloadFile('/vault/snapshot', 'POST', { password }),
    restoreStatus: () => request<VaultRestoreStatus>('GET', '/vault/restore'),
    restore: (password: string, operationId: string, previous: string, snapshot: File) => {
      const upload = new FormData();
      upload.append('approval', JSON.stringify({ password, operationId, previous, backupSaved: true }));
      upload.append('snapshot', snapshot);
      return request<VaultRestoreStatus>('POST', '/vault/restore', upload);
    },
    reviewRestore: (password: string, operationId: string) =>
      request<VaultRestoreStatus>('POST', '/vault/restore-review', { password, operationId }),
    connections: () => request<ManagedVaultConnection[]>('GET', '/vault/connections'),
    composeTargets: (serverId: string, appId: string) =>
      request<VaultComposeTarget[]>(
        'GET',
        `/vault/connections/compose-targets?${new URLSearchParams({ serverId, appId })}`,
      ),
    connect: (serverId: string, unit: string, path: string, password: string) =>
      request<ManagedVaultConnection>('POST', '/vault/connections', {
        serverId,
        unit,
        path,
        password,
        approved: true,
      }),
    connectCompose: (
      serverId: string,
      appId: string,
      target: VaultComposeTarget,
      path: string,
      password: string,
    ) =>
      request<ManagedVaultConnection>('POST', '/vault/connections', {
        serverId,
        appId,
        target,
        path,
        password,
        approved: true,
      }),
    revoke: (id: string, password: string) =>
      request<void>('POST', `/vault/connections/${encodeURIComponent(id)}/revoke`, { password }),
    cleanupConnection: (id: string, password: string) =>
      request<void>('POST', `/vault/connections/${encodeURIComponent(id)}/cleanup`, { password }),
    rotateConnection: (id: string, revision: number, password: string) =>
      request<ManagedVaultConnection>('POST', `/vault/connections/${encodeURIComponent(id)}/rotate`, {
        password,
        revision,
        approved: true,
      }),
    kv: (action: 'list' | 'metadata' | 'read' | 'write', input: VaultKVInput) =>
      request<VaultKVResult>('POST', `/vault/kv/${action}`, {
        path: input.path,
        version: input.version,
        dataJson: input.dataJson,
      }),
  },
  toolSettings: {
    read: async () => {
      const session = featureSession(),
        ticket = beginFeatureRead();
      try {
        const state = await request<ToolSettingsState>('GET', '/settings/tools');
        applyToolSettings(
          state.revision,
          state.tools,
          session,
          ticket,
          !!state.managed?.ansible,
          !!state.managed?.vault,
        );
        return state;
      } catch (error) {
        failFeatureRead(ticket);
        throw error;
      }
    },
    update: async (tool: ManagedTool, revision: number, enabled: boolean) => {
      const session = featureSession();
      const state = await request<ToolSettingsState>('PUT', `/settings/tools/${encodeURIComponent(tool)}`, {
        revision,
        enabled,
      });
      applyToolSettings(
        state.revision,
        state.tools,
        session,
        undefined,
        !!state.managed?.ansible,
        !!state.managed?.vault,
      );
      return state;
    },
  },
  inventory: {
    search: (options: { q: string; serverId?: string; cursor?: string }) =>
      request<InventorySearchPage>('GET', `/inventory/search?${new URLSearchParams(options).toString()}`),
    savedSearches: () => request<SavedInventorySearch[]>('GET', '/inventory/searches'),
    saveSearch: (name: string, query: string) =>
      request<SavedInventorySearch>('POST', '/inventory/searches', { name, query }),
    deleteSearch: (id: string) => request<void>('DELETE', `/inventory/searches/${encodeURIComponent(id)}`),
    proxmox: (server: string) =>
      request<ProxmoxInventoryProfile>('GET', `/servers/${encodeURIComponent(server)}/inventory/proxmox`),
    saveProxmox: (server: string, input: ProxmoxInventoryInput) =>
      request<ProxmoxInventoryProfile>(
        'PUT',
        `/servers/${encodeURIComponent(server)}/inventory/proxmox`,
        input,
      ),
    removeProxmox: (server: string, revision: string) =>
      request<ProxmoxInventoryProfile>('DELETE', `/servers/${encodeURIComponent(server)}/inventory/proxmox`, {
        revision,
      }),
    opnsense: (server: string) =>
      request<OPNsenseInventoryProfile>('GET', `/servers/${encodeURIComponent(server)}/inventory/opnsense`),
    saveOPNsense: (server: string, input: OPNsenseInventoryInput) =>
      request<OPNsenseInventoryProfile>(
        'PUT',
        `/servers/${encodeURIComponent(server)}/inventory/opnsense`,
        input,
      ),
    removeOPNsense: (server: string, revision: string) =>
      request<OPNsenseInventoryProfile>(
        'DELETE',
        `/servers/${encodeURIComponent(server)}/inventory/opnsense`,
        {
          revision,
        },
      ),
    dnsAppliance: (server: string, provider: DNSApplianceProvider) =>
      request<DNSApplianceProfile>('GET', `/servers/${encodeURIComponent(server)}/inventory/${provider}`),
    saveDNSAppliance: (server: string, provider: DNSApplianceProvider, input: DNSApplianceInput) =>
      request<DNSApplianceProfile>(
        'PUT',
        `/servers/${encodeURIComponent(server)}/inventory/${provider}`,
        input,
      ),
    removeDNSAppliance: (server: string, provider: DNSApplianceProvider, revision: string) =>
      request<DNSApplianceProfile>('DELETE', `/servers/${encodeURIComponent(server)}/inventory/${provider}`, {
        revision,
      }),
    tailnet: (server: string, provider: TailnetProvider) =>
      request<TailnetProfile>('GET', `/servers/${encodeURIComponent(server)}/inventory/${provider}`),
    saveTailnet: (server: string, provider: TailnetProvider, input: TailnetInput) =>
      request<TailnetProfile>('PUT', `/servers/${encodeURIComponent(server)}/inventory/${provider}`, input),
    removeTailnet: (server: string, provider: TailnetProvider, revision: string) =>
      request<TailnetProfile>('DELETE', `/servers/${encodeURIComponent(server)}/inventory/${provider}`, {
        revision,
      }),
    explorer: (
      options: { serverId?: string; after?: string; hostsAfter?: string; pinnedOnly?: string } = {},
    ) => request<ExplorerPage>('GET', `/inventory/explorer?${new URLSearchParams(options).toString()}`),
    impact: (server: string, resource: string, after = '') =>
      request<InventoryImpactPage>(
        'GET',
        `/servers/${encodeURIComponent(server)}/inventory/resources/${encodeURIComponent(resource)}/impact?${new URLSearchParams({ after, limit: '50' })}`,
      ),
    map: (
      server: string,
      resource: string,
      depth: number,
      addresses: boolean,
      report = false,
      proxmox = false,
    ) => {
      const query = new URLSearchParams({ depth: String(depth) });
      if (addresses) query.set('addresses', 'true');
      if (proxmox) query.set('proxmox', 'true');
      if (report) query.set('format', 'markdown');
      return request<InfrastructureMap>(
        'GET',
        `/servers/${encodeURIComponent(server)}/inventory/resources/${encodeURIComponent(resource)}/map?${query}`,
      );
    },
    annotations: (server: string, resource: string) =>
      request<ResourceAnnotations>(
        'GET',
        `/servers/${encodeURIComponent(server)}/inventory/resources/${encodeURIComponent(resource)}/annotations`,
      ),
    saveResourceLabel: (server: string, resource: string, label: string, revision: number) =>
      request<ResourceAnnotations>(
        'PUT',
        `/servers/${encodeURIComponent(server)}/inventory/resources/${encodeURIComponent(resource)}/annotations`,
        { label, revision },
      ),
    pinResource: (server: string, resource: string, pinned: boolean) =>
      request<ResourceAnnotations>(
        'PUT',
        `/servers/${encodeURIComponent(server)}/inventory/resources/${encodeURIComponent(resource)}/pin`,
        { pinned },
      ),
    clearExplorerPins: () => request<void>('DELETE', '/inventory/explorer/pins'),
    explorerViews: () => request<SavedExplorerView[]>('GET', '/inventory/explorer/views'),
    saveExplorerView: (name: string, settings: ExplorerViewSettings) =>
      request<SavedExplorerView>('POST', '/inventory/explorer/views', { name, ...settings }),
    deleteExplorerView: (id: string) =>
      request<void>('DELETE', `/inventory/explorer/views/${encodeURIComponent(id)}`),
    policy: (id: string) =>
      request<InventoryPolicy>('GET', `/servers/${encodeURIComponent(id)}/inventory/policy`),
    savePolicy: (id: string, input: InventoryPolicyInput) =>
      request<InventoryPolicy>('PUT', `/servers/${encodeURIComponent(id)}/inventory/policy`, input),
    read: (id: string, after = '') =>
      request<{
        items: Array<{
          id: string;
          kind: string;
          displayName: string;
          source: string;
          lastRunId: string;
          dataState: string;
          lastVerifiedAt: string;
          details: unknown;
        }>;
        runs: Array<{ id: string; status: string; warning: string; startedAt: string; trigger: string }>;
        sources: InventorySourceResult[];
        changes: unknown[];
        next: string;
      }>('GET', `/servers/${encodeURIComponent(id)}/inventory?after=${encodeURIComponent(after)}`),
    discover: (id: string) =>
      request<{ status: string; warning: string }>(
        'POST',
        `/servers/${encodeURIComponent(id)}/inventory/discover`,
        {},
      ),
    relationships: (id: string, after = '') =>
      request<{ items: InventoryRelationship[]; next: string }>(
        'GET',
        `/servers/${encodeURIComponent(id)}/inventory/relationships?after=${encodeURIComponent(after)}`,
      ),
    history: (id: string, resourceId = '', before = '') =>
      request<{ items: InventoryChange[]; next: string }>(
        'GET',
        `/servers/${encodeURIComponent(id)}/inventory/history?resourceId=${encodeURIComponent(resourceId)}&before=${encodeURIComponent(before)}`,
      ),
    document: (id: string, resourceId?: string) =>
      request<InventoryDocument>('GET', inventoryDocumentPath(id, resourceId)),
    saveNotes: (id: string, notes: InventoryDocumentNotes, resourceId?: string) =>
      request<InventoryDocumentNotes>('PUT', inventoryDocumentPath(id, resourceId), notes),
    documentHistory: (
      id: string,
      resourceId: string | undefined,
      query: { before?: number; revision?: number } = {},
    ) => {
      const params = new URLSearchParams();
      if (query.before !== undefined) params.set('before', String(query.before));
      if (query.revision !== undefined) params.set('revision', String(query.revision));
      return request<InventoryDocumentHistory>(
        'GET',
        inventoryDocumentPath(id, resourceId) + '/revisions?' + params,
      );
    },
  },
  audit: {
    inspect: (operationId: string) =>
      request<OperationInspection>('GET', '/audit/operations/' + encodeURIComponent(operationId)),
    list: (filters: Record<string, string> = {}) =>
      request<{
        items: Array<{
          id: number;
          at: string;
          operationId: string;
          actorId: string;
          action: string;
          resourceId: string;
          outcome: string;
          httpStatus: number;
          source: string;
        }>;
        next: string;
      }>('GET', '/audit/events?' + new URLSearchParams({ ...filters, limit: '50' }).toString()),
  },
  auth: {
    stepUp: (currentPassword: string, code: string) =>
      request<{ ok: boolean }>('POST', '/auth/step-up', { currentPassword, code }),
    login: (password: string, username = '', deviceLabel = '') =>
      request<{ ok: boolean; mfaRequired: boolean; pendingToken?: string }>('POST', '/auth/login', {
        password,
        username,
        deviceLabel,
      }),
    logout: () => request<{ ok: boolean }>('POST', '/auth/logout'),
    me: () =>
      request<{
        ok: boolean;
        mode: string;
        user: { id: string; username: string; displayName: string };
        session: DeviceSession;
      }>('GET', '/auth/me'),
    sessions: () => request<DeviceSession[]>('GET', '/auth/sessions'),
    revokeSession: (id: string) => request<void>('DELETE', `/auth/sessions/${encodeURIComponent(id)}`),
    permissions: () =>
      request<{ global: Record<string, boolean>; servers: Record<string, string[]> }>(
        'GET',
        '/auth/permissions',
      ),
    logoutAll: () => request<{ ok: boolean }>('POST', '/auth/logout-all'),
    changePassword: (currentPassword: string, newPassword: string) =>
      request<{ ok: boolean }>('POST', '/auth/password', { currentPassword, newPassword }),
    auditLog: (limit?: number) =>
      request<LoginEvent[]>('GET', limit ? `/auth/audit?limit=${limit}` : '/auth/audit'),
    mfaVerify: (pendingToken: string, code: string, deviceLabel = '') =>
      request<{ ok: boolean }>('POST', '/auth/mfa/verify', { pendingToken, code, deviceLabel }),
    mfaStatus: () => request<{ enabled: boolean; recoveryCodesRemaining: number }>('GET', '/auth/mfa/status'),
    mfaSetup: (currentPassword: string) =>
      request<{ secret: string; uri: string; setupToken: string }>('POST', '/auth/mfa/setup', {
        currentPassword,
      }),
    mfaEnable: (setupToken: string, code: string) =>
      request<RecoveryResult>('POST', '/auth/mfa/enable', { setupToken, code }),
    recoveryLogin: (pendingToken: string, code: string, deviceLabel = '') =>
      request<{ ok: boolean }>('POST', '/auth/mfa/recovery', { pendingToken, code, deviceLabel }),
    regenerateRecovery: (currentPassword: string) =>
      request<RecoveryResult>('POST', '/auth/mfa/recovery-codes', { currentPassword }),
    mfaDisable: (code: string) => request<{ ok: boolean }>('POST', '/auth/mfa/disable', { code }),
  },

  accounts: {
    users: () => request<AccountUser[]>('GET', '/users'),
    invitations: () =>
      request<
        Array<{
          id: string;
          userId: string;
          expiresAt: string;
          redeemedAt: string | null;
          revokedAt: string | null;
        }>
      >('GET', '/users/invitations'),
    invite: (input: InviteInput) => request<{ token: string }>('POST', '/users/invitations', input),
    revokeInvite: (id: string, currentPassword: string) =>
      request<void>('DELETE', `/users/invitations/${encodeURIComponent(id)}`, { currentPassword }),
    status: (id: string, status: string, currentPassword: string) =>
      request('PATCH', `/users/${encodeURIComponent(id)}`, { status, currentPassword }),
    unlock: (id: string, currentPassword: string) =>
      request('POST', `/users/${encodeURIComponent(id)}/unlock`, { currentPassword }),
    requestReset: (id: string, kind: string, reason: string, currentPassword: string) =>
      request<{ token: string }>('POST', `/users/${encodeURIComponent(id)}/resets`, {
        kind,
        reason,
        currentPassword,
      }),
    accept: (token: string, password: string) =>
      request<{ ok: boolean; username: string }>('POST', '/auth/invitations/accept', { token, password }),
    resetInfo: (token: string) =>
      request<{ kind: string; username: string; mfaRequired: boolean }>('POST', '/auth/reset/info', {
        token,
      }),
    resetPassword: (token: string, password: string, code: string) =>
      request<RecoveryResult>('POST', '/auth/reset/password', { token, password, code }),
    resetMFASetup: (token: string, password: string) =>
      request<MFAEnrollment>('POST', '/auth/reset/mfa/setup', { token, password }),
    resetMFAConfirm: (setupToken: string, code: string) =>
      request<RecoveryResult>('POST', '/auth/reset/mfa/confirm', { setupToken, code }),
  },
  access: {
    roles: () => request<Array<{ id: string; name: string; permissions: string[] }>>('GET', '/roles'),
    grants: () =>
      request<
        Array<{
          id: string;
          principalId: string;
          principalKind: string;
          roleId: string;
          scopeType: string;
          scopeId: string;
          createdBy: string;
        }>
      >('GET', '/grants'),
    groups: () =>
      request<Array<{ id: string; name: string; serverIds: string[]; requireMfa: boolean }>>(
        'GET',
        '/server-groups',
      ),
    addGrant: (
      principalId: string,
      roleId: string,
      scopeType: string,
      scopeId: string,
      currentPassword: string,
    ) => request('POST', '/grants', { principalId, roleId, scopeType, scopeId, currentPassword }),
    deleteGrant: (id: string, currentPassword: string) =>
      request<void>('DELETE', `/grants/${encodeURIComponent(id)}`, { currentPassword }),
    groupPolicy: (id: string, requireMfa: boolean, currentPassword: string) =>
      request('PUT', `/server-groups/${encodeURIComponent(id)}/policy`, { requireMfa, currentPassword }),
    createGroup: (name: string, currentPassword: string) =>
      request('POST', '/server-groups', { name, currentPassword }),
    deleteGroup: (id: string, currentPassword: string) =>
      request<void>('DELETE', `/server-groups/${encodeURIComponent(id)}`, { currentPassword }),
    membership: (group: string, server: string, remove: boolean, currentPassword: string) =>
      request(
        remove ? 'DELETE' : 'PUT',
        `/server-groups/${encodeURIComponent(group)}/servers/${encodeURIComponent(server)}`,
        { currentPassword },
      ),
  },

  keys: {
    generate: () => request<GeneratedKey>('POST', '/keys/generate'),
  },

  servers: {
    list: () => request<Server[]>('GET', '/servers'),
    get: (id: string) => request<Server>('GET', `/servers/${id}`),
    create: (data: CreateServerInput) => request<Server>('POST', '/servers', data),
    delete: (id: string) => request<void>('DELETE', `/servers/${id}`),
    test: (id: string) => request<ConnectionTestResult>('POST', `/servers/${id}/test`),
    updateTags: (id: string, tags: string) => request<Server>('PATCH', `/servers/${id}/tags`, { tags }),
  },

  containers: {
    list: (sid: string) => request<Container[]>('GET', `/servers/${sid}/containers`),
    start: (sid: string, cid: string) => request<void>('POST', `/servers/${sid}/containers/${cid}/start`),
    stop: (sid: string, cid: string) => request<void>('POST', `/servers/${sid}/containers/${cid}/stop`),
    restart: (sid: string, cid: string) => request<void>('POST', `/servers/${sid}/containers/${cid}/restart`),
    remove: (sid: string, cid: string) => request<void>('DELETE', `/servers/${sid}/containers/${cid}`),
    exec: (sid: string, cid: string, d: { query: string; dbUser?: string; dbPassword?: string }) =>
      request<{ output: string }>('POST', `/servers/${sid}/containers/${cid}/exec`, d),
  },

  compose: {
    read: (sid: string, path: string) =>
      request<{
        content: string;
        path: string;
      }>('GET', `/servers/${sid}/compose?path=${encodeURIComponent(path)}`),
    write: (sid: string, path: string, content: string) =>
      request<{ ok: boolean }>('PUT', `/servers/${sid}/compose?path=${encodeURIComponent(path)}`, {
        content,
      }),
    up: (sid: string, path: string) =>
      request<{
        ok: boolean;
        output: string;
      }>('POST', `/servers/${sid}/compose/up?path=${encodeURIComponent(path)}`),
    down: (sid: string, path: string) =>
      request<{
        ok: boolean;
        output: string;
      }>('POST', `/servers/${sid}/compose/down?path=${encodeURIComponent(path)}`),
  },

  files: {
    list: (sid: string, path: string) =>
      request<{
        path: string;
        entries: FileEntry[];
      }>('GET', `/servers/${sid}/files?path=${encodeURIComponent(path)}`),
    preview: (sid: string, path: string) =>
      request<{
        content: string;
        truncated: boolean;
        binary: boolean;
      }>('GET', `/servers/${sid}/files/preview?path=${encodeURIComponent(path)}`),
    write: (sid: string, path: string, content: string) =>
      request<{ ok: boolean }>('PUT', `/servers/${sid}/files`, { path, content }),
    download: (_sid: string, path: string) =>
      downloadFile(`/servers/${encodeURIComponent(_sid)}/files/download?path=${encodeURIComponent(path)}`),
    upload: (sid: string, dirPath: string, file: File) => {
      const form = new FormData();
      form.append('file', file);
      return fetch(`/api/servers/${sid}/files/upload?path=${encodeURIComponent(dirPath)}`, {
        method: 'POST',
        credentials: 'include',
        body: form,
        signal: AbortSignal.timeout(60_000),
      }).then((res) => decodeResponse<{ ok: boolean; path: string }>(res, '/files/upload'));
    },
    delete: (sid: string, path: string) =>
      request<void>('DELETE', `/servers/${sid}/files?path=${encodeURIComponent(path)}`),
    mkdir: (sid: string, path: string) =>
      request<{ ok: boolean }>('POST', `/servers/${sid}/files/mkdir`, { path }),
  },

  proxy: {
    detect: (sid: string) =>
      request<{ proxyType: string; version: string }>('GET', `/servers/${sid}/proxy/detect`),
    list: (sid: string) => request<ProxyRule[]>('GET', `/servers/${sid}/proxy`),
    create: (sid: string, data: { domain: string; target: string; proxyType: string; ssl: boolean }) =>
      request<ProxyRule>('POST', `/servers/${sid}/proxy`, data),
    update: (
      sid: string,
      ruleId: string,
      data: {
        domain: string;
        target: string;
        proxyType: string;
        ssl: boolean;
      },
    ) => request<ProxyRule>('PUT', `/servers/${sid}/proxy/${ruleId}`, data),
    delete: (sid: string, ruleId: string) => request<void>('DELETE', `/servers/${sid}/proxy/${ruleId}`),
    advanced: (sid: string, ruleId: string) =>
      request<{ rule: AdvancedProxyRule; pending: boolean }>(
        'GET',
        `/servers/${sid}/proxy/${ruleId}/advanced`,
      ),
    previewAdvanced: (sid: string, input: AdvancedProxyInput) =>
      request<AdvancedProxyReview>('POST', `/servers/${sid}/proxy/advanced/preview`, input),
    applyAdvanced: (sid: string, input: AdvancedProxyInput) =>
      request<ProxyRule | void>('POST', `/servers/${sid}/proxy/advanced/apply`, input),
    reconcileAdvanced: (sid: string, ruleId: string) =>
      request<void>('POST', `/servers/${sid}/proxy/${ruleId}/advanced/reconcile`),
    enableSSL: (
      sid: string,
      ruleId: string,
      data: { email: string; wildcard: boolean; cfToken: string; renew?: boolean },
    ) =>
      request<{
        rule: ProxyRule;
        output: string;
        warning?: string;
        dnsCleanupStatus?: 'unverified' | 'reported_failure';
      }>('POST', `/servers/${sid}/proxy/${ruleId}/ssl`, data),
  },

  services: {
    list: () => request<Service[]>('GET', '/services'),
    create: (data: Partial<Service>) => request<Service>('POST', '/services', data),
    update: (id: string, data: Partial<Service>) => request<Service>('PUT', `/services/${id}`, data),
    delete: (id: string) => request<void>('DELETE', `/services/${id}`),
  },

  monitor: {
    status: () => request<ServerStatus[]>('GET', '/monitor/status'),
    getConfig: () => request<AlertConfig>('GET', '/monitor/config'),
    updateConfig: (data: Partial<AlertConfig>) => request<AlertConfig>('PUT', '/monitor/config', data),
    testTelegram: () => request<{ ok: string }>('POST', '/monitor/config/test'),
    listMonitored: (sid: string) =>
      request<{ id: string; containerId: string; name: string }[]>(
        'GET',
        `/servers/${sid}/monitor/containers`,
      ),
    addMonitored: (sid: string, containerId: string, name: string) =>
      request<{ id: string }>('POST', `/servers/${sid}/monitor/containers`, { containerId, name }),
    removeMonitored: (sid: string, containerId: string) =>
      request<void>('DELETE', `/servers/${sid}/monitor/containers/${containerId}`),
  },

  appDelivery: {
    preflight: (sid: string, app: string) =>
      request<{ revision: string; services: string[] }>(
        'POST',
        `/servers/${sid}/apps/${app}/delivery/preflight`,
      ),
    apps: (sid: string) => request<{ id: string; name: string }[]>('GET', `/servers/${sid}/apps/registered`),
    get: (sid: string, app: string) => request<AppDelivery>('GET', `/servers/${sid}/apps/${app}/delivery`),
    update: (sid: string, app: string, data: Omit<DeliveryPolicy, 'githubTarget'>) =>
      request<DeliveryPolicy>('PUT', `/servers/${sid}/apps/${app}/delivery`, data),
    savePipeline: (sid: string, app: string, data: AppPipelineDraft & { policyRevision: number }) =>
      request<AppPipelineDraft>('PUT', `/servers/${sid}/apps/${app}/delivery/pipeline`, data),
    propose: (sid: string, app: string, data: { requestId: string; image: string; policyRevision: number }) =>
      request<DeploymentProposal>('POST', `/servers/${sid}/apps/${app}/delivery/proposals`, data),
    approve: (sid: string, app: string, id: string) =>
      request<DeploymentProposal>('POST', `/servers/${sid}/apps/${app}/delivery/proposals/${id}/approve`),
    deploy: (sid: string, app: string, id: string) =>
      request<InteractiveRun>('POST', `/servers/${sid}/apps/${app}/delivery/proposals/${id}/deploy`),
    followUp: (
      sid: string,
      app: string,
      id: string,
      action: 'promote' | 'rollback',
      data: { requestId: string; policyRevision: number; targetServer?: string; targetApp?: string },
    ) =>
      request<DeploymentProposal>(
        'POST',
        `/servers/${sid}/apps/${app}/delivery/proposals/${id}/${action}`,
        data,
      ),
  },
  templates: {
    list: () => request<AppTemplate[]>('GET', '/templates'),
    getCustom: (id: string) =>
      request<AppTemplate & { compose: string }>('GET', '/templates/custom/' + encodeURIComponent(id)),
    createCustom: (data: Partial<AppTemplate> & { compose: string }) =>
      request<AppTemplate>('POST', '/templates/custom', data),
    updateCustom: (id: string, data: Partial<AppTemplate> & { compose: string }) =>
      request<AppTemplate>('PUT', `/templates/custom/${id}`, data),
    deleteCustom: (id: string) => request<void>('DELETE', `/templates/custom/${id}`),
    listDeployed: (sid: string) => request<DeployedApp[]>('GET', `/servers/${sid}/apps`),
    previewInstall: (sid: string, data: AppInstall) =>
      request<AppInstallPreview>('POST', `/servers/${sid}/apps/deploy-preview`, data),
    deploy: (sid: string, data: AppInstall) =>
      request<{
        app: DeployedApp;
        output: string;
        postDeploy: string;
      }>('POST', `/servers/${sid}/apps/deploy`, data),
    remove: (sid: string, appId: string) =>
      request<{ output: string }>('DELETE', `/servers/${sid}/apps/${appId}`),
  },
  appConfig: {
    read: (server: string, app: string) => request<AppConfigState>('GET', appConfigPath(server, app)),
    preview: (server: string, app: string, data: AppConfigInput) =>
      request<Pick<AppInstallPreview, 'before' | 'after' | 'review'>>(
        'POST',
        appConfigPath(server, app) + '/preview',
        data,
      ),
    apply: (server: string, app: string, data: AppConfigInput) =>
      request<{ id: string; state: string }>('POST', appConfigPath(server, app) + '/apply', data),
    reconcile: (server: string, app: string) =>
      request<{ id: string; state: string }>('POST', appConfigPath(server, app) + '/reconcile'),
    grants: (server: string, app: string) =>
      request<AppVaultGrant[]>('GET', appConfigPath(server, app) + '/vault-grants'),
    grant: (server: string, app: string, data: Omit<AppVaultGrant, 'id'> & { password: string }) =>
      request<AppVaultGrant>('POST', appConfigPath(server, app) + '/vault-grants', data),
    revoke: (server: string, app: string, grant: string, password: string) =>
      request<void>('DELETE', appConfigPath(server, app) + '/vault-grants/' + encodeURIComponent(grant), {
        password,
      }),
  },

  serverAlerts: {
    get: (sid: string) => request<ServerAlertConfig>('GET', `/servers/${sid}/alerts`),
    update: (sid: string, data: Partial<ServerAlertConfig>) =>
      request<ServerAlertConfig>('PUT', `/servers/${sid}/alerts`, data),
  },

  cron: {
    list: (sid: string) => request<CronJob[]>('GET', `/servers/${sid}/cron`),
    add: (sid: string, d: { schedule: string; command: string }) =>
      request<{ ok: string }>('POST', `/servers/${sid}/cron`, d),
    delete: (sid: string, raw: string) => request<{ ok: string }>('DELETE', `/servers/${sid}/cron`, { raw }),
  },

  tasks: {
    list: (sid: string) => request<ScheduledTask[]>('GET', `/servers/${sid}/tasks`),
    create: (
      sid: string,
      d: { name: string; command: string; intervalMinutes: number; supervised?: boolean },
    ) => request<ScheduledTask>('POST', `/servers/${sid}/tasks`, d),
    update: (sid: string, tid: string, d: Partial<ScheduledTask>) =>
      request<ScheduledTask>('PUT', `/servers/${sid}/tasks/${tid}`, d),
    delete: (sid: string, tid: string) => request<void>('DELETE', `/servers/${sid}/tasks/${tid}`),
    runNow: (sid: string, tid: string) => request<{ ok: string }>('POST', `/servers/${sid}/tasks/${tid}/run`),
    runs: (sid: string, tid: string) =>
      request<SupervisedRun[]>(
        'GET',
        `/servers/${encodeURIComponent(sid)}/tasks/${encodeURIComponent(tid)}/runs`,
      ),
    readRun: (sid: string, tid: string, rid: string) =>
      request<RunObservation>(
        'GET',
        `/servers/${encodeURIComponent(sid)}/tasks/${encodeURIComponent(tid)}/runs/${encodeURIComponent(rid)}`,
      ),
    inspectRun: (sid: string, tid: string, rid: string) =>
      request<RunObservation>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/tasks/${encodeURIComponent(tid)}/runs/${encodeURIComponent(rid)}/inspect`,
      ),
    cancelRun: (sid: string, tid: string, rid: string) =>
      request<RunObservation>(
        'POST',
        `/servers/${encodeURIComponent(sid)}/tasks/${encodeURIComponent(tid)}/runs/${encodeURIComponent(rid)}/cancel`,
      ),
    releaseRun: (sid: string, tid: string, rid: string) =>
      request<RunObservation>(
        'DELETE',
        `/servers/${encodeURIComponent(sid)}/tasks/${encodeURIComponent(tid)}/runs/${encodeURIComponent(rid)}/artifacts`,
      ),
  },
  firewall: {
    status: (sid: string) => request<FirewallStatus>('GET', `/servers/${sid}/firewall`),

    enable: (sid: string) => request<{ ok: boolean }>('POST', `/servers/${sid}/firewall/enable`),

    disable: (sid: string) => request<{ ok: boolean }>('POST', `/servers/${sid}/firewall/disable`),

    addRule: (sid: string, data: { port: string; action: string; from: string }) =>
      request<{ ok: boolean }>('POST', `/servers/${sid}/firewall/rules`, data),

    deleteRule: (sid: string, n: number) =>
      request<{ ok: boolean }>('DELETE', `/servers/${sid}/firewall/rules/${n}`),
  },
  ws: {
    metrics: (id: string) =>
      `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/metrics/${encodeURIComponent(id)}`,
    terminal: (sid: string) =>
      `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/terminal/${sid}`,
    logs: (sid: string, cid: string) =>
      `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/logs/${sid}/${cid}`,
  },
};
