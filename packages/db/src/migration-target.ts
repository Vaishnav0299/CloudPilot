import { execFileSync } from 'node:child_process';

type Env = Record<string, string | undefined>;
export type MigrationTarget = {
  mode: 'test' | 'local' | 'hosted';
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  testId?: string;
  container?: string;
  project?: string;
  cluster?: string;
};

function requireCheck(value: unknown): asserts value {
  if (!value) throw Error('Migration verification failed');
}
const id = /^[a-zA-Z0-9_-]{1,63}$/;

// No generic dotenv lookup, optional overrides, implicit port or direct/pool fallback.
export function verifyMigrationTarget(env: Env, args: string[], hosted?: () => Env): MigrationTarget {
  const mode = args[0]?.slice('--target='.length);
  requireCheck((mode === 'local' || mode === 'test' || mode === 'hosted') && args[0] === '--target=' + mode);
  const test = !!(
    env.CI ||
    env.GITHUB_ACTIONS ||
    env.CLOUDPILOT_E2E_ID ||
    env.CLOUDPILOT_TEST_CONTAINER ||
    env.CLOUDPILOT_TEST_PROJECT ||
    env.TEST_SECURITY ||
    env.TEST_MONITORING ||
    env.TEST_FINOPS ||
    env.TEST_MANAGEMENT ||
    env.NODE_ENV === 'test' ||
    env.VITEST
  );
  requireCheck(!test || mode === 'test');
  requireCheck(!env.PGOPTIONS && !env.PGSERVICE && !env.PGHOST && !env.PGHOSTADDR && !env.DOCKER_HOST);
  requireCheck(mode !== 'hosted' || (!env.DATABASE_URL && !env.DIRECT_DATABASE_URL && args.length === 2));
  const source = mode === 'hosted' ? hosted?.() : env;
  requireCheck(source?.DATABASE_URL && source.DATABASE_URL === source.DIRECT_DATABASE_URL);
  const raw = source.DATABASE_URL;
  requireCheck(!/[\s\\#]/.test(raw));
  const url = new URL(raw);
  const { hostname: host, port, username: user } = url;
  const database = url.pathname.slice(1);
  requireCheck(
    ['postgres:', 'postgresql:'].includes(url.protocol) &&
      !!port &&
      +port > 0 &&
      id.test(database) &&
      id.test(user) &&
      !!url.password &&
      raw.split('?')[0]?.endsWith('/' + database) &&
      !raw.includes('/../'),
  );
  const base = { host, user, port: Number(port), password: decodeURIComponent(url.password), database };
  if (mode === 'hosted') {
    requireCheck(/^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}$/.test(host) && !host.endsWith('.localhost'));
    requireCheck(
      url.search === '?sslmode=verify-full' &&
        args.length === 2 &&
        args[1] === '--confirm-target=' + user + '@' + host + ':' + port + '/' + database,
    );
    requireCheck(source.MIGRATION_CLUSTER_ID && /^\d{16,20}$/.test(source.MIGRATION_CLUSTER_ID));
    return { ...base, mode, cluster: source.MIGRATION_CLUSTER_ID };
  }
  requireCheck(args.length === 1 && host === '127.0.0.1' && !url.search);
  if (mode === 'local') {
    requireCheck(user === 'cloudpilot' && database === 'cloudpilot' && !env.CLOUDPILOT_TEST_CONTAINER);
    return {
      ...base,
      mode,
      container: 'cloudpilot-postgres',
      project: env.COMPOSE_PROJECT_NAME || 'cloudpilot',
    };
  }
  const testId = env.CLOUDPILOT_E2E_ID,
    container = env.CLOUDPILOT_TEST_CONTAINER,
    project = env.CLOUDPILOT_TEST_PROJECT;
  requireCheck(
    testId && /^[a-zA-Z0-9_-]{10,96}$/.test(testId) && container && /^[a-f0-9]{64}$/.test(container),
  );
  requireCheck(
    project &&
      /^cloudpilot-test-[a-z0-9-]{1,48}$/.test(project) &&
      user === 'cloudpilot_test' &&
      database === 'cloudpilot_test',
  );
  return { ...base, mode, container, project, testId };
}

type DockerInfo = {
  Id: string;
  State: { Running: boolean; Health: { Status: string } };
  Config: { Labels: Record<string, string> };
  NetworkSettings: { Ports: Record<string, { HostIp: string; HostPort: string }[]> };
};
export function verifyContainer(target: MigrationTarget, raw: unknown) {
  const info = raw as DockerInfo;
  requireCheck(
    typeof info?.Id === 'string' &&
      /^[a-f0-9]{64}$/.test(info.Id) &&
      info.State?.Running === true &&
      info.State.Health?.Status === 'healthy',
  );
  const labels = info.Config.Labels;
  const ports = info.NetworkSettings.Ports['5432/tcp'];
  requireCheck(
    Array.isArray(ports) &&
      ports.length === 1 &&
      ports[0]?.HostIp === '127.0.0.1' &&
      ports[0].HostPort === String(target.port),
  );
  if (target.mode === 'test') {
    requireCheck(info.Id === target.container && labels['cloudpilot.test-id'] === target.testId);
    requireCheck(
      target.project === 'cloudpilot-test-ci'
        ? labels['cloudpilot.project'] === target.project
        : labels['com.docker.compose.project'] === target.project &&
            labels['com.docker.compose.service'] === 'postgres',
    );
  } else
    requireCheck(
      target.mode === 'local' &&
        labels['com.docker.compose.project'] === target.project &&
        labels['com.docker.compose.service'] === 'postgres',
    );
  return info.Id;
}

export function clusterId(
  target: MigrationTarget,
  run = (...args: string[]) =>
    execFileSync('docker', args, {
      timeout: 10000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim(),
) {
  if (target.mode === 'hosted') return target.cluster!;
  const endpoint = run('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}');
  requireCheck(/^(unix:|npipe:)/.test(endpoint));
  const [info] = JSON.parse(run('inspect', '--type', 'container', target.container!));
  const container = verifyContainer(target, info);
  const systemId = run(
    'exec',
    container,
    'psql',
    '-XAt',
    '-v',
    'ON_ERROR_STOP=1',
    '-U',
    target.user,
    '-d',
    target.database,
    '-c',
    'select system_identifier from pg_catalog.pg_control_system()',
  );
  requireCheck(/^\d{16,20}$/.test(systemId));
  return systemId;
}

export function verifyDatabase(target: MigrationTarget, cluster: string, row: Record<string, unknown>) {
  requireCheck(
    row.name === target.database &&
      row.actor === target.user &&
      row.cluster === cluster &&
      row.readonly === 'on' &&
      row.replica === false,
  );
}
export function verifyJournal(
  local: { hash: string; folderMillis: number }[],
  applied: { hash: string; created_at: string }[],
  existing: boolean,
) {
  requireCheck(local.length && (!existing || applied.length > 0) && applied.length <= local.length);
  for (const [i, m] of applied.entries()) {
    requireCheck(m.hash === local[i]?.hash && m.created_at === String(local[i]?.folderMillis));
  }
}
