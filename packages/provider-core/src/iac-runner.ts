import { randomUUID } from 'node:crypto';
import { isSafeWorkingDir, redactIacMessage, type IacEngine, type ProviderId } from '@cloudpilot/shared';

// No placeholder digests are kept in source. Operators must supply verified official
// release digests (repo@sha256:<64 hex>) before enabling live container execution.
export const VERIFIED_IAC_IMAGE_DIGESTS: Partial<Record<IacEngine, Record<string, string>>> = {};

const FORBIDDEN_ARGS = new Set([
  'apply',
  'destroy',
  'import',
  'taint',
  'untaint',
  'state',
  'force-unlock',
  'console',
  'login',
  'logout',
  'graph',
  '-auto-approve',
  '--auto-approve',
]);

// `init` is run by the runner itself with fixed arguments, never on request.
const ALLOWED_TOP_COMMANDS = new Set(['validate', 'plan', 'version']);
// Set by the runner; a caller must not redirect state, plugins, or the working directory.
const RESERVED_ARG = /^--?(state|state-out|backup|plugin-dir|chdir|out|json)(=|$)/i;
const ENGINE_BINARY: Record<IacEngine, string> = { terraform: 'terraform', opentofu: 'tofu' };
const PROVIDER_MIRROR_TARGET = '/cloudpilot/providers';
const SHELL_META = /[;&|`$<>(){}\n\r\\]/;
const DIGEST_IMAGE_PATTERN = /^[a-z0-9./:_-]+@sha256:[a-f0-9]{64}$/;

export interface IsolatedPlanContainerSpec {
  engine: IacEngine;
  engineVersion: string;
  imageRef: string;
  user: '65532:65532';
  workingDir: string;
  commandArgs: readonly string[];
  readOnlyRootFilesystem: true;
  capDrop: readonly ['ALL'];
  noNewPrivileges: true;
  networkMode: 'none' | 'restricted_egress';
  allowedEgressHosts: readonly string[];
  dockerSocketMounted: false;
  mounts: ReadonlyArray<{
    source: string;
    target: string;
    readOnly: boolean;
  }>;
  tmpfsDir: string;
  memoryLimitMb: number;
  cpuLimit: number;
  pidsLimit: number;
  timeoutMs: number;
  envAllowlist: readonly string[];
  cleanupTempWorkspace: true;
}

export interface RunnerExecutionRequest {
  spec: IsolatedPlanContainerSpec;
  signal: AbortSignal;
  /**
   * Current state JSON, or null for a stack that verifiably has none. Required, because a plan
   * without the real state reports every existing resource as new.
   */
  state: string | null;
  /** Short-lived provider credentials. Only the `plan` step receives them. */
  credentials?: { providerId: ProviderId; env: Record<string, string> };
}

export type RunnerStage = 'start' | 'state' | 'init' | 'command' | 'show';

/** The only variables a provider may receive. Long-lived AWS keys fail for lack of a session token. */
const CREDENTIAL_ENV: Partial<
  Record<ProviderId, { required: readonly string[]; optional: readonly string[] }>
> = {
  cloudflare: { required: ['CLOUDFLARE_API_TOKEN'], optional: [] },
  aws: {
    required: ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'],
    optional: ['AWS_REGION'],
  },
  gcp: { required: ['GOOGLE_OAUTH_ACCESS_TOKEN'], optional: ['GOOGLE_PROJECT', 'GOOGLE_REGION'] },
  azure: {
    required: ['ARM_USE_OIDC', 'ARM_OIDC_TOKEN', 'ARM_CLIENT_ID', 'ARM_TENANT_ID', 'ARM_SUBSCRIPTION_ID'],
    optional: [],
  },
  digitalocean: { required: ['DIGITALOCEAN_TOKEN'], optional: [] },
};

/** Error messages name variables, never values. */
export function validateRunnerCredentials(
  spec: IsolatedPlanContainerSpec,
  credentials: RunnerExecutionRequest['credentials'],
): Record<string, string> {
  if (!credentials) return {};
  const allowed = CREDENTIAL_ENV[credentials.providerId];
  if (!allowed) throw new Error(`Credential delivery is not supported for ${credentials.providerId}`);
  const names = Object.keys(credentials.env);
  const unexpected = names.filter((n) => !allowed.required.includes(n) && !allowed.optional.includes(n));
  if (unexpected.length > 0) {
    throw new Error(`Credential variables not allowed for ${credentials.providerId}: ${unexpected.join(', ')}`);
  }
  const missing = allowed.required.filter((n) => !credentials.env[n]);
  if (missing.length > 0) {
    throw new Error(`Credential variables missing for ${credentials.providerId}: ${missing.join(', ')}`);
  }
  if (Object.values(credentials.env).some((v) => typeof v !== 'string' || /[\0\r\n]/.test(v))) {
    throw new Error('Credential values must be single-line strings');
  }
  if (spec.networkMode !== 'restricted_egress') {
    throw new Error('Credentials are only delivered to runs with restricted egress');
  }
  return credentials.env;
}

export interface RunnerExecutionResponse {
  /** The last stage reached; `start`, `state`, and `init` mean the requested command never ran. */
  stage: RunnerStage;
  /** Structured plan from `show -json`. Contains resource values in clear text: parse it, never store it. */
  planJson?: string;
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  cancelled: boolean;
  durationMs: number;
}

export interface PlanOnlyContainerRunner {
  isAvailable(): Promise<{ available: boolean; reason?: string }>;
  execute(request: RunnerExecutionRequest): Promise<RunnerExecutionResponse>;
}

export function loadVerifiedDigestsFromEnv(
  env: Record<string, string | undefined> = process.env,
): Partial<Record<IacEngine, Record<string, string>>> {
  const raw = env.CLOUDPILOT_IAC_VERIFIED_IMAGES?.trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('CLOUDPILOT_IAC_VERIFIED_IMAGES must be valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('CLOUDPILOT_IAC_VERIFIED_IMAGES must be a JSON object keyed by engine');
  }
  const result: Partial<Record<IacEngine, Record<string, string>>> = {};
  for (const [engine, versions] of Object.entries(parsed)) {
    if (engine !== 'terraform' && engine !== 'opentofu') {
      throw new Error(`Unsupported IaC engine in verified digest map: ${engine}`);
    }
    if (!versions || typeof versions !== 'object' || Array.isArray(versions)) {
      throw new Error(`Verified digest map for ${engine} must be an object`);
    }
    const clean: Record<string, string> = {};
    for (const [semver, imageRef] of Object.entries(versions)) {
      if (!/^\d+\.\d+\.\d+$/.test(semver)) {
        throw new Error(`Engine version must be strict semver: ${semver}`);
      }
      if (typeof imageRef !== 'string' || !DIGEST_IMAGE_PATTERN.test(imageRef)) {
        throw new Error(`Image for ${engine} ${semver} must be pinned by sha256 digest`);
      }
      clean[semver] = imageRef;
    }
    result[engine] = clean;
  }
  return result;
}

export function resolveVerifiedImageRef(
  engine: IacEngine,
  engineVersion: string,
  verifiedMap: Partial<Record<IacEngine, Record<string, string>>> = VERIFIED_IAC_IMAGE_DIGESTS,
): string {
  const imageRef = verifiedMap[engine]?.[engineVersion];
  if (!imageRef || !DIGEST_IMAGE_PATTERN.test(imageRef)) {
    throw new Error(
      `No verified sha256-pinned image digest configured for ${engine} ${engineVersion}`,
    );
  }
  return imageRef;
}

export function buildIsolatedPlanSpec(input: {
  engine: IacEngine;
  engineVersion: string;
  workingDir: string;
  verifiedImages?: Partial<Record<IacEngine, Record<string, string>>>;
  commandArgs?: string[];
  networkMode?: 'none' | 'restricted_egress';
  allowedEgressHosts?: string[];
  memoryLimitMb?: number;
  cpuLimit?: number;
  timeoutMs?: number;
  runId: string;
}): IsolatedPlanContainerSpec {
  const imageRef = resolveVerifiedImageRef(
    input.engine,
    input.engineVersion,
    input.verifiedImages,
  );
  if (!isSafeWorkingDir(input.workingDir)) {
    throw new Error('Unsafe IaC working directory');
  }
  if (!/^[a-zA-Z0-9_-]{4,128}$/.test(input.runId)) {
    throw new Error('Invalid run identifier for isolated workspace');
  }

  const commandArgs = input.commandArgs ?? [
    'plan',
    '-input=false',
    '-lock=true',
    '-detailed-exitcode',
    '-no-color',
  ];
  const memoryLimitMb = Math.min(Math.max(input.memoryLimitMb ?? 512, 128), 1024);
  const cpuLimit = Math.min(Math.max(input.cpuLimit ?? 1, 0.25), 2);
  const timeoutMs = Math.min(Math.max(input.timeoutMs ?? 120_000, 1_000), 300_000);
  const networkMode = input.networkMode ?? 'none';
  const allowedEgressHosts = networkMode === 'none' ? [] : (input.allowedEgressHosts ?? []);

  const spec: IsolatedPlanContainerSpec = {
    engine: input.engine,
    engineVersion: input.engineVersion,
    imageRef,
    user: '65532:65532',
    workingDir: `/workspace/${input.workingDir}`,
    commandArgs,
    readOnlyRootFilesystem: true,
    capDrop: ['ALL'],
    noNewPrivileges: true,
    networkMode,
    allowedEgressHosts,
    dockerSocketMounted: false,
    mounts: [
      { source: `/var/lib/cloudpilot/iac-ro/${input.runId}`, target: '/workspace', readOnly: true },
      // Operator-verified providers in unpacked layout, so plugins run from this mount, not the noexec tmpfs.
      {
        source: `/var/lib/cloudpilot/iac-providers/${input.engine}`,
        target: PROVIDER_MIRROR_TARGET,
        readOnly: true,
      },
    ],
    tmpfsDir: `/tmp/cloudpilot-iac-${input.runId}`,
    memoryLimitMb,
    cpuLimit,
    pidsLimit: 64,
    timeoutMs,
    envAllowlist: ['TF_IN_AUTOMATION', 'TF_INPUT', 'TMPDIR', 'HOME', 'TF_DATA_DIR', 'CHECKPOINT_DISABLE'],
    cleanupTempWorkspace: true,
  };

  validateIsolatedPlanSpec(spec);
  return spec;
}

export function validateIsolatedPlanSpec(spec: IsolatedPlanContainerSpec): void {
  if (!DIGEST_IMAGE_PATTERN.test(spec.imageRef)) {
    throw new Error('Container image must be pinned by sha256 digest');
  }
  if (spec.user !== '65532:65532') {
    throw new Error('Isolated runner must execute as non-root user 65532:65532');
  }
  if (!spec.readOnlyRootFilesystem || !spec.noNewPrivileges || spec.capDrop[0] !== 'ALL') {
    throw new Error('Hardened filesystem and capability constraints are required');
  }
  if (spec.dockerSocketMounted !== false) {
    throw new Error('Docker socket access is forbidden');
  }
  if (
    spec.mounts.some(
      (m) =>
        m.source.includes('docker.sock') ||
        m.target.includes('docker.sock') ||
        m.source.includes('docker_engine') ||
        m.source.includes('..') ||
        m.target.includes('..'),
    )
  ) {
    throw new Error('Forbidden mount path detected in isolated runner spec');
  }
  if (spec.mounts.some((m) => !m.readOnly)) {
    throw new Error('Every host mount must be read-only');
  }
  if (!spec.commandArgs.length || !ALLOWED_TOP_COMMANDS.has(spec.commandArgs[0]!)) {
    throw new Error('Only plan-only IaC commands (validate, plan, version) are allowed');
  }
  for (const arg of spec.commandArgs) {
    if (FORBIDDEN_ARGS.has(arg.toLowerCase()) || RESERVED_ARG.test(arg) || SHELL_META.test(arg)) {
      throw new Error(`Forbidden IaC argument rejected: ${arg}`);
    }
  }
  if (
    spec.memoryLimitMb > 1024 ||
    spec.cpuLimit > 2 ||
    spec.pidsLimit > 128 ||
    spec.timeoutMs > 300_000
  ) {
    throw new Error('Container resource limits exceed maximum policy');
  }
  if (spec.networkMode !== 'none' && spec.networkMode !== 'restricted_egress') {
    throw new Error('Unrestricted or host networking is forbidden');
  }
  if (spec.networkMode === 'none' && spec.allowedEgressHosts.length > 0) {
    throw new Error('Egress hosts cannot be set when networkMode is none');
  }
  if (spec.networkMode === 'restricted_egress' && spec.allowedEgressHosts.length === 0) {
    throw new Error('Restricted egress requires an explicit host allowlist');
  }
  if (
    spec.allowedEgressHosts.some(
      (host) => !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) || host.includes('..'),
    )
  ) {
    throw new Error('Invalid egress host allowlist entry');
  }
  if (!spec.cleanupTempWorkspace) {
    throw new Error('Temporary workspace cleanup must be enabled');
  }
}

const stateFile = (spec: IsolatedPlanContainerSpec) => `${spec.tmpfsDir}/terraform.tfstate`;

export interface RunnerNetworkOptions {
  /** Docker network created with `--internal`, whose only way out is the egress proxy. */
  restrictedNetworkName?: string;
  /** Proxy that enforces the egress host allowlist; required for restricted egress. */
  egressProxyUrl?: string;
}

/**
 * Commands run, in order, inside one container so they share its tmpfs.
 * `init` stays offline: providers come only from the read-only mirror and must match the committed
 * lock file. CloudPilot owns state, so a stack that declares its own backend fails to plan.
 */
export function buildEngineSteps(
  spec: IsolatedPlanContainerSpec,
): Array<{ stage: 'init' | 'command' | 'show'; args: string[] }> {
  validateIsolatedPlanSpec(spec);
  const [command, ...rest] = spec.commandArgs;
  const binary = ENGINE_BINARY[spec.engine];
  // The workspace is read-only, so the state file and its lock must live on the tmpfs.
  const planFile = `${spec.tmpfsDir}/plan.bin`;
  const files = command === 'plan' ? [`-state=${stateFile(spec)}`, `-out=${planFile}`] : [];
  const requested = { stage: 'command' as const, args: [binary, command!, ...rest, ...files] };
  if (command === 'version') return [requested];
  return [
    {
      stage: 'init',
      args: [
        binary,
        'init',
        '-input=false',
        '-no-color',
        '-backend=false',
        '-lockfile=readonly',
        `-plugin-dir=${PROVIDER_MIRROR_TARGET}`,
      ],
    },
    requested,
    ...(command === 'plan'
      ? [{ stage: 'show' as const, args: [binary, 'show', '-json', '-no-color', planFile] }]
      : []),
  ];
}

/** Starts an idle, hardened container. Engine commands run in it through `docker exec`, without a shell. */
export function buildDockerRunArgs(
  spec: IsolatedPlanContainerSpec,
  containerName: string,
  network: RunnerNetworkOptions = {},
): string[] {
  const { restrictedNetworkName = 'cloudpilot-iac-egress', egressProxyUrl } = network;
  validateIsolatedPlanSpec(spec);
  if (!/^cloudpilot-iac-[a-zA-Z0-9_-]{4,80}$/.test(containerName)) {
    throw new Error('Invalid container name');
  }
  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(restrictedNetworkName)) {
    throw new Error('Invalid restricted network name');
  }

  const args: string[] = [
    'run',
    '--detach',
    '--rm',
    '--init',
    '--entrypoint',
    '/bin/sleep',
    '--name',
    containerName,
    '--user',
    spec.user,
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--memory',
    `${spec.memoryLimitMb}m`,
    '--cpus',
    String(spec.cpuLimit),
    '--pids-limit',
    String(spec.pidsLimit),
    '--network',
    spec.networkMode === 'none' ? 'none' : restrictedNetworkName,
    '--tmpfs',
    `${spec.tmpfsDir}:rw,noexec,nosuid,size=64m`,
    '-w',
    spec.workingDir,
    '-e',
    'TF_IN_AUTOMATION=true',
    '-e',
    'TF_INPUT=0',
    '-e',
    `TMPDIR=${spec.tmpfsDir}`,
    '-e',
    `HOME=${spec.tmpfsDir}`,
    '-e',
    `TF_DATA_DIR=${spec.tmpfsDir}/data`,
    '-e',
    'CHECKPOINT_DISABLE=1',
  ];

  if (spec.networkMode === 'restricted_egress') {
    if (!egressProxyUrl || !/^https?:\/\/[a-z0-9.-]+:\d{1,5}$/i.test(egressProxyUrl)) {
      throw new Error('Restricted egress requires an egress proxy URL without credentials');
    }
    args.push('-e', `HTTPS_PROXY=${egressProxyUrl}`, '-e', `HTTP_PROXY=${egressProxyUrl}`);
  }

  for (const mount of spec.mounts) {
    args.push(
      '--mount',
      `type=bind,src=${mount.source},dst=${mount.target}${mount.readOnly ? ',readonly' : ''}`,
    );
  }

  // The container ends by itself shortly after the time limit, even if this process dies.
  args.push(spec.imageRef, String(Math.ceil(spec.timeoutMs / 1000) + 5));
  return args;
}

export type ContainerExecFn = (
  binary: 'docker',
  args: readonly string[],
  options: {
    timeoutMs: number;
    signal: AbortSignal;
    /** Written to standard input, which is then closed. */
    input?: string;
    /** Added to the docker client's environment, so values never appear in its arguments. */
    env?: Record<string, string>;
  },
) => Promise<{ exitCode: number; stdout: string; stderr: string }>;

/**
 * Concrete Docker/containerd plan-only runtime adapter.
 * Uses direct argv arrays (no shell), enforces all security flags, never mounts
 * the host Docker socket into the container, and always force-removes the container.
 */
export class DockerPlanOnlyRunner implements PlanOnlyContainerRunner {
  constructor(
    private readonly execFn: ContainerExecFn,
    private readonly options: RunnerNetworkOptions = {},
  ) {}

  async isAvailable(): Promise<{ available: boolean; reason?: string }> {
    try {
      const res = await this.execFn('docker', ['version', '--format', '{{.Server.Version}}'], {
        timeoutMs: 5_000,
        signal: AbortSignal.timeout(5_000),
      });
      if (res.exitCode === 0 && res.stdout.trim()) {
        return { available: true };
      }
      return { available: false, reason: 'Docker daemon did not report server version' };
    } catch {
      return { available: false, reason: 'Docker daemon unreachable' };
    }
  }

  /** A `--internal` network has no route out, so the proxy's allowlist cannot be bypassed. */
  private async assertNetworkIsInternal(signal: AbortSignal): Promise<void> {
    const name = this.options.restrictedNetworkName ?? 'cloudpilot-iac-egress';
    const res = await this.execFn(
      'docker',
      ['network', 'inspect', '--format', '{{.Internal}}', name],
      { timeoutMs: 5_000, signal },
    );
    if (res.exitCode !== 0 || res.stdout.trim() !== 'true') {
      throw new Error('Restricted egress network must exist and be internal');
    }
  }

  async execute(request: RunnerExecutionRequest): Promise<RunnerExecutionResponse> {
    const { spec, signal } = request;
    const credentialEnv = validateRunnerCredentials(spec, request.credentials);
    // Short values such as `true` are settings, not secrets.
    const secrets = Object.values(credentialEnv).filter((v) => v.length >= 6);
    const started = Date.now();
    const containerName = `cloudpilot-iac-${spec.engine}-${randomUUID()}`;
    const runArgs = buildDockerRunArgs(spec, containerName, this.options);
    const steps = buildEngineSteps(spec);

    const controller = new AbortController();
    let timedOut = false;
    let stage: RunnerStage = 'start';
    let containerRequested = false;
    let planJson: string | undefined;
    const scrub = (text: string) => secrets.reduce((out, s) => out.replaceAll(s, '[REDACTED]'), text);
    const respond = (exitCode: number, stdout: string, stderr: string): RunnerExecutionResponse => ({
      stage,
      ...(planJson === undefined ? {} : { planJson }),
      exitCode,
      stdout: scrub(stdout),
      stderr: scrub(stderr),
      timedOut,
      cancelled: signal.aborted && !timedOut,
      durationMs: Date.now() - started,
    });
    if (signal.aborted) return respond(130, '', 'Cancelled before container start');

    const onAbort = () => controller.abort();
    signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, spec.timeoutMs);
    // One time limit covers every step.
    const docker = async (
      args: readonly string[],
      extra: { input?: string; env?: Record<string, string> } = {},
    ) => {
      const res = await this.execFn('docker', args, {
        ...extra,
        // Slightly later than the timer above, which decides whether this counts as a timeout.
        timeoutMs: Math.max(1, spec.timeoutMs - (Date.now() - started)) + 1_000,
        signal: controller.signal,
      });
      if (controller.signal.aborted) throw new Error('aborted');
      return res;
    };

    try {
      if (spec.networkMode === 'restricted_egress') {
        await this.assertNetworkIsInternal(controller.signal);
      }
      containerRequested = true;
      let res = await docker(runArgs);
      if (res.exitCode === 0 && request.state !== null) {
        // Through stdin into the container's tmpfs: never in arguments or on the host's disk.
        stage = 'state';
        res = await docker(['exec', '-i', containerName, '/bin/dd', `of=${stateFile(spec)}`], {
          input: request.state,
        });
      }
      let command = res;
      for (const step of steps) {
        // With -detailed-exitcode, a plan that found changes exits with 2.
        if (res.exitCode !== 0 && !(stage === 'command' && res.exitCode === 2)) break;
        stage = step.stage;
        const isPlan = step.stage === 'command' && step.args[1] === 'plan';
        const env = isPlan ? credentialEnv : {};
        res = await docker(
          // `-e NAME` without a value makes docker read it from its own environment.
          ['exec', ...Object.keys(env).flatMap((n) => ['-e', n]), containerName, ...step.args],
          { env },
        );
        if (step.stage !== 'show') command = res;
        else if (res.exitCode === 0) planJson = res.stdout;
        else command = { ...res, stdout: '' };
      }
      if (res.exitCode !== 0 && stage !== 'command') command = { ...res, stdout: '' };
      return respond(command.exitCode, command.stdout, command.stderr);
    } catch (error) {
      if (timedOut) return respond(124, '', 'Plan container timed out');
      if (signal.aborted) return respond(130, '', 'Plan container cancelled');
      return respond(1, '', redactIacMessage(error instanceof Error ? error.message : 'Plan container failed'));
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      if (containerRequested) {
        await this.execFn('docker', ['rm', '-f', containerName], {
          timeoutMs: 5_000,
          signal: AbortSignal.timeout(5_000),
        }).catch(() => {});
      }
    }
  }
}

export class UnavailableContainerRunner implements PlanOnlyContainerRunner {
  constructor(private readonly reason = 'No hardened container runtime or pinned binary available') {}

  async isAvailable(): Promise<{ available: boolean; reason?: string }> {
    return { available: false, reason: this.reason };
  }

  async execute(request: RunnerExecutionRequest): Promise<RunnerExecutionResponse> {
    validateIsolatedPlanSpec(request.spec);
    throw new Error(`RUNTIME_UNAVAILABLE: ${this.reason}`);
  }
}
