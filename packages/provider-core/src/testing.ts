import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { createDockerExec } from './iac-exec.js';
import type { ContainerExecFn } from './iac-runner.js';
import type { IacSourceFile } from './iac-source.js';

// Helpers for tests only. Nothing in the product imports this file.

export interface TarEntry {
  name: string;
  content?: string | Buffer;
  /** Tar type flag: `0` file, `5` folder, `2` symbolic link, `x` extended header. */
  type?: string;
  link?: string;
  /** Overrides the size in the header. */
  size?: number;
  prefix?: string;
}

/** Writes a .tar.gz, including the malformed ones that a reader must refuse. */
export function packTar(entries: readonly TarEntry[], options: { end?: boolean } = {}): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    const content = Buffer.from(entry.content ?? '');
    const header = Buffer.alloc(512);
    header.write(entry.name, 0, 100, 'latin1');
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(`${(entry.size ?? content.length).toString(8).padStart(11, '0')}\0`, 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write(entry.type ?? '0', 156);
    header.write(entry.link ?? '', 157, 100, 'latin1');
    header.write('ustar\x0000', 257, 'latin1');
    header.write(entry.prefix ?? '', 345, 155, 'latin1');
    header.write(`${header.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(header, content, Buffer.alloc((512 - (content.length % 512)) % 512));
  }
  if (options.end !== false) blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

export function readFolder(root: string, prefix = ''): IacSourceFile[] {
  return readdirSync(join(root, prefix), { withFileTypes: true }).flatMap((entry) => {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    return entry.isDirectory() ? readFolder(root, path) : [{ path, content: readFileSync(join(root, path)) }];
  });
}

export const packFolder = (root: string) =>
  packTar(readFolder(root).map(({ path, content }) => ({ name: path, content })));

const fileAttributes = (name: string, content: string) => {
  const hash = (algorithm: string, encoding: 'hex' | 'base64') =>
    createHash(algorithm).update(content).digest(encoding);
  return {
    content,
    content_base64: null,
    content_base64sha256: hash('sha256', 'base64'),
    content_base64sha512: hash('sha512', 'base64'),
    content_md5: hash('md5', 'hex'),
    content_sha1: hash('sha1', 'hex'),
    content_sha256: hash('sha256', 'hex'),
    content_sha512: hash('sha512', 'hex'),
    directory_permission: '0777',
    file_permission: '0777',
    filename: `./${name}.txt`,
    id: hash('sha1', 'hex'),
    sensitive_content: null,
    source: null,
  };
};
const resource = (type: string, name: string, provider: string, attributes: unknown) => ({
  mode: 'managed',
  type,
  name,
  provider: `provider["${provider}"]`,
  instances: [{ schema_version: 0, attributes, sensitive_attributes: [] }],
});
const localFile = (name: string, content: string) =>
  resource('local_file', name, 'registry.terraform.io/hashicorp/local', fileAttributes(name, content));
const terraformData = (name: string, input: string) =>
  resource('terraform_data', name, 'terraform.io/builtin/terraform', {
    id: randomUUID(),
    input: { value: input, type: 'string' },
    output: { value: input, type: 'string' },
    triggers_replace: null,
  });

/** State that belongs to test-fixtures/iac-workspace/stacks/live. */
export const liveFixtureState = (secret: string) =>
  JSON.stringify({
    version: 4,
    terraform_version: '1.9.8',
    serial: 7,
    lineage: 'live-fixture',
    outputs: { secret: { value: secret, type: 'string', sensitive: true } },
    resources: [
      localFile('existing', 'existing'),
      localFile('replaced', 'old'),
      localFile('vanished', 'vanished'),
      terraformData('app', 'v1'),
      terraformData('removed', 'gone'),
    ],
    check_results: null,
  });

/** What a plan of that stack with that state and `app_version=v2` must contain. */
export const LIVE_FIXTURE_ACTIONS = [
  'local_file.added create',
  'local_file.existing no-op',
  'local_file.replaced create',
  'local_file.replaced delete',
  'local_file.vanished create',
  'terraform_data.app update',
  'terraform_data.removed delete',
];

/**
 * Maps the runner's docker commands to local processes and its container paths to local folders. This
 * runs a real Terraform with real providers, but it does NOT isolate anything.
 */
export function localProcessExec(options: {
  terraform: string;
  mirror: string;
  /** Root of the source workspace, holding one folder per run. */
  workspaceRoot: string;
  temp: string;
}): ContainerExecFn {
  const slashes = (path: string) => path.replaceAll('\\', '/');
  const files = slashes(join(options.temp, 'fs'));
  const containers = new Map<
    string,
    { env: Record<string, string>; cwd: string; tmpfs: string; map: (value: string) => string }
  >();
  return async (_binary, args, execOptions) => {
    const ok = { exitCode: 0, stdout: '', stderr: '' };
    if (args[0] === 'network') return { ...ok, stdout: 'true' };
    if (args[0] === 'rm') {
      const c = containers.get(args[2]!);
      // Docker ends every process with the container; here a killed plugin may need a moment.
      if (c) rmSync(files + c.tmpfs, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
      return ok;
    }
    const after = (flag: string) => args.flatMap((a, i) => (args[i - 1] === flag ? [a] : []));
    if (args[0] === 'run') {
      const runId = /src=\/var\/lib\/cloudpilot\/iac-ro\/([^,/]+),dst=\/workspace,readonly/.exec(args.join(' '))![1]!;
      const map = (value: string) =>
        value
          .replace('/cloudpilot/providers', slashes(options.mirror))
          .replace('/workspace', `${slashes(options.workspaceRoot)}/${runId}`)
          .replace('/tmp/cloudpilot-iac-', `${files}/tmp/cloudpilot-iac-`);
      const tmpfs = after('--tmpfs')[0]!.split(':')[0]!;
      mkdirSync(files + tmpfs, { recursive: true });
      const env = Object.fromEntries(
        after('-e')
          .filter((e) => !e.includes('PROXY'))
          .map((e) => [e.slice(0, e.indexOf('=')), map(e.slice(e.indexOf('=') + 1))]),
      );
      containers.set(after('--name')[0]!, {
        env: { ...env, TMP: map(tmpfs), TEMP: map(tmpfs) },
        cwd: map(after('-w')[0]!),
        tmpfs,
        map,
      });
      return ok;
    }
    const at = args.findIndex((a) => containers.has(a));
    const container = containers.get(args[at]!)!;
    const [program, ...rest] = args.slice(at + 1);
    if (program === '/bin/dd') {
      writeFileSync(container.map(rest[0]!.slice(3)), execOptions.input ?? '');
      return ok;
    }
    return createDockerExec(options.terraform, { prefixArgs: [`-chdir=${container.cwd}`] })(
      'docker',
      rest.map(container.map),
      { ...execOptions, env: { ...container.env, ...execOptions.env } },
    );
  };
}
