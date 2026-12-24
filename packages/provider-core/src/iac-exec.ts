import { spawn } from 'node:child_process';
import type { ContainerExecFn } from './iac-runner.js';

const MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
// What the docker client itself needs. Nothing else from the worker's environment is passed on.
const HOST_ENV = [
  'PATH', 'HOME', 'USERPROFILE', 'SYSTEMROOT', 'DOCKER_HOST', 'DOCKER_CONFIG', 'DOCKER_CONTEXT',
  'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY',
];

/** Runs the docker client directly, without a shell, with a time limit and an output limit. */
export function createDockerExec(
  executable = 'docker',
  options: { prefixArgs?: readonly string[]; maxOutputBytes?: number } = {},
): ContainerExecFn {
  const maxOutput = options.maxOutputBytes ?? MAX_OUTPUT_BYTES;
  return (_binary, args, { timeoutMs, signal, input, env }) =>
    new Promise((resolve, reject) => {
      const host = Object.entries(process.env).filter(([k]) => HOST_ENV.includes(k.toUpperCase()));
      const child = spawn(executable, [...(options.prefixArgs ?? []), ...args], {
        shell: false,
        windowsHide: true,
        env: { ...Object.fromEntries(host), ...env },
        signal: AbortSignal.any([signal, AbortSignal.timeout(Math.max(1, Math.ceil(timeoutMs)))]),
        killSignal: 'SIGKILL',
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const output: Record<'stdout' | 'stderr', Buffer[]> = { stdout: [], stderr: [] };
      let size = 0;
      for (const name of ['stdout', 'stderr'] as const) {
        child[name].on('data', (chunk: Buffer) => {
          size += chunk.length;
          // Truncated output could pass for a complete plan, so too much of it is an error.
          if (size > maxOutput) {
            child.kill('SIGKILL');
            reject(new Error('Command output exceeded the limit'));
          } else output[name].push(chunk);
        });
      }
      child.on('error', reject);
      child.on('close', (code) =>
        resolve({
          exitCode: code ?? 1,
          stdout: Buffer.concat(output.stdout).toString('utf8'),
          stderr: Buffer.concat(output.stderr).toString('utf8'),
        }),
      );
      // The command may exit without reading its input; its exit code reports that.
      child.stdin.on('error', () => {});
      child.stdin.end(input ?? '');
    });
}
