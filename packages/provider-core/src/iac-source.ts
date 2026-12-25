import { createHash } from 'node:crypto';
import { chmod, mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { isSafeWorkingDir } from '@cloudpilot/shared';

export const IAC_SOURCE_LIMITS = {
  archiveBytes: 5 * 1024 * 1024,
  unpackedBytes: 20 * 1024 * 1024,
  files: 1000,
} as const;

export class IacSourceError extends Error {
  constructor(
    readonly code: 'SOURCE_INVALID' | 'SOURCE_INTEGRITY' | 'SOURCE_MISSING',
    message: string,
  ) {
    super(message);
    this.name = 'IacSourceError';
  }
}

export interface IacSourceFile {
  path: string;
  content: Buffer;
}

export const sourceDigest = (archive: Buffer) => createHash('sha256').update(archive).digest('hex');

const invalid = (message: string) => new IacSourceError('SOURCE_INVALID', message);
const text = (block: Buffer, start: number, length: number) =>
  block.subarray(start, start + length).toString('latin1').replace(/\0.*$/s, '');
const octal = (block: Buffer, start: number, length: number) => {
  const raw = text(block, start, length).trim();
  if (!/^[0-7]*$/.test(raw)) throw invalid('Source archive has an unsupported number format');
  return parseInt(raw || '0', 8);
};

/**
 * Reads a .tar.gz of Terraform source entirely in memory; nothing is written to disk here. Only plain
 * files and folders with simple relative names are accepted. Links, devices, long-name extensions,
 * duplicates, state files, and provider folders are refused, so extracting cannot leave the target.
 */
export function readSourceArchive(archive: Buffer): IacSourceFile[] {
  if (archive.length > IAC_SOURCE_LIMITS.archiveBytes) throw invalid('Source archive is too large');
  let tar: Buffer;
  try {
    tar = gunzipSync(archive, { maxOutputLength: IAC_SOURCE_LIMITS.unpackedBytes });
  } catch {
    throw invalid('Source must be a gzip archive within the size limit');
  }
  const files: IacSourceFile[] = [];
  // Case-insensitive, so the same archive means the same thing on every file system.
  const seen = new Map<string, 'file' | 'folder'>();
  let offset = 0;
  for (;;) {
    const header = tar.subarray(offset, offset + 512);
    if (header.length < 512) throw invalid('Source archive is truncated');
    if (header.every((b) => b === 0)) break;
    const sum = header.reduce((total, byte, i) => total + (i >= 148 && i < 156 ? 32 : byte), 0);
    if (octal(header, 148, 8) !== sum) throw invalid('Source archive has a damaged header');
    const size = octal(header, 124, 12);
    const content = tar.subarray(offset + 512, offset + 512 + size);
    if (content.length !== size) throw invalid('Source archive is truncated');
    offset += 512 + Math.ceil(size / 512) * 512;

    const type = String.fromCharCode(header[156]!);
    if (type === 'g' || type === 'x') {
      // Extended headers may carry times or a commit id, but not another name, size, or link.
      if (/^\d+ (?:path|linkpath|size|GNU\.|SCHILY\.realsize)/m.test(content.toString('latin1'))) {
        throw invalid('Source archive uses unsupported long names or sparse files');
      }
      continue;
    }
    if (type !== '0' && type !== '\0' && type !== '5') {
      throw invalid('Source archive may only contain regular files and folders');
    }
    const prefix = text(header, 257, 5) === 'ustar' ? text(header, 345, 155) : '';
    const path = `${prefix ? `${prefix}/` : ''}${text(header, 0, 100)}`.replace(/^\.\//, '').replace(/\/$/, '');
    if (type === '5' && (path === '' || path === '.')) continue;
    if (!isSafeWorkingDir(path)) throw invalid('Source archive has an unsafe file name');
    const parts = path.toLowerCase().split('/');
    if (parts.some((p) => p === '.terraform' || p === '.git' || p.endsWith('.'))) {
      throw invalid('Source archive must not contain .git or .terraform folders');
    }
    if (parts.some((p) => /\.tfstate(\.|$)/.test(p) || p === '.terraformrc' || p === 'terraform.rc')) {
      throw invalid('Source archive must not contain state or CLI configuration files');
    }
    const kind = type === '5' ? 'folder' : 'file';
    for (let i = 1; i <= parts.length; i++) {
      const name = parts.slice(0, i).join('/');
      const expected = i < parts.length ? 'folder' : kind;
      const known = seen.get(name);
      if (known && (known !== expected || expected === 'file')) {
        throw invalid('Source archive has conflicting names');
      }
      seen.set(name, expected);
    }
    if (kind === 'file') files.push({ path, content });
    if (seen.size > IAC_SOURCE_LIMITS.files) throw invalid('Source archive has too many files');
  }
  if (files.length === 0) throw invalid('Source archive is empty');
  return files;
}

/** The stack folder must hold code and a lock file, because providers are never resolved at plan time. */
export function assertStackSource(files: readonly IacSourceFile[], workingDir: string): void {
  const inStack = files.filter((f) => dirname(f.path) === workingDir).map((f) => f.path.slice(workingDir.length + 1));
  if (!inStack.some((name) => /\.(tf|tofu)(\.json)?$/.test(name))) {
    throw invalid('Source has no Terraform or OpenTofu code in the working directory of the stack');
  }
  if (!inStack.includes('.terraform.lock.hcl')) {
    throw invalid('Source must include .terraform.lock.hcl in the working directory of the stack');
  }
}

/**
 * Names of blocks that code generates with `dynamic`. Terraform leaves these out of the configuration
 * in its plan output, so an undecided one looks like a block that was never written. `null` means any.
 */
export function dynamicBlockNames(files: readonly IacSourceFile[]): ReadonlySet<string> | null {
  const names = new Set<string>();
  for (const file of files) {
    if (!/\.(tf|tofu)(\.json)?$/.test(file.path)) continue;
    for (const match of file.content.toString('utf8').matchAll(/dynamic(?:[ \t]+"([a-z0-9_]+)"[ \t]*\{)?/g)) {
      // Any other use of the word, even in a comment, is not worth interpreting.
      if (!match[1]) return null;
      names.add(match[1]);
    }
  }
  return names;
}

export interface IacSourceWorkspaceOptions {
  /** Folder on the host that the runner mounts read-only, one subfolder per run. */
  root?: string;
}

/** Writes verified source for one run into a new read-only folder, and removes it afterwards. */
export class IacSourceWorkspace {
  private readonly root: string;

  constructor(options: IacSourceWorkspaceOptions = {}) {
    this.root = options.root ?? '/var/lib/cloudpilot/iac-ro';
  }

  private folder(runId: string): string {
    if (!/^[a-zA-Z0-9_-]{4,128}$/.test(runId)) throw new Error('Invalid run identifier');
    return join(this.root, runId);
  }

  async create(
    runId: string,
    source: { archive: Buffer; sha256: string },
    workingDir: string,
  ): Promise<IacSourceFile[]> {
    // The digest was recorded when the plan was requested, so later changes are detected here.
    if (sourceDigest(source.archive) !== source.sha256) {
      throw new IacSourceError('SOURCE_INTEGRITY', 'Source does not match the digest recorded for this run');
    }
    const files = readSourceArchive(source.archive);
    assertStackSource(files, workingDir);
    const target = this.folder(runId);
    await this.remove(runId);
    await mkdir(target, { mode: 0o755 });
    try {
      const folders = new Set<string>();
      for (const file of files) {
        const path = join(target, ...file.path.split('/'));
        await mkdir(dirname(path), { recursive: true, mode: 0o755 });
        // `wx` never follows or replaces something that already exists.
        await writeFile(path, file.content, { flag: 'wx', mode: 0o444 });
        folders.add(dirname(path));
      }
      for (const folder of [...folders, target]) await chmod(folder, 0o555);
    } catch (error) {
      await this.remove(runId);
      throw error;
    }
    return files;
  }

  async remove(runId: string): Promise<void> {
    const target = this.folder(runId);
    // Folders are read-only; they must be writable again before their content can be removed.
    const unlock = async (path: string): Promise<void> => {
      await chmod(path, 0o755);
      for (const entry of await readdir(path, { withFileTypes: true })) {
        if (entry.isDirectory()) await unlock(join(path, entry.name));
      }
    };
    await unlock(target).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
    });
    await rm(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  /** Removes folders left by a worker that stopped during a run. */
  async sweep(isActive: (runId: string) => Promise<boolean>): Promise<number> {
    let removed = 0;
    for (const entry of await readdir(this.root, { withFileTypes: true }).catch(() => [])) {
      if (!entry.isDirectory() || !/^[a-zA-Z0-9_-]{4,128}$/.test(entry.name)) continue;
      if (await isActive(entry.name)) continue;
      await this.remove(entry.name);
      removed++;
    }
    return removed;
  }
}
