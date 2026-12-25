import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IAC_SOURCE_LIMITS, IacSourceWorkspace, assertStackSource, readSourceArchive, sourceDigest } from './index.js';
import { packTar, type TarEntry } from './testing.js';

const code: TarEntry[] = [
  { name: './', type: '5' },
  { name: './stacks/', type: '5' },
  { name: './stacks/a/', type: '5' },
  { name: './stacks/a/main.tf', content: 'terraform {}' },
  { name: './stacks/a/.terraform.lock.hcl', content: '# lock' },
  { name: 'net/main.tf', prefix: 'modules', content: '' },
];

describe('source archives', () => {
  it('reads files and folders as tar writes them', () => {
    const files = readSourceArchive(packTar([{ name: 'pax', type: 'g', content: '52 comment=abc\n' }, ...code]));
    expect(files.map((f) => `${f.path}:${f.content.length}`)).toEqual([
      'stacks/a/main.tf:12',
      'stacks/a/.terraform.lock.hcl:6',
      'modules/net/main.tf:0',
    ]);
    expect(() => assertStackSource(files, 'stacks/a')).not.toThrow();
    expect(() => assertStackSource(files, 'stacks')).toThrow('no Terraform');
    expect(() => assertStackSource(files, 'modules/net')).toThrow('.terraform.lock.hcl');
  });

  it.each<[string, Buffer]>([
    ['a parent path', packTar([{ name: '../x.tf' }])],
    ['a parent path in the middle', packTar([{ name: 'a/../../x.tf' }])],
    ['a parent path in the prefix', packTar([{ name: 'x.tf', prefix: '..' }])],
    ['an absolute path', packTar([{ name: '/etc/x.tf' }])],
    ['a Windows path', packTar([{ name: 'C:\\x.tf' }])],
    ['a symbolic link', packTar([{ name: 'a', type: '2', link: '/etc' }])],
    ['a hard link', packTar([{ name: 'a', type: '1', link: 'b' }])],
    ['a device', packTar([{ name: 'a', type: '3' }])],
    ['a long name', packTar([{ name: 'l', type: 'L', content: '../x' }])],
    ['an extended header with another name', packTar([{ name: 'p', type: 'x', content: '17 path=../x.tf\n' }, { name: 'a.tf' }])],
    ['a duplicate', packTar([{ name: 'a.tf' }, { name: 'a.tf' }])],
    ['names that differ only in case', packTar([{ name: 'a.tf' }, { name: 'A.tf' }])],
    ['a file that is also a folder', packTar([{ name: 'a' }, { name: 'a/b.tf' }])],
    ['a state file', packTar([{ name: 'a/terraform.tfstate.backup' }])],
    ['a provider folder', packTar([{ name: '.terraform/providers/x' }])],
    ['a CLI configuration', packTar([{ name: '.terraformrc' }])],
    ['no end marker', packTar([{ name: 'a.tf' }], { end: false })],
    ['a size beyond the end', packTar([{ name: 'a.tf', content: 'x', size: 99_999 }])],
    ['nothing', packTar([])],
    ['too many files', packTar(Array.from({ length: IAC_SOURCE_LIMITS.files + 1 }, (_, i) => ({ name: `f${i}` })))],
    ['data that expands too much', gzipSync(Buffer.alloc(IAC_SOURCE_LIMITS.unpackedBytes + 1))],
    ['another format', Buffer.from('PK')],
  ])('refuses %s', (_name, archive) => {
    expect(() => readSourceArchive(archive)).toThrow(expect.objectContaining({ code: 'SOURCE_INVALID' }));
  });

  it('refuses a damaged header', () => {
    const block = Buffer.alloc(1536);
    block.write('a.tf', 0);
    block.write('0000000\0 ', 148);
    block.write('0', 156);
    expect(() => readSourceArchive(gzipSync(block))).toThrow('damaged');
  });
});

describe('IacSourceWorkspace', () => {
  let root: string;
  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), 'cp-iac-src-'));
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const archive = packTar(code);
  const source = { archive, sha256: sourceDigest(archive) };

  it('writes read-only files for one run, replacing leftovers, and removes them', async () => {
    const workspace = new IacSourceWorkspace({ root });
    mkdirSync(join(root, 'run_1'));
    writeFileSync(join(root, 'run_1', 'planted.tf'), 'x');
    await workspace.create('run_1', source, 'stacks/a');
    expect(readdirSync(join(root, 'run_1')).sort()).toEqual(['modules', 'stacks']);
    const file = join(root, 'run_1/stacks/a/main.tf');
    expect(readFileSync(file, 'utf8')).toBe('terraform {}');
    expect(() => writeFileSync(file, 'changed')).toThrow();
    await workspace.create('run_2', source, 'stacks/a');
    expect(await workspace.sweep(async (id) => id === 'run_2')).toBe(1);
    expect(readdirSync(root)).toEqual(['run_2']);
    await workspace.remove('run_2');
    await workspace.remove('run_2');
    expect(readdirSync(root)).toEqual([]);
  });

  it('writes nothing for changed content or an unsafe run id', async () => {
    const workspace = new IacSourceWorkspace({ root });
    await expect(
      workspace.create('run_3', { archive: packTar([...code, { name: 'extra.tf' }]), sha256: source.sha256 }, 'stacks/a'),
    ).rejects.toMatchObject({ code: 'SOURCE_INTEGRITY' });
    await expect(workspace.create('../run', source, 'stacks/a')).rejects.toThrow('Invalid run identifier');
    expect(readdirSync(root)).toEqual([]);
  });
});
