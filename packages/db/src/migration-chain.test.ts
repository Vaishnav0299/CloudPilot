import { randomUUID } from 'node:crypto';
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { Client, type Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDatabase, type Database } from './client.js';

// Needs a real server: set CLOUDPILOT_TEST_PG_URL to a disposable PostgreSQL on 127.0.0.1.
const serverUrl = process.env.CLOUDPILOT_TEST_PG_URL;
const migrations = resolve(dirname(fileURLToPath(import.meta.url)), '../drizzle');
const journal = JSON.parse(readFileSync(join(migrations, 'meta/_journal.json'), 'utf8')) as {
  entries: Array<{ idx: number; tag: string; when: number }>;
};
const latest = journal.entries.length - 1;

describe.runIf(serverUrl)('migration chain on a real PostgreSQL server', () => {
  let admin: Client;
  let temp: string;
  const open: Array<{ name: string; pool: Pool }> = [];

  beforeAll(async () => {
    if (new URL(serverUrl!).hostname !== '127.0.0.1') throw new Error('Test databases must be on 127.0.0.1');
    admin = new Client({ connectionString: serverUrl });
    await admin.connect();
    temp = mkdtempSync(join(tmpdir(), 'cp-migrations-'));
  });
  afterAll(async () => {
    for (const { name, pool } of open) {
      await pool.end();
      // No FORCE: it would kill sessions that are still closing. PostgreSQL waits for them.
      await admin.query(`drop database ${name}`);
    }
    await admin.end();
    rmSync(temp, { recursive: true, force: true });
  });

  async function database(): Promise<{ db: Database; pool: Pool }> {
    const name = `cp_test_${randomUUID().replaceAll('-', '')}`;
    await admin.query(`create database ${name}`);
    const url = new URL(serverUrl!);
    url.pathname = `/${name}`;
    const { db, pool } = createDatabase(url.toString());
    open.push({ name, pool });
    return { db, pool };
  }
  /** A copy of the migrations folder that ends after `last`, as an older release would have it. */
  function folderUpTo(last: number): string {
    const folder = mkdtempSync(join(temp, 'm-'));
    cpSync(migrations, folder, { recursive: true });
    writeFileSync(
      join(folder, 'meta/_journal.json'),
      JSON.stringify({ ...journal, entries: journal.entries.slice(0, last + 1) }),
    );
    return folder;
  }
  const applied = async (pool: Pool) =>
    (await pool.query('select count(*)::int n from drizzle.__drizzle_migrations')).rows[0].n as number;
  async function schemaOf(pool: Pool): Promise<string[]> {
    const { rows } = await pool.query(`
      select 'column ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '') as line
        from information_schema.columns where table_schema = 'public'
      union all select 'constraint ' || conrelid::regclass || ' ' || conname || ' ' || pg_get_constraintdef(oid)
        from pg_constraint where connamespace = 'public'::regnamespace
      union all select 'index ' || indexdef from pg_indexes where schemaname = 'public'
      union all select 'trigger ' || pg_get_triggerdef(oid) from pg_trigger where not tgisinternal
      union all select 'rls ' || relname || ' ' || relrowsecurity from pg_class
        where relkind = 'r' and relnamespace = 'public'::regnamespace
      order by 1`);
    return rows.map((r: { line: string }) => r.line);
  }
  async function seedIac(pool: Pool) {
    const id = randomUUID();
    await pool.query(`insert into workspaces (id, name, slug) values ($1, 'Upgrade', $1)`, [id]);
    await pool.query(
      `insert into cloud_accounts (id, workspace_id, provider_id, display_name, external_account_id, status, secret_ref, capabilities)
       values ($1, $1, 'mock', 'Mock', $1, 'connected', $2, '{}')`,
      [id, `openbao://secret/workspaces/${id}/accounts/${id}`],
    );
    await pool.query(
      `insert into iac_stacks (workspace_id, account_id, id, name, engine, engine_version, working_dir, state_ref)
       values ($1, $1, $1, 'upgrade', 'terraform', '1.9.8', 'stacks/a', 'ref')`,
      [id],
    );
    await pool.query(
      `insert into iac_state_metadata (workspace_id, account_id, stack_id, state_ref) values ($1, $1, $1, 'ref')`,
      [id],
    );
    await pool.query(
      `insert into iac_plan_runs (workspace_id, account_id, id, stack_id, engine, engine_version, state, credential_version, correlation_id)
       values ($1, $1, $1, $1, 'terraform', '1.9.8', 'succeeded', 1, 'corr')`,
      [id],
    );
    return id;
  }
  const contents = async (pool: Pool) => {
    const out: Record<string, unknown> = {};
    for (const table of ['workspaces', 'cloud_accounts', 'iac_stacks', 'iac_state_metadata', 'iac_plan_runs']) {
      out[table] = (await pool.query(`select * from ${table} order by 1`)).rows;
    }
    return out;
  };

  it('has ordered journal entries, each with its own snapshot linked to the previous one', () => {
    let previous: { id: string } | undefined;
    for (const [i, entry] of journal.entries.entries()) {
      expect(entry.idx).toBe(i);
      if (i > 0) expect(entry.when).toBeGreaterThan(journal.entries[i - 1]!.when);
      const file = `meta/${String(i).padStart(4, '0')}_snapshot.json`;
      const snapshot = JSON.parse(readFileSync(join(migrations, file), 'utf8'));
      if (previous) expect(snapshot.prevId, file).toBe(previous.id);
      previous = snapshot;
    }
  });

  it('gives the same schema on a fresh install as on an upgrade, keeps existing rows, and can be rerun', async () => {
    const fresh = await database();
    await migrate(fresh.db, { migrationsFolder: migrations });

    const upgraded = await database();
    await migrate(upgraded.db, { migrationsFolder: folderUpTo(latest - 1) });
    expect(await applied(upgraded.pool)).toBe(latest);
    await seedIac(upgraded.pool);
    const before = await contents(upgraded.pool);
    await migrate(upgraded.db, { migrationsFolder: migrations });
    await migrate(upgraded.db, { migrationsFolder: migrations });

    expect(await applied(upgraded.pool)).toBe(latest + 1);
    // Added columns are allowed; every value from before must still be there.
    expect(await contents(upgraded.pool)).toMatchObject(before);
    expect(await schemaOf(upgraded.pool)).toEqual(await schemaOf(fresh.pool));
  }, 60_000);

  it('leaves the previous version and its rows intact when the last migration fails part way', async () => {
    const { db, pool } = await database();
    await migrate(db, { migrationsFolder: folderUpTo(latest - 1) });
    await seedIac(pool);
    const [before, schemaBefore] = [await contents(pool), await schemaOf(pool)];

    const broken = folderUpTo(latest);
    appendFileSync(
      join(broken, `${journal.entries[latest]!.tag}.sql`),
      '\n--> statement-breakpoint\nselect 1 from table_that_does_not_exist;',
    );
    await expect(migrate(db, { migrationsFolder: broken })).rejects.toThrow();
    expect(await applied(pool)).toBe(latest);
    expect(await schemaOf(pool)).toEqual(schemaBefore);
    expect(await contents(pool)).toEqual(before);

    await migrate(db, { migrationsFolder: migrations });
    expect(await applied(pool)).toBe(latest + 1);
  }, 60_000);
});
