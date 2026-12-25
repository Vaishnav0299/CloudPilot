import { randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { drizzle } from 'drizzle-orm/pglite';
import { Client } from 'pg';
import { createDatabase, type Database } from './client.js';
import * as schema from './schema.js';

const here = dirname(fileURLToPath(import.meta.url));
const drizzleDir = resolve(here, '../drizzle');

/**
 * In-memory PGlite by default. With CLOUDPILOT_TEST_PG_URL set, each call instead creates its own
 * database on that loopback server through the real migrator, and drops it again on close.
 */
export async function createTestDatabase(): Promise<{
  db: Database;
  close: () => Promise<void>;
}> {
  if (process.env.CLOUDPILOT_TEST_PG_URL) return createServerDatabase(process.env.CLOUDPILOT_TEST_PG_URL);
  const client = new PGlite();
  const migrationFiles = readdirSync(drizzleDir)
    .filter((file) => file.endsWith('.sql'))
    .sort();
  for (const file of migrationFiles) {
    const sql = readFileSync(resolve(drizzleDir, file), 'utf8');
    await client.exec(sql);
  }
  const db = drizzle(client, { schema }) as unknown as Database;
  return {
    db,
    close: async () => {
      await client.close();
    },
  };
}

async function createServerDatabase(serverUrl: string) {
  const url = new URL(serverUrl);
  if (url.hostname !== '127.0.0.1') throw new Error('Test databases must be on 127.0.0.1');
  const name = `cp_test_${randomUUID().replaceAll('-', '')}`;
  const admin = new Client({ connectionString: serverUrl });
  await admin.connect();
  await admin.query(`create database ${name}`);
  url.pathname = `/${name}`;
  const { db, pool } = createDatabase(url.toString());
  await migrate(db, { migrationsFolder: drizzleDir });
  return {
    db,
    close: async () => {
      await pool.end();
      // `pool.end()` resolves before the server has closed the sessions. Without FORCE, PostgreSQL waits
      // up to 5 seconds for them, and refuses if a test left a connection open.
      await admin.query(`drop database ${name}`);
      await admin.end();
    },
  };
}
