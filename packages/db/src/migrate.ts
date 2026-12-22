import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'dotenv';
import { Client } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import { readMigrationFiles } from 'drizzle-orm/migrator';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { clusterId, verifyDatabase, verifyJournal, verifyMigrationTarget } from './migration-target.js';

const here = dirname(fileURLToPath(import.meta.url));
async function main() {
  const args = process.argv.slice(2);
  const target = verifyMigrationTarget(process.env, args, () =>
    parse(readFileSync(resolve(here, '../../../.env.migrations.hosted'))),
  );
  const expected = clusterId(target);
  const config = { migrationsFolder: resolve(here, '../drizzle') };
  const files = readMigrationFiles(config);
  const client = new Client({
    host: target.host,
    port: target.port,
    user: target.user,
    password: target.password,
    database: target.database,
    ssl: target.mode === 'hosted' ? { rejectUnauthorized: true } : false,
    connectionTimeoutMillis: 5000,
    options: '-c default_transaction_read_only=on -c lock_timeout=5000 -c statement_timeout=60000',
  });
  try {
    await client.connect();
    const dbIdentity = await client.query(
      "select current_database() as name, current_user as actor, system_identifier::text as cluster, current_setting('transaction_read_only') as readonly, pg_catalog.pg_is_in_recovery() as replica from pg_catalog.pg_control_system()",
    );
    verifyDatabase(target, expected, dbIdentity.rows[0]);
    const {
      rows: [schema],
    } = await client.query(
      "select to_regclass('drizzle.__drizzle_migrations') is not null as journal, (to_regclass('public.cloud_accounts') is not null or to_regclass('public.workspaces') is not null) as existing",
    );
    const applied = schema.journal
      ? (await client.query('select hash, created_at::text from drizzle.__drizzle_migrations order by id'))
          .rows
      : [];
    verifyJournal(files, applied, schema.existing);
    if (applied.length < files.length) {
      // Keep the verified session pinned. Never reconnect through a pool or change target.
      await client.query('set default_transaction_read_only=off');
      await migrate(drizzle(client), config);
    }
    console.log('Migration journal verified for ' + target.mode + ' target (' + files.length + ' entries).');
  } finally {
    await client.end();
  }
}
main().catch(() => {
  console.error(
    'Migration blocked or failed. Check explicit target, isolated service identity, read-only preflight and journal. See docs/security/MIGRATION_SAFEGUARDS.md.',
  );
  process.exitCode = 1;
});
