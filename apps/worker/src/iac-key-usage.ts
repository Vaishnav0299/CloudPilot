import { createDatabase, readIacKeyUsage } from '@cloudpilot/db';

// Lists state keys and says whether each may be deleted. It never deletes a key.
const url = process.env.IAC_DATABASE_URL || process.env.DATABASE_URL;
if (!url) throw new Error('Supply a dedicated IaC database connection');
const { db, pool } = createDatabase(url);
try {
  for (const key of await readIacKeyUsage(db)) {
    const detail = key.removable
      ? 'may be removed'
      : `keep (${key.reasons.join(', ')}${key.removableAfter ? `; not before ${key.removableAfter}` : ''})`;
    console.log(`${key.keyId}: ${detail}; ${key.versions} saved version(s)`);
  }
} finally {
  await pool.end();
}
