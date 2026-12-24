import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { IacStateError, createDatabase } from '@cloudpilot/db';
import { createStateStore, importState } from './iac-state.js';

// Usage: iac-state-import --workspace <id> --account <id> --stack <id> --file <state.json>
// `--file -` reads standard input, so the plaintext never has to be written to disk.
const { values } = parseArgs({
  options: {
    workspace: { type: 'string' },
    account: { type: 'string' },
    stack: { type: 'string' },
    file: { type: 'string' },
  },
});
const { workspace, account, stack, file } = values;
if (!workspace || !account || !stack || !file) {
  throw new Error('Required: --workspace, --account, --stack, and --file');
}
const url = process.env.IAC_DATABASE_URL || process.env.DATABASE_URL;
if (!url) throw new Error('Supply a dedicated IaC database connection');

const { db, pool } = createDatabase(url);
try {
  const store = createStateStore(db);
  if (!store) throw new Error('IAC_STATE_KEYRING_FILE is required');
  const saved = await importState(
    store,
    { workspaceId: workspace, accountId: account, stackId: stack },
    readFileSync(file === '-' ? 0 : file, 'utf8'),
  );
  console.log(`Imported state serial ${saved.serial}, encrypted with key ${saved.keyId}`);
} catch (error) {
  // Database errors can quote query parameters, so only known messages are printed.
  console.error(error instanceof IacStateError ? `${error.code}: ${error.message}` : 'State import failed');
  process.exitCode = 1;
} finally {
  await pool.end();
}
