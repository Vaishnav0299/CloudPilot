import { Queue, Worker } from 'bullmq';
import { createDatabase } from '@cloudpilot/db';
import { ProviderRegistry } from '@cloudpilot/provider-core';
import { MockCloudProvider } from '@cloudpilot/providers-mock';
import { assessSecurity, scanSecurity } from './security-processor.js';

// Deliberately do not load the repository .env or any OpenBao configuration in this process.
const url = process.env.SECURITY_DATABASE_URL || process.env.DATABASE_URL;
if (!url) throw Error('Supply a dedicated security database connection');
if (
  Object.keys(process.env).some(
    (k) => /^OPENBAO_(TOKEN|ROLE_ID|SECRET_ID|UNSEAL_KEYS)$/.test(k) && process.env[k],
  )
)
  throw Error('Remove vault credentials from the security process');
const connection = {
  host: process.env.REDIS_HOST || '127.0.0.1',
  port: Number(process.env.REDIS_PORT || 6379),
  password: process.env.REDIS_PASSWORD || undefined,
};
const { db, pool } = createDatabase(url);
const registry = new ProviderRegistry();
registry.register(new MockCloudProvider());
const queue = new Queue('security-assessment', {
  connection: { ...connection, maxRetriesPerRequest: 1, enableOfflineQueue: false },
});
const worker = new Worker(
  'security-assessment',
  async (job) => {
    try {
      await assessSecurity(db, job.data, registry);
    } catch {
      throw Error('Security assessment interrupted');
    }
  },
  { connection, concurrency: 2, limiter: { max: 5, duration: 1000 } },
);
const unavailable = () => console.warn('Security assessment dependency unavailable');
worker.on('error', unavailable);
queue.on('error', unavailable);
let scanning: Promise<void> | undefined;
function scan() {
  if (scanning) return;
  scanning = scanSecurity(db, async (job) => {
    await queue.add('assess', job, { jobId: job.runId, removeOnComplete: true, removeOnFail: true });
  })
    .catch(unavailable)
    .finally(() => {
      scanning = undefined;
    });
}
const timer = setInterval(scan, 2000);
console.log('Security worker listening on security-assessment');
async function shutdown() {
  clearInterval(timer);
  await scanning;
  await worker.close();
  await queue.close();
  await pool.end();
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
