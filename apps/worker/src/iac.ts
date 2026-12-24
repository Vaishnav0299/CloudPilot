import { Queue, Worker } from 'bullmq';
import { createDatabase } from '@cloudpilot/db';
import { IacExecutorRegistry } from '@cloudpilot/provider-core';
import { MockIacExecutor } from '@cloudpilot/providers-mock';
import { executeIacPlan, IAC_PLAN_QUEUE_NAME, scanIacPlans } from './iac-processor.js';
import { createStateStore, maintainState } from './iac-state.js';

// Phase 7.1 plan-only worker: rejects vault credentials and registers simulated executors only.
const url = process.env.IAC_DATABASE_URL || process.env.DATABASE_URL;
if (!url) throw new Error('Supply a dedicated IaC database connection');
if (
  Object.keys(process.env).some(
    (k) => /^OPENBAO_(TOKEN|ROLE_ID|SECRET_ID|UNSEAL_KEYS)$/.test(k) && process.env[k],
  )
) {
  throw new Error('Remove vault credentials from the Phase 7.1 simulated IaC worker');
}

const connection = {
  host: process.env.REDIS_HOST || '127.0.0.1',
  port: Number(process.env.REDIS_PORT || 6379),
  password: process.env.REDIS_PASSWORD || undefined,
};

const { db, pool } = createDatabase(url);
const stateStore = createStateStore(db);
if (!stateStore) console.warn('IAC_STATE_KEYRING_FILE is not set; IaC plans will be refused');
const registry = new IacExecutorRegistry();
registry.register(new MockIacExecutor('terraform'));
registry.register(new MockIacExecutor('opentofu'));

const queue = new Queue(IAC_PLAN_QUEUE_NAME, {
  connection: { ...connection, maxRetriesPerRequest: 1, enableOfflineQueue: false },
});
const worker = new Worker(
  IAC_PLAN_QUEUE_NAME,
  async (job) => {
    try {
      await executeIacPlan(db, job.data, registry, { stateStore });
    } catch {
      throw new Error('IaC plan execution interrupted');
    }
  },
  { connection, concurrency: 2, limiter: { max: 5, duration: 1000 } },
);

const unavailable = () => console.warn('IaC plan dependency unavailable');
worker.on('error', unavailable);
queue.on('error', unavailable);

let scanning: Promise<void> | undefined;
function scan() {
  if (scanning) return;
  scanning = scanIacPlans(db, async (job) => {
    await queue.add('plan', job, { jobId: job.runId, removeOnComplete: true, removeOnFail: true });
  })
    .catch(unavailable)
    .finally(() => {
      scanning = undefined;
    });
}

const timer = setInterval(scan, 2000);

let maintaining: Promise<void> | undefined;
function maintain() {
  maintaining ??= maintainState(db, stateStore)
    .catch(() => console.warn('IaC state maintenance failed'))
    .finally(() => {
      maintaining = undefined;
    });
}
maintain();
const stateTimer = setInterval(maintain, 30_000);
console.log(`IaC plan-only worker listening on ${IAC_PLAN_QUEUE_NAME}`);

async function shutdown() {
  clearInterval(timer);
  clearInterval(stateTimer);
  await scanning;
  await maintaining;
  await worker.close();
  await queue.close();
  await pool.end();
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
