import { describe, expect, it } from 'vitest';
import { recordIacApproval } from './iac.js';
import { createTestDatabase } from './testing.js';

describe('recordIacApproval transaction boundary', () => {
  it("refuses a caller's transaction, whose rollback would erase denial audit records", async () => {
    const { db, close } = await createTestDatabase();
    try {
      const input = {
        decision: 'approved' as const,
        planDigest: 'a'.repeat(64),
        reason: 'Nested call',
        expiresInHours: 1,
      };
      await expect(
        db.transaction((tx) =>
          // @ts-expect-error A transaction must not be accepted here.
          recordIacApproval(tx, 'ws', 'run', input, 'user', 'admin'),
        ),
      ).rejects.toThrow('must own its transaction');
      // A root database passes the guard and reaches the normal workspace check.
      await expect(
        recordIacApproval(db, 'ws', 'run', input, 'user', 'admin'),
      ).rejects.toMatchObject({ statusCode: 404 });
    } finally {
      await close();
    }
  }, 60_000);
});
