import type { IacPlanSummary } from '@cloudpilot/shared';

export type DriftStatus = 'in_sync' | 'drifted' | 'missing' | 'unmanaged';

export interface DriftReportSummary {
  status: DriftStatus;
  modifiedCount: number;
  missingCount: number;
  unmanagedCount: number;
  modifiedAddresses: string[];
  missingAddresses: string[];
  unmanagedAddresses: string[];
  severity: 'none' | 'low' | 'medium' | 'high';
  planDigest: string;
  autoRemediated: false;
  detectedAt: string;
}

/**
 * Classifies read-only drift from a sanitized plan summary and optional tracked vs discovered IDs.
 * Never outputs raw resource attributes or performs remediation.
 */
export function classifyDrift(input: {
  summary: IacPlanSummary;
  trackedAddresses?: readonly string[];
  discoveredAddresses?: readonly string[];
  now?: Date;
}): DriftReportSummary {
  const modifiedAddresses = input.summary.resourceChanges
    .filter((c) => c.action === 'update')
    .map((c) => c.address)
    .slice(0, 100);
  const missingAddresses = input.summary.resourceChanges
    .filter((c) => c.action === 'delete')
    .map((c) => c.address)
    .slice(0, 100);

  const trackedSet = new Set(input.trackedAddresses ?? []);
  const unmanagedAddresses = (input.discoveredAddresses ?? [])
    .filter((addr) => addr && !trackedSet.has(addr))
    .slice(0, 100);

  const modifiedCount = modifiedAddresses.length;
  const missingCount = missingAddresses.length;
  const unmanagedCount = unmanagedAddresses.length;

  let status: DriftStatus = 'in_sync';
  if (missingCount > 0) status = 'missing';
  else if (modifiedCount > 0) status = 'drifted';
  else if (unmanagedCount > 0) status = 'unmanaged';

  const severity: DriftReportSummary['severity'] =
    missingCount > 0
      ? 'high'
      : modifiedCount > 0
        ? 'medium'
        : unmanagedCount > 0
          ? 'low'
          : 'none';

  return {
    status,
    modifiedCount,
    missingCount,
    unmanagedCount,
    modifiedAddresses,
    missingAddresses,
    unmanagedAddresses,
    severity,
    planDigest: input.summary.digest,
    autoRemediated: false,
    detectedAt: (input.now ?? new Date()).toISOString(),
  };
}
