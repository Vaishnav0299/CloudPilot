import type {
  AuditLogDto,
  CloudAccountDto,
  CloudResourceDto,
  CloudResourceKind,
  CloudResourceStatus,
  ErrorCode,
  ErrorPayload,
  InventoryGroup,
  OnboardCloudAccountInput,
  PaginatedResponse,
  ProviderDescriptorDto,
  ProviderId,
  ReconnectCloudAccountInput,
  SyncRunDto,
  WorkspaceMemberDto,
  WorkspaceRole,
} from '@cloudpilot/shared';

export interface WorkspaceSummary {
  id: string;
  name: string;
  slug: string;
  role: WorkspaceRole;
  createdAt: string;
}

export class ApiClientError extends Error {
  readonly code: ErrorCode;
  readonly statusCode: number;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;

  constructor(options: {
    code: ErrorCode;
    statusCode: number;
    message: string;
    retryable?: boolean;
    details?: Record<string, unknown>;
  }) {
    super(options.message);
    this.name = 'ApiClientError';
    this.code = options.code;
    this.statusCode = options.statusCode;
    this.retryable = options.retryable ?? false;
    this.details = options.details;
  }
}

export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    const raw = (await response.json().catch(() => null)) as ErrorPayload | null;
    if (raw && raw.error) {
      throw new ApiClientError({
        code: raw.error.code,
        statusCode: response.status,
        message: raw.error.message,
        retryable: raw.error.retryable,
        details: raw.error.details,
      });
    }
    throw new ApiClientError({
      code: response.status === 401 ? 'UNAUTHENTICATED' : response.status === 403 ? 'FORBIDDEN' : 'INTERNAL_ERROR',
      statusCode: response.status,
      message: `Request failed with HTTP ${response.status}`,
    });
  }

  return (await response.json()) as T;
}

export const api = {
  listProviders(): Promise<{ items: ProviderDescriptorDto[] }> {
    return apiRequest('/api/providers');
  },

  listWorkspaces(): Promise<{ items: WorkspaceSummary[] }> {
    return apiRequest('/api/workspaces');
  },

  createWorkspace(input: { name: string; slug: string }): Promise<WorkspaceSummary> {
    return apiRequest('/api/workspaces', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  listMembers(workspaceId: string): Promise<{ items: WorkspaceMemberDto[] }> {
    return apiRequest(`/api/workspaces/${workspaceId}/members`);
  },

  addMember(
    workspaceId: string,
    input: { email: string; role: 'admin' | 'operator' | 'viewer' },
  ): Promise<WorkspaceMemberDto> {
    return apiRequest(`/api/workspaces/${workspaceId}/members`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  updateMemberRole(
    workspaceId: string,
    memberId: string,
    role: WorkspaceRole,
  ): Promise<{ id: string; role: WorkspaceRole }> {
    return apiRequest(`/api/workspaces/${workspaceId}/members/${memberId}`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
  },

  removeMember(workspaceId: string, memberId: string): Promise<{ deleted: boolean }> {
    return apiRequest(`/api/workspaces/${workspaceId}/members/${memberId}`, {
      method: 'DELETE',
    });
  },

  async listCloudAccounts(workspaceId: string): Promise<PaginatedResponse<CloudAccountDto>> {
    const items: CloudAccountDto[] = [];
    const query = new URLSearchParams({ limit: '100' });
    for (;;) {
      const page = await apiRequest<PaginatedResponse<CloudAccountDto>>(
        `/api/workspaces/${workspaceId}/cloud-accounts?${query}`,
      );
      items.push(...page.items);
      if (!page.nextCursor) return { items, totalCount: items.length, nextCursor: null };
      query.set('cursor', page.nextCursor);
    }
  },

  inventorySummary(workspaceId: string): Promise<{ items: InventoryGroup[] }> {
    return apiRequest(`/api/workspaces/${workspaceId}/inventory-summary`);
  },

  onboardCloudAccount(
    workspaceId: string,
    input: OnboardCloudAccountInput,
    idempotencyKey?: string,
  ): Promise<{ account: CloudAccountDto; syncRun: SyncRunDto }> {
    return apiRequest(`/api/workspaces/${workspaceId}/cloud-accounts`, {
      method: 'POST',
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
      body: JSON.stringify(input),
    });
  },

  validateCloudAccount(
    workspaceId: string,
    accountId: string,
  ): Promise<{ account: CloudAccountDto }> {
    return apiRequest(`/api/workspaces/${workspaceId}/cloud-accounts/${accountId}/validate`, {
      method: 'POST',
    });
  },

  reconnectCloudAccount(
    workspaceId: string,
    accountId: string,
    input: ReconnectCloudAccountInput,
  ): Promise<{ account: CloudAccountDto; syncRun: SyncRunDto }> {
    return apiRequest(`/api/workspaces/${workspaceId}/cloud-accounts/${accountId}/reconnect`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  triggerSync(
    workspaceId: string,
    accountId: string,
    idempotencyKey?: string,
  ): Promise<{ syncRun: SyncRunDto }> {
    return apiRequest(`/api/workspaces/${workspaceId}/cloud-accounts/${accountId}/sync`, {
      method: 'POST',
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
    });
  },

  disconnectCloudAccount(workspaceId: string, accountId: string): Promise<{ deleted: boolean; stateRetained: boolean }> {
    return apiRequest(`/api/workspaces/${workspaceId}/cloud-accounts/${accountId}`, {
      method: 'DELETE',
    });
  },

  listResources(
    workspaceId: string,
    params: {
      providerId?: ProviderId;
      cloudAccountId?: string;
      area?: string;
      kind?: CloudResourceKind;
      providerResourceType?: string;
      status?: CloudResourceStatus;
      search?: string;
      region?: string;
      tag?: string;
      sort?: string;
      cursor?: string;
      limit?: number;
      includeDeleted?: boolean;
    } = {},
  ): Promise<PaginatedResponse<CloudResourceDto>> {
    const query = new URLSearchParams();
    query.set('limit', String(params.limit ?? 25));
    if (params.providerId) query.set('providerId', params.providerId);
    if (params.cloudAccountId) query.set('cloudAccountId', params.cloudAccountId);
    if (params.area) query.set('area', params.area);
    if (params.kind) query.set('kind', params.kind);
    if (params.providerResourceType) query.set('providerResourceType', params.providerResourceType);
    if (params.status) query.set('status', params.status);
    if (params.search) query.set('search', params.search);
    if (params.region) query.set('region', params.region);
    if (params.tag) query.set('tag', params.tag);
    if (params.sort) query.set('sort', params.sort);
    if (params.cursor) query.set('cursor', params.cursor);
    if (params.includeDeleted) query.set('includeDeleted', 'true');
    return apiRequest(`/api/workspaces/${workspaceId}/resources?${query.toString()}`);
  },

  listSyncRuns(workspaceId: string, cursor?: string): Promise<PaginatedResponse<SyncRunDto>> {
    const query = new URLSearchParams({ limit: '25' });
    if (cursor) query.set('cursor', cursor);
    return apiRequest(`/api/workspaces/${workspaceId}/sync-runs?${query.toString()}`);
  },

  listAuditLogs(workspaceId: string, cursor?: string): Promise<PaginatedResponse<AuditLogDto>> {
    const query = new URLSearchParams({ limit: '25' });
    if (cursor) query.set('cursor', cursor);
    return apiRequest(`/api/workspaces/${workspaceId}/audit-logs?${query.toString()}`);
  },
};
