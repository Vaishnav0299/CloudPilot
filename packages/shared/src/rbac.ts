export const WORKSPACE_ROLES = ['owner', 'admin', 'operator', 'viewer'] as const;

export type WorkspaceRole = (typeof WORKSPACE_ROLES)[number];

export const PERMISSIONS = [
  'iac:read', 'iac:plan', 'iac:manage', 'iac:approve', 'iac:purge', 'iac:retention',
  'security:read', 'security:assess', 'security:review', 'security:manage',
  'monitor:read', 'monitor:refresh', 'monitor:manage',
  'cost:read', 'invoice:read', 'billing:manage', 'budget:manage', 'notification:manage',
  'finance:import', 'finance:export', 'optimization:review',
  'operation:read', 'operation:request', 'operation:approve', 'operation:manage',
  'workspace:read',
  'workspace:update',
  'workspace:delete',
  'member:read',
  'member:manage',
  'cloud_account:read',
  'cloud_account:onboard',
  'cloud_account:validate',
  'cloud_account:sync',
  'cloud_account:disconnect',
  'resource:read',
  'sync_run:read',
  'audit_log:read',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const ROLE_PERMISSIONS: Record<WorkspaceRole, ReadonlySet<Permission>> = {
  owner: new Set<Permission>(PERMISSIONS),
  admin: new Set<Permission>([
    'iac:read', 'iac:plan', 'iac:manage', 'iac:approve', 'iac:purge',
    'security:read', 'security:assess', 'security:review', 'security:manage',
    'monitor:read', 'monitor:refresh', 'monitor:manage',
    'cost:read', 'invoice:read', 'billing:manage', 'budget:manage', 'notification:manage', 'optimization:review',
    'operation:read', 'operation:request', 'operation:approve', 'operation:manage',
    'workspace:read',
    'workspace:update',
    'member:read',
    'member:manage',
    'cloud_account:read',
    'cloud_account:onboard',
    'cloud_account:validate',
    'cloud_account:sync',
    'cloud_account:disconnect',
    'resource:read',
    'sync_run:read',
    'audit_log:read',
  ]),
  operator: new Set<Permission>([
    'iac:read', 'iac:plan',
    'security:read', 'security:assess', 'security:review',
    'monitor:read', 'monitor:refresh',
    'cost:read',
    'operation:read', 'operation:request',
    'workspace:read',
    'member:read',
    'cloud_account:read',
    'cloud_account:validate',
    'cloud_account:sync',
    'resource:read',
    'sync_run:read',
  ]),
  viewer: new Set<Permission>([
    'iac:read',
    'security:read',
    'monitor:read',
    'operation:read',
    'workspace:read',
    'cloud_account:read',
    'resource:read',
    'sync_run:read',
  ]),
};

export function isWorkspaceRole(value: string): value is WorkspaceRole {
  return (WORKSPACE_ROLES as readonly string[]).includes(value);
}

export function hasPermission(role: WorkspaceRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].has(permission);
}
