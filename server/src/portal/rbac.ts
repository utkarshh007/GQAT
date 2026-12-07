// The permission matrix. Roles map to permissions here and nowhere else; handlers ask for a permission, never a
// role name. Platform roles act in the platform-admin context; organization roles act inside one organization.

export const PERMISSIONS = [
  "organizations.read",
  "organizations.update",
  "members.invite",
  "members.manage",
  "subscriptions.read",
  "subscriptions.manage",
  "usage.read",
  "projects.manage",
  "scopes.manage",
  "installations.manage",
  "assessments.read",
  "assessments.execute",
  "findings.read",
  "reports.export",
  "audit.read",
  // platform context
  "platform.organizations.read",
  "platform.organizations.manage",
  "platform.users.read",
  "platform.users.manage",
  "platform.admins.manage",
  "platform.plans.manage",
  "platform.subscriptions.manage",
  "platform.usage.read",
  "platform.quota.override",
  "platform.assessments.read",
  "platform.audit.read",
  "platform.settings.read",
  "platform.settings.manage",
] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ORG_ROLES = ["owner", "admin", "lead", "tester", "viewer"] as const;
export type OrgRole = (typeof ORG_ROLES)[number];

export const PLATFORM_ROLES = ["super_admin", "operations_admin", "billing_admin", "security_auditor"] as const;
export type PlatformRole = (typeof PLATFORM_ROLES)[number];

const VIEW: Permission[] = ["organizations.read", "assessments.read", "findings.read", "usage.read", "subscriptions.read"];

export const ORG_MATRIX: Record<OrgRole, Permission[]> = {
  owner: [...VIEW, "organizations.update", "members.invite", "members.manage", "projects.manage", "scopes.manage", "installations.manage", "assessments.execute", "reports.export", "audit.read"],
  admin: [...VIEW, "organizations.update", "members.invite", "members.manage", "projects.manage", "scopes.manage", "installations.manage", "assessments.execute", "reports.export", "audit.read"],
  lead: [...VIEW, "projects.manage", "scopes.manage", "assessments.execute", "reports.export"],
  tester: [...VIEW, "assessments.execute"],
  viewer: [...VIEW],
};

const PLATFORM_READ: Permission[] = ["platform.organizations.read", "platform.users.read", "platform.usage.read", "platform.assessments.read", "platform.settings.read"];

export const PLATFORM_MATRIX: Record<PlatformRole, Permission[]> = {
  super_admin: [...PLATFORM_READ, "platform.organizations.manage", "platform.users.manage", "platform.admins.manage", "platform.plans.manage", "platform.subscriptions.manage", "platform.quota.override", "platform.audit.read", "platform.settings.manage"],
  // Email is an operational concern, so operations admins configure it too; the password is never readable by anyone.
  operations_admin: [...PLATFORM_READ, "platform.organizations.manage", "platform.users.manage", "platform.quota.override", "platform.settings.manage"],
  billing_admin: ["platform.organizations.read", "platform.usage.read", "platform.subscriptions.manage"],
  security_auditor: ["platform.organizations.read", "platform.users.read", "platform.audit.read", "platform.settings.read"],
};

export function orgCan(role: OrgRole | null | undefined, p: Permission): boolean {
  return !!role && ORG_MATRIX[role].includes(p);
}

export function platformCan(role: PlatformRole | null | undefined, p: Permission): boolean {
  return !!role && PLATFORM_MATRIX[role].includes(p);
}

/** Rank for "you may only grant roles at or below your own" (owner is granted only through ownership transfer). */
export const ORG_RANK: Record<OrgRole, number> = { owner: 5, admin: 4, lead: 3, tester: 2, viewer: 1 };
