package db

import "fmt"

// EnsureTenantSchema installs the organization ownership tables on either
// engine. Startup and the backfill use the same schema.
func EnsureTenantSchema(exec func(string) error) error {
	for _, stmt := range tenantSchema {
		if err := exec(stmt); err != nil {
			return fmt.Errorf("install tenant ownership schema: %w", err)
		}
	}
	return nil
}

// Legacy records remain the source during preparation. The new tables use
// immutable organization and principal IDs and can be populated independently.
var tenantSchema = []string{
	`CREATE TABLE IF NOT EXISTS tenant_organizations (
		org_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
		sign_in_policy TEXT NOT NULL DEFAULT 'local' CHECK (sign_in_policy IN ('local', 'local_or_federated', 'federated')),
		auth_revision BIGINT NOT NULL DEFAULT 1 CHECK (auth_revision > 0)
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_principals (
		id TEXT PRIMARY KEY NOT NULL CHECK (id <> ''),
		status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled'))
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_principal_sources (
		source TEXT NOT NULL CHECK (source IN ('users', 'org_users')),
		legacy_id TEXT NOT NULL CHECK (legacy_id <> ''),
		principal_id TEXT NOT NULL REFERENCES tenant_principals(id) ON DELETE CASCADE,
		PRIMARY KEY (source, legacy_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_tenant_principal_sources_principal ON tenant_principal_sources(principal_id)`,
	`CREATE TABLE IF NOT EXISTS tenant_memberships (
		org_id TEXT NOT NULL REFERENCES tenant_organizations(org_id) ON DELETE CASCADE,
		principal_id TEXT NOT NULL REFERENCES tenant_principals(id) ON DELETE CASCADE,
		status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
		PRIMARY KEY (org_id, principal_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_tenant_memberships_principal ON tenant_memberships(principal_id, org_id)`,
	`CREATE TABLE IF NOT EXISTS tenant_roles (
		org_id TEXT NOT NULL REFERENCES tenant_organizations(org_id) ON DELETE CASCADE,
		role_id TEXT NOT NULL CHECK (role_id <> ''),
		PRIMARY KEY (org_id, role_id)
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_role_permissions (
		org_id TEXT NOT NULL,
		role_id TEXT NOT NULL,
		permission TEXT NOT NULL CHECK (permission <> ''),
		effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
		PRIMARY KEY (org_id, role_id, permission),
		FOREIGN KEY (org_id, role_id) REFERENCES tenant_roles(org_id, role_id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_role_assignments (
		org_id TEXT NOT NULL,
		principal_id TEXT NOT NULL,
		role_id TEXT NOT NULL,
		grant_source TEXT NOT NULL CHECK (grant_source <> ''),
		grant_id TEXT NOT NULL CHECK (grant_id <> ''),
		PRIMARY KEY (org_id, principal_id, role_id, grant_source, grant_id),
		FOREIGN KEY (org_id, principal_id) REFERENCES tenant_memberships(org_id, principal_id) ON DELETE CASCADE,
		FOREIGN KEY (org_id, role_id) REFERENCES tenant_roles(org_id, role_id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_groups (
		org_id TEXT NOT NULL REFERENCES tenant_organizations(org_id) ON DELETE CASCADE,
		group_id TEXT NOT NULL CHECK (group_id <> ''),
		PRIMARY KEY (org_id, group_id)
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_group_assignments (
		org_id TEXT NOT NULL,
		principal_id TEXT NOT NULL,
		group_id TEXT NOT NULL,
		grant_source TEXT NOT NULL CHECK (grant_source <> ''),
		grant_id TEXT NOT NULL CHECK (grant_id <> ''),
		PRIMARY KEY (org_id, principal_id, group_id, grant_source, grant_id),
		FOREIGN KEY (org_id, principal_id) REFERENCES tenant_memberships(org_id, principal_id) ON DELETE CASCADE,
		FOREIGN KEY (org_id, group_id) REFERENCES tenant_groups(org_id, group_id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_group_roles (
		org_id TEXT NOT NULL,
		group_id TEXT NOT NULL,
		role_id TEXT NOT NULL,
		grant_source TEXT NOT NULL CHECK (grant_source <> ''),
		grant_id TEXT NOT NULL CHECK (grant_id <> ''),
		PRIMARY KEY (org_id, group_id, role_id, grant_source, grant_id),
		FOREIGN KEY (org_id, group_id) REFERENCES tenant_groups(org_id, group_id) ON DELETE CASCADE,
		FOREIGN KEY (org_id, role_id) REFERENCES tenant_roles(org_id, role_id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_device_owners (
		device_id TEXT PRIMARY KEY NOT NULL REFERENCES peers(id) ON UPDATE CASCADE ON DELETE CASCADE,
		org_id TEXT NOT NULL REFERENCES tenant_organizations(org_id) ON DELETE CASCADE,
		source TEXT NOT NULL CHECK (source <> ''),
		UNIQUE (org_id, device_id)
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_platform_grants (
		principal_id TEXT NOT NULL REFERENCES tenant_principals(id) ON DELETE CASCADE,
		operation TEXT NOT NULL CHECK (operation <> ''),
		grant_source TEXT NOT NULL CHECK (grant_source <> ''),
		grant_id TEXT NOT NULL CHECK (grant_id <> ''),
		PRIMARY KEY (principal_id, operation, grant_source, grant_id)
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_legacy_tenants (
		legacy_tenant_id TEXT PRIMARY KEY NOT NULL CHECK (legacy_tenant_id <> ''),
		org_id TEXT NOT NULL CHECK (org_id <> ''),
		reviewed_by TEXT NOT NULL CHECK (reviewed_by <> ''),
		evidence_id TEXT NOT NULL CHECK (evidence_id <> '')
	)`,
	// One row, id 1: the installation's migration state.
	`CREATE TABLE IF NOT EXISTS tenant_ownership_migration (
		id INTEGER PRIMARY KEY,
		installation_id TEXT NOT NULL CHECK (installation_id <> ''),
		default_org_id TEXT,
		snapshot_digest TEXT NOT NULL DEFAULT '',
		checkpoint TEXT NOT NULL DEFAULT 'plan' CHECK (checkpoint IN ('plan', 'organizations', 'principals', 'devices', 'prepared', 'active'))
	)`,
	`CREATE TABLE IF NOT EXISTS tenant_migration_records (
		source TEXT NOT NULL CHECK (source <> ''),
		legacy_id TEXT NOT NULL,
		disposition TEXT NOT NULL CHECK (disposition IN ('direct', 'operator_decision', 'hold')),
		reason_code TEXT NOT NULL CHECK (reason_code <> ''),
		org_id TEXT,
		PRIMARY KEY (source, legacy_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_tenant_migration_records_owner ON tenant_migration_records(org_id, source, disposition)`,
	// Who owns the records of a history table that carry no organization.
	// A record with an organization belongs to that organization.
	`CREATE TABLE IF NOT EXISTS tenant_history_owners (
		source TEXT PRIMARY KEY NOT NULL CHECK (source <> ''),
		owner_org_id TEXT REFERENCES tenant_organizations(org_id) ON DELETE CASCADE,
		disposition TEXT NOT NULL CHECK (disposition IN ('direct', 'hold')),
		reason_code TEXT NOT NULL CHECK (reason_code <> ''),
		CHECK ((disposition = 'direct') = (owner_org_id IS NOT NULL))
	)`,
}
