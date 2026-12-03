# Ownership inventory

The inventory lists every surface the server exposes or stores data in, with the component that owns it and an ownership profile. The profile says where the organization scope comes from, which authorization check applies, how the migration treats existing data and which isolation test covers it. The entries are in [surfaces.tsv](../../neodesk-server/internal/ownershipinventory/surfaces.tsv) and the profiles in [profiles.tsv](../../neodesk-server/internal/ownershipinventory/profiles.tsv).

Console routes are identified by router stage, method and full registered path. Each alias has its own entry. A number in brackets marks another registration of the same pattern in that stage. The direct HTTP table includes in-process routes, which have their own caller restrictions. Web pages are listed by their SvelteKit source path, so route groups and parameter names stay visible.

## CI checks

The server's Go tests compare the inventory with these registrations and fail on any entry that is missing or no longer registered:

- console routes (both router stages), client API routes and WebSockets
- direct API routes and the auxiliary HTTP listeners
- SvelteKit pages and redirects
- console job registrations and event types
- table declarations on SQLite and PostgreSQL

A new route, table, job or event therefore needs an inventory entry before CI passes. Add a profile when none of the existing ones describes the ownership rule.

Native transports, Valkey keys and topics, file paths, object prefixes and workers outside the console job registry are listed too, but nothing enumerates them at runtime. Review those entries when changing the owning component.
