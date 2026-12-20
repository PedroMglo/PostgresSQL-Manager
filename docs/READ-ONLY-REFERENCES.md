# Read-only references to existing PostgreSQL parents

An explicitly reviewed `operation: reference` describes an existing database or
schema without creating, adopting or transferring ownership of that object.
Creation and adoption retain their existing rules. The source instance needs its
own protected authority and physical fingerprint; another instance's authority
or receipt cannot stand in for it.

## Contract and dependency closure

Database and schema catalogue entries alone can use `classification: reference`.
Their `reference` object pins `system_identifier_sha256`, the object OID and its
owner name/OID. Here the instance hash is SHA-256 of the UTF-8 bytes of
`system_identifier::text`, as in the read-only catalogue baseline. The dedicated
`reference_system_identifier_sha256()` helper enforces that convention. The
existing canonical-JSON digest for requests and `receipt.scope` remains unchanged;
the two encodings are intentionally distinct and must not be interchanged. A schema also pins each allowed view's name, OID, owner name/OID,
raw UTF-8 SHA-256 of `pg_get_viewdef(oid, false)`, and its complete ordered list of
column names and `format_type(atttypid, atttypmod)` types. Each view also requires
its sorted `options` array (including `[]`), matching `pg_class.reloptions`; this
pins `security_invoker`, `security_barrier` and `check_option` even when OID, owner,
columns and `pg_get_viewdef` remain unchanged. The reference request
requires a timezone-qualified `expires_at`. Protected metadata must be collected
in the source instance; this feature never derives it from a different host,
proxy, environment or catalogue.

References compile before managed reader identities. Each reader LOGIN requires
a finite approved connection limit and depends on the project's complete
reference closure. Executing a ROLE-only subset cannot omit those parents.
Allowed dependent grants are CONNECT to the named database, USAGE on the named
schema and SELECT on the explicitly listed views. No table, column, function,
write, TEMPORARY, default privilege or membership is admitted through this path.
The ordinary create schemas remain unchanged.

## Observation and effects

The native reconciliation entry point validates the graph before opening an
operational connection. A batch with references defers control-ledger bootstrap.
A reference uses a read-only connection and system-catalogue SELECTs; it never
creates `manager_internal`, writes an effects row, adopts, drops, changes an
owner or revokes an existing grant. Catalogue reports use `reference_verified`,
`reference_missing` or `reference_drift`, rather than managed `in_sync`.

Before any reader mutation, the full reference closure and effective audience
are checked. DCL revalidates the parent identities and view definitions before
and after the effect in its existing transaction, retaining ACCESS SHARE locks
on approved views. The same transaction audits effective privileges, including
its uncommitted DCL. Cluster-level ROLE and CONNECT effects run in the control
database while read-only source transactions retain view locks through the
control commit. A newly created role is checked by its real OID in that control
transaction; source-object checks use PUBLIC only until that OID is visible in
the source connection. The complete effective-role audit runs again after commit
and before receipts. This internal visibility handling is not a request option.
A final audit before receipt production rejects an audience
that changed after the initial check. These are bounded observations, not a
promise that an external administrator can never change the source afterwards.

The target database's native audit ledger must already have been provisioned and
reviewed independently. Referenced-database grants verify that existing ledger's
owner, shape and ACLs with `create=False`; they never install it as an incidental
part of a reader grant. Reference-only observation needs no such installation.
The control database's normal ledger is bootstrapped lazily only for an approved
managed effect after the reference/audience preflight.

Reference receipts explicitly carry `operation: reference` and the reference
metadata digest. They represent an observation, not a created/adopted resource.
The reference expiry propagates to dependent access proofs; the existing signed
CONNECT verification and two-hour freshness limit remain unchanged. Expiry cuts
dependent managed grants through the existing withdrawal path. The CONNECT
withdrawal POST excludes only the backend PID of the source read-only observer
connection that this execution still holds open. Literal reader sessions and
all other sessions remain blockers, including a different administrator using
the same application name. No request option, user-name filter or application
filter enables that exclusion. Expiry neither drops the LOGIN nor mutates the
referenced parent. A stale reference may be physically
rechecked only to remove a previously managed grant, not to admit new access.

## Source-owner decisions remain separate

PostgreSQL has no per-role DENY that cancels PUBLIC or inherited privileges.
Admission refuses excess effective rights, including CREATE/TEMPORARY, CONNECT
to another database, unlisted schema/relation/column access, user routine
EXECUTE, memberships and GRANT OPTION. This also applies before a new LOGIN
exists: it would inherit PUBLIC immediately. System-catalogue privileges are
outside the user-object allowlist. Settings such as `default_transaction_read_only`
do not substitute for an effective-ACL boundary.

The source owner must inventory existing clients and approve any explicit
replacement of PUBLIC rights; this code never removes them automatically.
Limits, data projections, source freshness/producer generation, TLS/CA/CRL/HBA,
transport topology and the native audit installation need their own evidence and
authorisation. Published ports are not silently reclassified as private peers.
A proxy must preserve the server's real PostgreSQL identity and does not become
the source instance in a receipt. No new authority, reader, route or production
admission is granted by introducing these contract/code definitions.
