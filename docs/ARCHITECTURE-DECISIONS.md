# Architecture Decisions

## ADR-001: PostgreSQL-Only Database Backend
- **Date**: 2026-11-26
- **Status**: Accepted
- **Context**: This server relies extensively on PostgreSQL-specific capabilities across its SeaORM-managed SQL migrations (`uuid`, `jsonb`, `bytea`, `timestamptz`, `FOR UPDATE SKIP LOCKED`, triggers, recursive CTEs, `pg_advisory_lock`, `CHECK` constraints, and partial indexes).
- **Decision**: Support **PostgreSQL only** (PostgreSQL 17+). Alternative SQL backends (such as MySQL/TiDB) are out of scope.
- **Consequences**: No SQL dialect translation layer is maintained; all schema, security, and HA guarantees target PostgreSQL.

## ADR-002: PostgreSQL-Backed Shared Sessions & State
- **Date**: 2026-11-26
- **Status**: Accepted
- **Context**: This server persists all user sessions (`user_sessions`), OAuth tokens (`oauth_tokens`), MFA/passkey ceremonies, login throttling, and rate-limit state directly in PostgreSQL.
- **Decision**: Use **PostgreSQL** as the sole shared session and state store across stateless `identity-api` replicas. No external distributed cache cluster is required.
- **Consequences**: Stateless horizontal scaling works out of the box without introducing a second distributed state tier.

## ADR-003: SeaORM 2.0 Data Access & Schema Migrations
- **Date**: 2026-12-15
- **Status**: Accepted
- **Context**: The backend spans 127 PostgreSQL tables and 114 forward-only SQL migrations containing PL/pgSQL functions, triggers, recursive CTEs, row locks (`FOR UPDATE SKIP LOCKED`), partial conflict targets, and advisory locks alongside standard single-table CRUD operations.
- **Decision**: Standardize all database access on **SeaORM 2.0** (`sea-orm` 2.0 + `sea-orm-migration` 2.0) with dedicated `identity-entity` (127 dense `#[sea_orm::model]` entities) and `identity-migration` crates. Use typed SeaORM Entity/ActiveModel/`COLUMN` APIs for single-table CRUD, and SeaORM `Statement::from_sql_and_values` / `ConnectionTrait` `_raw` methods / `FromQueryResult` for PostgreSQL-specific and multi-table SQL, with zero direct `sqlx` crate dependency.
- **Consequences**: Compile-time typed models and column expressions cover standard CRUD while preserving every PostgreSQL security trigger, lock ordering rule, and upgrade migration (including automatic `_sqlx_migrations` -> `seaql_migrations` adoption).
