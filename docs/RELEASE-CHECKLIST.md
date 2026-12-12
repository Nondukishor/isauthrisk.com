# Release checklist (RELEASE-01)

Decision on 2026-11-02: **no-go**.

This page records the release gates from `PLANNER.md`. A passing local suite is not reviewer approval, an OIDF or SAML certification, or a production-readiness claim.

## Decision

| Gate | This pass | What closes it |
|---|---|---|
| Build | Pass | fmt, locked Clippy `-D warnings`, and locked workspace tests on Rust 1.99.1. 62 tests: 51 in the API, 1 in `reference_idp`, 10 in the domain crate. |
| Route source check | Pass | `scripts/check_oidc_routes.py`. |
| Database | Verified locally | Migrations apply cleanly on PostgreSQL 17. |
| OAuth/OIDC local behavior | Previously evidenced | `evidence/OAUTH-01/`, `evidence/OIDC-01/`, `evidence/TOKENS-01/`, `evidence/EXT-01/`. |
| Official OIDF conformance | Not run | No OIDF conformance suite is installed. |
| Browser and MFA | Previously evidenced | `evidence/MFA-01/`, `evidence/ADMIN-01/`. |
| SAML local behavior | Previously evidenced | `evidence/SAML-01/`, `evidence/SAML-02/`, `evidence/SAML-03/` against the Rust reference IdP. |
| Official SAML conformance | Not run | No SAML conformance harness is installed. |
| Production operations | Blocked | OPER-01. Local OpenBao, snapshot restore, failover, and retention do not close production HSM, database HA/PITR, or a tamper-evident audit. |
| Independent review | Absent | Acceptance requires reviewer approval. No independent crypto or protocol reviewer has approved this tree. |

## Why this is not a release

- The static operator bearer still administers every tenant's `/v1/*` provisioning plane.
- There is no network-edge DDoS/bot protection, no row-level security, and no deployed external write-once audit sink (application-layer PostgreSQL per-IP/global rate limiting is implemented and verified locally in `scripts/rate_limit_regression.py`, and per-tenant SHA-256 hash chaining + Ed25519 signed audit checkpoints + protocol audit coverage are implemented and verified locally in `scripts/audit_tamper_regression.py`).
- The project currently holds no formal protocol certification.
- GitHub Actions `verify-rust.yml` is a compile, unit-test, and HTTP smoke workflow. It is not the conformance or production gate.

## Evidence from this pass

`evidence/RELEASE-01/build.json` records the commands run on 2026-11-02. Earlier task directories remain the evidence for the gates that were not re-run.
