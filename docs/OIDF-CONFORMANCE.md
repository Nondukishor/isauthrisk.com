# Official OpenID Foundation (OIDF) Conformance Harness

This repository includes a CI workflow and runner script to execute the official [OpenID Foundation Conformance Suite](https://gitlab.com/openid/conformance-suite) against `identity-api`.

> [!IMPORTANT]
> Running this harness does **not** constitute OpenID Foundation certification. Certification requires running the official certification profiles against a conforming deployment, reviewing all test logs, and submitting the signed OpenID Foundation Certification of Conformance package.

## Files

- `.github/workflows/oidf-conformance.yml`: GitHub Actions workflow that boots PostgreSQL 17, builds and starts `identity-api`, provisions disposable OIDC fixtures, and invokes the conformance runner.
- `scripts/oidf_conformance_plan.json`: Plan definitions, OIDF variant matrices, discovery prerequisites, and disposable client templates.
- `scripts/run_oidf_conformance.py`: Fail-closed Python 3 runner (standard library only) that validates the plan JSON, provisions a disposable tenant/realm/user/clients, verifies `/.well-known/openid-configuration` and JWKS, and submits/polls the OIDF Conformance Suite REST API.

## Included Test Plans

| Plan | Variant | Notes |
|---|---|---|
| `oidcc-basic-certification-test-plan` | `server_metadata=discovery`, `client_registration=static_client`, `client_auth_type=client_secret_basic`, `response_type=code`, `response_mode=default` | Uses two disposable confidential clients provisioned via `/v1/clients`. |
| `oidcc-config-certification-test-plan` | `server_metadata=discovery` | Verifies discovery metadata (`/.well-known/openid-configuration`) and JWKS publication. |
| `oidcc-dynamic-certification-test-plan` | `server_metadata=discovery`, `client_registration=dynamic_client`, `client_auth_type=client_secret_basic`, `response_type=code`, `response_mode=default` | Requires `registration_endpoint` to be advertised in realm discovery metadata (dynamic client registration enabled). |

## Workflow Triggers

`.github/workflows/oidf-conformance.yml` runs on:

1. **`workflow_dispatch`**: Manual trigger with optional `test_plans` (comma-separated subset) and `conformance_api_url` inputs.
2. **`schedule`**: Weekly on Mondays at `04:00 UTC`.
3. **`pull_request` (`labeled`)**: Runs only when the `oidf-conformance` label is applied to a pull request.

## Required CI Configuration

Configure the following repository variables and secrets before enabling scheduled or manual runs:

- `vars.OIDF_CONFORMANCE_API_URL` (required): Base URL of your OpenID Foundation `conformance-suite` instance (must be `https://` for non-local hosts).
- `secrets.OIDF_CONFORMANCE_API_TOKEN` (required for authenticated suite instances): Bearer API token generated from the OIDF Conformance Suite UI.
- `vars.OIDF_PUBLIC_ISSUER_BASE` (required when running against a remote conformance suite): Public HTTPS base URL that routes to `identity-api` so the conformance suite can reach `/.well-known/openid-configuration`, `/protocol/openid-connect/auth`, `/protocol/openid-connect/token`, and `/protocol/openid-connect/certs`. Defaults to `https://localhost:8080` for local container runs.

## Local Usage

Validate the plan configuration offline (does not execute conformance tests):

```bash
python3 scripts/run_oidf_conformance.py --validate-only
```

Run against a local `identity-api` and self-hosted `conformance-suite` instance:

```bash
export API_URL="http://127.0.0.1:8080"
export ADMIN_API_TOKEN="ci-only-admin-token-must-be-long-enough-12345"
export OIDC_ISSUER_BASE="https://localhost:8080"
export OIDF_CONFORMANCE_API_URL="https://localhost:8443"
export OIDF_CONFORMANCE_API_TOKEN="<generated-suite-api-token>"

python3 scripts/run_oidf_conformance.py \
  --plan-file scripts/oidf_conformance_plan.json \
  --output /tmp/oidf-conformance-report.json
```

To run only the static and config plans (for example, when dynamic client registration is disabled on the disposable realm):

```bash
python3 scripts/run_oidf_conformance.py \
  --plans oidcc-config-certification-test-plan,oidcc-basic-certification-test-plan
```

## Fail-Closed Behavior

`scripts/run_oidf_conformance.py` never fakes a passing result:

- Exits non-zero if `OIDF_CONFORMANCE_API_URL` is unset, non-HTTPS (for non-local hosts), or unreachable.
- Exits non-zero if `/.well-known/openid-configuration` is missing required OIDF metadata fields or if JWKS exposes zero keys or private key material (`d`).
- Exits non-zero if any scheduled OIDF test module does not finish with `result == "PASSED"`.
- Never prints `ADMIN_API_TOKEN`, `OIDF_CONFORMANCE_API_TOKEN`, client secrets, or user passwords to stdout, stderr, or the JSON report.
