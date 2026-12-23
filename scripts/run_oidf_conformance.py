#!/usr/bin/env python3
"""Official OpenID Foundation (OIDF) Conformance Suite runner for identity-api.

Validates the conformance plan JSON, provisions disposable realm/client fixtures
against a running identity-api instance, verifies /.well-known/openid-configuration
and JWKS prerequisites, and submits/polls plans against an official OIDF
conformance-suite REST API (OIDF_CONFORMANCE_API_URL).

Security invariants:
- Fails closed whenever OIDF_CONFORMANCE_API_URL is missing, invalid, or unreachable.
- Never fakes a passing conformance result.
- Never prints bearer tokens, client secrets, or user passwords.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_PLAN_PATH = Path(__file__).resolve().parent / "oidf_conformance_plan.json"
ALLOWED_PLAN_NAMES = {
    "oidcc-basic-certification-test-plan",
    "oidcc-config-certification-test-plan",
    "oidcc-dynamic-certification-test-plan",
}
TERMINAL_MODULE_STATUSES = {"FINISHED", "INTERRUPTED"}
LOCAL_TEST_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ConformanceError(RuntimeError):
    """Fail-closed error raised when prerequisites or conformance checks fail."""


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> tuple[int, Any]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            if not raw:
                return resp.status, None
            try:
                return resp.status, json.loads(raw.decode("utf-8"))
            except ValueError as exc:
                raise ConformanceError(
                    f"{method} {url} returned non-JSON body (HTTP {resp.status})"
                ) from exc
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = body[:500]
        return exc.code, parsed
    except urllib.error.URLError as exc:
        raise ConformanceError(f"{method} {url} unreachable: {exc.reason}") from exc


def validate_plan_file(plan_path: Path) -> dict[str, Any]:
    """Load and strictly validate scripts/oidf_conformance_plan.json."""
    if not plan_path.is_file():
        raise ConformanceError(f"Plan file not found: {plan_path}")
    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ConformanceError(f"Plan file is not valid JSON: {exc}") from exc

    if not isinstance(plan, dict):
        raise ConformanceError("Plan root must be a JSON object")
    if plan.get("schema_version") != 1:
        raise ConformanceError("Plan schema_version must be 1")

    polling = plan.get("polling")
    if not isinstance(polling, dict):
        raise ConformanceError("Plan must define polling settings")
    for key in ("interval_seconds", "module_timeout_seconds", "plan_timeout_seconds"):
        val = polling.get(key)
        if not isinstance(val, int) or val <= 0:
            raise ConformanceError(f"polling.{key} must be a positive integer")

    prereqs = plan.get("prerequisites")
    if not isinstance(prereqs, dict):
        raise ConformanceError("Plan must define prerequisites")
    for list_key in (
        "required_discovery_fields",
        "required_response_types",
        "required_subject_types",
        "required_id_token_signing_algs",
        "required_token_endpoint_auth_methods",
        "required_code_challenge_methods",
    ):
        items = prereqs.get(list_key)
        if not isinstance(items, list) or not items or not all(isinstance(x, str) for x in items):
            raise ConformanceError(f"prerequisites.{list_key} must be a non-empty string list")

    clients = plan.get("disposable_clients")
    if not isinstance(clients, dict):
        raise ConformanceError("Plan must define disposable_clients")
    for client_key in ("confidential_primary", "confidential_secondary", "public_pkce"):
        cfg = clients.get(client_key)
        if not isinstance(cfg, dict):
            raise ConformanceError(f"disposable_clients.{client_key} is required")
        if not isinstance(cfg.get("client_id_prefix"), str) or not cfg["client_id_prefix"]:
            raise ConformanceError(f"disposable_clients.{client_key}.client_id_prefix must be non-empty")
        if not isinstance(cfg.get("confidential"), bool):
            raise ConformanceError(f"disposable_clients.{client_key}.confidential must be a boolean")
        if not isinstance(cfg.get("redirect_path"), str) or "{alias}" not in cfg["redirect_path"]:
            raise ConformanceError(
                f"disposable_clients.{client_key}.redirect_path must include '{{alias}}'"
            )

    plans = plan.get("plans")
    if not isinstance(plans, list) or not plans:
        raise ConformanceError("Plan must define a non-empty plans list")
    seen_names: set[str] = set()
    for entry in plans:
        if not isinstance(entry, dict):
            raise ConformanceError("Each plan entry must be an object")
        name = entry.get("name")
        if name not in ALLOWED_PLAN_NAMES:
            raise ConformanceError(f"Unsupported or unknown OIDF plan name: {name!r}")
        if name in seen_names:
            raise ConformanceError(f"Duplicate plan entry: {name}")
        seen_names.add(name)
        variant = entry.get("variant")
        if not isinstance(variant, dict) or not variant:
            raise ConformanceError(f"Plan {name} must define a non-empty variant object")
        if not isinstance(entry.get("requires_dynamic_registration"), bool):
            raise ConformanceError(
                f"Plan {name} must define boolean requires_dynamic_registration"
            )

    return plan


def validate_conformance_api_url(raw_url: str) -> str:
    """Ensure OIDF_CONFORMANCE_API_URL is configured and uses HTTPS (or localhost)."""
    url = raw_url.strip().rstrip("/")
    if not url:
        raise ConformanceError(
            "OIDF_CONFORMANCE_API_URL is not configured. Refusing to skip or fake "
            "conformance execution; set OIDF_CONFORMANCE_API_URL to an official "
            "OpenID Foundation conformance-suite instance."
        )
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ConformanceError(
            f"OIDF_CONFORMANCE_API_URL must be a valid HTTP(S) URL, got: {url!r}"
        )
    if parsed.scheme != "https" and parsed.hostname not in LOCAL_TEST_HOSTS:
        raise ConformanceError(
            f"OIDF_CONFORMANCE_API_URL must use https:// for non-local hosts, got: {url!r}"
        )
    return url


def provision_disposable_fixtures(
    api_url: str,
    admin_token: str,
    plan_cfg: dict[str, Any],
    conformance_api_url: str,
) -> dict[str, Any]:
    """Provision a disposable tenant, realm, user, and OIDC clients in identity-api."""
    if not admin_token:
        raise ConformanceError("ADMIN_API_TOKEN is required to provision disposable fixtures")

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    run_suffix = uuid.uuid4().hex[:12]
    alias = f"identity-oidf-{run_suffix}"

    status, health = _http_json("GET", f"{api_url}/health")
    if status != 200:
        raise ConformanceError(f"identity-api health check failed (HTTP {status}: {health})")

    def post_admin(path: str, payload: dict[str, Any], expected: int, label: str) -> Any:
        code, body = _http_json("POST", f"{api_url}{path}", payload=payload, headers=admin_headers)
        if code != expected:
            raise ConformanceError(f"{label} failed: expected HTTP {expected}, got HTTP {code}")
        return body

    tenant = post_admin("/v1/tenants", {"slug": f"oidf-{run_suffix}"}, 201, "create tenant")
    realm = post_admin(
        "/v1/realms",
        {"tenant_id": tenant["id"], "name": f"oidf-{run_suffix}"},
        201,
        "create realm",
    )
    user = post_admin(
        "/v1/users",
        {"tenant_id": tenant["id"], "username": f"oidf-user-{run_suffix}"},
        201,
        "create user",
    )
    password = secrets.token_urlsafe(32)
    post_admin(
        "/v1/credentials/password",
        {"tenant_id": tenant["id"], "user_id": user["id"], "password": password},
        204,
        "set disposable user password",
    )

    clients: dict[str, dict[str, Any]] = {}
    for role, template in plan_cfg["disposable_clients"].items():
        redirect_uri = conformance_api_url + template["redirect_path"].format(alias=alias)
        client_id = f"{template['client_id_prefix']}-{run_suffix}"
        created = post_admin(
            "/v1/clients",
            {
                "realm_id": realm["id"],
                "client_id": client_id,
                "redirect_uris": [redirect_uri],
                "confidential": template["confidential"],
            },
            201,
            f"create {role} client",
        )
        if template["confidential"] and not created.get("client_secret"):
            raise ConformanceError(f"Confidential client {role} did not return a client_secret")
        clients[role] = {
            "client_id": created["client_id"],
            "client_secret": created.get("client_secret"),
            "confidential": template["confidential"],
            "redirect_uri": redirect_uri,
            "scope": template.get("scope", "openid"),
        }

    return {
        "alias": alias,
        "tenant_id": tenant["id"],
        "realm_id": realm["id"],
        "user_id": user["id"],
        "username": user["username"],
        "clients": clients,
    }


def discover_and_check_prerequisites(
    api_url: str,
    realm_id: str,
    issuer_base: str,
    plan_cfg: dict[str, Any],
    selected_plans: list[dict[str, Any]],
) -> dict[str, Any]:
    """Fetch /.well-known/openid-configuration and JWKS, and verify OIDF prerequisites."""
    discovery_path = f"/realms/{realm_id}/.well-known/openid-configuration"
    status, discovery = _http_json("GET", f"{api_url}{discovery_path}")
    if status != 200 or not isinstance(discovery, dict):
        raise ConformanceError(
            f"OIDC discovery failed at {api_url}{discovery_path} (HTTP {status})"
        )

    prereqs = plan_cfg["prerequisites"]
    missing_fields = [f for f in prereqs["required_discovery_fields"] if not discovery.get(f)]
    if missing_fields:
        raise ConformanceError(
            f"Discovery document missing required OIDF fields: {', '.join(missing_fields)}"
        )

    if issuer_base:
        expected_issuer = f"{issuer_base.rstrip('/')}/realms/{realm_id}"
        if discovery.get("issuer") != expected_issuer:
            raise ConformanceError(
                f"Discovery issuer mismatch: expected {expected_issuer!r}, "
                f"got {discovery.get('issuer')!r}"
            )

    def require_subset(doc_key: str, req_key: str) -> None:
        supported = set(discovery.get(doc_key) or [])
        needed = set(prereqs[req_key])
        missing = sorted(needed - supported)
        if missing:
            raise ConformanceError(
                f"Discovery {doc_key} missing required OIDF values: {', '.join(missing)}"
            )

    require_subset("response_types_supported", "required_response_types")
    require_subset("subject_types_supported", "required_subject_types")
    require_subset("id_token_signing_alg_values_supported", "required_id_token_signing_algs")
    require_subset(
        "token_endpoint_auth_methods_supported",
        "required_token_endpoint_auth_methods",
    )
    require_subset("code_challenge_methods_supported", "required_code_challenge_methods")

    if any(p["requires_dynamic_registration"] for p in selected_plans):
        for field in prereqs.get("dynamic_plan_required_fields", []):
            if not discovery.get(field):
                raise ConformanceError(
                    f"Selected dynamic conformance plan requires discovery field {field!r}, "
                    "which is absent (enable dynamic client registration on the realm or "
                    "select only static/config plans)"
                )

    jwks_path = f"/realms/{realm_id}/protocol/openid-connect/certs"
    jwks_status, jwks = _http_json("GET", f"{api_url}{jwks_path}")
    if jwks_status != 200 or not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ConformanceError(f"JWKS endpoint failed at {api_url}{jwks_path} (HTTP {jwks_status})")
    if not jwks["keys"]:
        raise ConformanceError("JWKS endpoint returned zero signing keys")
    if any("d" in key for key in jwks["keys"] if isinstance(key, dict)):
        raise ConformanceError("JWKS endpoint exposed private key material ('d' parameter)")

    return {
        "issuer": discovery["issuer"],
        "discovery_url": f"{discovery['issuer'].rstrip('/')}/.well-known/openid-configuration",
        "jwks_key_count": len(jwks["keys"]),
        "registration_endpoint_present": bool(discovery.get("registration_endpoint")),
    }


def _build_oidf_plan_config(
    plan_entry: dict[str, Any],
    fixtures: dict[str, Any],
    discovery_url: str,
) -> dict[str, Any]:
    primary = fixtures["clients"]["confidential_primary"]
    secondary = fixtures["clients"]["confidential_secondary"]
    cfg: dict[str, Any] = {
        "alias": fixtures["alias"],
        "description": f"CI run: {plan_entry['name']} ({fixtures['alias']})",
        "server": {
            "discoveryUrl": discovery_url,
        },
    }
    if not plan_entry["requires_dynamic_registration"]:
        cfg["client"] = {
            "client_id": primary["client_id"],
            "client_secret": primary["client_secret"],
            "scope": primary["scope"],
        }
        cfg["client2"] = {
            "client_id": secondary["client_id"],
            "client_secret": secondary["client_secret"],
            "scope": secondary["scope"],
        }
    return cfg


def submit_and_poll_plan(
    conformance_api_url: str,
    conformance_token: str,
    plan_entry: dict[str, Any],
    fixtures: dict[str, Any],
    discovery_url: str,
    polling_cfg: dict[str, int],
) -> dict[str, Any]:
    """Create a test plan on the OIDF conformance suite, run modules, and poll to completion."""
    headers: dict[str, str] = {}
    if conformance_token:
        headers["Authorization"] = f"Bearer {conformance_token}"

    # Verify the conformance server API is reachable before creating a plan.
    info_status, _ = _http_json("GET", f"{conformance_api_url}/api/server", headers=headers)
    if info_status != 200:
        raise ConformanceError(
            f"OIDF conformance suite API at {conformance_api_url}/api/server "
            f"returned HTTP {info_status}; verify OIDF_CONFORMANCE_API_URL and token."
        )

    query = urllib.parse.urlencode(
        {
            "planName": plan_entry["name"],
            "variant": json.dumps(plan_entry["variant"], separators=(",", ":")),
        }
    )
    plan_config = _build_oidf_plan_config(plan_entry, fixtures, discovery_url)
    create_status, created = _http_json(
        "POST",
        f"{conformance_api_url}/api/plan?{query}",
        payload=plan_config,
        headers=headers,
        timeout=30,
    )
    if create_status not in (200, 201) or not isinstance(created, dict) or not created.get("id"):
        raise ConformanceError(
            f"Failed to create OIDF plan {plan_entry['name']} (HTTP {create_status})"
        )

    plan_id = created["id"]
    modules = created.get("modules") or []
    if not isinstance(modules, list) or not modules:
        raise ConformanceError(f"OIDF plan {plan_entry['name']} ({plan_id}) returned no modules")

    deadline = time.monotonic() + polling_cfg["plan_timeout_seconds"]
    interval = polling_cfg["interval_seconds"]
    module_timeout = polling_cfg["module_timeout_seconds"]
    module_results: list[dict[str, Any]] = []

    for mod in modules:
        mod_name = mod.get("testModule") if isinstance(mod, dict) else str(mod)
        mod_query = urllib.parse.urlencode({"test": mod_name, "plan": plan_id})
        run_status, run_body = _http_json(
            "POST",
            f"{conformance_api_url}/api/runner?{mod_query}",
            headers=headers,
            timeout=30,
        )
        if run_status not in (200, 201) or not isinstance(run_body, dict) or not run_body.get("id"):
            raise ConformanceError(
                f"Failed to start module {mod_name} in plan {plan_id} (HTTP {run_status})"
            )

        test_id = run_body["id"]
        mod_deadline = min(deadline, time.monotonic() + module_timeout)
        final_status = "UNKNOWN"
        final_result = "UNKNOWN"

        while True:
            poll_status, info = _http_json(
                "GET",
                f"{conformance_api_url}/api/info/{urllib.parse.quote(test_id, safe='')}",
                headers=headers,
                timeout=20,
            )
            if poll_status != 200 or not isinstance(info, dict):
                raise ConformanceError(
                    f"Polling module {mod_name} ({test_id}) failed (HTTP {poll_status})"
                )
            final_status = str(info.get("status", "UNKNOWN"))
            final_result = str(info.get("result", "UNKNOWN"))
            if final_status in TERMINAL_MODULE_STATUSES:
                break
            if time.monotonic() >= mod_deadline:
                raise ConformanceError(
                    f"Timed out waiting for module {mod_name} ({test_id}); "
                    f"last status={final_status}, result={final_result}"
                )
            time.sleep(interval)

        module_results.append(
            {
                "module": mod_name,
                "test_id": test_id,
                "status": final_status,
                "result": final_result,
            }
        )

    passed = sum(1 for m in module_results if m["result"] == "PASSED")
    non_passed = [m for m in module_results if m["result"] != "PASSED"]
    return {
        "plan_name": plan_entry["name"],
        "plan_id": plan_id,
        "variant": plan_entry["variant"],
        "modules_total": len(module_results),
        "modules_passed": passed,
        "modules_non_passed": len(non_passed),
        "passed": len(non_passed) == 0 and len(module_results) > 0,
        "modules": module_results,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run official OpenID Foundation conformance plans against identity-api."
    )
    parser.add_argument(
        "--plan-file",
        type=Path,
        default=DEFAULT_PLAN_PATH,
        help="Path to OIDF conformance plan JSON (default: scripts/oidf_conformance_plan.json)",
    )
    parser.add_argument(
        "--plans",
        default="",
        help="Comma-separated list of plan names to run (default: all plans in plan file)",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("API_URL", "http://127.0.0.1:8080"),
        help="Running identity-api base URL (default: $API_URL or http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--issuer-base",
        default=os.environ.get("OIDC_ISSUER_BASE", ""),
        help="Expected OIDC_ISSUER_BASE prefix for discovery validation",
    )
    parser.add_argument(
        "--conformance-api-url",
        default=os.environ.get("OIDF_CONFORMANCE_API_URL", ""),
        help="Official OIDF conformance-suite REST API base URL ($OIDF_CONFORMANCE_API_URL)",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate plan JSON only (does NOT run conformance or claim pass)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write sanitized JSON run summary",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        plan_cfg = validate_plan_file(args.plan_file)
    except ConformanceError as exc:
        print(f"FAIL [plan-validation]: {exc}", file=sys.stderr)
        return 2

    requested_names = [p.strip() for p in args.plans.split(",") if p.strip()]
    if requested_names:
        plan_map = {p["name"]: p for p in plan_cfg["plans"]}
        unknown = [name for name in requested_names if name not in plan_map]
        if unknown:
            print(
                f"FAIL [plan-selection]: unknown plan(s): {', '.join(unknown)}",
                file=sys.stderr,
            )
            return 2
        selected_plans = [plan_map[name] for name in requested_names]
    else:
        selected_plans = list(plan_cfg["plans"])

    if args.validate_only:
        summary = {
            "mode": "validate_only",
            "conformance_executed": False,
            "plan_file": str(args.plan_file),
            "selected_plans": [p["name"] for p in selected_plans],
        }
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(
            f"VALIDATED plan config ({len(selected_plans)} plan(s)); "
            "conformance suite NOT executed (--validate-only)."
        )
        return 0

    try:
        conformance_api_url = validate_conformance_api_url(args.conformance_api_url)
        api_url = args.api_url.rstrip("/")
        admin_token = os.environ.get("ADMIN_API_TOKEN", "")
        conformance_token = os.environ.get("OIDF_CONFORMANCE_API_TOKEN", "")

        fixtures = provision_disposable_fixtures(
            api_url, admin_token, plan_cfg, conformance_api_url
        )
        discovery_info = discover_and_check_prerequisites(
            api_url, fixtures["realm_id"], args.issuer_base, plan_cfg, selected_plans
        )

        plan_results: list[dict[str, Any]] = []
        for plan_entry in selected_plans:
            result = submit_and_poll_plan(
                conformance_api_url,
                conformance_token,
                plan_entry,
                fixtures,
                discovery_info["discovery_url"],
                plan_cfg["polling"],
            )
            plan_results.append(result)

        all_passed = all(r["passed"] for r in plan_results) and bool(plan_results)
        report = {
            "mode": "conformance_run",
            "conformance_executed": True,
            "conformance_api_url": conformance_api_url,
            "realm_id": fixtures["realm_id"],
            "alias": fixtures["alias"],
            "discovery": discovery_info,
            "all_passed": all_passed,
            "plans": plan_results,
        }
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        if not all_passed:
            failed_plans = [r["plan_name"] for r in plan_results if not r["passed"]]
            print(
                f"FAIL [conformance]: non-passing OIDF plan(s): {', '.join(failed_plans)}",
                file=sys.stderr,
            )
            return 1

        print(
            f"PASS [conformance]: all {len(plan_results)} OIDF plan(s) passed "
            f"against {conformance_api_url}"
        )
        return 0
    except ConformanceError as exc:
        print(f"FAIL [oidf-conformance]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
