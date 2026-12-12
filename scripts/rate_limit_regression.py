#!/usr/bin/env python3
"""Per-IP and global HTTP rate-limiting regression suite (local PostgreSQL 17 + live identity-api).

Verifies:
- Fail-closed startup validation for malformed rate-limit env vars and spoofable X-Forwarded-For
- Per-IP auth and general buckets with X-RateLimit-* and Retry-After headers
- OAuth wire JSON error format (`temporarily_unavailable`) on `/protocol/openid-connect/*` 429s
- Shared PostgreSQL state across two concurrent stateless `identity-api` replicas
- Per-IP rejections happen before global increments (one noisy IP cannot exhaust global budget)
- Global auth and global total caps across distributed IPs (including per-IP bypass CIDRs)
- IPv6 `/64` prefix bucketing and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) normalization
- Untrusted proxy peer & multi-value header spoofing resistance
- Exempt routes (`/health`, `/v1/ops/metrics`) never rate-limited
- Privacy (no raw IPs in `http_rate_limits` or logs), Prometheus violation counters, window reset,
  retention purge (`POST /v1/ops/retention`), and `--check-rolling-update` compatibility.
"""
from __future__ import annotations
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"

CHECKS = []


def record(name: str, expected, received):
    ok = expected == received
    CHECKS.append({"check": name, "expected": expected, "received": received, "pass": ok})
    if not ok:
        raise AssertionError(f"{name}: expected {expected!r}, got {received!r}")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


CLUSTER_OIDC_KEY_HEX = secrets.token_hex(32)
CLUSTER_MFA_KEY_HEX = secrets.token_hex(32)


def base_env(db_url: str, port: int, admin_token: str, extra: dict | None = None) -> dict:
    env = os.environ.copy()
    env.update(
        {
            "DATABASE_URL": db_url,
            "LISTEN_ADDR": f"127.0.0.1:{port}",
            "ADMIN_API_TOKEN": admin_token,
            "OIDC_ISSUER_BASE": f"https://127.0.0.1:{port}",
            "OIDC_KEY_ENCRYPTION_KEY_HEX": CLUSTER_OIDC_KEY_HEX,
            "MFA_ENCRYPTION_KEY_HEX": CLUSTER_MFA_KEY_HEX,
            "BROWSER_ORIGIN": "http://localhost:3000",
            "ALLOW_INSECURE_BROWSER_COOKIES": "true",
            "WEBAUTHN_ORIGIN": "http://localhost:8080",
            "WEBAUTHN_RP_ID": "localhost",
            "RATE_LIMIT_ENABLED": "true",
            "PROXY_HEADERS": "",
            "PROXY_TRUSTED_ADDRESSES": "",
            "HOSTNAME_BACKCHANNEL_DYNAMIC": "false",
            "TRUSTED_CLIENT_IP_HEADER": "",
            "RATE_LIMIT_BYPASS_CIDRS": "",
        }
    )
    if extra:
        env.update(extra)
    return env


def start_api(env: dict, log_path: Path) -> subprocess.Popen:
    log_f = log_path.open("w")
    proc = subprocess.Popen([str(BIN)], stdout=log_f, stderr=subprocess.STDOUT, env=env)
    port = int(env["LISTEN_ADDR"].rsplit(":", 1)[1])
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(
                f"identity-api exited early ({proc.returncode}):\n{log_path.read_text()}"
            )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            conn.close()
            if resp.status == 200 and body.strip() == "ok":
                return proc
        except OSError:
            pass
        time.sleep(0.15)
    proc.terminate()
    raise RuntimeError(f"identity-api failed to become healthy:\n{log_path.read_text()}")


def http_req(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: list[tuple[str, str]] | None = None,
):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest(method, path)
    if body is not None:
        conn.putheader("Content-Length", str(len(body)))
    for k, v in headers or []:
        conn.putheader(k, v)
    conn.endheaders(body)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    try:
        parsed = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = raw
    return resp.status, parsed, hdrs


def assert_startup_fails(label: str, db_url: str, admin_token: str, bad_extra: dict):
    port = free_port()
    env = base_env(db_url, port, admin_token, bad_extra)
    r = subprocess.run([str(BIN)], env=env, capture_output=True, text=True, timeout=15)
    record(f"startup_rejects_{label}", True, r.returncode != 0)


def main():
    if not BIN.exists():
        raise SystemExit(f"Missing binary: {BIN}. Build with cargo build --locked --bin identity-api.")

    admin_token = secrets.token_hex(32)
    fake_realm = str(uuid.uuid4())
    login_body = json.dumps({"username": "nobody", "password": "wrong"}).encode("utf-8")

    with disposable_postgres("identity_rate_limit_test") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="identity_rl_"
    ) as tmp:
        tmp_dir = Path(tmp)

        # 1. Fail-closed startup configuration checks.
        assert_startup_fails("invalid_enabled", db_url, admin_token, {"RATE_LIMIT_ENABLED": "maybe"})
        assert_startup_fails("zero_window", db_url, admin_token, {"RATE_LIMIT_WINDOW_SECONDS": "0"})
        assert_startup_fails(
            "spoofable_xff", db_url, admin_token, {"TRUSTED_CLIENT_IP_HEADER": "X-Forwarded-For"}
        )
        assert_startup_fails(
            "spoofable_forwarded", db_url, admin_token, {"TRUSTED_CLIENT_IP_HEADER": "Forwarded"}
        )
        assert_startup_fails(
            "bad_bypass_cidr", db_url, admin_token, {"RATE_LIMIT_BYPASS_CIDRS": "not-a-cidr"}
        )

        # 2. Start TWO stateless API nodes sharing the same PostgreSQL DB.
        port1 = free_port()
        port2 = free_port()
        shared_cfg = {
            "RATE_LIMIT_WINDOW_SECONDS": "4",
            "RATE_LIMIT_AUTH_IP_MAX": "3",
            "RATE_LIMIT_GENERAL_IP_MAX": "3",
            "RATE_LIMIT_GLOBAL_AUTH_MAX": "5",
            "RATE_LIMIT_GLOBAL_MAX": "16",
            "RATE_LIMIT_BYPASS_CIDRS": "10.99.0.0/16",
            "TRUSTED_CLIENT_IP_HEADER": "X-Real-IP",
        }
        log1 = tmp_dir / "node1.log"
        log2 = tmp_dir / "node2.log"
        p1 = start_api(base_env(db_url, port1, admin_token, shared_cfg), log1)
        p2 = start_api(base_env(db_url, port2, admin_token, shared_cfg), log2)
        try:
            # Verify --check-rolling-update passes with migration 0109.
            ru = subprocess.run(
                [str(BIN), "--check-rolling-update"],
                env=base_env(db_url, port1, admin_token, shared_cfg),
                capture_output=True,
                text=True,
                timeout=15,
            )
            record("rolling_update_exit_0", 0, ru.returncode)
            record("rolling_update_compatible", True, json.loads(ru.stdout).get("compatible"))

            # 3. Per-IP auth tier on Client A (198.51.100.10): 3 allowed, 4th -> 429.
            ip_a = [("X-Real-IP", "198.51.100.10"), ("Content-Type", "application/json")]
            rems = []
            for idx in range(3):
                st, _, h = http_req(port1, "POST", "/v1/login", login_body, ip_a)
                record(f"client_a_auth_{idx + 1}_allowed", True, st != 429)
                record(f"client_a_auth_{idx + 1}_limit_hdr", "3", h.get("x-ratelimit-limit"))
                rems.append(h.get("x-ratelimit-remaining"))
            record("client_a_auth_remaining_countdown", ["2", "1", "0"], rems)

            st, body, h = http_req(port1, "POST", "/v1/login", login_body, ip_a)
            record("client_a_auth_4th_429", 429, st)
            record("client_a_auth_429_error", "rate_limit_exceeded", body.get("error"))
            record("client_a_auth_429_nostore", "no-store", h.get("cache-control"))
            record("client_a_auth_429_remaining_0", "0", h.get("x-ratelimit-remaining"))
            record("client_a_auth_429_retry_after", True, int(h.get("retry-after", "0")) >= 1)

            # OAuth token endpoint returns RFC-compatible JSON error on 429.
            st, body, h = http_req(
                port1,
                "POST",
                f"/realms/{fake_realm}/protocol/openid-connect/token",
                b"grant_type=client_credentials",
                [("X-Real-IP", "198.51.100.10"), ("Content-Type", "application/x-www-form-urlencoded")],
            )
            record("client_a_oauth_token_429", 429, st)
            record("client_a_oauth_token_wire_error", "temporarily_unavailable", body.get("error"))
            record("client_a_oauth_token_nostore", "no-store", h.get("cache-control"))

            # General tier for Client A is isolated from auth bucket.
            st, _, h = http_req(port1, "GET", "/v1/me", headers=[("X-Real-IP", "198.51.100.10")])
            record("client_a_general_not_blocked_by_auth", True, st != 429)
            record("client_a_general_remaining_2", "2", h.get("x-ratelimit-remaining"))

            # Extra blocked requests from Client A must NOT burn global auth budget (currently 3/5).
            for _ in range(3):
                st, _, _ = http_req(port2, "POST", "/v1/login", login_body, ip_a)
                record("client_a_blocked_on_node2_too", 429, st)

            # 4. Cross-replica shared state + global auth cap (5 total across all IPs).
            # Client B uses 1 on Node 1 and 1 on Node 2 -> global auth hits 5/5.
            ip_b = [("X-Real-IP", "198.51.100.20"), ("Content-Type", "application/json")]
            st1, _, h1 = http_req(port1, "POST", "/v1/login", login_body, ip_b)
            st2, _, h2 = http_req(port2, "POST", "/v1/login", login_body, ip_b)
            record("client_b_node1_allowed", True, st1 != 429)
            record("client_b_node1_rem_2", "2", h1.get("x-ratelimit-remaining"))
            record("client_b_node2_allowed", True, st2 != 429)
            record("client_b_node2_rem_1_shared", "1", h2.get("x-ratelimit-remaining"))

            # Fresh Client C (0 per-IP hits) now hits GLOBAL_AUTH_MAX (5)!
            ip_c = [("X-Real-IP", "198.51.100.30"), ("Content-Type", "application/json")]
            st, body, h = http_req(port1, "POST", "/v1/login", login_body, ip_c)
            record("client_c_blocked_by_global_auth_cap", 429, st)
            record("global_auth_429_omits_global_limit_hdr", None, h.get("x-ratelimit-limit"))
            record("global_auth_429_retry_after", True, int(h.get("retry-after", "0")) >= 1)

            # 5. Exempt routes NEVER blocked even when IP and global auth are saturated.
            st, body, _ = http_req(port1, "GET", "/health", headers=[("X-Real-IP", "198.51.100.10")])
            record("health_exempt_ok", 200, st)
            st, metrics_body, _ = http_req(
                port1,
                "GET",
                "/v1/ops/metrics",
                headers=[
                    ("X-Real-IP", "198.51.100.10"),
                    ("Authorization", f"Bearer {admin_token}"),
                ],
            )
            record("metrics_exempt_ok", 200, st)
            record(
                "metrics_record_ip_auth",
                True,
                'identity_rate_limit_violations_total{endpoint="ip_auth"}' in metrics_body,
            )
            record(
                "metrics_record_global_auth",
                True,
                'identity_rate_limit_violations_total{endpoint="global_auth"}' in metrics_body,
            )

            # 6. Wait for 4s window reset -> Client A recovers cleanly.
            time.sleep(4.3)
            st, _, h = http_req(port1, "POST", "/v1/login", login_body, ip_a)
            record("client_a_recovers_after_window", True, st != 429)
            record("client_a_fresh_remaining_2", "2", h.get("x-ratelimit-remaining"))

            # 7. IPv6 /64 prefix bucketing + IPv4-mapped IPv6 normalization.
            for idx, addr in enumerate(
                ["2001:db8:abcd:12::1", "2001:db8:abcd:12::2", "2001:db8:abcd:12:ffff::9"]
            ):
                st, _, _ = http_req(port1, "GET", "/v1/me", headers=[("X-Real-IP", addr)])
                record(f"ipv6_same_64_{idx + 1}_allowed", True, st != 429)
            st, _, _ = http_req(
                port2, "GET", "/v1/me", headers=[("X-Real-IP", "2001:db8:abcd:12::dead")]
            )
            record("ipv6_same_64_4th_blocked", 429, st)
            st, _, _ = http_req(
                port2, "GET", "/v1/me", headers=[("X-Real-IP", "2001:db8:abcd:13::1")]
            )
            record("ipv6_other_64_allowed", True, st != 429)

            # IPv4 and ::ffff:IPv4 share one bucket (GENERAL_IP_MAX=3).
            for addr in ["203.0.113.5", "::ffff:203.0.113.5", "203.0.113.5"]:
                st, _, _ = http_req(port1, "GET", "/v1/me", headers=[("X-Real-IP", addr)])
                record(f"v4_mapped_allowed_{addr}", True, st != 429)
            st, _, _ = http_req(port1, "GET", "/v1/me", headers=[("X-Real-IP", "::ffff:203.0.113.5")])
            record("v4_mapped_4th_blocked", 429, st)

            # Duplicate X-Real-IP headers are rejected (fall back to peer 127.0.0.1, sharing peer bucket).
            time.sleep(4.3)
            for idx in range(3):
                st, _, _ = http_req(
                    port1,
                    "GET",
                    "/v1/me",
                    headers=[("X-Real-IP", f"198.51.100.{50 + idx}"), ("X-Real-IP", "198.51.100.99")],
                )
                record(f"dup_header_falls_back_to_peer_{idx + 1}", True, st != 429)
            st, _, _ = http_req(
                port1,
                "GET",
                "/v1/me",
                headers=[("X-Real-IP", "198.51.100.88"), ("X-Real-IP", "198.51.100.89")],
            )
            record("dup_header_4th_blocked_on_peer", 429, st)

            # 8. Bypass CIDR skips per-IP limit (3) but STILL hits GLOBAL_MAX (16).
            time.sleep(4.3)
            bypass_hits = 0
            got_global_429 = False
            for i in range(20):
                st, _, h = http_req(port1, "GET", "/v1/me", headers=[("X-Real-IP", "10.99.1.5")])
                if st == 429:
                    got_global_429 = True
                    record("bypass_global_429_omits_ip_limit", None, h.get("x-ratelimit-limit"))
                    break
                bypass_hits += 1
            record("bypass_exceeds_per_ip_limit", True, bypass_hits > 3)
            record("bypass_still_capped_by_global_max", True, got_global_429 and bypass_hits == 16)

            # 9. Privacy & retention purge verification.
            bad_hash_len = psql(
                "SELECT count(*) FROM http_rate_limits WHERE octet_length(bucket_hash) != 32;"
            )
            record("all_bucket_hashes_32_bytes", "0", bad_hash_len)
            logs_combined = log1.read_text() + log2.read_text()
            for leaked in ["198.51.100.10", "198.51.100.20", "2001:db8:abcd"]:
                record(f"no_raw_ip_in_logs_{leaked}", False, leaked in logs_combined)

            # Insert one expired row past the 60s margin and verify POST /v1/ops/retention removes it.
            stale_hex = secrets.token_hex(32)
            psql(
                f"INSERT INTO http_rate_limits(bucket_hash, hits, window_started_at, expires_at) "
                f"VALUES (decode('{stale_hex}','hex'), 5, now() - interval '5 minutes', now() - interval '2 minutes');"
            )
            time.sleep(4.3)
            st, ret_body, _ = http_req(
                port1,
                "POST",
                "/v1/ops/retention",
                headers=[("Authorization", f"Bearer {admin_token}"), ("X-Real-IP", "10.99.1.6")],
            )
            record("retention_endpoint_200", 200, st)
            record("retention_removed_gte_1", True, ret_body.get("removed", 0) >= 1)
            stale_left = psql(
                f"SELECT count(*) FROM http_rate_limits WHERE bucket_hash = decode('{stale_hex}','hex');"
            )
            record("stale_rate_limit_row_purged", "0", stale_left)
        finally:
            p1.terminate()
            p2.terminate()
            p1.wait(timeout=5)
            p2.wait(timeout=5)

        # 10. Untrusted proxy peer cannot spoof TRUSTED_CLIENT_IP_HEADER when PROXY_TRUSTED_ADDRESSES
        # excludes loopback (10.0.0.0/8 only).
        port3 = free_port()
        log3 = tmp_dir / "node3.log"
        strict_cfg = {
            "RATE_LIMIT_WINDOW_SECONDS": "10",
            "RATE_LIMIT_GENERAL_IP_MAX": "2",
            "RATE_LIMIT_GLOBAL_MAX": "50",
            "PROXY_HEADERS": "xforwarded",
            "PROXY_TRUSTED_ADDRESSES": "10.0.0.0/8",
            "TRUSTED_CLIENT_IP_HEADER": "X-Real-IP",
        }
        p3 = start_api(base_env(db_url, port3, admin_token, strict_cfg), log3)
        try:
            for idx, spoofed in enumerate(["198.51.100.101", "198.51.100.102"]):
                st, _, _ = http_req(port3, "GET", "/v1/me", headers=[("X-Real-IP", spoofed)])
                record(f"untrusted_peer_spoof_{idx + 1}_allowed", True, st != 429)
            st, _, _ = http_req(port3, "GET", "/v1/me", headers=[("X-Real-IP", "198.51.100.103")])
            record("untrusted_peer_spoof_3rd_blocked", 429, st)
        finally:
            p3.terminate()
            p3.wait(timeout=5)

    passed = sum(1 for c in CHECKS if c["pass"])
    print(f"OK: {passed}/{len(CHECKS)} rate-limiting checks passed")


if __name__ == "__main__":
    main()
