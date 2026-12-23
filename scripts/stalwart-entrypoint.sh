#!/usr/bin/env bash
set -euo pipefail

STALWART_BIN="/usr/local/bin/stalwart"
CONFIG_PATH="/etc/stalwart/config.json"
JMAP_BASE="http://127.0.0.1:8080"
TLS_CRT="/etc/stalwart/tls/stalwart.crt"
TLS_KEY="/etc/stalwart/tls/stalwart.key"

child_pid=""
shutdown() {
    trap - TERM INT
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || true
        wait "$child_pid" 2>/dev/null || true
    fi
    exit 0
}
trap shutdown TERM INT

if [ "${STALWART_AUTO_BOOTSTRAP:-true}" != "true" ] || [ -z "${STALWART_RECOVERY_ADMIN:-}" ]; then
    exec "$STALWART_BIN" "$@"
fi

smtp_from="${SMTP_FROM:-hello@example.com}"
if [[ "$smtp_from" =~ ^([^@[:space:]]+)@([^@[:space:]]+)$ ]]; then
    from_local="${BASH_REMATCH[1]}"
    mail_domain="${BASH_REMATCH[2]}"
else
    from_local="hello"
    mail_domain="example.com"
fi

if [[ ! "$from_local" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "stalwart-entrypoint: SMTP_FROM local part contains unsupported characters" >&2
    exit 1
fi
if [[ ! "$mail_domain" =~ ^[A-Za-z0-9.-]+$ ]]; then
    echo "stalwart-entrypoint: SMTP_FROM domain contains unsupported characters" >&2
    exit 1
fi

auth_b64="$(printf '%s' "$STALWART_RECOVERY_ADMIN" | base64 | tr -d '\n\r')"

jmap_curl() {
    local method="$1"
    local path="$2"
    local body="${3:-}"
    if [ -n "$body" ]; then
        printf 'header = "Authorization: Basic %s"\nheader = "Content-Type: application/json"\n' "$auth_b64" \
            | curl -fsS -K - -X "$method" --data-raw "$body" "${JMAP_BASE}${path}"
    else
        printf 'header = "Authorization: Basic %s"\n' "$auth_b64" \
            | curl -fsS -K - -X "$method" "${JMAP_BASE}${path}"
    fi
}

wait_for_jmap() {
    local i
    for i in $(seq 1 60); do
        if ! kill -0 "$child_pid" 2>/dev/null; then
            echo "stalwart-entrypoint: stalwart exited before JMAP became ready" >&2
            return 1
        fi
        if jmap_curl GET /jmap/session >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "stalwart-entrypoint: timed out waiting for Stalwart JMAP" >&2
    return 1
}

stop_child() {
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || true
        wait "$child_pid" 2>/dev/null || true
        child_pid=""
    fi
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# Step 1: Bootstrap initial configuration if missing.
if [ ! -f "$CONFIG_PATH" ]; then
    echo "stalwart-entrypoint: bootstrapping initial Stalwart configuration for ${mail_domain}"
    "$STALWART_BIN" "$@" &
    child_pid=$!
    wait_for_jmap

    boot_resp="$(jmap_curl POST /jmap/ "{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"x:Bootstrap/set\",{\"accountId\":\"d333333\",\"update\":{\"singleton\":{\"defaultHostname\":\"mail.${mail_domain}\",\"defaultDomain\":\"${mail_domain}\",\"requestTlsCertificate\":false,\"generateDkimKeys\":false,\"publishMx\":false}}},\"0\"]]}")"
    compact_boot="$(printf '%s' "$boot_resp" | tr -d ' \n\r\t')"
    if ! printf '%s' "$compact_boot" | grep -q '"updated":{"singleton"'; then
        echo "stalwart-entrypoint: bootstrap failed (response redacted for secrets)" >&2
        printf '%s\n' "$compact_boot" | sed -E 's/"secret":"[^"]*"/"secret":"[redacted]"/g' >&2
        stop_child
        exit 1
    fi

    for _ in $(seq 1 30); do
        [ -f "$CONFIG_PATH" ] && break
        sleep 1
    done
    if [ ! -f "$CONFIG_PATH" ]; then
        echo "stalwart-entrypoint: config.json was not written during bootstrap" >&2
        stop_child
        exit 1
    fi
    stop_child
fi

# Step 2: Start in normal mode and ensure TLS certificate + mailer account exist.
"$STALWART_BIN" "$@" &
child_pid=$!
wait_for_jmap

need_reload=0

if [ -s "$TLS_CRT" ] && [ -s "$TLS_KEY" ]; then
    certs_compact="$(jmap_curl POST /jmap/ '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["x:Certificate/get",{"accountId":"d333333"},"0"]]}' | tr -d ' \n\r\t')"
    if printf '%s' "$certs_compact" | grep -q '"list":\[\]'; then
        echo "stalwart-entrypoint: registering local TLS certificate"
        cert_resp="$(jmap_curl POST /jmap/ "{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"x:Certificate/set\",{\"accountId\":\"d333333\",\"create\":{\"local-ca-cert\":{\"certificate\":{\"@type\":\"File\",\"filePath\":\"${TLS_CRT}\"},\"privateKey\":{\"@type\":\"File\",\"filePath\":\"${TLS_KEY}\"}}}},\"0\"]]}" | tr -d ' \n\r\t')"
        if ! printf '%s' "$cert_resp" | grep -q '"created":{"local-ca-cert"'; then
            echo "stalwart-entrypoint: failed to register TLS certificate: ${cert_resp}" >&2
            stop_child
            exit 1
        fi
        need_reload=1
    fi
fi

if [ -n "${STALWART_SMTP_PASSWORD:-}" ]; then
    case "$STALWART_SMTP_PASSWORD" in
        *$'\n'*|*$'\r'*)
            echo "stalwart-entrypoint: STALWART_SMTP_PASSWORD must not contain newlines" >&2
            stop_child
            exit 1
            ;;
    esac

    domains_raw="$(jmap_curl POST /jmap/ '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["x:Domain/get",{"accountId":"d333333"},"0"]]}')"
    domain_id="$(printf '%s' "$domains_raw" | tr -d '\n\r' | sed 's/},{/}\n{/g' | grep -F "\"name\": \"${mail_domain}\"" | sed -E 's/.*"id": *"([^"]+)".*/\1/' | head -n1 || true)"
    if [ -z "$domain_id" ]; then
        domain_id="$(printf '%s' "$domains_raw" | tr -d ' \n\r\t' | sed 's/},{/}\n{/g' | grep -F "\"name\":\"${mail_domain}\"" | sed -E 's/.*"id":"([^"]+)".*/\1/' | head -n1 || true)"
    fi
    if [ -z "$domain_id" ]; then
        echo "stalwart-entrypoint: creating domain ${mail_domain}"
        dom_resp="$(jmap_curl POST /jmap/ "{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"x:Domain/set\",{\"accountId\":\"d333333\",\"create\":{\"primary\":{\"name\":\"${mail_domain}\",\"enable\":true}}},\"0\"]]}" | tr -d ' \n\r\t')"
        domain_id="$(printf '%s' "$dom_resp" | sed -E 's/.*"primary":\{[^}]*"id":"([^"]+)".*/\1/')"
        if [ -z "$domain_id" ] || [ "$domain_id" = "$dom_resp" ]; then
            echo "stalwart-entrypoint: failed to create domain ${mail_domain}" >&2
            stop_child
            exit 1
        fi
    fi

    accounts_compact="$(jmap_curl POST /jmap/ '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["x:Account/get",{"accountId":"d333333"},"0"]]}' | tr -d ' \n\r\t')"
    if ! printf '%s' "$accounts_compact" | grep -q '"name":"identity-mailer"'; then
        echo "stalwart-entrypoint: creating identity-mailer@${mail_domain}"
        escaped_pw="$(json_escape "$STALWART_SMTP_PASSWORD")"
        if [ "$from_local" != "identity-mailer" ]; then
            aliases_json="{\"0\":{\"name\":\"${from_local}\",\"domainId\":\"${domain_id}\"}}"
        else
            aliases_json="{}"
        fi
        acc_resp="$(jmap_curl POST /jmap/ "{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"x:Account/set\",{\"accountId\":\"d333333\",\"create\":{\"mailer\":{\"@type\":\"User\",\"name\":\"identity-mailer\",\"domainId\":\"${domain_id}\",\"description\":\"Local Identity SaaS SMTP sender\",\"aliases\":${aliases_json},\"credentials\":{\"0\":{\"@type\":\"Password\",\"secret\":\"${escaped_pw}\"}}}}},\"0\"]]}" | tr -d ' \n\r\t')"
        if ! printf '%s' "$acc_resp" | grep -q '"created":{"mailer"'; then
            echo "stalwart-entrypoint: failed to create identity-mailer (set a strong STALWART_SMTP_PASSWORD, e.g. openssl rand -hex 16)" >&2
            printf '%s\n' "$acc_resp" | sed -E 's/"secret":"[^"]*"/"secret":"[redacted]"/g' >&2
            stop_child
            exit 1
        fi
    fi
fi

# Step 3: Reload once after registering TLS certificate so port 465 serves it immediately.
if [ "$need_reload" = "1" ]; then
    echo "stalwart-entrypoint: reloading Stalwart to activate TLS certificate"
    stop_child
    "$STALWART_BIN" "$@" &
    child_pid=$!
fi

wait "$child_pid"
exit $?
