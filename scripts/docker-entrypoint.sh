#!/bin/bash
set -u

# Wire local Stalwart SMTP automatically when no explicit relay is configured.
if [ -z "${SMTP_URL:-}" ] && [ -z "${MAILTRAP_TOKEN:-}" ] && [ -n "${STALWART_SMTP_PASSWORD:-}" ]; then
    if [[ "$STALWART_SMTP_PASSWORD" =~ ^[A-Za-z0-9._~-]+$ ]]; then
        export SMTP_URL="smtps://identity-mailer:${STALWART_SMTP_PASSWORD}@stalwart:465"
        export SMTP_CA_CERT_PATH="${SMTP_CA_CERT_PATH:-/tmp/identity-tls/stalwart-local-ca.crt}"
    else
        echo "docker-entrypoint: STALWART_SMTP_PASSWORD contains URL-reserved characters; set SMTP_URL explicitly" >&2
    fi
fi

identity-api &
app_pid=$!
socat TCP-LISTEN:8080,bind=0.0.0.0,reuseaddr,fork TCP:127.0.0.1:8081 &
proxy_pid=$!

shutdown() {
    trap - TERM INT
    kill -TERM "$app_pid" "$proxy_pid" 2>/dev/null || true
    wait "$app_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
}

trap 'shutdown; exit 0' TERM INT
wait -n "$app_pid" "$proxy_pid"
status=$?
shutdown
exit "$status"
