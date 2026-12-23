#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${ENV_FILE:-.env}"
ENV_EXAMPLE="${ENV_EXAMPLE:-.env.example}"
NON_INTERACTIVE=0
CHECK_ONLY=0
COMPOSE_ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes)
            NON_INTERACTIVE=1
            shift
            ;;
        --check-only|--no-up)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./scripts/docker-up.sh [OPTIONS] [-- DOCKER_COMPOSE_ARGS...]

Checks .env before building/starting Docker Compose, interactively prompts for
any missing or placeholder values (with safe defaults and auto-generated
secrets), then runs: docker compose up -d --build

Options:
  -y, --yes       Non-interactive mode; auto-generate missing secrets and use
                  local Stalwart defaults.
  --check-only    Configure/validate .env only; do not run docker compose.
  -h, --help      Show this help message.
EOF
            exit 0
            ;;
        --)
            shift
            COMPOSE_ARGS+=("$@")
            break
            ;;
        *)
            COMPOSE_ARGS+=("$1")
            shift
            ;;
    esac
done

if [ ! -t 0 ]; then
    NON_INTERACTIVE=1
fi

if [ ! -f "$ENV_FILE" ]; then
    if [ ! -f "$ENV_EXAMPLE" ]; then
        echo "docker-up: missing ${ENV_FILE} and ${ENV_EXAMPLE}" >&2
        exit 1
    fi
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    echo "Created ${ENV_FILE} from ${ENV_EXAMPLE}"
fi

get_env() {
    local key="$1"
    awk -F= -v k="$key" '
        $0 !~ /^[[:space:]]*#/ && $1 == k {
            val = substr($0, length(k) + 2)
        }
        END { print val }
    ' "$ENV_FILE"
}

set_env() {
    local key="$1"
    local val="$2"
    local tmp
    tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
    SET_ENV_KEY="$key" SET_ENV_VAL="$val" awk '
        BEGIN {
            k = ENVIRON["SET_ENV_KEY"]
            v = ENVIRON["SET_ENV_VAL"]
            found = 0
        }
        $0 !~ /^[[:space:]]*#/ && index($0, k "=") == 1 {
            if (!found) {
                print k "=" v
                found = 1
            }
            next
        }
        { print }
        END {
            if (!found) {
                print k "=" v
            }
        }
    ' "$ENV_FILE" >"$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$ENV_FILE"
}

rand_hex() {
    local bytes="$1"
    openssl rand -hex "$bytes"
}

prompt_secret() {
    local key="$1"
    local label="$2"
    local bytes="$3"
    local current answer generated
    current="$(get_env "$key")"
    generated="$(rand_hex "$bytes")"
    if [ "$NON_INTERACTIVE" = "1" ]; then
        set_env "$key" "$generated"
        echo "Generated ${key}"
        return 0
    fi
    while true; do
        printf '%s (press Enter to auto-generate): ' "$label" >&2
        IFS= read -r -s answer
        printf '\n' >&2
        if [ -z "$answer" ]; then
            set_env "$key" "$generated"
            echo "Generated ${key}"
            return 0
        fi
        case "$answer" in
            *$'\r'*|*$'\n'*)
                echo "Invalid value: must be a single line." >&2
                continue
                ;;
        esac
        set_env "$key" "$answer"
        return 0
    done
}

prompt_hex_key() {
    local key="$1"
    local label="$2"
    local answer generated
    generated="$(rand_hex 32)"
    if [ "$NON_INTERACTIVE" = "1" ]; then
        set_env "$key" "$generated"
        echo "Generated ${key}"
        return 0
    fi
    while true; do
        printf '%s (64 hex chars, Enter to auto-generate): ' "$label" >&2
        IFS= read -r -s answer
        printf '\n' >&2
        if [ -z "$answer" ]; then
            set_env "$key" "$generated"
            echo "Generated ${key}"
            return 0
        fi
        if [[ "$answer" =~ ^[0-9a-fA-F]{64}$ ]]; then
            set_env "$key" "$answer"
            return 0
        fi
        echo "Must be exactly 64 hex characters (or press Enter to generate)." >&2
    done
}

prompt_value() {
    local key="$1"
    local label="$2"
    local default_val="$3"
    local answer
    if [ "$NON_INTERACTIVE" = "1" ]; then
        set_env "$key" "$default_val"
        echo "Set ${key}=${default_val}"
        return 0
    fi
    printf '%s [%s]: ' "$label" "$default_val" >&2
    IFS= read -r answer
    if [ -z "$answer" ]; then
        answer="$default_val"
    fi
    set_env "$key" "$answer"
}

is_valid_smtp_url() {
    local url="$1"
    case "$url" in
        smtps://*) return 0 ;;
        smtp://*tls=required*) return 0 ;;
        smtp://localhost*|smtp://127.0.0.1*|smtp://\[::1\]*) return 0 ;;
        smtp://*@localhost*|smtp://*@127.0.0.1*|smtp://*@\[::1\]*) return 0 ;;
        *) return 1 ;;
    esac
}

changed=0

# 1. Core secrets & database URL
pg_pw="$(get_env POSTGRES_PASSWORD)"
if [ -z "$pg_pw" ] || [ "$pg_pw" = "your_secure_postgres_password_here" ]; then
    prompt_secret POSTGRES_PASSWORD "POSTGRES_PASSWORD" 16
    pg_pw="$(get_env POSTGRES_PASSWORD)"
    changed=1
fi

db_url="$(get_env DATABASE_URL)"
if [ -z "$db_url" ] || printf '%s' "$db_url" | grep -q "your_secure_postgres_password_here"; then
    set_env DATABASE_URL "postgres://identity:${pg_pw}@127.0.0.1:5432/identity"
    changed=1
fi

admin_tok="$(get_env ADMIN_API_TOKEN)"
if [ -z "$admin_tok" ] || [ "$admin_tok" = "generate_at_least_32_bytes_random_hex_token_here" ]; then
    prompt_secret ADMIN_API_TOKEN "ADMIN_API_TOKEN" 32
    changed=1
fi

oidc_key="$(get_env OIDC_KEY_ENCRYPTION_KEY_HEX)"
if ! [[ "$oidc_key" =~ ^[0-9a-fA-F]{64}$ ]]; then
    prompt_hex_key OIDC_KEY_ENCRYPTION_KEY_HEX "OIDC_KEY_ENCRYPTION_KEY_HEX"
    changed=1
fi

mfa_key="$(get_env MFA_ENCRYPTION_KEY_HEX)"
if ! [[ "$mfa_key" =~ ^[0-9a-fA-F]{64}$ ]]; then
    prompt_hex_key MFA_ENCRYPTION_KEY_HEX "MFA_ENCRYPTION_KEY_HEX"
    changed=1
fi

# 2. Core URLs
issuer="$(get_env OIDC_ISSUER_BASE)"
if [ -z "$issuer" ]; then
    prompt_value OIDC_ISSUER_BASE "OIDC_ISSUER_BASE" "http://localhost:8080"
    changed=1
elif [ "$issuer" = "https://identity.example.com" ] && [ "$NON_INTERACTIVE" != "1" ]; then
    prompt_value OIDC_ISSUER_BASE "OIDC_ISSUER_BASE" "$issuer"
    changed=1
fi

# 3. Email delivery
mailtrap_tok="$(get_env MAILTRAP_TOKEN)"
smtp_url="$(get_env SMTP_URL)"
stalwart_pw="$(get_env STALWART_SMTP_PASSWORD)"
stalwart_admin="$(get_env STALWART_RECOVERY_ADMIN)"
smtp_from="$(get_env SMTP_FROM)"

stalwart_pw_ok=0
if [ -n "$stalwart_pw" ] \
    && [ "$stalwart_pw" != "replace_with_openssl_rand_hex_16" ] \
    && [ "$stalwart_pw" != "smtp_password" ] \
    && [ "${#stalwart_pw}" -ge 12 ]; then
    stalwart_pw_ok=1
fi

if [ -n "$mailtrap_tok" ]; then
    echo "Email delivery: Mailtrap configured"
elif [ -n "$smtp_url" ]; then
    echo "Email delivery: custom SMTP_URL configured"
elif [ "$stalwart_pw_ok" = "1" ] && [ -n "$stalwart_admin" ] && [ "$stalwart_admin" != "admin:recovery_token" ]; then
    echo "Email delivery: local Stalwart configured"
else
    choice="1"
    if [ "$NON_INTERACTIVE" != "1" ]; then
        cat >&2 <<'EOF'

Email delivery is not fully configured. Choose an option:
  1) Local Stalwart dev server (auto-generates TLS certs & account) [default]
  2) Mailtrap (requires MAILTRAP_TOKEN and verified SMTP_FROM domain)
  3) Custom SMTP relay (requires smtps:// or ?tls=required unless loopback)
  4) Skip email delivery for now
EOF
        printf 'Select [1-4]: ' >&2
        IFS= read -r choice
        choice="${choice:-1}"
    fi

    case "$choice" in
        1)
            default_from="${smtp_from:-hello@example.com}"
            prompt_value SMTP_FROM "SMTP_FROM" "$default_from"

            if [ -z "$stalwart_admin" ] || [ "$stalwart_admin" = "admin:recovery_token" ]; then
                if [ "$NON_INTERACTIVE" = "1" ]; then
                    set_env STALWART_RECOVERY_ADMIN "admin:$(rand_hex 16)"
                    echo "Generated STALWART_RECOVERY_ADMIN"
                else
                    printf 'STALWART_RECOVERY_ADMIN (user:pass, Enter to auto-generate): ' >&2
                    IFS= read -r -s answer
                    printf '\n' >&2
                    if [ -z "$answer" ]; then
                        set_env STALWART_RECOVERY_ADMIN "admin:$(rand_hex 16)"
                        echo "Generated STALWART_RECOVERY_ADMIN"
                    else
                        set_env STALWART_RECOVERY_ADMIN "$answer"
                    fi
                fi
            fi

            if [ "$stalwart_pw_ok" != "1" ]; then
                if [ "$NON_INTERACTIVE" = "1" ]; then
                    set_env STALWART_SMTP_PASSWORD "$(rand_hex 16)"
                    echo "Generated STALWART_SMTP_PASSWORD"
                else
                    while true; do
                        printf 'STALWART_SMTP_PASSWORD (12+ chars, Enter to auto-generate): ' >&2
                        IFS= read -r -s answer
                        printf '\n' >&2
                        if [ -z "$answer" ]; then
                            set_env STALWART_SMTP_PASSWORD "$(rand_hex 16)"
                            echo "Generated STALWART_SMTP_PASSWORD"
                            break
                        fi
                        if [ "$answer" = "smtp_password" ] || [ "${#answer}" -lt 12 ]; then
                            echo "Password too weak for Stalwart. Use 12+ chars or press Enter to generate." >&2
                            continue
                        fi
                        set_env STALWART_SMTP_PASSWORD "$answer"
                        break
                    done
                fi
            fi

            set_env SMTP_URL ""
            set_env SMTP_CA_CERT_PATH ""
            set_env MAILTRAP_TOKEN ""
            echo "Email delivery: local Stalwart selected (auto-wired on startup)"
            changed=1
            ;;
        2)
            default_from="${smtp_from:-hello@example.com}"
            prompt_value SMTP_FROM "SMTP_FROM (verified Mailtrap domain)" "$default_from"
            while true; do
                printf 'MAILTRAP_TOKEN: ' >&2
                IFS= read -r -s answer
                printf '\n' >&2
                if [ -n "$answer" ]; then
                    set_env MAILTRAP_TOKEN "$answer"
                    break
                fi
                echo "MAILTRAP_TOKEN cannot be empty." >&2
            done
            set_env SMTP_URL ""
            set_env SMTP_CA_CERT_PATH ""
            echo "Email delivery: Mailtrap configured"
            changed=1
            ;;
        3)
            default_from="${smtp_from:-hello@example.com}"
            prompt_value SMTP_FROM "SMTP_FROM" "$default_from"
            while true; do
                printf 'SMTP_URL (smtps://... or smtp://...?tls=required): ' >&2
                IFS= read -r -s answer
                printf '\n' >&2
                if is_valid_smtp_url "$answer"; then
                    set_env SMTP_URL "$answer"
                    break
                fi
                echo "SMTP_URL must use smtps:// or smtp://...?tls=required (unless loopback)." >&2
            done
            printf 'SMTP_CA_CERT_PATH (optional, Enter to skip): ' >&2
            IFS= read -r ca_path
            set_env SMTP_CA_CERT_PATH "$ca_path"
            set_env MAILTRAP_TOKEN ""
            echo "Email delivery: custom SMTP_URL configured"
            changed=1
            ;;
        4)
            echo "Email delivery: skipped (recovery/verification return 503 until configured)"
            ;;
        *)
            echo "docker-up: invalid choice '${choice}'" >&2
            exit 1
            ;;
    esac
fi

if [ "$changed" = "1" ]; then
    chmod 600 "$ENV_FILE"
    echo "Updated ${ENV_FILE} (mode 600)"
fi

if [ "$CHECK_ONLY" = "1" ]; then
    exit 0
fi

if [ "${#COMPOSE_ARGS[@]}" -gt 0 ]; then
    exec docker compose up -d --build "${COMPOSE_ARGS[@]}"
else
    exec docker compose up -d --build
fi
