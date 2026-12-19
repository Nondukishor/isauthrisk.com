# Authentication flows, required actions and first broker login (FLOWS-01)

## Enforcement
Every session goes through one decision, `flows::gate`, before it gets anything from the OAuth endpoints:
- at `/protocol/openid-connect/auth`, after client and redirect validation and before consent or code issuance;
- at the token endpoint, for the authorization-code grant and for refresh.

The gate returns one of three outcomes:
- **open**: no actions are pending and the OTP condition is satisfied;
- **step-up**: the realm policy requires OTP, the user has an authenticator and the session is below `urn:identity:loa:2`. Browsers are sent to `/browser/step-up`;
- **actions**: browsers are sent to `/browser/required-actions`. API (bearer) sessions get `interaction_required`, and token grants get `invalid_grant`.

Pending actions come from two sources:
- rows assigned through `POST /v1/required-actions`;
- the realm policy: OTP required, unverified email when verification is required, or terms not yet accepted.

Actions run in default order: terms, password, OTP, profile, email. A missing email address is collected through the profile action before verification.

| Action | Handler | Completion |
|---|---|---|
| `TERMS_AND_CONDITIONS` | Accept or decline. Declining ends the session. | Acceptance is recorded once. |
| `UPDATE_PASSWORD` | New password entered twice, 12–1024 bytes. LDAP-managed accounts are refused (the account stays blocked). | Ends the user's other sessions and cancels outstanding reset links. |
| `CONFIGURE_TOTP` | Enrolls an authenticator and checks a code. | Ends other sessions. The session is **not** raised to loa2, so the user then steps up with the new authenticator. |
| `UPDATE_PROFILE` | Email (required) and first and last name. | Changing the address clears its verification. |
| `VERIFY_EMAIL` | Sends a link (at most one per 5 minutes on page load; the resend button allows one per minute). | Completed by `POST /browser/verify-email` with the key. |

Every action form carries a single-use CSRF token. The token is bound to the browser session, the action, the realm and the return URL, and the form also requires a matching `Origin`. There is no administrative way to mark an action completed or an email address verified.

## Realm policy
`PUT /v1/realms/{realm_id}/authentication-policy` (admin):

```json
{"otp": "conditional|required|role", "otp_roles": ["<role uuid>"], "verify_email": false,
 "terms_required": false, "reset_password_allowed": false}
```

OTP settings:
- `conditional` (the default) asks for OTP at password login only when the user has enrolled an authenticator, which is the existing behaviour.
- `required` applies to every user.
- `role` applies to users who hold any listed role, whether directly (with an active membership), through a group or any ancestor group, or through a composite role (`user_has_role`, migration 0024). The roles must belong to the realm's tenant.

## Recovery and verification
Configure `SMTP_FROM` to an address on a verified sending domain; Docker Compose defaults it to `hello@labonyadhara.com`. For a custom relay, configure `SMTP_URL` as `smtps://…` or `smtp://…?tls=required`, unless it points to loopback. Alternatively, set `MAILTRAP_TOKEN`; the API connects to `live.smtp.mailtrap.io` on port 587 using SMTP username `api` and mandatory STARTTLS. The token is passed to the API container as an environment variable and is not placed in the SMTP URL or logged. If both `SMTP_URL` and `MAILTRAP_TOKEN` are set, `SMTP_URL` takes precedence. When neither relay is configured, recovery and verification return 503.

- **Password reset:**
  - The reset page is shown only when the realm sets `reset_password_allowed`, and the login page links to it.
  - The request accepts a username or a case-insensitive email address, scoped to the realm's tenant.
  - The response is identical whether or not an account matched, and mail is sent off the request path.
  - Only one link is issued per account per minute. LDAP-managed accounts and accounts without an email address get nothing.
  - Following the link sets the password, ends every session, clears pending password and verify-email actions, and marks the address verified, because using the link proves control of it.
- **Email links:**
  - Each link carries 32 random bytes, stored only as a SHA-256 hash.
  - Links are single-use and expire after 30 minutes. They are bound to the address they were sent to, so changing the address invalidates them.
  - Verification and password-reset messages include a labeled, clickable HTML link and a plain-text alternative with the copyable URL.
  - Opening a link (GET) only shows a confirmation form; nothing is consumed until the form is posted with a matching `Origin`.

## First broker login
An external OIDC or SAML identity that passes every protocol check but has no link is not refused any more, and is never matched by email or username. Instead it is stored for 10 minutes in a context bound to an HttpOnly cookie scoped to `/browser/first-broker-login`. The user then has two options:

- **Connect an existing account.** The user signs in with its password, plus a TOTP code if the account has an authenticator. The context allows 5 failed attempts and is discarded after that. Each account can be linked to only one identity per provider.
- **Create an account.** This is offered only when the provider's configuration sets `"first_login_flow": "create_or_link"` (the default is `link_only`). Usernames and emails must not collide with existing accounts. The upstream email is stored **unverified**, so the realm's verify-email policy then applies.

The upstream session data (OIDC `id_token`/`sid`, SAML NameID format/SessionIndex) is replayed into the broker session tables, so broker logout and SAML SLO keep working.

### Transient brokered users
An OIDC or SAML identity provider may set `"transient_users": true` in its `configuration` (`POST /v1/identity-providers`; mutually exclusive with `"first_login_flow": "create_or_link"`). When enabled:
- Verified upstream logins issue a session-bound identity directly on `user_sessions` (`transient_subject` UUID, `transient_claims`, `amr = ["federated", "transient"]`, `acr = "urn:identity:loa:1"`). No `users` row, `external_identity_links` row, or `tenant_monthly_active_users` row is created.
- Upstream email and username hints are never matched against local accounts and `email_verified` is always `false`.
- Relying parties obtain standard authorization-code + PKCE tokens, ID tokens, UserInfo claims, introspection, RP-initiated logout, OIDC broker logout, and SAML Single Logout while the session is open; scope consents live in `transient_session_consents` and vanish with the session.
- Account linking (`POST /v1/identity-links`), the Account REST API (`/realms/{realm}/account`), the account and admin web consoles, workspace buyer APIs, passkey enrollment, and realms demanding persistent required actions (`otp = "required"`, `verify_email`, `terms_required`, or hosted forms) reject transient sessions.
- Sign-in records `broker.transient_login`, and ending or purging the session records `broker.transient_logout` and deletes transient `oauth_codes`, `oauth_tokens`, `transient_session_consents`, and broker session rows.

## Verified
`python3 scripts/runtime_regression.py --flows`. It runs against a disposable Mailpit SMTP server (`axllent/mailpit:v1.27.10`) and the scriptable TLS OIDC mock provider. The external OIDC and SAML suites (`--fed`, `--saml`) cover unlinked upstream users, and the SAML fixture suite completes a first-broker-login link.

## Not implemented
- A configurable authentication-flow editor, custom authenticators or required actions, and per-client flow overrides.
- Identity-provider mappers and "trust email" (CLIENTS-01). Account self-service, including authenticator enrollment, is now in the account console (ADMIN-01, docs/ADMIN-CONSOLES.md).
- Email claims in tokens.
- Email or IdP-based verification of an existing account during first broker login.
