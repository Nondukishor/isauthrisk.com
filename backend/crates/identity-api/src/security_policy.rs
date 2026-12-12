//! Tenant security policy: password rules, session lifetime and login throttling.
//!
//! Every new password (sign-up, change, reset, required action, admin-created user) passes
//! [`check_password`]: length, character classes, reuse history, and an optional breached-password
//! lookup using the Have I Been Pwned range API. Only the first five hex digits of the password's
//! SHA-1 leave the server; the match is done locally. `BREACHED_PASSWORD_RANGE_URL` overrides the
//! range endpoint (it must pass the same public-HTTPS guard as federation fetches).
use crate::db::RowExt;
use crate::*;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use sha1::Sha1;

const DEFAULT_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const RANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// What to do with a password when the breach lookup cannot be completed.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BreachCheck {
    #[default]
    Off,
    /// Accept the password when the lookup fails (audited).
    FailOpen,
    /// Refuse the password when the lookup fails (audited).
    FailClosed,
}

impl BreachCheck {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "off" => Self::Off,
            "fail_open" => Self::FailOpen,
            "fail_closed" => Self::FailClosed,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct TenantSecurityPolicy {
    pub(crate) password_min_bytes: i16,
    pub(crate) session_lifetime_minutes: i16,
    pub(crate) login_max_attempts: i16,
    pub(crate) login_window_minutes: i16,
    pub(crate) login_lockout_minutes: i16,
    /// Distinct classes required among lowercase, uppercase, digits and symbols.
    #[serde(default = "one")]
    pub(crate) password_min_character_classes: i16,
    /// The last N passwords (the current one included) cannot be reused; 0 disables.
    #[serde(default)]
    pub(crate) password_history: i16,
    #[serde(default)]
    pub(crate) breached_password_check: BreachCheck,
}

fn one() -> i16 {
    1
}

impl Default for TenantSecurityPolicy {
    fn default() -> Self {
        Self {
            password_min_bytes: 12,
            session_lifetime_minutes: 60,
            login_max_attempts: 5,
            login_window_minutes: 15,
            login_lockout_minutes: 15,
            password_min_character_classes: 1,
            password_history: 0,
            breached_password_check: BreachCheck::Off,
        }
    }
}

impl TenantSecurityPolicy {
    pub(crate) fn validate(self) -> Result<(), ApiError> {
        if !(12..=128).contains(&self.password_min_bytes)
            || !(5..=1440).contains(&self.session_lifetime_minutes)
            || !(3..=20).contains(&self.login_max_attempts)
            || !(1..=60).contains(&self.login_window_minutes)
            || !(1..=1440).contains(&self.login_lockout_minutes)
            || !(1..=4).contains(&self.password_min_character_classes)
            || !(0..=12).contains(&self.password_history)
        {
            return Err(invalid(
                "security policy value is outside its allowed range",
            ));
        }
        Ok(())
    }

    pub(crate) fn session_lifetime_seconds(self) -> i64 {
        i64::from(self.session_lifetime_minutes) * 60
    }
}

pub(crate) async fn load(
    pool: &crate::db::DbPool,
    tenant: Uuid,
) -> Result<TenantSecurityPolicy, ApiError> {
    let row = crate::db::raw("SELECT password_min_bytes,session_lifetime_minutes,login_max_attempts,login_window_minutes,login_lockout_minutes,password_min_character_classes,password_history,breached_password_check FROM tenant_security_policies WHERE tenant_id=$1")
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(TenantSecurityPolicy::default());
    };
    Ok(TenantSecurityPolicy {
        password_min_bytes: row.col("password_min_bytes").map_err(db_error)?,
        session_lifetime_minutes: row.col("session_lifetime_minutes").map_err(db_error)?,
        login_max_attempts: row.col("login_max_attempts").map_err(db_error)?,
        login_window_minutes: row.col("login_window_minutes").map_err(db_error)?,
        login_lockout_minutes: row.col("login_lockout_minutes").map_err(db_error)?,
        password_min_character_classes: row
            .col("password_min_character_classes")
            .map_err(db_error)?,
        password_history: row.col("password_history").map_err(db_error)?,
        breached_password_check: BreachCheck::parse(
            &row.col::<String>("breached_password_check")
                .map_err(db_error)?,
        )
        .ok_or_else(|| invalid("invalid stored security policy"))?,
    })
}

/// Persists a validated policy. Lowering `password_history` prunes stored hashes at once.
pub(crate) async fn store(
    tx: &crate::db::DbTx,
    tenant: Uuid,
    policy: TenantSecurityPolicy,
) -> Result<(), ApiError> {
    crate::db::raw("INSERT INTO tenant_security_policies(tenant_id,password_min_bytes,session_lifetime_minutes,login_max_attempts,login_window_minutes,login_lockout_minutes,password_min_character_classes,password_history,breached_password_check) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id) DO UPDATE SET password_min_bytes=EXCLUDED.password_min_bytes,session_lifetime_minutes=EXCLUDED.session_lifetime_minutes,login_max_attempts=EXCLUDED.login_max_attempts,login_window_minutes=EXCLUDED.login_window_minutes,login_lockout_minutes=EXCLUDED.login_lockout_minutes,password_min_character_classes=EXCLUDED.password_min_character_classes,password_history=EXCLUDED.password_history,breached_password_check=EXCLUDED.breached_password_check,updated_at=now()")
        .bind(tenant)
        .bind(policy.password_min_bytes)
        .bind(policy.session_lifetime_minutes)
        .bind(policy.login_max_attempts)
        .bind(policy.login_window_minutes)
        .bind(policy.login_lockout_minutes)
        .bind(policy.password_min_character_classes)
        .bind(policy.password_history)
        .bind(policy.breached_password_check.as_str())
        .execute(tx)
        .await
        .map_err(db_error)?;
    crate::db::raw("DELETE FROM user_password_history h WHERE h.tenant_id=$1 AND h.id IN (SELECT id FROM (SELECT id,row_number() OVER (PARTITION BY user_id ORDER BY created_at DESC,id DESC) AS n FROM user_password_history WHERE tenant_id=$1) ranked WHERE n>GREATEST($2-1,0))")
        .bind(tenant)
        .bind(i32::from(policy.password_history))
        .execute(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

/// Where a new password is being set; recorded with breach-check audit events.
#[derive(Clone, Copy)]
pub(crate) enum PasswordSource {
    SignUp,
    Change,
    Reset,
    RequiredAction,
    AdminCreated,
}

impl PasswordSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::SignUp => "sign_up",
            Self::Change => "change",
            Self::Reset => "reset",
            Self::RequiredAction => "required_action",
            Self::AdminCreated => "admin_created",
        }
    }
}

fn character_classes(password: &str) -> usize {
    let mut classes = [false; 4];
    for c in password.chars() {
        let index = if c.is_lowercase() {
            0
        } else if c.is_uppercase() {
            1
        } else if c.is_numeric() {
            2
        } else {
            3
        };
        classes[index] = true;
    }
    classes.iter().filter(|present| **present).count()
}

/// Length and character-class rules; no I/O.
fn check_shape(policy: TenantSecurityPolicy, password: &str) -> Result<(), ApiError> {
    let minimum = policy.password_min_bytes as usize;
    if password.len() < minimum || password.len() > 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("password must be {minimum}-1024 bytes for this workspace"),
        ));
    }
    let classes = policy.password_min_character_classes as usize;
    if character_classes(password) < classes {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "password must use at least {classes} of: lowercase letters, uppercase letters, digits, symbols"
            ),
        ));
    }
    Ok(())
}

/// The user's current password and the newest `history - 1` previous ones.
async fn reused(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    user: Uuid,
    history: i16,
    password: &str,
) -> Result<bool, ApiError> {
    let hashes: Vec<String> = crate::db::raw("(SELECT password_hash FROM user_credentials WHERE tenant_id=$1 AND user_id=$2) UNION ALL (SELECT password_hash FROM user_password_history WHERE tenant_id=$1 AND user_id=$2 ORDER BY created_at DESC,id DESC LIMIT GREATEST($3-1,0))")
        .bind(tenant)
        .bind(user)
        .bind(i32::from(history))
        .fetch_scalar_all(pool)
        .await
        .map_err(db_error)?;
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || {
        hashes.iter().any(|hash| {
            PasswordHash::new(hash).is_ok_and(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
        })
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "password history check failed".into(),
        )
    })
}

/// Splits the uppercase SHA-1 hex digest into the 5-character range prefix and the suffix.
fn range_key(password: &str) -> (String, String) {
    let digest = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = digest.split_at(5);
    (prefix.to_owned(), suffix.to_owned())
}

/// True when the range body lists `suffix` with a non-zero count. Padding rows have count 0.
fn range_contains(body: &str, suffix: &str) -> bool {
    body.lines().any(|line| {
        line.trim()
            .split_once(':')
            .is_some_and(|(candidate, count)| {
                candidate.eq_ignore_ascii_case(suffix)
                    && count.trim().parse::<u64>().is_ok_and(|n| n > 0)
            })
    })
}

/// `Some(breached)`, or `None` when the lookup could not be completed.
async fn breached(password: &str) -> Option<bool> {
    let (prefix, suffix) = range_key(password);
    let base = env::var("BREACHED_PASSWORD_RANGE_URL").unwrap_or_else(|_| DEFAULT_RANGE_URL.into());
    let url = federation_net::remote_url(&format!("{base}{prefix}")).ok()?;
    let request = federation_net::client()
        .ok()?
        .get(url)
        .header("Add-Padding", "true")
        .timeout(RANGE_TIMEOUT)
        .send();
    let body = tokio::time::timeout(RANGE_TIMEOUT, async {
        federation_net::bounded_text(request.await.ok()?, "breach range")
            .await
            .ok()
    })
    .await
    .ok()??;
    Some(range_contains(&body, &suffix))
}

async fn audit_breach_check(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    user: Option<Uuid>,
    source: PasswordSource,
    outcome: &str,
) -> Result<(), ApiError> {
    crate::db::raw("INSERT INTO audit_events(tenant_id,actor_kind,actor_id,action,resource_id,details) VALUES($1,CASE WHEN $2::uuid IS NULL THEN 'system' ELSE 'user' END,$2,'password.breach_check',$2,$3)")
        .bind(tenant)
        .bind(user)
        .bind(serde_json::json!({ "source": source.as_str(), "outcome": outcome }))
        .execute(pool)
        .await
        .map_err(db_error)?;
    Ok(())
}

/// Applies the tenant's password rules to a new password. `user` is the account whose password
/// changes (`None` while it is being created); reuse history only applies to existing accounts.
pub(crate) async fn check_password(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    user: Option<Uuid>,
    source: PasswordSource,
    password: &str,
) -> Result<(), ApiError> {
    let policy = load(pool, tenant).await?;
    check_shape(policy, password)?;
    if let Some(user) = user
        && policy.password_history > 0
        && reused(pool, tenant, user, policy.password_history, password).await?
    {
        return Err(invalid(
            "this password was used recently; choose a different one",
        ));
    }
    if policy.breached_password_check == BreachCheck::Off {
        return Ok(());
    }
    let (outcome, result) = match (breached(password).await, policy.breached_password_check) {
        (Some(false), _) => ("clean", Ok(())),
        (Some(true), _) => (
            "breached",
            Err(invalid(
                "this password has appeared in a data breach; choose a different one",
            )),
        ),
        (None, BreachCheck::FailOpen) => ("unavailable_allowed", Ok(())),
        (None, _) => (
            "unavailable_denied",
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "the password safety check is unavailable; try again later".into(),
            )),
        ),
    };
    audit_breach_check(pool, tenant, user, source, outcome).await?;
    result
}

pub(crate) async fn session_lifetime_seconds(
    pool: &crate::db::DbPool,
    tenant: Uuid,
) -> Result<i64, ApiError> {
    Ok(load(pool, tenant).await?.session_lifetime_seconds())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_security_policy_defaults_are_safe_and_valid() {
        let policy = TenantSecurityPolicy::default();
        assert_eq!(policy.password_min_bytes, 12);
        assert_eq!(policy.session_lifetime_seconds(), 3600);
        assert_eq!(policy.login_max_attempts, 5);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn tenant_security_policy_rejects_out_of_range_values() {
        let policy = TenantSecurityPolicy {
            password_min_bytes: 11,
            ..TenantSecurityPolicy::default()
        };
        assert!(policy.validate().is_err());
        let policy = TenantSecurityPolicy {
            session_lifetime_minutes: 1441,
            ..TenantSecurityPolicy::default()
        };
        assert!(policy.validate().is_err());
        let policy = TenantSecurityPolicy {
            login_max_attempts: 2,
            ..TenantSecurityPolicy::default()
        };
        assert!(policy.validate().is_err());
        for (classes, history) in [(0, 0), (5, 0), (1, -1), (1, 13)] {
            let policy = TenantSecurityPolicy {
                password_min_character_classes: classes,
                password_history: history,
                ..TenantSecurityPolicy::default()
            };
            assert!(policy.validate().is_err(), "{classes} {history}");
        }
    }

    #[test]
    fn older_policy_documents_default_the_new_fields() {
        let policy: TenantSecurityPolicy = serde_json::from_value(serde_json::json!({
            "password_min_bytes": 14, "session_lifetime_minutes": 60, "login_max_attempts": 5,
            "login_window_minutes": 15, "login_lockout_minutes": 15,
        }))
        .unwrap();
        assert_eq!(policy.password_min_character_classes, 1);
        assert_eq!(policy.password_history, 0);
        assert_eq!(policy.breached_password_check, BreachCheck::Off);
        assert!(
            serde_json::from_value::<TenantSecurityPolicy>(serde_json::json!({
                "password_min_bytes": 14, "session_lifetime_minutes": 60, "login_max_attempts": 5,
                "login_window_minutes": 15, "login_lockout_minutes": 15,
                "breached_password_check": "sometimes",
            }))
            .is_err()
        );
    }

    #[test]
    fn complexity_counts_character_classes() {
        assert_eq!(character_classes("alllowercase"), 1);
        assert_eq!(character_classes("lowerUPPER"), 2);
        assert_eq!(character_classes("lowerUPPER123"), 3);
        assert_eq!(character_classes("lowerUPPER123!"), 4);
        assert_eq!(character_classes("ÄÖÜäöü٣"), 3);
        let policy = TenantSecurityPolicy {
            password_min_character_classes: 3,
            ..TenantSecurityPolicy::default()
        };
        assert!(check_shape(policy, "onlylowercaseletters").is_err());
        assert!(check_shape(policy, "Lower-and-UPPER-only").is_ok());
        assert!(check_shape(policy, "Ab1!").is_err(), "length still applies");
        assert!(
            check_shape(policy, &"Ab1".repeat(400)).is_err(),
            "1024-byte cap"
        );
    }

    #[test]
    fn breach_lookup_sends_only_a_prefix_and_matches_locally() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (prefix, suffix) = range_key("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:10434004\r\n";
        assert!(range_contains(body, &suffix));
        assert!(range_contains(&body.to_lowercase(), &suffix));
        // Padding rows carry a zero count and never match.
        assert!(!range_contains(
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n",
            &suffix
        ));
        assert!(!range_contains(
            "0018A45C4D1DEF81644B54AB7F969B88D65:3\n",
            &suffix
        ));
        assert!(!range_contains("garbage", &suffix));
    }
}
