//! SeaORM 2.0 database connection, error mapping, row extraction, and raw PostgreSQL query helpers.

use crate::ApiError;
use axum::http::StatusCode;
use chrono::{DateTime, FixedOffset, NaiveDate, Utc};
use sea_orm::sea_query::ArrayType;
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DatabaseTransaction, DbBackend,
    DbErr, FromQueryResult, QueryResult, RuntimeErr, SqlErr, Statement, TryGetable, Value,
};
use serde::de::DeserializeOwned;
use uuid::Uuid;

pub(crate) type DbPool = DatabaseConnection;
pub(crate) type DbTx = DatabaseTransaction;
pub(crate) type DbRow = QueryResult;

/// Open a SeaORM 2.0 PostgreSQL connection pool with SQLx query logging disabled
/// so credentials, tokens, and secrets are never emitted into logs.
pub(crate) async fn connect(url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut opt = ConnectOptions::new(url.to_owned());
    opt.sqlx_logging(false);
    Database::connect(opt).await
}

/// Extract PostgreSQL SQLSTATE code from a SeaORM `DbErr`, if present.
pub(crate) fn db_code(e: &DbErr) -> Option<String> {
    match e {
        DbErr::Query(RuntimeErr::SqlxError(err))
        | DbErr::Exec(RuntimeErr::SqlxError(err))
        | DbErr::Conn(RuntimeErr::SqlxError(err)) => {
            if let sea_orm::sqlx::Error::Database(db_err) = err.as_ref() {
                return db_err.code().map(|c| c.into_owned());
            }
            None
        }
        _ => None,
    }
}

/// Extract PostgreSQL constraint name from a SeaORM `DbErr`, if present.
pub(crate) fn db_constraint(e: &DbErr) -> Option<&str> {
    match e {
        DbErr::Query(RuntimeErr::SqlxError(err))
        | DbErr::Exec(RuntimeErr::SqlxError(err))
        | DbErr::Conn(RuntimeErr::SqlxError(err)) => {
            if let sea_orm::sqlx::Error::Database(db_err) = err.as_ref() {
                return db_err.constraint();
            }
            None
        }
        _ => None,
    }
}

/// Map a SeaORM `DbErr` into a sanitized HTTP `ApiError` without leaking SQL or connection details.
pub(crate) fn db_error(e: DbErr) -> ApiError {
    crate::telemetry::record_db_error("query");
    if let Some(code) = db_code(&e) {
        return match code.as_str() {
            "23503" => (
                StatusCode::NOT_FOUND,
                "referenced resource not found".into(),
            ),
            "23505" => (StatusCode::CONFLICT, "duplicate resource".into()),
            "23514" => (
                StatusCode::BAD_REQUEST,
                "invalid resource relationship".into(),
            ),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()),
        };
    }
    match e.sql_err() {
        Some(SqlErr::ForeignKeyConstraintViolation(_)) => (
            StatusCode::NOT_FOUND,
            "referenced resource not found".into(),
        ),
        Some(SqlErr::UniqueConstraintViolation(_)) => {
            (StatusCode::CONFLICT, "duplicate resource".into())
        }
        _ => {
            eprintln!("database operation failed: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
        }
    }
}

/// Ergonomic column extraction on SeaORM `QueryResult` rows.
pub(crate) trait RowExt {
    fn col<T: TryGetable>(&self, name: &str) -> Result<T, DbErr>;
    fn json_col<T: DeserializeOwned>(&self, name: &str) -> Result<T, DbErr>;
}

impl RowExt for QueryResult {
    fn col<T: TryGetable>(&self, name: &str) -> Result<T, DbErr> {
        self.try_get("", name)
    }

    fn json_col<T: DeserializeOwned>(&self, name: &str) -> Result<T, DbErr> {
        let value: serde_json::Value = self.try_get("", name)?;
        serde_json::from_value(value).map_err(|e| DbErr::Type(e.to_string()))
    }
}

/// Convert Rust parameter types cleanly into SeaORM `Value` bindings for raw PostgreSQL queries.
pub(crate) trait IntoDbValue {
    fn into_db_value(self) -> Value;
}

impl IntoDbValue for Value {
    fn into_db_value(self) -> Value {
        self
    }
}

impl IntoDbValue for bool {
    fn into_db_value(self) -> Value {
        Value::Bool(Some(self))
    }
}

impl IntoDbValue for &bool {
    fn into_db_value(self) -> Value {
        Value::Bool(Some(*self))
    }
}

impl IntoDbValue for Option<bool> {
    fn into_db_value(self) -> Value {
        Value::Bool(self)
    }
}

impl IntoDbValue for &Option<bool> {
    fn into_db_value(self) -> Value {
        Value::Bool(*self)
    }
}

impl IntoDbValue for i16 {
    fn into_db_value(self) -> Value {
        Value::SmallInt(Some(self))
    }
}

impl IntoDbValue for &i16 {
    fn into_db_value(self) -> Value {
        Value::SmallInt(Some(*self))
    }
}

impl IntoDbValue for Option<i16> {
    fn into_db_value(self) -> Value {
        Value::SmallInt(self)
    }
}

impl IntoDbValue for i32 {
    fn into_db_value(self) -> Value {
        Value::Int(Some(self))
    }
}

impl IntoDbValue for &i32 {
    fn into_db_value(self) -> Value {
        Value::Int(Some(*self))
    }
}

impl IntoDbValue for Option<i32> {
    fn into_db_value(self) -> Value {
        Value::Int(self)
    }
}

impl IntoDbValue for &Option<i32> {
    fn into_db_value(self) -> Value {
        Value::Int(*self)
    }
}

impl IntoDbValue for i64 {
    fn into_db_value(self) -> Value {
        Value::BigInt(Some(self))
    }
}

impl IntoDbValue for &i64 {
    fn into_db_value(self) -> Value {
        Value::BigInt(Some(*self))
    }
}

impl IntoDbValue for Option<i64> {
    fn into_db_value(self) -> Value {
        Value::BigInt(self)
    }
}

impl IntoDbValue for &Option<i64> {
    fn into_db_value(self) -> Value {
        Value::BigInt(*self)
    }
}

impl IntoDbValue for f64 {
    fn into_db_value(self) -> Value {
        Value::Double(Some(self))
    }
}

impl IntoDbValue for String {
    fn into_db_value(self) -> Value {
        Value::String(Some(self))
    }
}

impl IntoDbValue for &String {
    fn into_db_value(self) -> Value {
        Value::String(Some(self.clone()))
    }
}

impl IntoDbValue for &str {
    fn into_db_value(self) -> Value {
        Value::String(Some(self.to_owned()))
    }
}

impl IntoDbValue for Option<String> {
    fn into_db_value(self) -> Value {
        Value::String(self)
    }
}

impl IntoDbValue for Option<&String> {
    fn into_db_value(self) -> Value {
        Value::String(self.cloned())
    }
}

impl IntoDbValue for &&str {
    fn into_db_value(self) -> Value {
        Value::String(Some((*self).to_owned()))
    }
}

impl IntoDbValue for &Option<Vec<String>> {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::String,
            self.as_ref()
                .map(|v| Box::new(v.iter().map(|x| Value::String(Some(x.clone()))).collect())),
        )
    }
}

impl IntoDbValue for Option<&str> {
    fn into_db_value(self) -> Value {
        Value::String(self.map(str::to_owned))
    }
}

impl IntoDbValue for &Option<String> {
    fn into_db_value(self) -> Value {
        Value::String(self.clone())
    }
}

impl IntoDbValue for Uuid {
    fn into_db_value(self) -> Value {
        Value::Uuid(Some(self))
    }
}

impl IntoDbValue for &Uuid {
    fn into_db_value(self) -> Value {
        Value::Uuid(Some(*self))
    }
}

impl IntoDbValue for Option<Uuid> {
    fn into_db_value(self) -> Value {
        Value::Uuid(self)
    }
}

impl IntoDbValue for Option<&Uuid> {
    fn into_db_value(self) -> Value {
        Value::Uuid(self.copied())
    }
}

impl IntoDbValue for &Option<Uuid> {
    fn into_db_value(self) -> Value {
        Value::Uuid(*self)
    }
}

impl IntoDbValue for Vec<u8> {
    fn into_db_value(self) -> Value {
        Value::Bytes(Some(self))
    }
}

impl IntoDbValue for &Vec<u8> {
    fn into_db_value(self) -> Value {
        Value::Bytes(Some(self.clone()))
    }
}

impl IntoDbValue for &[u8] {
    fn into_db_value(self) -> Value {
        Value::Bytes(Some(self.to_vec()))
    }
}

impl<const N: usize> IntoDbValue for [u8; N] {
    fn into_db_value(self) -> Value {
        Value::Bytes(Some(self.to_vec()))
    }
}

impl<const N: usize> IntoDbValue for &[u8; N] {
    fn into_db_value(self) -> Value {
        Value::Bytes(Some(self.to_vec()))
    }
}

impl IntoDbValue for Option<Vec<u8>> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self)
    }
}

impl IntoDbValue for Option<&[u8]> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self.map(<[u8]>::to_vec))
    }
}

impl IntoDbValue for &Option<Vec<u8>> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self.clone())
    }
}

impl IntoDbValue for Option<&Vec<u8>> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self.cloned())
    }
}

impl<const N: usize> IntoDbValue for Option<[u8; N]> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self.map(|b| b.to_vec()))
    }
}

impl<const N: usize> IntoDbValue for Option<&[u8; N]> {
    fn into_db_value(self) -> Value {
        Value::Bytes(self.map(|b| b.to_vec()))
    }
}

impl IntoDbValue for serde_json::Value {
    fn into_db_value(self) -> Value {
        Value::Json(Some(Box::new(self)))
    }
}

impl IntoDbValue for &serde_json::Value {
    fn into_db_value(self) -> Value {
        Value::Json(Some(Box::new(self.clone())))
    }
}

impl IntoDbValue for Option<serde_json::Value> {
    fn into_db_value(self) -> Value {
        Value::Json(self.map(Box::new))
    }
}

impl IntoDbValue for Option<&serde_json::Value> {
    fn into_db_value(self) -> Value {
        Value::Json(self.cloned().map(Box::new))
    }
}

impl IntoDbValue for &Option<serde_json::Value> {
    fn into_db_value(self) -> Value {
        Value::Json(self.clone().map(Box::new))
    }
}

impl IntoDbValue for DateTime<Utc> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeUtc(Some(self))
    }
}

impl IntoDbValue for &DateTime<Utc> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeUtc(Some(*self))
    }
}

impl IntoDbValue for Option<DateTime<Utc>> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeUtc(self)
    }
}

impl IntoDbValue for &Option<DateTime<Utc>> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeUtc(*self)
    }
}

impl IntoDbValue for DateTime<FixedOffset> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeWithTimeZone(Some(self))
    }
}

impl IntoDbValue for Option<DateTime<FixedOffset>> {
    fn into_db_value(self) -> Value {
        Value::ChronoDateTimeWithTimeZone(self)
    }
}

impl IntoDbValue for NaiveDate {
    fn into_db_value(self) -> Value {
        Value::ChronoDate(Some(self))
    }
}

impl IntoDbValue for Option<NaiveDate> {
    fn into_db_value(self) -> Value {
        Value::ChronoDate(self)
    }
}

impl IntoDbValue for &Option<NaiveDate> {
    fn into_db_value(self) -> Value {
        Value::ChronoDate(*self)
    }
}

impl IntoDbValue for Vec<String> {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::String,
            Some(Box::new(self.into_iter().map(Value::from).collect())),
        )
    }
}

impl IntoDbValue for &Vec<String> {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::String,
            Some(Box::new(self.iter().cloned().map(Value::from).collect())),
        )
    }
}

impl IntoDbValue for &[String] {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::String,
            Some(Box::new(self.iter().cloned().map(Value::from).collect())),
        )
    }
}

impl IntoDbValue for &[&str] {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::String,
            Some(Box::new(
                self.iter().map(|s| Value::from((*s).to_owned())).collect(),
            )),
        )
    }
}

impl IntoDbValue for Vec<Uuid> {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::Uuid,
            Some(Box::new(self.into_iter().map(Value::from).collect())),
        )
    }
}

impl IntoDbValue for &Vec<Uuid> {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::Uuid,
            Some(Box::new(self.iter().copied().map(Value::from).collect())),
        )
    }
}

impl IntoDbValue for &[Uuid] {
    fn into_db_value(self) -> Value {
        Value::Array(
            ArrayType::Uuid,
            Some(Box::new(self.iter().copied().map(Value::from).collect())),
        )
    }
}

/// Extract a positional tuple from a SeaORM `QueryResult`.
pub(crate) trait FromRowTuple: Sized {
    fn from_row_tuple(row: &QueryResult) -> Result<Self, DbErr>;
}

macro_rules! impl_from_row_tuple {
    ($(($idx:tt, $ty:ident)),+ $(,)?) => {
        impl<$($ty: TryGetable),+> FromRowTuple for ($($ty,)+) {
            fn from_row_tuple(row: &QueryResult) -> Result<Self, DbErr> {
                Ok(($(row.try_get_by_index::<$ty>($idx)?,)+))
            }
        }
    };
}

impl_from_row_tuple!((0, T0));
impl_from_row_tuple!((0, T0), (1, T1));
impl_from_row_tuple!((0, T0), (1, T1), (2, T2));
impl_from_row_tuple!((0, T0), (1, T1), (2, T2), (3, T3));
impl_from_row_tuple!((0, T0), (1, T1), (2, T2), (3, T3), (4, T4));
impl_from_row_tuple!((0, T0), (1, T1), (2, T2), (3, T3), (4, T4), (5, T5));
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6)
);
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6),
    (7, T7)
);
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6),
    (7, T7),
    (8, T8)
);
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6),
    (7, T7),
    (8, T8),
    (9, T9)
);
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6),
    (7, T7),
    (8, T8),
    (9, T9),
    (10, T10)
);
impl_from_row_tuple!(
    (0, T0),
    (1, T1),
    (2, T2),
    (3, T3),
    (4, T4),
    (5, T5),
    (6, T6),
    (7, T7),
    (8, T8),
    (9, T9),
    (10, T10),
    (11, T11)
);

/// SeaORM 2.0 parameterized raw PostgreSQL query builder (backed by `Statement::from_sql_and_values`
/// and `ConnectionTrait::{execute_raw, query_one_raw, query_all_raw}`).
pub(crate) struct RawQuery<'a> {
    sql: &'a str,
    values: Vec<Value>,
}

pub(crate) fn raw(sql: &str) -> RawQuery<'_> {
    RawQuery {
        sql,
        values: Vec::new(),
    }
}

impl<'a> RawQuery<'a> {
    pub(crate) fn bind<V: IntoDbValue>(mut self, value: V) -> Self {
        self.values.push(value.into_db_value());
        self
    }

    fn into_statement(self) -> Statement {
        Statement::from_sql_and_values(DbBackend::Postgres, self.sql, self.values)
    }

    pub(crate) async fn execute<C: ConnectionTrait>(self, db: &C) -> Result<u64, DbErr> {
        let res = db.execute_raw(self.into_statement()).await?;
        Ok(res.rows_affected())
    }

    pub(crate) async fn fetch_optional<C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Option<QueryResult>, DbErr> {
        db.query_one_raw(self.into_statement()).await
    }

    pub(crate) async fn fetch_one<C: ConnectionTrait>(self, db: &C) -> Result<QueryResult, DbErr> {
        db.query_one_raw(self.into_statement())
            .await?
            .ok_or_else(|| DbErr::RecordNotFound("expected one row".into()))
    }

    pub(crate) async fn fetch_all<C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Vec<QueryResult>, DbErr> {
        db.query_all_raw(self.into_statement()).await
    }

    pub(crate) async fn fetch_scalar_optional<T: TryGetable, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Option<T>, DbErr> {
        match db.query_one_raw(self.into_statement()).await? {
            Some(row) => Ok(Some(row.try_get_by_index::<T>(0)?)),
            None => Ok(None),
        }
    }

    pub(crate) async fn fetch_scalar_one<T: TryGetable, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<T, DbErr> {
        let row = self.fetch_one(db).await?;
        row.try_get_by_index::<T>(0)
    }

    pub(crate) async fn fetch_scalar_all<T: TryGetable, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Vec<T>, DbErr> {
        let rows = self.fetch_all(db).await?;
        rows.into_iter()
            .map(|r| r.try_get_by_index::<T>(0))
            .collect()
    }

    pub(crate) async fn fetch_tuple_optional<T: FromRowTuple, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Option<T>, DbErr> {
        match db.query_one_raw(self.into_statement()).await? {
            Some(row) => Ok(Some(T::from_row_tuple(&row)?)),
            None => Ok(None),
        }
    }

    pub(crate) async fn fetch_tuple_one<T: FromRowTuple, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<T, DbErr> {
        let row = self.fetch_one(db).await?;
        T::from_row_tuple(&row)
    }

    pub(crate) async fn fetch_tuple_all<T: FromRowTuple, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Vec<T>, DbErr> {
        let rows = self.fetch_all(db).await?;
        rows.into_iter().map(|r| T::from_row_tuple(&r)).collect()
    }

    pub(crate) async fn fetch_model_optional<T: FromQueryResult, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Option<T>, DbErr> {
        match db.query_one_raw(self.into_statement()).await? {
            Some(row) => Ok(Some(T::from_query_result(&row, "")?)),
            None => Ok(None),
        }
    }

    pub(crate) async fn fetch_model_one<T: FromQueryResult, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<T, DbErr> {
        let row = self.fetch_one(db).await?;
        T::from_query_result(&row, "")
    }

    pub(crate) async fn fetch_model_all<T: FromQueryResult, C: ConnectionTrait>(
        self,
        db: &C,
    ) -> Result<Vec<T>, DbErr> {
        let rows = self.fetch_all(db).await?;
        rows.into_iter()
            .map(|r| T::from_query_result(&r, ""))
            .collect()
    }
}

/// Transaction-local PostgreSQL Row-Level Security (RLS) context (`0118_row_level_security.sql`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RlsContext {
    pub tenant_id: Uuid,
    pub realm_id: Option<Uuid>,
}

#[allow(dead_code)]
impl RlsContext {
    pub(crate) fn for_tenant(tenant_id: Uuid) -> Self {
        Self {
            tenant_id,
            realm_id: None,
        }
    }

    pub(crate) fn for_realm(tenant_id: Uuid, realm_id: Uuid) -> Self {
        Self {
            tenant_id,
            realm_id: Some(realm_id),
        }
    }

    /// Returns `(tenant_setting, realm_setting)` values bound into `set_config(..., true)`.
    pub(crate) fn setting_values(self) -> (String, String) {
        (
            self.tenant_id.to_string(),
            self.realm_id.map(|r| r.to_string()).unwrap_or_default(),
        )
    }
}

/// Activates PostgreSQL RLS for the current transaction (`SET LOCAL`) bound to `ctx`.
#[allow(dead_code)]
pub(crate) async fn set_rls_context<C: ConnectionTrait>(
    db: &C,
    ctx: RlsContext,
) -> Result<(), DbErr> {
    let (tenant, realm) = ctx.setting_values();
    raw("SELECT set_config('app.tenant_id', $1, true), set_config('app.realm_id', $2, true), set_config('app.rls_enforced', 'true', true)")
        .bind(tenant)
        .bind(realm)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rls_context_formats_tenant_and_optional_realm() {
        let tid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        assert_eq!(
            RlsContext::for_tenant(tid).setting_values(),
            (tid.to_string(), String::new())
        );
        assert_eq!(
            RlsContext::for_realm(tid, rid).setting_values(),
            (tid.to_string(), rid.to_string())
        );
    }

    #[derive(FromQueryResult)]
    #[allow(dead_code)]
    struct AllTypesProbe {
        id: Uuid,
        opt_id: Option<Uuid>,
        flag: bool,
        small: i16,
        num: i32,
        big: i64,
        text: String,
        opt_text: Option<String>,
        bytes: Vec<u8>,
        opt_bytes: Option<Vec<u8>>,
        json: serde_json::Value,
        opt_json: Option<serde_json::Value>,
        ts_utc: DateTime<Utc>,
        opt_ts_utc: Option<DateTime<Utc>>,
        ts_fixed: DateTime<FixedOffset>,
        date: NaiveDate,
        tags: Vec<String>,
        uuids: Vec<Uuid>,
    }

    #[test]
    // Borrowed binds are deliberate: they prove the `&T` impls exist.
    #[allow(clippy::needless_borrows_for_generic_args)]
    fn probe_all_db_value_types_compile() {
        let _q = raw("SELECT 1")
            .bind(Uuid::nil())
            .bind(Some(Uuid::nil()))
            .bind(true)
            .bind(1i16)
            .bind(1i32)
            .bind(1i64)
            .bind("abc")
            .bind(Some("abc"))
            .bind([0u8; 32])
            .bind(&[0u8; 32])
            .bind(serde_json::json!({}))
            .bind(Utc::now())
            .bind(vec!["a".to_string()])
            .bind(vec![Uuid::nil()]);
        let _ = std::mem::size_of::<AllTypesProbe>();
    }
}
