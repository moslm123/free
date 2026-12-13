
use axum::http::HeaderMap;
use jsonwebtoken::{
    decode, encode, DecodingKey, EncodingKey, Header, Validation,
};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};

#[derive(Clone, Copy)]
enum Ty { Int, Text, Date, Time, Num }

impl Ty {
    fn pg(self) -> &'static str {
        match self {
            Self::Int => "int",
            Self::Text => "text",
            Self::Date => "date",
            Self::Time => "time",
            Self::Num => "numeric",
        }
    }
}

struct Table { name: &'static str, cols: &'static [(&'static str, Ty)] }

use Ty::{Date, Int, Num, Text, Time};

static TABLES: &[Table] = &[
    Table { name: "department", cols: &[("department_id", Int), ("department_name", Text), ("phone", Text), ("location", Text)] },
    Table { name: "patient", cols: &[("patient_id", Int), ("first_name", Text), ("last_name", Text), ("email", Text), ("phone", Text), ("date_of_birth", Date), ("address", Text), ("blood_type", Text), ("gender", Text), ("emergency_contact", Text)] },
    Table { name: "room", cols: &[("room_id", Int), ("room_number", Text), ("room_type", Text), ("availability_status", Text), ("daily_rate", Num), ("floors", Int)] },
    Table { name: "medication", cols: &[("medication_id", Int), ("medication_name", Text), ("description", Text), ("price", Num), ("stock_quantity", Int), ("manufacturer", Text), ("expiry_date", Date)] },
    Table { name: "doctor", cols: &[("doctor_id", Int), ("department_id", Int), ("first_name", Text), ("last_name", Text), ("email", Text), ("phone", Text), ("salary", Num), ("hire_date", Date), ("specialization", Text), ("gender", Text)] },
    Table { name: "nurse", cols: &[("nurse_id", Int), ("department_id", Int), ("first_name", Text), ("last_name", Text), ("phone", Text)] },
    Table { name: "appointment", cols: &[("appointment_id", Int), ("doctor_id", Int), ("department_id", Int), ("patient_id", Int), ("appointment_date", Date), ("appointment_time", Time), ("reason", Text), ("status", Text)] },
    Table { name: "medical_record", cols: &[("record_id", Int), ("doctor_id", Int), ("department_id", Int), ("patient_id", Int), ("record_date", Date), ("diagnosis", Text), ("symptoms", Text), ("treatment", Text), ("notes", Text)] },
    Table { name: "prescription", cols: &[("prescription_id", Int), ("patient_id", Int), ("record_id", Int), ("dosage", Text), ("frequency", Text), ("duration", Text), ("instructions", Text)] },
    Table { name: "appears_in", cols: &[("medication_id", Int), ("patient_id", Int), ("record_id", Int), ("prescription_id", Int)] },
    Table { name: "admission", cols: &[("admission_id", Int), ("room_id", Int), ("patient_id", Int), ("admission_date", Date), ("discharge_date", Date), ("admission_reason", Text), ("status", Text)] },
    Table { name: "bills", cols: &[("bill_id", Int), ("patient_id", Int), ("admission_id", Int), ("total_amount", Num), ("payment_status", Text), ("bill_date", Date)] },
    Table { name: "payment", cols: &[("payment_id", Int), ("admission_id", Int), ("patient_id", Int), ("payment_date", Date), ("amount", Num), ("payment_status", Text), ("payment_method", Text)] },
];

const RESERVED: &[&str] = &["order_by", "order", "limit", "offset", "confirm", "cascade"];

struct ApiError(StatusCode, String);
type ApiResult = Result<Json<Value>, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(d) = &e {
            let status = match d.code().as_deref() {
                Some("23505" | "23503") => StatusCode::CONFLICT,
                Some(c) if c.starts_with("23") || c.starts_with("22") => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return Self(status, d.message().to_string());
        }
        Self(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

fn bad(msg: impl Into<String>) -> ApiError { ApiError(StatusCode::BAD_REQUEST, msg.into()) }

fn find_table(name: &str) -> Result<&'static Table, ApiError> {
    TABLES.iter().find(|t| t.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("unknown table '{name}'")))
}

fn find_col(t: &Table, name: &str) -> Result<(&'static str, Ty), ApiError> {
    let n = name.to_lowercase();
    t.cols.iter().find(|(c, _)| *c == n).copied()
        .ok_or_else(|| bad(format!("unknown column '{name}' for table '{}'", t.name)))
}

fn ph(n: usize, ty: Ty) -> String { format!("(${n}::text)::{}", ty.pg()) }

fn to_bind(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    user_id: i32,
    role: String,
    exp: usize,
}

fn jwt_secret() -> String {
    std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "hospital_project_secret_change_me".to_string())
}

fn create_token(user_id: i32, role: &str) -> Result<String, ApiError> {
    let expiration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as usize + 24 * 60 * 60;

    let claims = Claims {
        user_id,
        role: role.to_string(),
        exp: expiration,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(jwt_secret().as_bytes()),
    )
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Token error".into()))
}
async fn tables(headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    authorize(&headers, false)?;

    let list: Vec<Value> = TABLES
        .iter()
        .map(|t| json!({
            "table": t.name,
            "columns": t.cols.iter().map(|(c, _)| *c).collect::<Vec<_>>()
        }))
        .collect();

    Ok(Json(json!(list)))
}

async fn dashboard(headers: HeaderMap, State(db): State<PgPool>) -> ApiResult {
    authorize(&headers, false)?;

    let patients: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM patient")
            .fetch_one(&db).await?;

    let doctors: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM doctor")
            .fetch_one(&db).await?;

    let nurses: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM nurse")
            .fetch_one(&db).await?;

    let appointments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM appointment")
            .fetch_one(&db).await?;

    let departments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM department")
            .fetch_one(&db).await?;

    let available_rooms: i64 =
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM room
             WHERE LOWER(availability_status) = 'available'"
        )
        .fetch_one(&db).await?;

    let revenue: f64 =
        sqlx::query_scalar(
            "SELECT COALESCE(SUM(total_amount), 0)::float8
             FROM bills
             WHERE LOWER(payment_status) = 'paid'"
        )
        .fetch_one(&db).await?;

    let recent_patients = run_json(
        &db,
        "SELECT to_jsonb(p) FROM patient p
         ORDER BY patient_id DESC LIMIT 5",
        &[]
    ).await?;

    let recent_appointments = run_json(
        &db,
        "SELECT to_jsonb(a) FROM appointment a
         ORDER BY appointment_date DESC, appointment_time DESC
         LIMIT 5",
        &[]
    ).await?;

    Ok(Json(json!({
        "patients": patients,
        "doctors": doctors,
        "nurses": nurses,
        "appointments": appointments,
        "departments": departments,
        "available_rooms": available_rooms,
        "revenue": revenue,
        "recent_patients": recent_patients,
        "recent_appointments": recent_appointments
    })))
}



fn authorize(headers: &HeaderMap, admin_only: bool) -> Result<(), ApiError> {
    let token = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError(StatusCode::UNAUTHORIZED, "Please login first".into())
        })?;

    let claims = decode::<Claims>(
        token,
        &DecodingKey::from_secret(jwt_secret().as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| {
        ApiError(StatusCode::UNAUTHORIZED, "Invalid or expired token".into())
    })?
    .claims;

    if admin_only && claims.role != "admin" {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Admin permission required".into(),
        ));
    }

    Ok(())
}

async fn run_json(db: &PgPool, sql: &str, binds: &[Option<String>]) -> Result<Vec<Value>, ApiError> {
    let mut q = sqlx::query_scalar::<_, Value>(sql);
    for b in binds { q = q.bind(b.clone()); }
    Ok(q.fetch_all(db).await?)
}

fn build_where(t: &Table, params: &[(String, String)], binds: &mut Vec<Option<String>>) -> Result<String, ApiError> {
    let mut conds = Vec::new();
    for (key, val) in params {
        if RESERVED.contains(&key.as_str()) { continue; }
        let (col_name, op) = key.split_once("__").unwrap_or((key.as_str(), "eq"));
        let (col, ty) = find_col(t, col_name)?;

        if op == "isnull" {
            let not = if val.eq_ignore_ascii_case("false") { "NOT " } else { "" };
            conds.push(format!("{col} IS {not}NULL"));
            continue;
        }

        binds.push(Some(val.clone()));
        let n = binds.len();
        let cmp = match op {
            "eq" => "=", "ne" => "<>", "gt" => ">", "gte" => ">=",
            "lt" => "<", "lte" => "<=",
            "like" => { conds.push(format!("{col}::text LIKE ${n}::text")); continue; }
            "ilike" => { conds.push(format!("{col}::text ILIKE ${n}::text")); continue; }
            _ => return Err(bad(format!("unknown operator '{op}'"))),
        };
        conds.push(format!("{col} {cmp} {}", ph(n, ty)));
    }
    Ok(if conds.is_empty() { String::new() } else { format!(" WHERE {}", conds.join(" AND ")) })
}

fn has_filters(params: &[(String, String)]) -> bool {
    params.iter().any(|(k, _)| !RESERVED.contains(&k.as_str()))
}


async fn list(
    headers: HeaderMap,
    State(db): State<PgPool>,
    Path(table): Path<String>,
    Query(q): Query<Vec<(String, String)>>
) -> ApiResult {

    authorize(&headers, false)?;

    let t = find_table(&table)?;

    let mut binds = Vec::new();

    let wh = build_where(t, &q, &mut binds)?;

    let get = |k: &str| {
        q.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    };

    let order = get("order_by").map(|c| {
        let (c, _) = find_col(t, c)?;

        let dir = if get("order").is_some_and(|o| o.eq_ignore_ascii_case("desc")) {
            "DESC"
        } else {
            "ASC"
        };

        Ok::<_, ApiError>(format!(" ORDER BY {c} {dir}"))

    }).transpose()?.unwrap_or_default();

    let limit = get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_i64)
        .clamp(1, 1000);

    let offset = get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0_i64)
        .max(0);

    let sql = format!(
        "SELECT to_jsonb(t) FROM {} t{wh}{order} LIMIT {limit} OFFSET {offset}",
        t.name
    );

    let rows = run_json(&db, &sql, &binds).await?;

    Ok(Json(json!({
        "count": rows.len(),
        "rows": rows
    })))
}

async fn insert(
    headers: HeaderMap,
    State(db): State<PgPool>,
    Path(table): Path<String>,
    Json(body): Json<Value>
) -> Result<(StatusCode, Json<Value>), ApiError> {

    authorize(&headers, true)?;

    let t = find_table(&table)?;

    let items = match body {
        Value::Array(a) if !a.is_empty() => a,
        obj @ Value::Object(_) => vec![obj],
        _ => return Err(bad("body must be a non-empty JSON object or array")),
    };

    let mut tx = db.begin().await?;
    let mut inserted = Vec::new();

    for item in &items {
        let obj = item.as_object()
            .filter(|o| !o.is_empty())
            .ok_or_else(|| bad("invalid item"))?;

        let (mut cols, mut phs, mut binds) =
            (Vec::new(), Vec::new(), Vec::new());

        for (k, v) in obj {
            let (c, ty) = find_col(t, k)?;

            binds.push(to_bind(v));
            cols.push(c);
            phs.push(ph(binds.len(), ty));
        }

        let sql = format!(
            "INSERT INTO {n} ({}) VALUES ({}) RETURNING to_jsonb({n})",
            cols.join(", "),
            phs.join(", "),
            n = t.name
        );

        let mut q = sqlx::query_scalar::<_, Value>(&sql);

        for b in binds {
            q = q.bind(b);
        }

        inserted.push(q.fetch_one(&mut *tx).await?);
    }

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "inserted": inserted.len(),
            "rows": inserted
        }))
    ))
}

async fn update(
    headers: HeaderMap,
    State(db): State<PgPool>,
    Path(table): Path<String>,
    Query(q): Query<Vec<(String, String)>>,
    Json(body): Json<Value>,
) -> ApiResult {

    authorize(&headers, true)?;

    let t = find_table(&table)?;

    if !has_filters(&q) {
        return Err(bad("update requires at least one filter"));
    }

    let obj = body
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or_else(|| bad("body must be a non-empty JSON object"))?;

    let (mut binds, mut sets) = (Vec::new(), Vec::new());

    for (k, v) in obj {
        let (c, ty) = find_col(t, k)?;

        binds.push(to_bind(v));

        sets.push(format!(
            "{c} = {}",
            ph(binds.len(), ty)
        ));
    }

    let wh = build_where(t, &q, &mut binds)?;

    let sql = format!(
        "UPDATE {n} SET {}{wh} RETURNING to_jsonb({n})",
        sets.join(", "),
        n = t.name
    );

    let rows = run_json(&db, &sql, &binds).await?;

    Ok(Json(json!({
        "updated": rows.len(),
        "rows": rows
    })))
}

async fn remove(
    headers: HeaderMap,
    State(db): State<PgPool>,
    Path(table): Path<String>,
    Query(q): Query<Vec<(String, String)>>
) -> ApiResult {

    authorize(&headers, true)?;

    let t = find_table(&table)?;

    if !has_filters(&q) {
        return Err(bad("delete requires at least one filter; use /api/{table}/all"));
    }

    let mut binds = Vec::new();

    let wh = build_where(t, &q, &mut binds)?;

    let sql = format!(
        "DELETE FROM {n}{wh} RETURNING to_jsonb({n})",
        n = t.name
    );

    let rows = run_json(&db, &sql, &binds).await?;

    Ok(Json(json!({
        "deleted": rows.len(),
        "rows": rows
    })))
}

async fn remove_all(
    headers: HeaderMap,
    State(db): State<PgPool>,
    Path(table): Path<String>,
    Query(q): Query<Vec<(String, String)>>
) -> ApiResult {

    authorize(&headers, true)?;

    let t = find_table(&table)?;

    let get = |k: &str| {
        q.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    };

    if get("confirm") != Some("yes") {
        return Err(bad("add ?confirm=yes"));
    }

    if get("cascade") == Some("true") {

        sqlx::query(&format!("TRUNCATE TABLE {} CASCADE", t.name))
            .execute(&db)
            .await?;

        return Ok(Json(json!({
            "truncated": t.name,
            "cascade": true
        })));
    }

    let res = sqlx::query(&format!("DELETE FROM {}", t.name))
        .execute(&db)
        .await?;

    Ok(Json(json!({
        "deleted": res.rows_affected()
    })))
}

#[derive(Deserialize)] struct RegisterReq { username: String, email: String, password: String }
#[derive(Deserialize)] struct LoginReq { email: String, password: String }
#[derive(Serialize, sqlx::FromRow)] struct UserRes { user_id: i32, username: String, email: String, role: String }

#[derive(Serialize)] struct LoginResponse {
    user: UserRes,
    token: String,
}

async fn register(State(pool): State<PgPool>, Json(d): Json<RegisterReq>) -> Result<Json<UserRes>, (StatusCode, String)> {
    sqlx::query_as::<_, UserRes>(
        "INSERT INTO users (username, email, password) VALUES ($1, $2, $3) RETURNING user_id, username, email, role::text AS role"
    )
    .bind(d.username).bind(d.email).bind(d.password)
    .fetch_one(&pool).await.map(Json)
    .map_err(|e| { eprintln!("Register error: {e}"); (StatusCode::BAD_REQUEST, "Could not register user".into()) })
}

async fn login(
    State(pool): State<PgPool>,
    Json(d): Json<LoginReq>,
) -> Result<Json<LoginResponse>, (StatusCode, String)> {

    let user = sqlx::query_as::<_, UserRes>(
        "SELECT user_id, username, email, role::text AS role
         FROM users
         WHERE email = $1 AND password = $2"
    )
    .bind(d.email)
    .bind(d.password)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        eprintln!("Login error: {e}");
        (StatusCode::INTERNAL_SERVER_ERROR, "Database error".into())
    })?
    .ok_or_else(|| {
        (StatusCode::UNAUTHORIZED, "Invalid email or password".into())
    })?;

    let token = create_token(user.user_id, &user.role)
        .map_err(|_| {
            (StatusCode::INTERNAL_SERVER_ERROR, "Token error".into())
        })?;

    Ok(Json(LoginResponse {
        user,
        token,
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    
    dotenvy::dotenv().ok();
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgres://postgres:NewPassword123@localhost:5432/last".into());
    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".into());
    let pool = PgPoolOptions::new().max_connections(10).connect(&url).await?;

    let app = Router::new()
        .route("/api", get(tables))
        .route("/api/:table", get(list).post(insert).put(update).delete(remove))
        .route("/api/:table/all", delete(remove_all))
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/api/dashboard", get(dashboard))
        .with_state(pool);

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    println!("Hospital API listening on http://localhost:{port}");
    axum::serve(listener, app).await?;
    Ok(())
}
