use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

type HttpResult<T> = Result<T, StatusCode>;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const INVALID: StatusCode = StatusCode::BAD_REQUEST;
const RETRY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

// Outside GCE the operator can mount a dedicated FCM-only service account
// file. Never forward a URI from the file or include the key in the Android client.
struct LocalSigner {
    email: String,
    key: jsonwebtoken::EncodingKey,
}

impl LocalSigner {
    fn load(project: &str) -> Option<Self> {
        let path = env::var_os("GOOGLE_APPLICATION_CREDENTIALS")?;
        let file = std::fs::File::open(path).expect("FCM service account file");
        let config: Value = serde_json::from_reader(file).expect("FCM service account JSON");
        assert!(
            config["type"] == "service_account" && config["project_id"] == project,
            "A service account from the configured project is required"
        );
        let email = config["client_email"]
            .as_str()
            .expect("client email")
            .to_owned();
        assert!(email.ends_with(&format!("@{project}.iam.gserviceaccount.com")));
        let pem = config["private_key"].as_str().expect("missing FCM key");
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("invalid FCM key");
        Some(Self { email, key })
    }

    async fn token(&self, http: &Client) -> HttpResult<Value> {
        const ENDPOINT: &str = "https://oauth2.googleapis.com/token";
        let now = jsonwebtoken::get_current_timestamp();
        let assertion = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::RS256),
            &json!({"iss":self.email,"aud":ENDPOINT,"iat":now,"exp":now+3600,
                "scope":"https://www.googleapis.com/auth/firebase.messaging"}),
            &self.key,
        )
        .map_err(|_| RETRY)?;
        http.post(ENDPOINT)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|_| RETRY)?
            .error_for_status()
            .map_err(|_| RETRY)?
            .json()
            .await
            .map_err(|_| RETRY)
    }
}

fn fcm_payload(slot: &str, token: &str, history: &str, alerts: bool) -> Value {
    json!({"message":{"token":token,"data":{"slot":slot,"history":history},
        "android":{"priority": if alerts {"HIGH"} else {"NORMAL"}, "ttl":"900s", "collapse_key":slot}}})
}

struct App {
    http: Client,
    metadata: Client,
    db: Mutex<Connection>,
    jwks: Mutex<Option<(Instant, JwkSet)>>,
    fcm: Mutex<Option<(Instant, String)>>,
    local_signer: Option<LocalSigner>,
    client_id: String,
    push_audience: String,
    push_email: String,
    subscription: String,
    project: String,
    email_key: Vec<u8>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    email: String,
    email_verified: bool,
    hd: Option<String>,
}

#[derive(Deserialize)]
struct Device {
    slot: String,
    secret: String,
    token: Option<String>,
    #[serde(default)]
    alerts: bool,
}
#[derive(Deserialize)]
struct Event {
    subscription: String,
    message: PushMessage,
}
#[derive(Deserialize)]
struct PushMessage {
    data: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailEvent {
    email_address: String,
    history_id: Value,
}

fn bearer(headers: &HeaderMap) -> HttpResult<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() < 8192)
        .ok_or(FORBIDDEN)
}

impl App {
    async fn identity(&self, token: &str, audience: &str) -> HttpResult<Claims> {
        let header = decode_header(token).map_err(|_| FORBIDDEN)?;
        if header.alg != Algorithm::RS256 {
            return Err(FORBIDDEN);
        }
        let kid = header.kid.ok_or(FORBIDDEN)?;
        let mut cache = self.jwks.lock().await;
        if cache
            .as_ref()
            .is_none_or(|(expiry, _)| *expiry <= Instant::now())
        {
            let keys = self
                .http
                .get("https://www.googleapis.com/oauth2/v3/certs")
                .send()
                .await
                .map_err(|_| RETRY)?
                .error_for_status()
                .map_err(|_| RETRY)?
                .json()
                .await
                .map_err(|_| RETRY)?;
            *cache = Some((Instant::now() + Duration::from_secs(600), keys));
        }
        let key = cache
            .as_ref()
            .and_then(|(_, keys)| keys.find(&kid))
            .ok_or(FORBIDDEN)?;
        let key = DecodingKey::from_jwk(key).map_err(|_| FORBIDDEN)?;
        drop(cache);
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[audience]);
        validation.set_issuer(&["https://accounts.google.com", "accounts.google.com"]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| FORBIDDEN)?
            .claims;
        if !claims.email_verified || claims.email.is_empty() || claims.sub.is_empty() {
            return Err(FORBIDDEN);
        }
        Ok(claims)
    }

    fn email_hash(&self, email: &str) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.email_key).expect("valid HMAC key");
        mac.update(email.trim().to_ascii_lowercase().as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    async fn access_token(&self) -> HttpResult<String> {
        let mut cached = self.fcm.lock().await;
        if let Some((expiry, token)) = cached
            .as_ref()
            .filter(|(expiry, _)| *expiry > Instant::now())
        {
            let _ = expiry;
            return Ok(token.clone());
        }
        let value: Value = if let Some(signer) = &self.local_signer {
            signer.token(&self.http).await?
        } else {
            self.metadata.get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
            .header("Metadata-Flavor", "Google").send().await.map_err(|_| RETRY)?
            .error_for_status().map_err(|_| RETRY)?.json().await.map_err(|_| RETRY)?
        };
        let token = value["access_token"].as_str().ok_or(RETRY)?.to_owned();
        let lifetime = value["expires_in"]
            .as_u64()
            .ok_or(RETRY)?
            .saturating_sub(60);
        *cached = Some((
            Instant::now() + Duration::from_secs(lifetime),
            token.clone(),
        ));
        Ok(token)
    }

    async fn deliver(
        &self,
        slot: &str,
        token: &str,
        history: &str,
        access: &str,
        alerts: bool,
    ) -> HttpResult<bool> {
        let response = self
            .http
            .post(format!(
                "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                self.project
            ))
            .bearer_auth(access)
            .json(&fcm_payload(slot, token, history, alerts))
            .send()
            .await
            .map_err(|_| RETRY)?;
        if response.status().is_success() {
            return Ok(true);
        }
        let status = response.status();
        let body: Value = response.json().await.map_err(|_| RETRY)?;
        if status == StatusCode::NOT_FOUND
            && body["error"]["details"].as_array().is_some_and(|details| {
                details
                    .iter()
                    .any(|item| item["errorCode"] == "UNREGISTERED")
            })
        {
            return Ok(false);
        }
        Err(RETRY)
    }
}

fn device_secret(device: &Device) -> HttpResult<Vec<u8>> {
    if device.slot.len() != 36
        || !device
            .slot
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return Err(INVALID);
    }
    let secret = URL_SAFE_NO_PAD
        .decode(&device.secret)
        .map_err(|_| INVALID)?;
    if secret.len() != 32 {
        return Err(INVALID);
    }
    Ok(Sha256::digest(secret).to_vec())
}

fn device_token(device: &Device) -> HttpResult<&str> {
    device
        .token
        .as_deref()
        .filter(|s| (20..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(INVALID)
}

async fn register(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(device): Json<Device>,
) -> HttpResult<Json<Value>> {
    let secret = device_secret(&device)?;
    let token = device_token(&device)?;
    let claims = app.identity(bearer(&headers)?, &app.client_id).await?;
    let email = claims.email.to_ascii_lowercase();
    if !email.ends_with("@gmail.com") && !email.ends_with("@googlemail.com") && claims.hd.is_none()
    {
        return Err(FORBIDDEN);
    }
    let email_hash = app.email_hash(&email);
    let db = app.db.lock().await;
    let updated = db
        .execute(
            "INSERT INTO devices(slot,secret,subscriber,email,token,expires,alerts)
         VALUES (?1,?2,?3,?4,?5,unixepoch()+7776000,?6)
         ON CONFLICT(slot) DO UPDATE SET token=excluded.token,expires=excluded.expires,alerts=excluded.alerts
         WHERE secret=excluded.secret AND subscriber=excluded.subscriber AND email=excluded.email",
            params![device.slot, secret, claims.sub, email_hash, token, device.alerts],
        )
        .map_err(|_| RETRY)?;
    if updated != 1 {
        return Err(FORBIDDEN);
    }
    Ok(Json(json!({"registered":true})))
}

async fn update(
    State(app): State<Arc<App>>,
    Json(device): Json<Device>,
) -> HttpResult<Json<Value>> {
    let secret = device_secret(&device)?;
    let token = device_token(&device)?;
    let db = app.db.lock().await;
    let updated = db
        .execute(
            "UPDATE devices SET token=?3,expires=unixepoch()+7776000,alerts=?4
        WHERE slot=?1 AND secret=?2 AND expires>unixepoch()",
            params![device.slot, secret, token, device.alerts],
        )
        .map_err(|_| RETRY)?;
    if updated != 1 {
        return Err(FORBIDDEN);
    }
    Ok(Json(json!({"registered":true})))
}

async fn unregister(
    State(app): State<Arc<App>>,
    Json(device): Json<Device>,
) -> HttpResult<Json<Value>> {
    let secret = device_secret(&device)?;
    let mut db = app.db.lock().await;
    let tx = db.transaction().map_err(|_| RETRY)?;
    let email: Option<Vec<u8>> = tx
        .query_row(
            "SELECT email FROM devices WHERE slot=?1 AND secret=?2",
            params![device.slot, secret],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| RETRY)?;
    let remaining = if let Some(email) = email {
        tx.execute(
            "DELETE FROM devices WHERE slot=?1 AND secret=?2",
            params![device.slot, secret],
        )
        .map_err(|_| RETRY)?;
        tx.query_row(
            "SELECT count(*) FROM devices WHERE email=?1 AND expires>unixepoch()",
            [email],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|_| RETRY)?
    } else {
        -1
    };
    tx.commit().map_err(|_| RETRY)?;
    Ok(Json(json!({"remaining":remaining})))
}

fn parse_history(value: &Value) -> Option<String> {
    let from_number = value.as_u64().map(|value| value.to_string());
    let string = from_number.as_deref().or_else(|| value.as_str())?;
    string
        .parse::<u64>()
        .ok()
        .filter(|id| *id > 0)
        .map(|id| id.to_string())
}

fn newer_than(value: &str, old: &str) -> bool {
    (value.len(), value) > (old.len(), old)
}

async fn push(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(event): Json<Event>,
) -> HttpResult<StatusCode> {
    let claims = app.identity(bearer(&headers)?, &app.push_audience).await?;
    if claims.email != app.push_email || event.subscription != app.subscription {
        return Err(FORBIDDEN);
    }
    let decoded = STANDARD.decode(event.message.data).map_err(|_| INVALID)?;
    let event: GmailEvent = serde_json::from_slice(&decoded).map_err(|_| INVALID)?;
    let history = parse_history(&event.history_id).ok_or(INVALID)?;
    let email = app.email_hash(&event.email_address);
    let targets = {
        let db = app.db.lock().await;
        db.execute("DELETE FROM devices WHERE expires<=unixepoch()", [])
            .map_err(|_| RETRY)?;
        let mut query = db
            .prepare(
                "SELECT slot,token,last,alerts FROM devices WHERE email=?1
            AND token IS NOT NULL LIMIT 100",
            )
            .map_err(|_| RETRY)?;
        let rows = query
            .query_map([email], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })
            .map_err(|_| RETRY)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|_| RETRY)?
    };
    let targets = targets
        .into_iter()
        .filter(|(_, _, last, _)| newer_than(&history, last))
        .collect::<Vec<_>>();
    if targets.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let access = app.access_token().await?;
    let mut retry = false;
    for (slot, token, _, alerts) in targets {
        match app.deliver(&slot, &token, &history, &access, alerts).await {
            Ok(true) => {
                let db = app.db.lock().await;
                db.execute(
                    "UPDATE devices SET last=?3 WHERE slot=?1 AND token=?2
                    AND (length(last)<length(?3) OR (length(last)=length(?3) AND last<?3))",
                    params![slot, token, history],
                )
                .map_err(|_| RETRY)?;
            }
            Ok(false) => {
                let db = app.db.lock().await;
                db.execute(
                    "UPDATE devices SET token=NULL WHERE slot=?1 AND token=?2",
                    params![slot, token],
                )
                .map_err(|_| RETRY)?;
            }
            Err(_) => retry = true,
        }
    }
    if retry {
        Err(RETRY)
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("Missing config {name}"))
}

fn migrate_preferences(db: &Connection) -> rusqlite::Result<()> {
    let has: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name='alerts')",
        [],
        |row| row.get(0),
    )?;
    if !has {
        db.execute(
            "ALTER TABLE devices ADD COLUMN alerts INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let db = Connection::open(var("RELAY_DB")).expect("persistent relay database");
    db.execute_batch("PRAGMA journal_mode=WAL;
        PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS devices (
          slot TEXT PRIMARY KEY, secret BLOB NOT NULL, subscriber TEXT NOT NULL, email BLOB NOT NULL,
          token TEXT, expires INTEGER NOT NULL, last TEXT NOT NULL DEFAULT '0'
        );
        CREATE INDEX IF NOT EXISTS devices_email ON devices(email);
        CREATE INDEX IF NOT EXISTS devices_expiry ON devices(expires);").expect("relay schema");
    migrate_preferences(&db).expect("notification preference migration");
    let email_key = hex::decode(var("RELAY_EMAIL_KEY")).expect("hex email key");
    assert!(
        email_key.len() >= 32,
        "RELAY_EMAIL_KEY must contain at least 32 random bytes"
    );
    let app = Arc::new(App {
        http: Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
        metadata: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        db: Mutex::new(db),
        jwks: Mutex::new(None),
        fcm: Mutex::new(None),
        local_signer: LocalSigner::load(&var("FIREBASE_PROJECT_ID")),
        client_id: var("GOOGLE_WEB_CLIENT_ID"),
        push_audience: var("PUSH_AUDIENCE"),
        push_email: var("PUSH_SERVICE_ACCOUNT"),
        subscription: var("PUSH_SUBSCRIPTION"),
        project: var("FIREBASE_PROJECT_ID"),
        email_key,
    });
    assert_ne!(app.client_id, app.push_audience);
    let retention = Arc::clone(&app);
    tokio::spawn(async move {
        let mut sweep = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
        loop {
            sweep.tick().await;
            if retention
                .db
                .lock()
                .await
                .execute("DELETE FROM devices WHERE expires<=unixepoch()", [])
                .is_err()
            {
                eprintln!("Relay registration retention sweep failed");
            }
        }
    });
    let router = Router::new()
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .route("/register", post(register))
        .route("/device", post(update))
        .route("/unregister", post(unregister))
        .route("/push", post(push))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app);
    let bind = env::var("RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:3001".into());
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .expect("relay listener");
    axum::serve(listener, router).await.expect("serve relay");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_registrations_default_to_normal_until_notification_opt_in() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE devices (slot TEXT PRIMARY KEY); INSERT INTO devices VALUES ('a')",
        )
        .unwrap();
        migrate_preferences(&db).unwrap();
        migrate_preferences(&db).unwrap();
        let enabled: bool = db
            .query_row("SELECT alerts FROM devices", [], |r| r.get(0))
            .unwrap();
        assert!(!enabled);
        for (enabled, priority) in [(enabled, "NORMAL"), (true, "HIGH")] {
            let payload = fcm_payload("a", "device", "100", enabled);
            assert_eq!(payload["message"]["android"]["priority"], priority);
            assert_eq!(
                payload["message"]["data"],
                json!({"slot":"a","history":"100"})
            );
        }
    }

    #[test]
    fn parses_gmail_history_and_compares_numerically() {
        assert_eq!(parse_history(&json!(12345)).as_deref(), Some("12345"));
        assert_eq!(parse_history(&json!("00012345")).as_deref(), Some("12345"));
        assert!(parse_history(&json!("fake")).is_none());
        assert!(newer_than("100", "99"));
        assert!(!newer_than("100", "100"));
        assert!(!newer_than("99", "100"));
    }
}
