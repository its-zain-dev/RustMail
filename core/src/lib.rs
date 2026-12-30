mod gmail;
mod otp;
mod store;

use gmail::{required, val, Gmail};
use jni::{
    objects::{JByteArray, JClass, JString},
    sys::jstring,
    JNIEnv,
};
use reqwest::Method;
use serde_json::{json, Value};
use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};
use store::{Draft, Store};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid_input")]
    Input,
    #[error("authorization_required")]
    Auth,
    #[error("storage_failure")]
    Storage,
    #[error("invalid_gmail_response")]
    Protocol,
    #[error("network_unavailable")]
    Network,
    #[error("concurrent_update")]
    Concurrent,
    #[error("attachment_too_large")]
    TooLarge,
    #[error("gmail_http_{0}")]
    Http(u16),
}
type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Protocol
    }
}
impl From<reqwest::Error> for Error {
    fn from(_: reqwest::Error) -> Self {
        Self::Network
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn field<'a>(request: &'a Value, key: &str) -> Result<&'a str> {
    required(&request[key]).map_err(|_| Error::Input)
}

async fn execute(store: &mut Store, request: Value) -> Result<Value> {
    let operation = field(&request, "op")?;
    if operation == "accounts" {
        return Ok(json!(store
            .accounts()?
            .into_iter()
            .map(|(id, email)| json!({"id":id,"email":email}))
            .collect::<Vec<_>>()));
    }
    let token = || Gmail::new(val(&request["token"]).into());
    if operation == "connect" {
        let profile = token()?.get("profile", &[]).await?;
        let email = required(&profile["emailAddress"])?;
        let wanted = val(&request["email"]);
        if !wanted.is_empty() && !email.eq_ignore_ascii_case(wanted) {
            return Err(Error::Auth);
        }
        let id = store.add_account(email)?;
        return Ok(json!({"id":id,"email":email}));
    }
    let account = request["account"].as_str().filter(|id| !id.is_empty());
    if operation == "list" {
        let folder = request["folder"].as_str().unwrap_or("INBOX");
        let offset = request["offset"].as_u64().unwrap_or_default().min(100_000) as usize;
        return Ok(json!(store.list(
            account,
            folder,
            val(&request["query"]),
            offset,
            60
        )?));
    }
    let account = account.ok_or(Error::Input)?;
    let email = store
        .accounts()?
        .into_iter()
        .find(|(id, _)| id == account)
        .map(|(_, email)| email)
        .ok_or(Error::Input)?;
    let id = || field(&request, "id");
    Ok(match operation {
        "verifyAccount" => {
            let profile = token()?.get("profile", &[]).await?;
            if !required(&profile["emailAddress"])?.eq_ignore_ascii_case(&email) {
                return Err(Error::Auth);
            }
            Value::Null
        }
        "unlink" => {
            store
                .db
                .execute("DELETE FROM accounts WHERE id=?1", [account])?;
            store.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            Value::Null
        }
        "message" => json!(store.message(account, id()?)?),
        "load" => {
            let message = token()?.message(id()?, true).await?;
            store.put(account, &message)?;
            json!(message)
        }
        "sync" => {
            let gmail = token()?;
            let send_error = if request["receiveOnly"] == true {
                None
            } else {
                gmail.flush(store, account, &email).await.err()
            };
            let mut result = gmail.sync(store, account, request["otp"] == true).await?;
            // The history cursor was committed. Deliver this batch even if a
            // separate queued operation needs a retry.
            if let Some(error) = send_error {
                result["sendError"] = json!(error.to_string());
            }
            result
        }
        "search" => {
            let (messages, next) = token()?
                .search(val(&request["query"]), val(&request["page"]))
                .await?;
            let mut items = vec![];
            for message in messages {
                store.put(account, &message)?;
                items.push(json!({"account":account,"message":message}));
            }
            json!({"items":items,"next":next})
        }
        "attachment" => {
            let message = store.message(account, id()?)?.ok_or(Error::Input)?;
            let part = request["part"].as_str().ok_or(Error::Input)?;
            let attachment = message
                .parts
                .iter()
                .find(|candidate| candidate.part == part)
                .ok_or(Error::Input)?;
            json!(token()?.attachment(&message.id, attachment).await?)
        }
        "labels" => store.labels(account, None)?,
        "refreshLabels" | "createLabel" => {
            let gmail = token()?;
            if operation == "createLabel" {
                gmail
                    .request(
                        Method::POST,
                        "labels",
                        &[],
                        Some(json!({"name":field(&request,"name")?})),
                    )
                    .await?;
            }
            let labels = gmail.get("labels", &[]).await?;
            store.labels(account, Some(&labels["labels"]))?
        }
        "drafts" => json!(store.drafts(account)?),
        "saveDraft" => {
            let draft: Draft = serde_json::from_value(request["draft"].clone())?;
            store.save_draft(account, &draft)?;
            Value::Null
        }
        "deleteDraft" => {
            store.db.execute(
                "DELETE FROM drafts WHERE account=?1 AND id=?2",
                rusqlite::params![account, id()?],
            )?;
            Value::Null
        }
        "queueSend" => {
            let draft: Draft = serde_json::from_value(request["draft"].clone())?;
            gmail::mime(&draft, &email)?;
            store.enqueue(account, &draft.id, &json!({"type":"send","draft":draft}))?;
            Value::Null
        }
        "queueChange" => {
            let kind = field(&request, "type")?;
            if !matches!(kind, "modify" | "trash" | "untrash") {
                return Err(Error::Input);
            }
            let message_id = id()?;
            store.enqueue(account,&uuid::Uuid::new_v4().to_string(),
                &json!({"type":kind,"message":message_id,"add":request["add"],"remove":request["remove"]}))?;
            if let Some(mut message) = store.message(account, message_id)? {
                match kind {
                    "trash" => {
                        message.labels.retain(|label| label != "INBOX");
                        message.labels.push("TRASH".into());
                    }
                    "untrash" => message.labels.retain(|label| label != "TRASH"),
                    _ => {
                        message.labels.retain(|label| {
                            !gmail::array(&request["remove"]).iter().any(|v| v == label)
                        });
                        for label in gmail::array(&request["add"])
                            .iter()
                            .filter_map(Value::as_str)
                        {
                            if !message.labels.iter().any(|stored| stored == label) {
                                message.labels.push(label.into());
                            }
                        }
                    }
                }
                store.put(account, &message)?;
            }
            Value::Null
        }
        "jobs" => json!(store.jobs(account)?.into_iter().map(|(id,state,data)|
            json!({"id":id,"state":state,"type":data["type"],"subject":data["draft"]["subject"]}))
            .collect::<Vec<_>>()),
        "resolveJob" => {
            let id = id()?;
            if let Some((_, state, data)) = store.jobs(account)?.into_iter().find(|job| job.0 == id)
            {
                if state != "queued" && data["type"] == "send" && request["restore"] == true {
                    let mut draft: Draft = serde_json::from_value(data["draft"].clone())?;
                    draft.id = uuid::Uuid::new_v4().to_string();
                    store.save_draft(account, &draft)?;
                }
                store.complete(account, id)?;
            }
            Value::Null
        }
        "watch" => {
            token()?
                .request(
                    Method::POST,
                    "watch",
                    &[],
                    Some(
                        json!({"topicName":field(&request,"topic")?, "labelIds":["INBOX"],
                        "labelFilterBehavior":"include"}),
                    ),
                )
                .await?
        }
        "stop" => token()?.request(Method::POST, "stop", &[], None).await?,
        "otpWindow" | "freshCode" | "manualCopyChoices" => {
            let destination = if operation != "manualCopyChoices" {
                let domains: Vec<String> = serde_json::from_value(request["domains"].clone())?;
                let sender = request["sender"].as_str().map(str::to_owned);
                if domains.len() > 64 || (domains.is_empty() && sender.is_none()) {
                    return Err(Error::Input);
                }
                Some(otp::Destination { domains, sender })
            } else {
                None
            };
            let gmail = token()?;
            tokio::time::timeout(std::time::Duration::from_secs(6), async {
                if operation == "otpWindow" {
                    return gmail
                        .otp_window(
                            &email,
                            destination.as_ref().ok_or(Error::Input)?,
                            val(&request["cursor"]),
                        )
                        .await;
                }
                let profile = gmail.get("profile", &[]).await?;
                if !required(&profile["emailAddress"])?.eq_ignore_ascii_case(&email) {
                    return Err(Error::Auth);
                }
                gmail.fresh_code(&email, destination.as_ref()).await
            })
            .await
            .map_err(|_| Error::Network)??
        }
        "otp" => {
            let now = now();
            let sender = request["sender"].as_str();
            let code = if let Some(id) = request["id"].as_str() {
                store
                    .message(account, id)?
                    .and_then(|message| otp::extract(&message, &email, sender, now))
            } else {
                store
                    .recent(now - otp::TTL_MS, account)?
                    .into_iter()
                    .find_map(|message| otp::extract(&message, &email, sender, now))
            };
            json!(code)
        }
        _ => return Err(Error::Input),
    })
}

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("Tokio runtime")
});

#[no_mangle]
pub extern "system" fn Java_dev_rustmail_Native_call(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    key: JByteArray,
    request: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let path: String = env.get_string(&path).map_err(|_| Error::Input)?.into();
        let key = zeroize::Zeroizing::new(env.convert_byte_array(&key).map_err(|_| Error::Input)?);
        let request: String = env.get_string(&request).map_err(|_| Error::Input)?.into();
        let mut store = Store::open(&path, &key)?;
        RUNTIME.block_on(execute(&mut store, serde_json::from_str(&request)?))
    }))
    .unwrap_or(Err(Error::Storage));
    let envelope = match result {
        Ok(value) => json!({"data":value}),
        Err(error) => json!({"error":error.to_string()}),
    };
    env.new_string(envelope.to_string())
        .map(|value| value.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::Message;

    #[test]
    fn paginates_five_thousand_encrypted_records() {
        let mut store = Store::open(":memory:", &[71; 32]).unwrap();
        let account = store.add_account("fixture@example.org").unwrap();
        let records = (1..=5000)
            .map(|date| Message {
                id: date.to_string(),
                thread_id: date.to_string(),
                date,
                labels: vec!["INBOX".into()],
                subject: format!("Fixture message {date}"),
                from: "sender@example.org".into(),
                to: "fixture@example.org".into(),
                snippet: "Test data".into(),
                message_id: String::new(),
                references: String::new(),
                body: None,
                parts: vec![],
                verified_sender: None,
            })
            .collect::<Vec<_>>();
        store
            .apply_sync(&account, None, "1", false, &records, &[])
            .unwrap();
        let last_page = store.list(None, "INBOX", "", 4980, 60).unwrap();
        assert_eq!(last_page.len(), 20);
        assert_eq!(last_page[19]["message"]["date"], 1);
        let mut times = (0..30)
            .map(|_| {
                let started = std::time::Instant::now();
                let first = store.list(None, "INBOX", "", 0, 60).unwrap();
                let elapsed = started.elapsed();
                assert_eq!(first.len(), 60);
                assert_eq!(first[0]["message"]["date"], 5000);
                elapsed
            })
            .collect::<Vec<_>>();
        times.sort_unstable();
        println!(
            "Host Rust/SQLite fixture, 30 runs: median {:?}, p95 {:?}",
            times[15], times[28]
        );
    }

    #[test]
    fn paging_encryption_optimistic_cursor_and_removal() {
        let mut store = Store::open(":memory:", &[23; 32]).unwrap();
        let a = store.add_account("name@example.com").unwrap();
        let b = store.add_account("another@example.com").unwrap();
        let message = Message {
            id: "m".into(),
            thread_id: "t".into(),
            date: 1,
            labels: vec!["INBOX".into()],
            subject: "confidential subject".into(),
            from: "sender@example.com".into(),
            to: String::new(),
            snippet: String::new(),
            message_id: String::new(),
            references: String::new(),
            body: Some("private body".into()),
            parts: vec![],
            verified_sender: None,
        };
        store
            .apply_sync(&a, None, "50", false, std::slice::from_ref(&message), &[])
            .unwrap();
        store.put(&b, &message).unwrap();
        let mut metadata = message.clone();
        metadata.body = None;
        metadata.date = 250;
        store.put(&b, &metadata).unwrap();
        let preserved = store.message(&b, "m").unwrap().unwrap();
        assert_eq!(preserved.date, message.date);
        assert_eq!(preserved.body, message.body);
        assert!(store.apply_sync(&a, None, "51", false, &[], &[]).is_err());
        assert_eq!(store.history(&a).unwrap().as_deref(), Some("50"));
        assert_eq!(
            store
                .list(None, "INBOX", "private body", 1, 60)
                .unwrap()
                .len(),
            1
        );
        let encrypted: Vec<u8> = store
            .db
            .query_row("SELECT meta FROM mail LIMIT 1", [], |row| row.get(0))
            .unwrap();
        assert!(!encrypted
            .windows(12)
            .any(|window| window == b"confidential"));
        store
            .db
            .execute("DELETE FROM accounts WHERE id=?1", [&a])
            .unwrap();
        assert!(store.message(&a, "m").unwrap().is_none());
        assert!(store.message(&b, "m").unwrap().is_some());
    }
}
